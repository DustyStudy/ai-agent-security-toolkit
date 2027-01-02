"""Argument validation primitives: paths, URLs (SSRF), and scalar constraints."""

from __future__ import annotations

import ipaddress
import math
import os
import re
import socket
import stat
import sys
import unicodedata
from collections.abc import Callable, Sequence
from pathlib import PurePosixPath
from typing import IO, TYPE_CHECKING, Any
from urllib.parse import urlsplit

from agentsec.sandbox.policy import ArgRule, dns_check_enabled

if TYPE_CHECKING:
    from agentsec.sandbox.blocklist import Blocklist

Resolver = Callable[[str], list[str]]


def _default_resolver(host: str) -> list[str]:
    return sorted({str(info[4][0]) for info in socket.getaddrinfo(host, None)})


default_resolver = _default_resolver


# --------------------------------------------------------------------------- paths
def has_win32_trailing_dot_or_space(path: str) -> bool:
    """True if a component of ``path`` ends in "." or " " (other than "." and "..").

    Win32 strips those on create, but realpath keeps them for a component that does not exist
    yet, so ``.mcp.json .`` and ``.claude.\\settings.json`` would get past a deny pattern and
    then create the denied file. Pure string check, so it can be tested off Windows.
    """
    return any(
        part.endswith((".", " ")) and part not in {".", ".."} for part in re.split(r"[\\/]", path)
    )


def _lexically_under(path: str, root: str) -> bool:
    try:
        return os.path.commonpath([os.path.normcase(path), os.path.normcase(root)]) == (
            os.path.normcase(root)
        )
    except ValueError:  # different drives on Windows
        return False


def _walk_stays_on_roots(value: str, bases: Sequence[str]) -> bool:
    """True if every prefix of ``value`` (".." collapsed so far) is under a base or above one."""

    def split(p: str) -> tuple[str, list[str]]:
        drive, rest = os.path.splitdrive(os.path.normcase(p))
        return drive, [c for c in rest.split(os.path.sep) if c]  # normcase made "/" "\\" on nt

    trees = [split(b) for b in bases]
    drive, parts = split(value)
    walked: list[str] = []
    for part in parts:
        if part == "..":
            if walked:
                walked.pop()
            continue
        if part == ".":
            continue
        walked.append(part)
        # Compare at most a base's depth, so a long value stays linear.
        if not any(d == drive and walked[: len(t)] == t[: len(walked)] for d, t in trees):
            return False
    return True


def _dotdot_pops_a_symlink(value: str) -> bool:
    """True if a ".." in ``value`` steps back over a symlink.

    POSIX realpath applies ".." to the resolved prefix, so after an existing link in a root
    (<root>/.venv/bin/python -> /usr/bin/python3) "../../../net/<host>" climbs from the link's
    target, not from the text the roots walk checked. Call only once that walk has passed: it
    lstat()s the prefixes before the last "..", the ones realpath would look up first anyway.
    """
    parts = value.split(os.sep)
    if ".." not in parts:
        return False
    last = len(parts) - 1 - parts[::-1].index("..")
    stack: list[tuple[str | None, bool]] = []  # (prefix, is a symlink)
    for part in parts[: last + 1]:
        if part in ("", "."):
            continue
        if part == "..":
            if stack and stack.pop()[1]:
                return True
            continue
        parent = stack[-1][0] if stack else ""
        # Past PATH_MAX lstat fails on the text; stop building those so a deep value stays linear.
        prefix = None if parent is None or len(parent) > 4096 else parent + os.sep + part
        stack.append((prefix, _may_be_a_link(prefix)))
    return False


def _may_be_a_link(prefix: str | None) -> bool:
    """False only if lstat shows ``prefix`` is not a symlink, or that it does not exist.

    realpath resolves one component at a time and caches the links it followed, so it gets
    past a prefix whose own lookup fails (ELOOP after 40 links such as S -> ".", or a text past
    PATH_MAX) and climbs a later ".." from what the prefix really resolves to.
    """
    if prefix is None:
        return True
    try:
        return stat.S_ISLNK(os.lstat(prefix).st_mode)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True


_MAX_PATH = 4096  # Linux PATH_MAX; Win32 allows 32767 but no tool argument needs that
MAX_PATH = _MAX_PATH
_MAX_PARTS = 256
_MAX_LINKS = 40  # what Linux follows in one lookup before ELOOP


def _lookups_stay_on_roots(value: str, bases: Sequence[str]) -> bool:
    """True if resolving ``value`` looks up only names on the roots (or on the way to one).

    Checks the text, then follows each symlink below a root by hand (lstat and readlink look up
    nothing past the link) and checks its target plus the rest of the path the same way. So
    realpath never follows a link in a root forward into /net/<host> or \\\\host\\share.
    """
    path = value
    for _ in range(_MAX_LINKS + 1):
        base = next((b for b in bases if _lexically_under(os.path.abspath(path), b)), None)
        # POSIX realpath walks the raw components and only pops at a "..", so root/../../net/h/..
        # looks up /net/h even when the whole collapses into a root.
        if base is None or not _walk_stays_on_roots(path, bases):
            return False
        # ntpath.realpath collapses ".." on the text first, so only POSIX can climb out of a link.
        if os.name != "nt" and _dotdot_pops_a_symlink(path):
            return False
        # No ".." pops a link now, so collapsing them on the text is what realpath does.
        rel = os.path.relpath(os.path.abspath(path), base)
        parts = [] if rel == os.path.curdir else rel.split(os.path.sep)
        cur = os.path.realpath(base)  # the roots' own paths are the operator's, resolved already
        for i, part in enumerate(parts):
            cur = os.path.join(cur, part)
            if not os.path.islink(cur):  # lstat: looks up nothing past cur itself
                continue
            try:
                target = _win32_dos_path(os.readlink(cur))
            except OSError:
                return False
            path = os.path.join(os.path.dirname(cur), target, *parts[i + 1 :])
            break
        else:
            return True
    return False


def _win32_dos_path(path: str) -> str:
    """``path`` without the ``\\\\?\\`` (or ``\\\\?\\UNC\\``) prefix Windows APIs return."""
    if path.startswith("\\\\?\\UNC\\"):
        return "\\\\" + path[8:]
    if path.startswith("\\\\?\\"):
        return path[4:]
    return path


win32_dos_path = _win32_dos_path


def path_within_roots(value: str, roots: Sequence[str]) -> tuple[bool, str]:
    """Resolve ``value`` (following symlinks) and require it to live under a root.

    Relative paths are refused: the guard only approves the call, and the tool later opens
    the raw string against the process cwd, not against a root. Returns
    ``(ok, resolved_path)``.
    """
    if not roots:
        return False, value
    if "\x00" in value or not os.path.isabs(value):
        return False, value
    # Windows realpath strips a missing path one component at a time, each step a syscall on the
    # whole remaining text, so a deep path costs quadratic CPU. No real path gets near these.
    if len(value) > _MAX_PATH or len(re.split(r"[\\/]" if os.name == "nt" else "/", value)) > (
        _MAX_PARTS
    ):
        return False, value
    # Windows: "\x" (no drive) resolves against the current drive, so require a drive or UNC.
    drive = os.path.normcase(os.path.splitdrive(value)[0])
    if os.name == "nt" and not drive:
        return False, value
    # Windows: realpath opens the path, so a UNC or device path (\\host\share, \\?\, \\.\)
    # would make this host connect, and send NTLM, to the named server before the roots
    # check denies it. Only a share that a root is itself on gets that far.
    if (
        os.name == "nt"
        and not (len(drive) == 2 and drive[1] == ":")
        and drive
        not in {
            os.path.normcase(os.path.splitdrive(f(r))[0])
            for r in roots
            for f in (os.path.abspath, os.path.realpath)
        }
    ):
        return False, value
    # Windows: "file::$DATA" and "file:stream" open a stream of "file" under another name,
    # which no deny pattern written for the file name matches.
    if os.name == "nt" and ":" in os.path.splitdrive(value)[1]:
        return False, value
    if os.name == "nt" and has_win32_trailing_dot_or_space(value):
        return False, value
    # realpath looks up every prefix of the path, and a lookup under an automount trigger
    # (/net/<host>, /afs/<cell>) makes the host resolve and contact the name it holds. So only
    # a path that stays on the roots, through every symlink it meets, is resolved.
    bases = [f(r) for r in roots for f in (os.path.abspath, os.path.realpath)]
    if not _lookups_stay_on_roots(value, bases):
        return False, value
    resolved = os.path.realpath(value)
    if any(_lexically_under(resolved, os.path.realpath(r)) for r in roots):
        return True, resolved
    return False, resolved


_MODE_FLAGS = {"r": os.O_RDONLY, "w": os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
               "a": os.O_WRONLY | os.O_CREAT | os.O_APPEND,
               "x": os.O_WRONLY | os.O_CREAT | os.O_EXCL}  # fmt: skip
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_DIRSEARCH = getattr(os, "O_PATH", os.O_RDONLY)


def open_within_roots(path: str, roots: Sequence[str], mode: str = "r", **kwargs: Any) -> IO[Any]:
    """``open(path, mode)`` for a tool, with no window to swap in a symlink.

    The guard's check and the tool's ``open()`` are two lookups, so a directory on the path
    could be replaced with a symlink in between. Here, on POSIX, the file is reached from ``/``
    one component at a time with ``O_NOFOLLOW`` (``openat``), so any symlink put on the path,
    the root's own path included, fails the open instead of being followed. On Windows the open
    handle's own final path must be the checked path; elsewhere the opened file must be the same
    file (device and inode) that the checked path names. ``path`` must be fully resolved (as the guard's
    pinned path is): it is never re-resolved, so a link on it, or a root swapped for a link,
    is refused rather than followed to another file. Only regular files open.
    Raises :class:`PermissionError` outside the roots and :class:`OSError` on a symlink.

    Not covered: a hard link inside a root to a file outside it (the same file either way), and,
    in the fallback only, an empty file that ``"w"``/``"a"``/``"x"`` may create outside a root
    before the swap is detected (nothing is written to it).
    """
    ok, resolved = path_within_roots(path, roots)
    if not ok:
        raise PermissionError(f"path escapes allowed roots: {path!r}")
    # Open only the path as given, never what it resolves to now: a link swapped in after the
    # guard pinned it would lead to a file the guard's deny patterns or narrower roots refused.
    # Only the resolved form of a root counts, so a root itself swapped for a link (by anyone
    # who can write in its parent) changes what path resolves to and is refused too.
    if os.path.normcase(os.path.normpath(os.path.abspath(path))) != os.path.normcase(resolved):
        raise OSError(f"{path!r} has a symlink or junction on it")
    base = mode.replace("b", "").replace("t", "")
    if base.rstrip("+") not in _MODE_FLAGS or base.count("+") > 1:
        raise ValueError(f"unsupported mode {mode!r}")
    flags = _MODE_FLAGS[base.rstrip("+")]
    if "+" in base:
        flags = (flags & ~os.O_WRONLY) | os.O_RDWR
    flags |= _NOFOLLOW | _NONBLOCK | getattr(os, "O_BINARY", 0)  # no hang on a FIFO
    if _NOFOLLOW and os.open in os.supports_dir_fd:
        fd = _open_nofollow(resolved, flags)
    else:
        # Truncate only once the file is known to be the checked one.
        fd = os.open(resolved, flags & ~getattr(os, "O_TRUNC", 0), 0o666)
        try:
            if not _opened_at(fd, resolved):
                raise OSError(f"{path!r} changed while it was opened")
            if flags & getattr(os, "O_TRUNC", 0):
                os.ftruncate(fd, 0)
        except BaseException:
            os.close(fd)
            raise
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(f"{path!r} is not a regular file")
        if _NONBLOCK and sys.platform != "win32":  # 0 on Windows; lets mypy check there too
            os.set_blocking(fd, True)
    except BaseException:
        os.close(fd)
        raise
    try:
        return os.fdopen(fd, mode, **kwargs)
    except BaseException:  # a bad keyword ("rb" with encoding=) would leak the descriptor
        os.close(fd)
        raise


def _opened_at(fd: int, resolved: str) -> bool:
    """True if open file ``fd`` is the file at ``resolved``, a symlink-free path in a root."""
    if sys.platform == "win32":
        # Ask Windows where the handle itself leads. Re-resolving the path string would be a
        # second lookup, which a junction flipped back and forth around it can satisfy.
        import ctypes
        import msvcrt
        from ctypes import wintypes

        get_final = ctypes.WinDLL("kernel32").GetFinalPathNameByHandleW
        get_final.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
        get_final.restype = wintypes.DWORD
        buf = ctypes.create_unicode_buffer(32768)
        n = get_final(msvcrt.get_osfhandle(fd), buf, len(buf), 0)  # 0: normalized, DOS volume
        if not n or n >= len(buf):
            return False
        final = _win32_dos_path(buf.value)
        return os.path.normcase(final) == os.path.normcase(resolved)
    # Symlink-free and naming the opened file: then what was opened is in the root.
    return os.path.realpath(resolved) == resolved and os.path.samestat(
        os.fstat(fd), os.stat(resolved)
    )


def _open_nofollow(resolved: str, flags: int) -> int:
    # Walk from "/", not from realpath(root): a root swapped for a link after the check would
    # be followed by that second lookup. O_PATH (Linux) needs only search permission.
    parts = [p for p in resolved.split(os.sep) if p]
    if not os.path.isabs(resolved) or not parts or ".." in parts:
        raise PermissionError(f"not a resolved file path: {resolved!r}")
    fd = os.open(os.sep, _DIRSEARCH | _DIRECTORY)
    try:
        for part in parts[:-1]:
            nxt = os.open(part, _DIRSEARCH | _DIRECTORY | _NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nxt
        return os.open(parts[-1], flags, 0o666, dir_fd=fd)
    finally:
        os.close(fd)


# --------------------------------------------------------------------------- urls
def _host_matches(host: str, patterns: Sequence[str]) -> bool:
    host = host.lower().rstrip(".")
    for pattern in patterns:
        p = pattern.lower()
        if p.startswith("*."):
            # An IP literal is never a subdomain, whatever text follows it.
            if host.endswith(p[1:]) and host != p[2:] and _parse_ip_literal(host) is None:
                return True
        elif host == p:
            return True
    return False


host_matches = _host_matches


def _is_nonpublic(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    # not is_global adds shared/CGNAT space 100.64.0.0/10 (Alibaba Cloud's metadata service
    # is 100.100.100.200), which is_private misses. The explicit checks stay because
    # is_global differs across Python versions: 3.12 calls reserved 4000::1 global.
    return (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local  # includes 169.254.169.254 cloud metadata
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
        # Deprecated site-local fec0::/10 is still routed on some internal networks;
        # Python counts it as global and sets none of the flags above.
        or (isinstance(ip, ipaddress.IPv6Address) and ip.is_site_local)
    )


_HOSTNAME_CHARS = re.compile(r"[a-z0-9._-]+")


def _ascii_host(host: str) -> str | None:
    """The host as a normalising fetcher would see it, or None if it is not a valid name.

    Fetchers ignore a trailing dot, so ``https://127.0.0.1./`` reaches loopback; check the
    name without it. A non-ASCII host is refused: Python's IDNA 2003 codec maps "ß" to "ss"
    where HTTP clients (IDNA 2008 / UTS 46) keep it, so "atlaßian.net" would be checked as
    atlassian.net and fetched from another domain. Callers must pass punycode ("xn--...").
    """
    # Whitespace, control and format characters (zero-width, bidirectional overrides, line
    # separators) never belong in a hostname. Trimming them would judge a different host than
    # the fetcher connects to, so refuse instead.
    if any(ch.isspace() or unicodedata.category(ch) in {"Cc", "Cf", "Zl", "Zp"} for ch in host):
        return None
    if not host.isascii():
        return None
    ascii_form = host
    # One trailing dot marks an absolute name and is ignored by fetchers. More than one leaves an
    # empty DNS label, which fetchers reject, so refuse it rather than guess what they would do.
    ascii_form = ascii_form.removesuffix(".").lower()
    # No DNS name is longer than 253 characters (127 labels), so nothing is lost by refusing one,
    # and it keeps the per-label work here and in the blocklist bounded.
    if len(ascii_form) > 253 or any(label == "" for label in ascii_form.split(".")):
        return None
    # urlsplit keeps "\" and "%XX" in the host, but WHATWG fetchers read "\" as "/" and
    # percent-decode the host, so they would connect somewhere other than what we checked.
    if not _HOSTNAME_CHARS.fullmatch(ascii_form):
        # An IPv6 zone ID ("%eth0") is free text that a "*." allowlist would match and that
        # curl drops before connecting to the bare address. A remote fetch never needs one.
        if "%" in ascii_form:
            return None
        try:
            ipaddress.ip_address(ascii_form)  # IPv6 literal
        except ValueError:
            return None
    # WHATWG fetchers read a host whose last label is numeric as IPv4 and refuse it if that
    # fails ("1.2.3.4.5", "a.0x"). Judging it as a DNS name would guess at another parser.
    # A bare "0x" part is 0 to WHATWG but makes curl and glibc inet_aton resolve the host as a
    # DNS name ("8.8.0x.8"), so parsers disagree on it: refuse rather than pick one.
    elif _NUMERIC_LABEL.fullmatch(ascii_form.rsplit(".", 1)[-1]) and (
        _parse_ipv4(ascii_form) is None or "0x" in ascii_form.split(".")
    ):
        return None
    return ascii_form


ascii_host = _ascii_host


# One part of a WHATWG IPv4 host: hex (a bare "0x" is 0), octal (leading 0), or decimal.
_IPV4_PART = re.compile(r"0x([0-9a-f]*)|0([0-7]*)|([1-9][0-9]*)", re.IGNORECASE)
# WHATWG "ends in a number": a host whose last label is this is IPv4 or an invalid URL.
_NUMERIC_LABEL = re.compile(r"[0-9]+|0x[0-9a-f]*", re.IGNORECASE)


def _parse_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """The WHATWG URL IPv4 parser (also glibc inet_aton): 2130706433, 0x7f.1, 127.0x.0x.1."""
    parts = host.split(".")
    if len(parts) > 4:
        return None
    nums = []
    for part in parts:
        m = _IPV4_PART.fullmatch(part)
        if m is None:
            return None
        hex_digits, oct_digits, dec_digits = m.groups()
        if dec_digits is not None:
            if len(dec_digits) > 10:  # > 2**32, and int() refuses very long decimal strings
                return None
            nums.append(int(dec_digits))
        elif hex_digits is not None:
            nums.append(int(hex_digits or "0", 16))
        else:
            nums.append(int(oct_digits or "0", 8))
    if any(n > 255 for n in nums[:-1]) or nums[-1] >= 256 ** (5 - len(nums)):
        return None
    value = nums[-1]
    for i, n in enumerate(nums[:-1]):
        value += n << (8 * (3 - i))
    return ipaddress.IPv4Address(value)


def _parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        pass
    # Legacy forms like 2130706433, 0x7f000001, 0177.0.0.1 that URL fetchers accept.
    return _parse_ipv4(host)


parse_ip_literal = _parse_ip_literal


_INTERNAL_NAMES = frozenset({"metadata", "instance-data"})  # GCP and AWS metadata short names
_INTERNAL_SUFFIXES = (".internal", ".local", ".home.arpa")  # metadata.google.internal, mDNS


def check_url(
    value: str,
    rule: ArgRule,
    resolver: Resolver | None = None,
    *,
    blocklist: Blocklist | None = None,
    hits: list[dict[str, Any]] | None = None,
    resolve: bool = True,
) -> list[str]:
    """Violations for a URL argument. Blocklist matches are also appended to ``hits``.

    ``resolve=False`` skips the checks that need a DNS lookup of the host, so a caller can
    first refuse the call on other grounds without contacting a name server it chose.
    A URL that already failed another check (scheme, allowlist) is not looked up either.
    """
    errors: list[str] = []
    addrs: list[str] | None = None  # set once the host was resolved, shared with the blocklist
    try:
        parts = urlsplit(value)
        host = parts.hostname and shown_host(parts.netloc)
        parts.port  # noqa: B018 - raises ValueError on a malformed port
    except ValueError:
        return ["not a valid URL"]
    if parts.scheme.lower() not in {s.lower() for s in rule.schemes}:
        errors.append(f"scheme {parts.scheme!r} not allowed")
    if parts.username is not None or parts.password is not None:
        errors.append("credentials in URL are not allowed")
    if not host:
        errors.append("URL has no host")
        return errors
    ascii_host = _ascii_host(host.lower())
    if ascii_host is None:
        errors.append(f"host {host!r} is not a valid hostname")
        return errors
    if rule.hosts and not _host_matches(ascii_host, rule.hosts):
        errors.append(f"host {host!r} not in allowlist")
    literal = _parse_ip_literal(ascii_host)
    if rule.block_private:
        if literal is not None:
            if _is_nonpublic(literal):
                errors.append(f"host {host!r} is a non-public address")
        elif ascii_host == "localhost" or ascii_host.endswith(".localhost"):
            # RFC 6761: resolvers send these to loopback without asking DNS, so they are
            # loopback even when resolve_dns is off.
            errors.append(f"host {host!r} is a loopback name")
        elif ascii_host in _INTERNAL_NAMES or ascii_host.endswith(_INTERNAL_SUFFIXES):
            # Cloud metadata and private-zone names: internal by definition, so refused without
            # DNS too (resolve_dns: false would otherwise let them through).
            errors.append(f"host {host!r} is an internal name")
        elif resolve and not errors and dns_check_enabled(rule):
            addrs = _resolve(ascii_host, host, resolver, errors)
            for addr in addrs or ():
                ip = _parse_ip_literal(addr)
                if ip is not None and _is_nonpublic(ip):
                    errors.append(f"host {host!r} resolves to non-public address {addr}")
                    break
    if blocklist is not None:
        errors.extend(
            _check_blocklist(
                ascii_host, host, literal, rule, resolver, blocklist, addrs, errors, hits, resolve
            )
        )
    return errors


def shown_host(netloc: str) -> str:
    """The host of a URL authority as written, for messages: ``urlsplit().hostname`` lowercases
    it, and a lowercased secret (an AWS key ID in a label) escapes case-sensitive redaction."""
    host = netloc.rpartition("@")[2]  # the same steps as urllib's SplitResult.hostname
    _, bracket, inside = host.partition("[")
    return inside.partition("]")[0] if bracket else host.partition(":")[0]


def _resolve(
    ascii_host: str, host: str, resolver: Resolver | None, errors: list[str]
) -> list[str] | None:
    """Resolve once; on failure record the error and return None."""
    try:
        return (resolver or _default_resolver)(ascii_host)
    except (OSError, UnicodeError):  # a label over 63 chars raises UnicodeError
        errors.append(f"host {host!r} did not resolve")
        return None


def _check_blocklist(
    ascii_host: str,
    host: str,
    literal: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
    rule: ArgRule,
    resolver: Resolver | None,
    blocklist: Blocklist,
    addrs: list[str] | None,
    errors: list[str],
    hits: list[dict[str, Any]] | None,
    resolve: bool,
) -> list[str]:
    from agentsec.sandbox.blocklist import reason

    out = blocklist.stale_errors()
    if blocklist.excepted(ascii_host):
        return out
    found = blocklist.match_domain(ascii_host)
    if literal is not None:
        found += blocklist.match_ip(literal)
    elif resolve and not found and blocklist.needs_dns and not rule.hosts and not errors:
        # An IP list cannot match a name without its addresses. A host allowlist is already the
        # stronger control, and a URL denied for another reason needs no lookup.
        if addrs is None:
            addrs = _resolve(ascii_host, host, resolver, out)
        for addr in addrs or ():
            ip = _parse_ip_literal(addr)
            if ip is not None and (found := blocklist.match_ip(ip)):
                break  # any listed address denies: the attacker picks which one the client uses
    for hit in found:
        out.append(reason(hit, host))
        if hits is not None:
            hits.append(blocklist.record(hit, ascii_host, addrs))
    return out


# --------------------------------------------------------------------------- args
def _same_value(a: Any, b: Any) -> bool:
    """``a == b``, except that a bool never equals a number (also inside lists and dicts).

    Python has ``True == 1`` and ``{"x": False} == {"x": 0}``, so a plain ``in`` let ``true``
    through an ``enum: [0, 1]`` on an untyped argument, and a tool that tells them apart
    (``if flag is True``) would see a value the policy never listed.
    """
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(_same_value(a[k], b[k]) for k in a)
    if (isinstance(a, list) and isinstance(b, list)) or (
        isinstance(a, tuple) and isinstance(b, tuple)
    ):
        return len(a) == len(b) and all(_same_value(x, y) for x, y in zip(a, b, strict=True))
    try:
        return bool(a == b)
    except Exception:  # noqa: BLE001 - an exotic __eq__ is a mismatch, not a crash
        return False


def _below(path: str, base: str) -> str | None:
    """The text of ``path`` after ``base`` (both normcased), or None if it does not start there."""
    base = base.rstrip(os.sep)
    if path == base:
        return ""
    return path[len(base) + 1 :] if path.startswith(base + os.sep) else None


def _raw_is_resolved(value: str, resolved: str, roots: Sequence[str]) -> bool:
    """True if the raw text below a root is, character for character, the resolved text below it.

    A symlink, ".", "..", "//" or 8.3 short name below the root makes them differ. The root's own
    prefix may differ (macOS /tmp -> /private/tmp, a short name in TEMP): the policy owns it.
    """
    raw, res = os.path.normcase(value), os.path.normcase(resolved)
    for r in roots:
        real = os.path.normcase(os.path.realpath(r))
        tail = _below(res, real)
        if tail is None:
            continue
        for base in {os.path.normcase(os.path.abspath(r)), real}:
            if _below(raw, base) == tail:
                return True
    return False


def check_path(value: str, rule: ArgRule, *, judged: bool = False) -> tuple[list[str], str]:
    """Resolve ``value`` once and check that one result against roots, files_roots and the
    deny patterns. Returns ``(errors, resolved)``: hand a tool ``resolved``, not ``value``.

    Every check runs on the same string, so a symlink retargeted between two lookups cannot
    pass one check with one target and another check with another. ``judged``: a policy hook,
    policy check or approver is shown ``value``, so it must name the resolved path.
    """
    ok, resolved = path_within_roots(value, rule.roots)
    if not ok:
        return ["path escapes allowed roots"], resolved
    # A tool that trims its argument (Claude Code's Grep and Glob do) opens another name than the
    # one checked here. Both texts: a hook's tool gets ``value``, a guard's ``resolved``, which
    # lost a "/" after the space. JavaScript's trim() also removes U+FEFF, Python's does not.
    if any(p != p.rstrip() or p.endswith("\ufeff") for p in (value, resolved)):
        return ["path ends in whitespace"], resolved
    if rule.files_roots:
        # Resolving the already resolved path must give it back, so the string itself is checked.
        in_files, again = path_within_roots(resolved, rule.files_roots)
        if not in_files or again != resolved:
            return ["path escapes the policy's files roots"], resolved
    # pattern and enum run on the raw text, so that text must name the path the tool is handed.
    if (rule.pattern is not None or rule.enum is not None) and not _raw_is_resolved(
        value, resolved, rule.roots
    ):
        return ["path has a symlink, '.' or '..' below its root (pattern/enum)"], resolved
    # So must the text that someone outside the guard says yes to.
    if judged and not _raw_is_resolved(value, resolved, rule.roots):
        return [
            "path has a symlink, '.' or '..' below its root (policy hook, policy check or approver)"
        ], resolved
    normalized = PurePosixPath(resolved.replace("\\", "/")).as_posix()
    return [
        f"resolved path matches denied pattern {pat!r}"
        for pat in rule.deny_patterns
        if re.search(pat, normalized, re.IGNORECASE)  # case-insensitive: see check_arg
    ], resolved


def check_arg(
    value: Any,
    rule: ArgRule,
    *,
    resolver: Resolver | None = None,
    blocklist: Blocklist | None = None,
    hits: list[dict[str, Any]] | None = None,
    resolve: bool = True,
) -> list[str]:
    """Return a list of human-readable violations (empty means the value is acceptable).

    ``resolve=False``: no DNS lookups (see :func:`check_url`)."""
    errors: list[str] = []
    t = rule.type

    if t == "integer" and (not isinstance(value, int) or isinstance(value, bool)):
        return ["expected integer"]
    if t == "number" and (not isinstance(value, int | float) or isinstance(value, bool)):
        return ["expected number"]
    if t == "boolean" and not isinstance(value, bool):
        return ["expected boolean"]
    if t in {"string", "path", "url"} and not isinstance(value, str):
        return ["expected string"]
    if t == "any":
        # A key that reads one kind of value must not wave the other kinds through unchecked.
        kinds = {
            "string": bool(rule.deny_patterns)
            or rule.pattern is not None
            or rule.max_length is not None,
            "number": rule.minimum is not None or rule.maximum is not None,
        }
        is_number = isinstance(value, int | float) and not isinstance(value, bool)
        kind = "string" if isinstance(value, str) else "number" if is_number else ""
        if any(kinds.values()) and not kinds.get(kind):
            return ["expected " + " or ".join(k for k, read in kinds.items() if read)]
    if isinstance(value, float) and not math.isfinite(value):
        # NaN compares false to everything, so it would sail past every minimum/maximum
        # below (and json.loads accepts it by default). Infinity is rejected for symmetry.
        return ["non-finite number (NaN/Infinity) is not allowed"]

    if rule.enum is not None and not any(_same_value(value, allowed) for allowed in rule.enum):
        errors.append(f"value not in allowed set {rule.enum}")
    if isinstance(value, int | float) and not isinstance(value, bool):
        if rule.minimum is not None and value < rule.minimum:
            errors.append(f"below minimum {rule.minimum}")
        if rule.maximum is not None and value > rule.maximum:
            errors.append(f"above maximum {rule.maximum}")
    if isinstance(value, str):
        if rule.max_length is not None and len(value) > rule.max_length:
            errors.append(f"longer than {rule.max_length} characters")
        if rule.pattern is not None and not re.fullmatch(rule.pattern, value):
            errors.append("does not match required pattern")
        # Windows and macOS file systems ignore case, so "\.env$" must also stop ".ENV". On
        # Linux this over-blocks a ".ENV" file, which fails closed.
        flags = re.IGNORECASE if t == "path" else 0
        for pat in rule.deny_patterns:
            if re.search(pat, value, flags):
                errors.append(f"matches denied pattern {pat!r}")
        if t == "path":
            errors.extend(check_path(value, rule)[0])
        elif t == "url":
            errors.extend(
                check_url(value, rule, resolver, blocklist=blocklist, hits=hits, resolve=resolve)
            )
    return errors
