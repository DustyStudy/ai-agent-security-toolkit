"""scan_config: the walk, the reads, the links and the files config files make an agent load."""

from __future__ import annotations

import bisect
import fnmatch
import os
import re
import stat
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path, PureWindowsPath
from typing import Any

from agentsec._files import read_regular
from agentsec.configscan._base import (
    AGENT_DIRS,
    MAX_FILE_BYTES,
    ConfigFinding,
    ConfigItem,
    ConfigScan,
    _classify,
    _context,
    _sha256,
    show,
)
from agentsec.configscan.loaders import (
    _AIDER_LOADS,
    _ENV_LISTS,
    _ENV_LOADS,
    _aider_load,
    _env_paths,
    _load_env,
    _load_jsonc,
    _names_env_file,
)
from agentsec.configscan.reader import _scan_file
from agentsec.middleware.injection import InjectionScanner


# A Windows junction is treated as a symlink; Python 3.11 has no os.path.isjunction.
def _isjunction_311(path: os.PathLike[str] | str) -> bool:
    """os.path.isjunction for Python 3.11, which lacks it: a Windows mount-point reparse tag."""
    try:
        tag = getattr(os.lstat(path), "st_reparse_tag", 0)
    except (OSError, ValueError):
        return False
    return bool(tag == getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003))


_isjunction = getattr(os.path, "isjunction", _isjunction_311)


# Claude Code, Gemini CLI and Qwen Code (a Gemini CLI fork) load the file named by an `@path`
# import in these files, and in every file imported, into the agent's context. Gemini's and
# Qwen's context.fileName adds names.
_IMPORTING_NAMES = frozenset({"claude.md", "claude.local.md", "gemini.md", "qwen.md"})
# Claude Code ends an import path at JavaScript whitespace unless it is escaped ("\ "); Gemini
# CLI only at a space, tab or newline. Both need whitespace or the start of the text before "@".
_JS_SPACE = r"\t\n\v\f\r \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
_CLAUDE_IMPORT = re.compile(rf"(?<![^{_JS_SPACE}])@((?:[^{_JS_SPACE}\\]|\\ )+)")
_GEMINI_IMPORT = re.compile(r"(?<![^ \t\n\r])@([^ \t\n\r]+)")
# A file with more distinct `@` references than this is reported, not followed: each one is a
# filesystem lookup.
MAX_IMPORTS = 1000


# Files one scan lists to expand the globs and folders config files name (see _tree).
MAX_WALK = 100_000
# Links one check reads through, chained or nested, before it gives up (as POSIX's 40).
_MAX_LINK_HOPS = 40
# A longer or deeper path is not looked up: each folder on its way costs a lookup that itself
# grows with the path. 4096 is PATH_MAX, and _imports' limit.
_MAX_REF = 4096
_MAX_REF_PARTS = 255


def _reads_through(context: tuple[str, ...], parts: tuple[str, ...]) -> bool:
    """Would an agent read settings through this directory: an agent directory, one under it,
    ``.vscode``, ``.github/hooks`` or ``.github`` (whose ``hooks`` and Copilot folders it
    reads)."""
    path = (*context, *parts)
    return any(_classify((*path, *probe)) for probe in (("settings.json",), ("hooks", "x.json")))


def _item_path(path: Path, root: Path) -> str:
    # "#" starts the entry key in an id, so it is escaped in a path: a file named
    # "settings.json#hooks.X" would otherwise take over the id, and the pin, of that entry.
    return path.relative_to(root).as_posix().replace("%", "%25").replace("#", "%23")


def _imports(text: str) -> set[str]:
    """Every path Claude Code or Gemini CLI could import from ``text`` with ``@path``.

    Read wide on purpose, since a file wrongly taken for an import is only pinned: code spans and
    blocks are not skipped (the two agents skip them by different Markdown rules), and each path
    is also tried without a ``#fragment`` and without trailing punctuation.
    """
    found = {m[1].replace("\\ ", " ") for m in _CLAUDE_IMPORT.finditer(text)}
    found |= {m[1] for m in _GEMINI_IMPORT.finditer(text)}
    out: set[str] = set()
    for path in found:
        for p in (path, path.partition("#")[0]):
            out |= {p, p.rstrip(".,;:!?)]}>'\"`*_")}
    return {p for p in out if 0 < len(p) <= 4096}


def _remote(path: str) -> bool:
    """A UNC or device path (``\\\\host\\share``, ``//host/share``, ``\\\\?\\``): Windows opens it
    over the network, so stat-ing it sends the user's credentials to the host it names."""
    # Any two leading separators, as Windows reads them: pathlib's drive parsing differs
    # between Python versions for "//host" (no share) and mixed separators ("/\\/host").
    return path.replace("/", "\\").startswith("\\\\")


def _join(base: Path, ref: str) -> Path:
    """``base / ref``, but a UNC ref stays one on every platform, as a Windows agent reads it."""
    # POSIX keeps exactly two leading slashes ("///host" would collapse to "/host", local).
    return Path("//" + ref.replace("\\", "/").lstrip("/")) if _remote(ref) else base / ref


def _joined(base: Path, ref: str) -> list[Path]:
    """The files ``ref`` may name from ``base``: for ``~/x`` (and ``~user/x``, which Aider
    expands too) the one in that home folder as well as ``base/~/x``, which an agent that does
    not expand ``~`` reads."""
    paths = [_join(base, ref)]
    if re.match(r"~(?:$|[^/\\]*[/\\])", ref):
        try:
            home = os.path.expanduser(ref)
        except ValueError:  # a user name no lookup takes (a NUL in it)
            home = ref
        if home != ref:
            paths.append(Path(home))
        elif ref[1:2] in ("", "/", os.sep):
            # No home folder is known here. As a share, it is reported and never looked up.
            paths.append(Path("//" + ref))
    return paths


# Files an agent's own config file makes it load as instructions, relative to the config's
# folder: OpenCode's "instructions" (paths or globs), Crush's options.context_paths (files or
# folders), and the files Aider's options name.
_CONFIG_LOADS: dict[str, tuple[tuple[str, ...], ...]] = {
    "opencode.json": (("instructions",),),
    "opencode.jsonc": (("instructions",),),
    "crush.json": (("options", "context_paths"),),
    ".crush.json": (("options", "context_paths"),),
    ".aider.conf.yml": tuple((option,) for option in _AIDER_LOADS),
}
_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]+://")
_GLOB = re.compile(r"[*?\[{]|[@+!]\(|^!")
# Glob syntax _wide only approximates: a pattern using it that matches no file is reported.
_GLOB_GROUP = re.compile(r"[\[{]|[@+?!*]\(|^!")
# A brace, a parenthesis or extglob group, and a class of one character, with no group inside.
_BRACES = re.compile(r"\$?\{([^{}]*)\}")
_PARENS = re.compile(r"([@+?!*]?)\(([^()]*)\)")
_EXTGLOB = re.compile(r"[@+?!*]\(")
_PAREN_IN_CLASS = re.compile(r"\[[^\[\]/()|]*[()|]")
_ONE_CHAR = re.compile(r"\[([^\]\[/\\!^])\]")
_CASE_RANGE = re.compile(r"(?:[A-Z]\.\.[a-z]|[a-z]\.\.[A-Z])(?:\.\..*)?")
# In an expanded pattern: any text inside one path part, and any text, "/" included.
_ANY_PART, _ANY = "\0", "\1"
# What expanding the globs of one config may cost: the characters built, and 1000 a pattern.
_EXPAND_BUDGET = 2_000_000


def _unescape(ref: str) -> str:
    return re.sub(r"(?s)\\(.)", r"\1", ref)


def _escapes_out(ref: str) -> bool:
    """Whether ``ref`` leaves its folder once each ``\\x`` is read as ``x``: ``\\.\\./a.md``."""
    p = _unescape(ref)
    return p.startswith(("/", "~")) or ".." in p.split("/")


def _readings(pattern: str) -> tuple[str, str]:
    """A glob with each backslash read as a separator, and as an escape (an escaped special
    character becomes :data:`_ANY_PART`)."""

    def escaped(m: re.Match[str]) -> str:
        return _ANY_PART if m[1] in "*?[]{}()!@+|,\\" else m[1]

    return pattern.replace("\\", "/"), re.sub(r"(?s)\\(.?)", escaped, pattern)


def _expansions(pattern: str, room: list[int]) -> set[str] | None:
    """Every pattern the groups of a glob may stand for, with only ``*``, ``?``,
    :data:`_ANY_PART` and :data:`_ANY` left in them. None when a group is left open, which
    each glob library reads its own way, or past the budget in ``room``."""
    separators, escapes = _readings(pattern)
    found = _expanded(escapes, room)
    if found is not None and separators != escapes:
        # Left open in this reading only, it is an escaped bracket: docs/\[id\].md
        found |= _expanded(separators, room) or set()
    return None if room[0] < 0 else found


def _expanded(pattern: str, room: list[int]) -> set[str] | None:
    out: set[str] = set()
    todo = [pattern]
    while todo:
        p = todo.pop()
        if m := _BRACES.search(p):  # first, as brace expansion comes before the rest
            start, end, group = m.start(1) - 1, m.end(), m[1]
            options = set(group.split(","))
            if "," not in group or m[0][0] == "$":  # a range, or kept as written
                options.add(_ANY if "/" in group else _ANY_PART)
            if _CASE_RANGE.fullmatch(group):
                options.add("")  # {Z..a} holds a backslash, which escapes to nothing
        elif "{" in p or "}" in p:
            return None
        elif _EXTGLOB.search(p) and _PAREN_IN_CLASS.search(p):
            return None  # @(a[)].md: which of the two ends first differs too
        elif m := _PARENS.search(p):
            start, end = m.span()
            options = set(m[2].split("|"))
            if m[1] != "@":  # repeated, negated or optional
                options = {o for o in options if "/" in o or "." in o}
                options.add(_ANY if "/" in m[2] else _ANY_PART)
        elif _EXTGLOB.search(p):
            return None
        else:
            p = _ONE_CHAR.sub(r"\1", p)  # [.] is a plain dot to Node
            start = p.find("[")
            if start < 0:
                out.add(p)
                room[0] -= 1000
                continue
            part_end = p.find("/", start) % (len(p) + 1)  # -1, none, becomes len(p)
            end = p.rfind("]", start, part_end) + 1
            if not end:
                return None
            # So is [.-.], and there may be two of them.
            options = {_ANY_PART, *((".", "..") if "." in p[start:end] else ())}
        room[0] -= len(options) * (50 + len(p))
        if room[0] < 0:
            return None
        todo += [p[:start] + o + p[end:] for o in options]
    return out


def _parts(pattern: str) -> list[str]:
    """The path parts of an expanded pattern, with a star for each :data:`_ANY_PART`."""

    def starred(part: str) -> str:
        if part and not part.strip(_ANY_PART):
            return "?*"  # not a plain "*": it may name a link, as [lm] or {a..c} does
        # The lookbehind keeps a long run linear.
        run = r"(?<!\*)\**\0[*\0]*"
        return re.sub(run, lambda m: "**" if "**" in m[0] else "*", part)

    return [starred(part) for part in pattern.split("/") if part not in ("", ".")]


def _outside(pattern: str) -> bool:
    """Whether an expanded pattern names a path outside its folder."""
    if pattern.startswith(("/", "~")) or re.match(r"[A-Za-z]:", pattern):
        return True
    return any(part.replace(_ANY_PART, "") == ".." for part in pattern.split("/"))


def _linked(path: Path) -> bool:
    return path.is_symlink() or _isjunction(path)


linked = _linked


def walk(
    top: str | os.PathLike[str], onerror: Callable[[OSError], object] | None = None
) -> Iterator[tuple[str, list[str], list[str], list[str]]]:
    """``os.walk``, top down, as (folder, subfolders, files, links). os.walk resolves each link
    to say whether it is a folder, and one to a share or an automount path contacts the host it
    names; here links and junctions are listed apart, neither resolved nor followed."""
    pending = [os.fspath(top)]
    while pending:
        folder = pending.pop()
        subdirs: list[str] = []
        names: list[str] = []
        links: list[str] = []
        try:
            with os.scandir(folder) as entries:
                for entry in entries:
                    try:
                        is_dir = entry.is_dir(follow_symlinks=False)
                        # A junction reads as a folder.
                        link = entry.is_symlink() or (is_dir and _isjunction(entry.path))
                    except OSError:  # as os.walk: a file, whose read then fails and is reported
                        is_dir = link = False
                    (links if link else subdirs if is_dir else names).append(entry.name)
        except OSError as exc:
            if onerror is not None:
                onerror(exc)
            continue
        yield folder, subdirs, names, links
        pending += [os.path.join(folder, name) for name in reversed(subdirs)]


def _unreachable(link: Path) -> bool:
    """Whether the link points at a share, a device path, another drive or in a loop. Read
    lexically, a hop at a time: only one that does not may be stat-ed."""
    anchor = Path(os.path.realpath(link.parent)).anchor
    return _link_leaves(link, (anchor,))


def _tree(scan: ConfigScan, top: Path) -> list[str] | None:
    """Every file under ``top``, as a POSIX path relative to it, and every link to a folder,
    with a trailing "/"; None once the scan has listed :data:`MAX_WALK` files. Walked once per
    scan: a folder under one already walked (a nested opencode.json) takes its part of that
    list. Links and junctions to folders are not followed: one can leave the tree, reach a
    network share or loop. ``top`` itself was checked by the caller."""
    top_abs = os.path.realpath(top)  # a link inside a walked tree has no files of its own there
    key = os.path.normcase(top_abs)
    for done, (done_abs, files) in scan._walked.items():
        if key == done:
            return files
        if files is not None and key.startswith(done.rstrip(os.sep) + os.sep):
            prefix = Path(os.path.relpath(top_abs, done_abs)).as_posix() + "/"
            # Sorted, so they lie together ("0" is the character after "/").
            end = bisect.bisect_left(files, prefix[:-1] + "0")
            return [f[len(prefix) :] for f in files[bisect.bisect_left(files, prefix) : end]]
    listed: list[str] = []
    for directory, subdirs, names, links in walk(top_abs):
        subdirs[:] = sorted(d for d in subdirs if d != ".git")
        rel = Path(os.path.relpath(directory, top_abs)).as_posix()
        stem = "" if rel == "." else rel + "/"
        for name in links:
            link = Path(directory, name)
            far = _unreachable(link)
            if far or not link.is_dir():
                names.append(name)  # _follow reports one that leaves the root, if it is loaded
            if far or link.is_dir():
                listed.append(f"{stem}{name}/")
        listed += [stem + n for n in sorted(names)]
        scan._walk_count += len(names) + len(links)
        if scan._walk_count > MAX_WALK:
            scan._walked[key] = (top_abs, None)
            return None
    listed.sort()
    scan._walked[key] = (top_abs, listed)
    return listed


def _through_link(base: Path, ref: str) -> bool:
    """Whether ``base / ref``, lexically inside ``base``, leaves it through a link or junction.
    Checked a component at a time with lstat and readlink, so one to a share or another drive
    is refused before anything opens it. So is a ``ref`` that names a share or another drive, or
    is too long to look up (:data:`_MAX_REF`, :data:`_MAX_REF_PARTS`)."""
    if len(ref) > _MAX_REF or len(Path(ref).parts) > _MAX_REF_PARTS:
        return True
    if _remote(ref) or _other_drive(base, base / ref):
        return True
    path = base
    top = os.path.realpath(base)
    for part in Path(ref).parts:
        path = path / part
        if _linked(path) and _link_leaves(path, (top,)):
            return True
    return False


through_link = _through_link


def _within(tops: tuple[str, ...], path: str) -> bool:
    path = os.path.normcase(path)
    for top in map(os.path.normcase, tops):
        try:
            if os.path.commonpath([top, path]) == top:
                return True
        except ValueError:  # another drive
            continue
    return False


within = _within


def _link_leaves(path: Path, tops: tuple[str, ...], budget: list[int] | None = None) -> bool:
    """Whether the link ``path`` points at a share, or anywhere outside every one of ``tops``.

    Its chain is read a hop at a time with readlink, before realpath resolves it: link -> local
    link -> \\\\host\\share would open the share. Each hop must stay lexically inside a top, and
    each folder on its way that is a link is checked the same way. ``budget`` bounds the hops
    over the whole check, so a loop ends."""
    budget = [_MAX_LINK_HOPS] if budget is None else budget
    # From the real folder, as the tops are real: the folder itself was checked on the way here.
    hop = os.path.join(os.path.realpath(os.path.dirname(os.path.abspath(path))), path.name)
    while True:
        budget[0] -= 1
        if budget[0] < 0:
            return True
        try:
            target = os.readlink(hop)
        except OSError:
            return True
        bare = target.replace("/", "\\")
        if bare.startswith(("\\\\?\\", "\\??\\")):  # a junction's absolute target
            if bare[4:8].upper() == "UNC\\":
                return True
            target = target[4:]
        if _remote(target):
            return True
        # Lexical, as Windows resolves "..". On POSIX the realpath check below still holds.
        hop = os.path.normpath(os.path.join(os.path.dirname(hop), target))
        top = next((t for t in tops if _within((t,), hop)), None)
        if top is None or _remote(hop):
            return True
        folder = top
        for part in Path(os.path.relpath(hop, top)).parts[:-1]:
            folder = os.path.join(folder, part)
            if _linked(Path(folder)) and _link_leaves(Path(folder), tops, budget):
                return True
        if not _linked(Path(hop)):
            break
    return not _within(tops, os.path.realpath(path))


def _other_drive(base: Path, path: Path) -> bool:
    """Lexically, without a lookup: another drive may be a mapped network share."""
    try:
        os.path.commonpath([os.path.abspath(base), os.path.abspath(path)])
    except ValueError:
        return True
    return False


def _no_lookup(base: Path, path: Path) -> bool:
    """Whether to look ``path`` up could connect to a host the repo chose: a share, or another
    drive. The home folder of the user running the scan may stand on another drive."""
    if _remote(str(path)):
        return True
    return _other_drive(base, path) and not _within(
        (os.path.expanduser("~"),), os.path.abspath(path)
    )


other_drive = _other_drive
remote = _remote


def _wide(pattern: str) -> set[str]:
    """Glob patterns with only ``*``, ``**`` and ``?`` that together match at least what the
    agent's glob does. A wider match only pins more files. Glob libraries disagree on brackets,
    extglobs and what may be left open, so each ``{a,b}``, ``@(a|b)`` and ``[...]`` becomes
    ``*``: from the first opener to the last closer, or to the end when none follows (a bracket
    is first tried within its own folder name). A backslash is read both ways, as a separator
    and as an escape. Empty and ``.`` path parts are dropped, as the agent's glob drops them."""

    def blank(p: str, opener: str, closer: str, cut: bool = True) -> str:
        if m := re.search(opener, p):
            end = p.rfind(closer)
            if end > m.start():
                return p[: m.start()] + "\0" + p[end + 1 :]
            return p[: m.start()] + "\0" if cut else p
        return p

    out = set()
    for p in set(_readings(pattern)):
        for opener, closer in ((r"\{", "}"), (r"[@+?!*]\(", ")"), (r"\[", "]")):
            if closer == "]":
                p = "/".join(blank(part, opener, closer, cut=False) for part in p.split("/"))
            p = blank(blank(p, opener, closer), opener, closer)  # again: one left open after it
        p = re.sub(r"(?<!\*)\**\0[*\0]*", "*", p)  # the lookbehind keeps a long run linear
        out.add("/".join(part for part in p.split("/") if part not in ("", ".")))
    return out


def _matcher(globs: set[str]) -> Callable[[str], object]:
    """One match for every pattern at once, with fnmatch's case rule (os.path.normcase).
    fnmatch's * also crosses "/", so "**/", which may match no folder, becomes "*"."""
    flags = re.IGNORECASE if os.path.normcase("A") == "a" else 0
    flat = sorted({re.sub(r"\*\*/?", "*", g) for g in globs})
    return re.compile("|".join(map(fnmatch.translate, flat)), flags).match


def _behind_links(
    scan: ConfigScan, origin: str, base: Path, tree: list[str], patterns: set[str]
) -> list[str]:
    """The files the patterns, as :func:`_expansions` gives them, may reach through the links to
    folders in ``tree``. A link out of ``base``, or more to list than the budget, is reported."""

    split = []
    last = set()
    for p in patterns:
        parts = _parts(p)
        crossing = (i for i, part in enumerate(parts) if "**" in part or _ANY in part)
        fixed = next(crossing, len(parts))  # the parts before the first that may cross "/"
        split.append((parts, fixed, _ANY in p))
        name = parts[-1] if parts else ""
        last.add("*" + name.rpartition(_ANY)[2] if _ANY in name else name)

    def reaches(link: list[str], p: list[str], fixed: int, free: bool) -> bool:
        if fixed == 0 and not free:  # **/x: what an unnamed link holds is matched where it is
            names = (part for part in p[:-1] if part != "*" and "**" not in part)
            return any(fnmatch.fnmatch(link[-1], part) for part in names)
        return len(p) > min(len(link), fixed) and all(map(fnmatch.fnmatch, link, p[:fixed]))

    named = _matcher(last)
    # Each link, with the real folders of the links it was met behind: one of them again is a loop.
    links = [(f[:-1], frozenset[str]()) for f in tree if f.endswith("/")]
    held: dict[str, tuple[list[str], list[str]]] = {}  # a real folder's links, and files to match
    out: list[str] = []
    # A pattern tried on a link costs 1, a link followed 50 for each folder in its path, which is
    # looked up, and a folder it leads to 1000 and 10 a file, the first time only: in a pnpm or
    # npm workspace many links lead to one.
    budget = 5_000_000
    while links and budget > 0:
        link, above = links.pop()
        parts = link.split("/")
        budget -= len(split)
        if not any(reaches(parts, *p) for p in split):
            continue
        budget -= 50 * len(parts)
        if _through_link(base, link):
            detail = f"loads {show(link)}, a link out of {show(str(base))}: not followed"
            scan.findings.append(ConfigFinding(origin, "unparsed", detail))
            continue
        real = os.path.realpath(base / link)
        if real in above:
            continue
        if real not in held:
            inner = _tree(scan, base / link)
            if inner is None:
                budget = 0
                break
            budget -= 1000 + 10 * len(inner)
            files = [f for f in inner if not f.endswith("/") and named(f.rpartition("/")[2])]
            held[real] = [f[:-1] for f in inner if f.endswith("/")], files
        subs, files = held[real]
        budget -= 10 * (len(subs) + len(files))
        above |= {real}
        links += [(f"{link}/{sub}", above) for sub in subs]
        out += [f"{link}/{f}" for f in files]
    if budget <= 0:
        detail = "its patterns: too many files behind links to list: not followed"
        scan.findings.append(ConfigFinding(origin, "unparsed", detail))
    return out


def _expand(scan: ConfigScan, origin: str, base: Path, refs: list[str]) -> list[Path]:
    """The files a config's list of paths names: a glob is expanded and a folder walked, inside
    the config's folder. A URL, or a pattern or folder outside it, is reported, not followed."""
    out: list[Path] = []
    patterns: dict[str, set[str]] = {}
    reached: set[str] = set()  # the same patterns expanded, to say which links they go through
    room = [_EXPAND_BUDGET]
    too_many = f"over {MAX_WALK} files to list in this scan: not followed"
    for ref in refs if len(refs) <= MAX_IMPORTS else []:
        outside = _remote(ref) or ref.startswith("~") or PureWindowsPath(ref).anchor != ""
        outside = outside or ref.startswith("/") or ".." in re.split(r"[/\\]", ref)
        glob = _GLOB.search(ref) is not None
        escaped = "\\" in ref and not _remote(ref)  # to a POSIX glob, even with no wildcard
        forms = _expansions(ref, room) if escaped or glob else set()
        leads = (escaped and _escapes_out(ref)) or (glob and any(map(_outside, forms or ())))
        if (escaped or glob) and not outside and not leads:
            # The expanded forms too: @{,x}(a).md makes a group that _wide does not see.
            stars = {"/".join(_parts(form)).replace(_ANY, "*") for form in forms or ()}
            patterns[ref] = _wide(ref) | stars
            reached |= forms or set()
        if _URL.match(ref):
            detail = f"loads {show(ref)}, a URL: not pinned or scanned"
        elif leads or (glob and outside):
            detail = f"loads {show(ref)}, a pattern outside {show(str(base))}: not followed"
        elif forms is None and not outside:
            detail = f"loads {show(ref)}, a pattern with a group left open or too many to expand"
            detail += ": an agent may load other files than those pinned here"
        elif glob:
            continue
        elif outside:
            # Decided before any lookup, as _follow does: a UNC path or another drive is not
            # stat-ed. _follow reports a file outside the root.
            paths = _joined(base, ref)
            folders = [p for p in paths if not _no_lookup(base, p) and os.path.isdir(p)]
            out += [p for p in paths if p not in folders]
            if not folders:
                continue
            detail = f"loads {show(ref)}, a folder outside {show(str(base))}: not followed"
        elif _through_link(base, ref):
            detail = f"loads {show(ref)}, a link out of {show(str(base))} or too long a path"
            detail += ": not followed"
        elif os.path.isdir(base / ref):
            files = _tree(scan, base / ref)
            if files is None:
                detail = f"loads {show(ref)}, {too_many}"
            else:
                files = [f for f in files if not f.endswith("/")]
                out += [base / ref / f for f in files[: MAX_IMPORTS + 1 - len(out)]]
                continue
        else:
            out.append(base / ref)
            continue
        scan.findings.append(ConfigFinding(origin, "unparsed", detail))
    if patterns and len(out) <= MAX_IMPORTS:
        tree = _tree(scan, base)
        if tree is None:
            scan.findings.append(ConfigFinding(origin, "unparsed", f"its patterns: {too_many}"))
        else:
            globs = set().union(*patterns.values())
            files = [f for f in tree if not f.endswith("/")]
            files += _behind_links(scan, origin, base, tree, reached)
            match = _matcher(globs)
            matched = []
            for f in files:
                if match(f):
                    matched.append(f)
                    if len(out) + len(matched) > MAX_IMPORTS:
                        break
            out += [base / f for f in matched]
            # Plain wildcards may match nothing yet; other syntax may be read wrongly here.
            for ref, wide in patterns.items() if len(out) <= MAX_IMPORTS else ():
                if _GLOB_GROUP.search(ref) and not any(map(_matcher(wide), matched)):
                    detail = f"loads {show(ref)}, a pattern that matches no file here: not pinned"
                    scan.findings.append(ConfigFinding(origin, "unparsed", detail))
    if len(out) > MAX_IMPORTS or len(refs) > MAX_IMPORTS:
        detail = f"names over {MAX_IMPORTS} files: not followed"
        scan.findings.append(ConfigFinding(origin, "unparsed", detail))
        return []
    return out


def _settings_refs(
    scan: ConfigScan, rel: str, parts: tuple[str, ...], path: Path, data: Any
) -> tuple[list[tuple[Path, str]], set[str]]:
    """What a settings file makes an agent read as instructions, as (file, id of the item that
    names it): files that Copilot's ``*.instructions`` lists in ``.vscode/settings.json`` name,
    relative to the workspace, and those of :data:`_CONFIG_LOADS`; and the context file names
    Gemini CLI's or Qwen Code's ``context.fileName`` (or ``contextFileName``) adds."""
    name = parts[-1].casefold()
    if name == ".env":
        whole = isinstance(data, str)  # .gemini/.env, pinned whole
        if whole:
            try:
                data = _load_env(data, scan._digests, loaded=True)
            except ValueError:
                detail = "a variable set twice, too many secrets or a U+2028/U+2029: the files "
                detail += "it names not followed"
                scan.findings.append(ConfigFinding(rel, "unparsed", detail))
                return [], set()
        # Paths are relative to where the agent starts: the folder holding .gemini/.env.
        in_agent_dir = len(parts) > 1 and parts[-2].casefold() in AGENT_DIRS
        base = path.parent.parent if in_agent_dir else path.parent
        env_loads: list[tuple[Path, str]] = []
        for key, value in data.items() if isinstance(data, Mapping) else ():
            if key in _ENV_LOADS:
                origin = rel if whole else f"{rel}#{key}"
                values = value if isinstance(value, list) else [value]  # as each parser reads it
                refs = sorted({p for v in values for p in _env_paths(v, key in _ENV_LISTS)})
                env_loads += [(f, origin) for f in _expand(scan, origin, base, refs)]
        return env_loads, set()
    if name in _CONFIG_LOADS:
        whole = isinstance(data, str)  # opencode.jsonc, pinned whole
        if whole:
            try:
                data = _load_jsonc(data)
            except (ValueError, RecursionError) as exc:
                detail = f"not valid JSONC ({type(exc).__name__}): its instructions not followed"
                scan.findings.append(ConfigFinding(rel, "unparsed", detail))
                return [], set()
        loads: list[tuple[Path, str]] = []
        named = data if isinstance(data, Mapping) else {}
        paths = _CONFIG_LOADS[name]
        if name == ".aider.conf.yml":  # under each key as written, which its item id holds
            paths = tuple((key,) for key in named if _aider_load(key))
        for keys in paths:
            origin = rel if whole else f"{rel}#{keys[0]}"
            held: Any = named
            for key in keys:
                held = held.get(key) if isinstance(held, Mapping) else None
            refs = [r for r in (held if isinstance(held, list) else [held]) if isinstance(r, str)]
            loads += [(f, origin) for f in _expand(scan, origin, path.parent, refs)]
        return loads, set()
    if name != "settings.json" or len(parts) < 2 or not isinstance(data, Mapping):
        return [], set()
    folder = parts[-2].casefold()
    if folder == ".vscode":
        files = [
            (file, rel)
            for key, value in data.items()
            if str(key).casefold().endswith("instructions") and isinstance(value, list)
            for member in value
            if isinstance(member, Mapping) and isinstance(member.get("file"), str)
            for file in _joined(path.parent.parent, member["file"])
        ]
        return files, set()
    if folder in (".gemini", ".qwen"):
        context = data.get("context")
        names: list[Any] = []
        for value in (
            context.get("fileName") if isinstance(context, Mapping) else None,
            data.get("contextFileName"),
        ):
            names += value if isinstance(value, list) else [value]
        return [], {
            n.strip().replace("\\", "/").rpartition("/")[2].casefold()
            for n in names
            if isinstance(n, str)
        }
    return [], set()


def _follow(
    scan: ConfigScan,
    root: Path,
    queue: list[tuple[Path, str]],
    scanner: InjectionScanner,
) -> None:
    """Scan, as instructions under its own path, each file an agent loads because another file
    names it: an ``@path`` import, followed through every file it reaches, or a file in settings.

    ``queue`` holds (file, id of the item that names it).
    A missing file is skipped: the agent loads nothing, and if it appears the next scan lists it
    as new. One outside ``root`` cannot be pinned, so it is reported.
    """
    top = os.path.abspath(root)
    done: set[str] = set()
    while queue:
        path, origin = queue.pop()
        full = os.path.abspath(path)  # lexical, as the agents resolve it
        key = os.path.normcase(full)
        if key in done:
            continue
        done.add(key)
        if not _within((top,), full):
            # Decided before any lookup: stat-ing a UNC path, or another drive that may be a
            # network share, connects to the host it names. A local one is reported if it exists.
            if _no_lookup(Path(top), Path(full)) or os.path.isfile(full):
                detail = f"loads {show(full)}, outside the scanned root: not pinned or scanned"
                scan.findings.append(ConfigFinding(origin, "unparsed", detail))
            continue
        if _through_link(Path(top), os.path.relpath(full, top)):
            # Checked before any lookup that follows links: one to a share connects to it.
            detail = f"loads {show(full)}, a link out of {show(top)}: not followed"
            scan.findings.append(ConfigFinding(origin, "unparsed", detail))
            continue
        if not os.path.isfile(full):
            continue
        rel = _item_path(Path(full), Path(top))
        prior = scan.items.get(rel)
        if _names_env_file(origin):
            # Aider's env-file is another .env, read as one: unless the walk already did.
            if not any(i == rel or i.startswith(rel + "#") for i in scan.items):
                data = _scan_file(scan, Path(full), rel, "env", scanner)
                # Its paths are relative to where Aider starts, as the root .env's are.
                env_refs, _ = _settings_refs(scan, rel, (".env",), Path(top, ".env"), data)
                queue += env_refs
            continue
        if prior and prior.kind in ("instructions", "file"):  # read again only for its imports
            text = _scan_file(ConfigScan(), Path(full), rel, "instructions", scanner)
        else:
            # Not yet pinned whole. A config file is pinned per parsed entry, so its comments,
            # which the agent imports with the rest of the text, would go unpinned and unscanned.
            # Only an empty one has an item under its own id.
            item = rel if prior is None else rel + "#import"
            text = _scan_file(scan, Path(full), item, "instructions", scanner)
        if not isinstance(text, str):
            continue
        refs = _imports(text)
        if len(refs) > MAX_IMPORTS:
            detail = f"over {MAX_IMPORTS} @ references: imports not followed"
            scan.findings.append(ConfigFinding(rel, "unparsed", detail))
            continue
        queue += [(p, rel) for ref in sorted(refs) for p in _joined(Path(full).parent, ref)]


def scan_config(root: str | Path, scanner: InjectionScanner | None = None) -> ConfigScan:
    """Find and scan agent configuration under ``root`` (a directory, or one file).

    Item ids use paths relative to ``root`` with forward slashes, so a pin file made on one
    machine checks out on another. Only ``.git`` is skipped: an ``AGENTS.md`` inside
    ``node_modules`` steers an agent that works there. Each symlinked directory, and each
    dangling link, is listed as an item, fingerprinted by its target. One an agent reads
    settings through (see :func:`_reads_through`) is also followed; any other is not.
    """
    scanner = scanner or InjectionScanner()
    root = Path(root)
    if not root.exists():
        raise FileNotFoundError(f"no such file or directory: {root}")
    scan = ConfigScan()
    if root.is_file():
        parts = (*_context(root.parent), root.name)
        kind = _classify(parts)
        if kind:
            rel = _item_path(root, root.parent)
            got = _scan_file(scan, root, rel, kind, scanner)
            queue, _ = _settings_refs(scan, rel, parts, root, got)
            if root.name.casefold() in _IMPORTING_NAMES:
                queue.append((root, rel))
            _follow(scan, root.parent, queue, scanner)
        return scan

    def unreadable(exc: OSError) -> None:
        rel = Path(os.path.relpath(exc.filename or root, root)).as_posix()
        scan.findings.append(ConfigFinding(rel, "unparsed", "cannot list directory"))

    context = _context(root)
    real_root = os.path.realpath(root)
    followed: set[tuple[str, str]] = set()
    files: list[Path] = []  # every file listed, for the context file names settings add
    loads: list[tuple[Path, str]] = []
    importing = set(_IMPORTING_NAMES)
    pending = [root]
    while pending:
        for directory, subdirs, names, links in walk(pending.pop(), unreadable):
            subdirs[:] = sorted(d for d in subdirs if d != ".git")
            for name in sorted(links):
                link = Path(directory, name)
                # A link to a share, another drive or a loop is listed below with the files: to
                # stat it is to send the user's credentials to the host it names.
                if _unreachable(link) or not link.is_dir():
                    names.append(name)
                    continue
                if name == ".git":
                    continue
                target = os.readlink(link)
                rel = _item_path(link, root)
                scan._add(ConfigItem(rel, "symlink", _sha256(os.fsencode(target)), show(target)))
                # The agent opens its settings through the link, wherever the file is, so the
                # target is scanned under the link's name. Files are classified by that name:
                # under an agent directory every file counts, under .vscode, .github or
                # .github/hooks only a few. So a target is followed once per reading, or one
                # first reached through .github would hide what .roo reads, and a link to its
                # own parent would never end. A weak reading is keyed on those names alone, not
                # the link's parent, or every <dir>/.vscode link to one target would walk it again.
                named = (*context, *link.relative_to(root).parts)
                if _reads_through((), named):
                    last = tuple(p.casefold() for p in named[-2:])
                    weak = ".github/hooks" if last == (".github", "hooks") else last[-1]
                    agent = _classify((*named, "x"))  # "file" in an agent directory
                    reading = (os.path.realpath(link), agent or weak)
                    if reading not in followed:
                        followed.add(reading)
                        pending.append(link)
            for name in sorted(names):
                path = Path(directory, name)
                parts = path.relative_to(root).parts
                rel = _item_path(path, root)
                kind = _classify((*context, *parts))
                # A file link to a share, or out of the root and of its own folder (which a
                # followed link to an agent directory may have put outside the root), is not
                # stat-ed or opened: one to \\host\share sends the user's credentials there.
                if _linked(path) and _link_leaves(path, (real_root, os.path.realpath(directory))):
                    try:
                        target = os.readlink(path)
                    except OSError:
                        target = ""
                    scan._add(
                        ConfigItem(rel, "symlink", _sha256(os.fsencode(target)), show(target))
                    )
                    # A linked .claude counts too, by the settings an agent would read through it.
                    if kind or _reads_through((), (*context, *parts)):
                        detail = f"a link out of {show(str(root))}: not followed"
                        scan.findings.append(ConfigFinding(rel, "unparsed", detail))
                    else:
                        files.append(path)  # _follow reports it if settings name it
                    continue
                if (path.is_symlink() or _isjunction(path)) and not path.exists():
                    # What a dangling link leads to, a folder or a file, is not known. Its
                    # target may appear later (a package installed after the scan), so it is
                    # listed like a symlinked directory, and flagged if an agent would read
                    # settings through it. A dangling file link fails in _scan_file instead.
                    target = os.readlink(path)
                    scan._add(
                        ConfigItem(rel, "symlink", _sha256(os.fsencode(target)), show(target))
                    )
                    if not kind and _reads_through(context, parts):
                        scan.findings.append(ConfigFinding(rel, "unparsed", "link target missing"))
                files.append(path)
                if kind:
                    got = _scan_file(scan, path, rel, kind, scanner)
                    refs, context_names = _settings_refs(scan, rel, (*context, *parts), path, got)
                    loads += refs
                    importing |= context_names
                    if kind == "instructions" and ".claude" in {
                        p.casefold() for p in (*context, *parts)
                    }:
                        # Claude Code may read imports in its rules and agent files too.
                        loads.append((path, rel))
    queue = [(p, _item_path(p, root)) for p in files if p.name.casefold() in importing]
    _follow(scan, root, queue + loads, scanner)
    return scan


def _read_small(path: Path) -> str | None:
    """A regular file's text, or None when it is missing, not a regular file (a FIFO or
    /dev/zero would never end), over MAX_FILE_BYTES or not UTF-8."""
    try:
        raw = read_regular(path, MAX_FILE_BYTES)
        return None if raw is None or len(raw) > MAX_FILE_BYTES else raw.decode("utf-8-sig")
    except (OSError, ValueError):  # not UTF-8, or a name no file can have (a NUL in it)
        return None


read_small = _read_small
