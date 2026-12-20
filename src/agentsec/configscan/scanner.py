"""scan_config: the walk, the reads, the links and the files config files make an agent load."""

from __future__ import annotations

import fnmatch
import os
import re
import stat
from collections.abc import Mapping
from pathlib import Path, PureWindowsPath
from typing import Any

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
    _ENV_FILE_ORIGINS,
    _ENV_LISTS,
    _ENV_LOADS,
    _env_paths,
    _load_env,
    _load_jsonc,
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


def _reads_through(context: tuple[str, ...], parts: tuple[str, ...]) -> bool:
    """Would an agent read settings through this directory: an agent directory, one under it,
    ``.vscode``, ``.github/hooks`` or ``.github`` (whose ``hooks`` it reads)."""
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
    is also tried without a ``#fragment`` and without trailing punctuation. ``@~/x`` joins to a
    ``~`` folder that is not there, so a file in the user's home is not followed.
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


# Files an agent's own config file makes it load as instructions, relative to the config's
# folder: OpenCode's "instructions" (paths or globs), Crush's options.context_paths (files or
# folders), and the files Aider reads, edits or sends as the message.
_CONFIG_LOADS = {
    "opencode.json": (("instructions",),),
    "opencode.jsonc": (("instructions",),),
    "crush.json": (("options", "context_paths"),),
    ".crush.json": (("options", "context_paths"),),
    ".aider.conf.yml": (("read",), ("file",), ("message-file",), ("env-file",)),
}
_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]+://")


def _linked(path: Path) -> bool:
    return path.is_symlink() or _isjunction(path)


linked = _linked


def _tree(scan: ConfigScan, top: Path) -> list[str] | None:
    """Every file under ``top``, as a POSIX path relative to it; None once the scan has listed
    :data:`MAX_WALK` files. Walked once per scan: a folder under one already walked (a nested
    opencode.json) takes its part of that list. Links and junctions to folders are not followed:
    one can leave the tree, reach a network share or loop."""
    top_abs = os.path.abspath(top)
    key = os.path.normcase(top_abs)
    for done, (done_abs, files) in scan._walked.items():
        if key == done:
            return files
        if files is not None and key.startswith(done.rstrip(os.sep) + os.sep):
            prefix = Path(os.path.relpath(top_abs, done_abs)).as_posix() + "/"
            return [f[len(prefix) :] for f in files if f.startswith(prefix)]
    listed: list[str] = []
    for directory, subdirs, names in os.walk(top_abs):
        subdirs[:] = sorted(d for d in subdirs if d != ".git" and not _linked(Path(directory, d)))
        rel = Path(os.path.relpath(directory, top_abs)).as_posix()
        stem = "" if rel == "." else rel + "/"
        listed += [stem + n for n in sorted(names)]
        scan._walk_count += len(names)
        if scan._walk_count > MAX_WALK:
            scan._walked[key] = (top_abs, None)
            return None
    scan._walked[key] = (top_abs, listed)
    return listed


def _through_link(base: Path, ref: str) -> bool:
    """Whether ``base / ref``, lexically inside ``base``, leaves it through a link or junction.
    Checked a component at a time with lstat and readlink, so one to a share or another drive
    is refused before anything opens it."""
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


def _wide(pattern: str) -> str:
    """An fnmatch pattern matching at least what the agent's glob does: fnmatch's ``*`` also
    crosses "/", so ``**/`` (which may match no folder) and a ``{a,b}`` list become ``*``.
    A wider match only pins more files."""
    pattern = pattern.replace("\\", "/")
    if "{" in pattern:
        pattern = pattern[: pattern.index("{")] + "*" + pattern[pattern.rfind("}") + 1 :]
    return re.sub(r"\*\*/?", "*", pattern)


def _expand(scan: ConfigScan, origin: str, base: Path, refs: list[str]) -> list[Path]:
    """The files a config's list of paths names: a glob is expanded and a folder walked, inside
    the config's folder. A URL, or a pattern or folder outside it, is reported, not followed."""
    out: list[Path] = []
    patterns: list[str] = []
    too_many = f"over {MAX_WALK} files to list in this scan: not followed"
    for ref in refs if len(refs) <= MAX_IMPORTS else []:
        outside = _remote(ref) or ref.startswith("~") or PureWindowsPath(ref).anchor != ""
        outside = outside or ref.startswith("/") or ".." in re.split(r"[/\\]", ref)
        if _URL.match(ref):
            detail = f"loads {show(ref)}, a URL: not pinned or scanned"
        elif re.search(r"[*?[{]", ref):
            if not outside:
                patterns.append(_wide(ref))
                continue
            detail = f"loads {show(ref)}, a pattern outside {show(str(base))}: not followed"
        elif outside:
            # Decided before any lookup, as _follow does: a UNC path or another drive is not
            # stat-ed. _follow reports a file outside the root.
            path = _join(base, ref)
            if _remote(ref) or _other_drive(base, path) or not os.path.isdir(path):
                out.append(path)
                continue
            detail = f"loads {show(ref)}, a folder outside {show(str(base))}: not followed"
        elif _through_link(base, ref):
            detail = f"loads {show(ref)}, a link out of {show(str(base))}: not followed"
        elif os.path.isdir(base / ref):
            files = _tree(scan, base / ref)
            if files is None:
                detail = f"loads {show(ref)}, {too_many}"
            else:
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
            # One pass, every pattern at once; fnmatch's case rule (os.path.normcase).
            flags = re.IGNORECASE if os.path.normcase("A") == "a" else 0
            match = re.compile("|".join(map(fnmatch.translate, patterns)), flags).match
            for f in tree:
                if match(f):
                    out.append(base / f)
                    if len(out) > MAX_IMPORTS:
                        break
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
        for keys in _CONFIG_LOADS[name]:
            origin = rel if whole else f"{rel}#{keys[0]}"
            value = data
            for key in keys:
                value = value.get(key) if isinstance(value, Mapping) else None
            refs = [
                r for r in (value if isinstance(value, list) else [value]) if isinstance(r, str)
            ]
            loads += [(f, origin) for f in _expand(scan, origin, path.parent, refs)]
        return loads, set()
    if name != "settings.json" or len(parts) < 2 or not isinstance(data, Mapping):
        return [], set()
    folder = parts[-2].casefold()
    if folder == ".vscode":
        files = [
            (_join(path.parent.parent, member["file"]), rel)
            for key, value in data.items()
            if str(key).casefold().endswith("instructions") and isinstance(value, list)
            for member in value
            if isinstance(member, Mapping) and isinstance(member.get("file"), str)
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
        try:
            inside = os.path.commonpath([os.path.normcase(top), key]) == os.path.normcase(top)
            local = not _remote(full)
        except ValueError:  # another drive
            inside = local = False
        if not inside:
            # Decided before any lookup: stat-ing a UNC path, or another drive that may be a
            # network share, connects to the host it names. A local one is reported if it exists.
            if not local or os.path.isfile(full):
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
        if origin.endswith(_ENV_FILE_ORIGINS):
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
        queue += [(_join(Path(full).parent, ref), rel) for ref in sorted(refs)]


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
        for directory, subdirs, names in os.walk(pending.pop(), onerror=unreadable):
            subdirs[:] = sorted(d for d in subdirs if d != ".git")
            for name in list(subdirs):
                link = Path(directory, name)
                if not (link.is_symlink() or _isjunction(link)):
                    continue
                subdirs.remove(name)  # os.walk would descend a junction, loop or not
                target = os.readlink(link)
                rel = _item_path(link, root)
                scan._add(ConfigItem(rel, "symlink", _sha256(target.encode()), show(target)))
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
                    scan._add(ConfigItem(rel, "symlink", _sha256(target.encode()), show(target)))
                    if kind:
                        detail = f"a link out of {show(str(root))}: not followed"
                        scan.findings.append(ConfigFinding(rel, "unparsed", detail))
                    else:
                        files.append(path)  # _follow reports it if settings name it
                    continue
                if (path.is_symlink() or _isjunction(path)) and not path.exists():
                    # On POSIX os.walk lists a dangling link to a directory as a name. Its
                    # target may appear later (a package installed after the scan), so it is
                    # listed like a symlinked directory, and flagged if an agent would read
                    # settings through it. A dangling file link fails in _scan_file instead.
                    target = os.readlink(path)
                    scan._add(ConfigItem(rel, "symlink", _sha256(target.encode()), show(target)))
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
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        with os.fdopen(os.open(path, flags), "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                return None
            raw = handle.read(MAX_FILE_BYTES + 1)
        return raw.decode("utf-8-sig") if len(raw) <= MAX_FILE_BYTES else None
    except (OSError, UnicodeDecodeError):
        return None


read_small = _read_small
