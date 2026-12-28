"""Self-hosted vector databases (Qdrant, Weaviate, Milvus, Chroma) with authentication off."""

from __future__ import annotations

import contextlib
import functools
import os
import re
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import yaml

from agentsec._files import read_regular
from agentsec.configscan._base import MAX_FILE_BYTES, BoundedYamlLoader, ConfigFinding, show
from agentsec.configscan._base import YAML_SUFFIXES as _YAML_SUFFIXES
from agentsec.configscan.scanner import linked as _linked
from agentsec.configscan.scanner import other_drive as _other_drive
from agentsec.configscan.scanner import read_small as _read_small
from agentsec.configscan.scanner import remote as _remote
from agentsec.configscan.scanner import through_link as _through_link
from agentsec.configscan.scanner import walk as _walk
from agentsec.configscan.scanner import within as _within

# ---------------------------------------------------------------------------- vector DBs
# Self-hosted vector stores ship with authentication off (OWASP RAG cheat sheet §7). Names
# from each product's docs: Qdrant service.api_key / QDRANT__SERVICE__API_KEY; Weaviate
# AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED (default true); Milvus
# common.security.authorizationEnabled (default false) and defaultRootPassword (default
# "Milvus"); Chroma 1.x has no built-in auth at all (a proxy must add it).
_VDB_IMAGES = {
    "qdrant": re.compile(r"(?:^|/)qdrant/qdrant(?:[:@]|$)"),
    "weaviate": re.compile(r"(?:^|/)semitechnologies/weaviate(?:[:@]|$)"),
    "milvus": re.compile(r"(?:^|/)milvusdb/milvus(?:[:@]|$)"),
    "chroma": re.compile(r"(?:^|/)(?:chromadb/chroma|chroma-core/chroma)(?::([^@/\s]*))?(?:@|$)"),
}
# Example keys from the products' own docs and charts, copied into real deployments.
_VDB_EXAMPLE_KEYS = frozenset(
    {
        "my-admin-key",
        "my-read-only-key",
        "your_secret_api_key_here",
        "user-a-key",
        "user-b-key",
        "jane-secret-key",
        "ian-secret-key",
        "readOnly-plainText-API-Key",
        "admin-plainText-API-Key",
        "chr0m4t0k3n",
        "test-token",
        "admin:admin",
    }
)
_VDB_KEY_NAMES = (
    "QDRANT__SERVICE__API_KEY",
    "QDRANT__SERVICE__READ_ONLY_API_KEY",
    "AUTHENTICATION_APIKEY_ALLOWED_KEYS",
    "CHROMA_SERVER_AUTHN_CREDENTIALS",
    "CHROMA_SERVER_AUTH_CREDENTIALS",
)
_VDB_COMPOSE = re.compile(r"(?:docker-)?compose(?:\.[\w-]+)*\.ya?ml", re.IGNORECASE)
_VDB_SKIP_DIRS = frozenset({".git", "__pycache__"})
# A top-level services/common key, bare or quoted, in block or flow (JSON) style.
_VDB_TOP_KEY = re.compile(
    r"""^(?:\{[ \t]*)?["']?(?:common|services?)["']?[ \t]*:|^[ \t]+"(?:common|services?)"[ \t]*:""",
    re.MULTILINE,
)
# What may stand before the first key: blank lines, comments, directives and "---".
_VDB_HEAD = re.compile(r"(?:[ \t]*(?:#[^\n]*)?\n|%[^\n]*\n|---[ \t]+|---(?=\n))*+")
# The other spellings of such a key (anchored, tagged, escaped in double quotes), and what may
# bring one in from elsewhere: a complex key, an alias, a merge. A tag may encode it (!!binary).
_VDB_KEY = (
    r"(?:&\S*[ \t]+)*"
    r"(?:[?*!]|[\"']?(?:common|services?)[\"']?[ \t]*:|\"[^\"\n]*\\|<<[ \t]*:)"
)
# Jinja comments of one line each. As YAML, "{#" opens a mapping and a comment to the line's end.
_JINJA_COMMENTS = re.compile(r"(?:\{#[^\n]*#\}[ \t]*\n\s*)+")
_VDB_TRUE = frozenset({"true", "1", "yes", "on"})
# For "is it open" checks: Weaviate's entcfg.Enabled (on, enabled, 1, true) and pydantic's bool
# (t, y, yes, on, 1, true) for Chroma. Wider reads as open more often, never less.
_VDB_OPEN_TRUE = _VDB_TRUE | {"enabled", "t", "y"}


_VDB_SCALARS = (str, int, float, bool)
# Where each image reads its config; Qdrant also reads $RUN_MODE.yaml (production by default).
_VDB_CONFIGS = {
    "qdrant": ("/qdrant/config", ("config.yaml", "local.yaml")),  # $RUN_MODE.yaml between
    "milvus": ("/milvus/configs", ("milvus.yaml", "user.yaml")),
}


class _VdbLoader(BoundedYamlLoader):
    """Safe YAML that reads unknown local tags (Compose ``!reset``, CloudFormation ``!Ref``)
    as plain values instead of failing."""


class _Reset:
    """Compose ``!reset``: the key is removed from what it merges over."""


_RESET = _Reset()


class _OverrideDict(dict):
    """Compose ``!override`` on a mapping: it replaces what it merges over."""


class _OverrideList(list):
    """Compose ``!override`` on a sequence: it replaces what it merges over."""


def _plain_tag(loader: yaml.SafeLoader, suffix: str, node: yaml.Node) -> Any:
    if suffix == "reset":
        return _RESET
    if isinstance(node, yaml.MappingNode):
        value = loader.construct_mapping(node, deep=True)
        return _OverrideDict(value) if suffix == "override" else value
    if isinstance(node, yaml.SequenceNode):
        items = loader.construct_sequence(node, deep=True)
        return _OverrideList(items) if suffix == "override" else items
    return loader.construct_scalar(node)  # type: ignore[arg-type]


def _binary(loader: yaml.SafeLoader, node: Any) -> str:
    """``!!binary`` as the text it encodes, as Compose reads it (PyYAML builds bytes)."""
    text: str = loader.construct_yaml_binary(node).decode("utf-8")
    return text


_VdbLoader.add_multi_constructor("!", _plain_tag)
_VdbLoader.add_constructor("tag:yaml.org,2002:binary", _binary)


def _vdb_yaml(text: str) -> Any:
    """The first YAML document (a Compose file has one; later ones are not read)."""
    text = text.lstrip("\ufeff")  # PyYAML skips one byte order mark, wherever others stand
    try:
        return next(yaml.load_all(text, Loader=_VdbLoader), None)  # noqa: S506 - a SafeLoader
    except (LookupError, AttributeError, TypeError, OverflowError) as exc:
        # PyYAML's constructors leak these for a tag on a value it does not fit: !!bool maybe
        raise ValueError("tag does not fit its value") from exc


def _may_hold(text: str) -> bool:
    """Whether the YAML may have a top-level ``services``, ``service`` or ``common`` key. Read
    from the text, since parsing every manifest in a repo is slow; wide, never narrow."""
    text = text.lstrip("\ufeff")
    named = "service" in text or "common" in text or "\\" in text
    if not named and "!" not in text:
        return False
    for end in ("\r", "\x85", "\u2028", "\u2029"):  # YAML 1.1's other line breaks
        text = text.replace(end, "\n")
    if _VDB_TOP_KEY.search(text):
        return True
    head = _VDB_HEAD.match(text)
    body = text[head.end() if head else 0 :]
    first = body.lstrip(" \t")
    if _JINJA_COMMENTS.sub("", first, count=1).startswith(("{{", "{%")):
        return False  # a Helm or Jinja template, never a mapping Compose reads
    if first.startswith("{"):
        return True
    if first.startswith(("&", "!")):
        # With no name in the file: a tagged key or root mapping, but not "!include x".
        line = first.partition("\n")[0] + "\n"
        rest = next((w for w in line.split() if w[0] not in "&!"), "#")
        return named or rest[0] in "#{?" or re.search(r":\s", line) is not None
    # Every top-level key stands in the first one's column.
    column = len(body) - len(body.lstrip(" "))
    return re.search(rf"^ {{{column}}}{_VDB_KEY}", body, re.MULTILINE) is not None


def _truthy(value: Any, true: frozenset[str] = _VDB_TRUE) -> bool:
    # Scalars only: str() of an aliased list would expand a YAML alias bomb.
    return isinstance(value, _VDB_SCALARS) and str(value).strip().strip("'\"").lower() in true


def _dotenv(text: str) -> dict[str, str]:
    """``KEY=value`` lines as Compose reads them: a quoted value up to its closing quote, an
    unquoted one up to a `` #`` comment."""
    env: dict[str, str] = {}
    for line in text.splitlines():
        k, eq, v = line.strip().removeprefix("export ").partition("=")
        if eq and not k.startswith("#"):
            v = v.strip()
            if v[:1] in ("'", '"'):
                v = v[1:].split(v[0], 1)[0]
            else:
                v = re.split(r"(?:^|\s)#", v, maxsplit=1)[0].strip()
            env[k.strip()] = v
    return env


def _local(base: Path, ref: str, root: Path) -> Path | None:
    """The file ``ref`` names from ``base``, or None when it is not inside ``root``: a share or
    another drive (to look one up sends the user's credentials to the host it names), a path
    elsewhere on this machine, or a link to either. Decided before anything looks it up."""
    try:
        ref = os.path.expanduser(ref)
        path = base / ref
        if _remote(ref) or _other_drive(root, path):
            return None
        top, full = os.path.abspath(root), os.path.abspath(path)
        if not _within((top,), full) or _through_link(Path(top), os.path.relpath(full, top)):
            return None
    except (OSError, ValueError):
        return None
    return Path(full)


class _TooMuch(ValueError):
    """Checking one compose file costs more than :data:`_BUDGET`, or all of them more than
    :data:`_SCAN_BUDGET`."""


# What one compose file may cost to expand, about one unit a character: YAML aliases, extends and
# ${VAR} repeat one environment, mount list or .env value thousands of times.
_BUDGET = 2 * MAX_FILE_BYTES
_SCAN_BUDGET = 10 * _BUDGET  # what all compose files of one scan may cost
_LOOKUP = 1000  # a path looked up on disk
_PARSE = 10  # a character of a parsed file that is kept for the rest of the scan


class _Shared:
    """What the compose files of one scan share: a budget, and the files they name, parsed once."""

    def __init__(self) -> None:
        self.left = _SCAN_BUDGET
        self.services: dict[Path, Any] = {}  # a compose file's services mapping, or None
        self.configs: dict[Path, tuple[int, Any]] = {}  # (characters, parsed)


class _Work:
    """One compose file's budget, and what the scan's files share."""

    def __init__(self, shared: _Shared | None = None) -> None:
        self.left = _BUDGET
        self.shared = shared or _Shared()

    def spend(self, cost: int, parsed: int = 0) -> None:
        """``parsed`` counts for the scan only: one file of MAX_FILE_BYTES may be shared."""
        self.left -= cost
        self.shared.left -= cost + _PARSE * parsed
        if self.left < 0 or self.shared.left < 0:
            raise _TooMuch


def _bind_mounts(
    service: Mapping[str, Any], base: Path, root: Path, project: Mapping[str, str], work: _Work
) -> list[tuple[str, Path | None]]:
    """Each bind mount's container path, with its host path when that exists inside ``root``
    (relative paths from the compose file's folder). Top-level entries only: never walked. A
    later mount on the same target replaces an earlier one, as an override file's does."""
    out: dict[str, Path | None] = {}
    volumes = service.get("volumes")
    for v in volumes if isinstance(volumes, list) else []:
        work.spend(10)
        if isinstance(v, str):
            parts = _interpolated(v, project, work).split(":")
            if len(parts) >= 3 and len(parts[0]) == 1:  # a Windows drive letter: C:\x:/target
                parts = [f"{parts[0]}:{parts[1]}", *parts[2:]]
            source, target = (parts[0], parts[1]) if len(parts) >= 2 else (None, None)
        elif isinstance(v, Mapping):
            source, target = (
                _interpolated(x, project, work) if isinstance(x, str) else None
                for x in (v.get("source"), v.get("target"))
            )
        else:
            continue
        if not isinstance(target, str):
            continue
        host = None
        if isinstance(source, str) and source:
            work.spend(_LOOKUP)
            host = _local(base, source, root)
            host = host if host is not None and host.exists() else None
        out[target.rstrip("/") or "/"] = host
    return list(out.items())


def _config_mounts(
    mounts: list[tuple[str, Path | None]], kind: str, env: Mapping[str, str], root: Path
) -> list[tuple[str, Path | None]]:
    """The mounts the image reads its config from: a file at one of its config paths, or a
    folder over its config folder (each config file in it; with none, the folder itself,
    which reads as an empty config). Other mounts are never read by the server: ignored.
    In the order the server layers them, later ones overriding earlier."""
    folder, base_names = _VDB_CONFIGS[kind]
    names: tuple[str, ...] = base_names
    if kind == "qdrant":
        names = (names[0], f"{env.get('RUN_MODE', '').strip() or 'production'}.yaml", names[1])
    out: list[tuple[str, Path | None]] = []
    for target, host in mounts:
        if target in {f"{folder}/{n}" for n in names}:
            out.append((target, host if host is not None and host.is_file() else None))
        elif target == folder and host is not None and host.is_dir():
            # A file in the folder may itself link out of root: None, not readable here.
            files = [(f"{folder}/{n}", _local(host, n, root)) for n in dict.fromkeys(names)]
            out += [m for m in files if m[1] is None or m[1].is_file()] or [(folder, host)]
        elif target == folder:
            out.append((folder, None))
    layer = {f"{folder}/{n}": i for i, n in enumerate(names)}
    return sorted(out, key=lambda m: layer.get(m[0], -1))


def _layered(base: Mapping[str, Any], over: Mapping[str, Any], depth: int = 3) -> dict[str, Any]:
    """``over`` merged into ``base`` as the servers layer config files: mappings key by key
    (a few levels: service.api_key, common.security.*), anything else replaced."""
    out = dict(base)
    for k, v in over.items():
        old = out.get(k)
        if isinstance(old, Mapping) and isinstance(v, Mapping) and depth > 1:
            out[k] = _layered(old, v, depth - 1)
        else:
            out[k] = v
    return out


def _mounted_config(host: Path, work: _Work) -> Any:
    """The config file ``host`` parsed (once for a scan), None when it cannot be."""
    configs = work.shared.configs
    if host not in configs:
        text = _read_small(host) if host.is_file() else None
        work.spend(0, parsed=len(text or ""))
        data = None
        with contextlib.suppress(ValueError, RecursionError, yaml.YAMLError):
            data = _vdb_yaml(text) if text else None
        configs[host] = (len(text or ""), data)
    size, data = configs[host]
    work.spend(size)  # each service that mounts it merges its keys again
    return data


def _mounted_problems(
    mounts: list[tuple[str, Path | None]],
    what: str,
    problems: Callable[[Any], list[str]],
    work: _Work,
) -> list[str] | None:
    """None when nothing is mounted; else what the mounted config files leave open, read as
    one config layered in mount order (a later file's key wins, an empty one included). A
    config that cannot be read here (outside the folder, a directory) cannot be checked and
    could override the others: reported."""
    if not mounts:
        return None
    found: list[str] = []
    merged: dict[str, Any] = {}
    for target, host in mounts:
        if host is None:
            found.append(f"{what} config mounted at {show(target, 60)} could not be read here")
            continue
        data = _mounted_config(host, work)
        merged = _layered(merged, data if isinstance(data, Mapping) else {})
    # None read: the unreadable ones are the whole report.
    return found + problems(merged) if len(found) < len(mounts) else found


def _qdrant_key_problems(data: Mapping[str, Any]) -> list[str]:
    service = data.get("service")
    key = service.get("api_key") if isinstance(service, Mapping) else None
    if not isinstance(key, str) or not key.strip():
        return ["Qdrant's mounted config sets no service.api_key: every request is accepted"]
    if key.strip() in _VDB_EXAMPLE_KEYS:
        return ["Qdrant service.api_key is an example key from its docs: replace it"]
    return []


def _milvus_auth_problems(data: Mapping[str, Any]) -> list[str]:
    common = data.get("common")
    if not (isinstance(common, Mapping) and isinstance(common.get("security"), Mapping)):
        return ["Milvus's mounted config does not set common.security.authorizationEnabled"]
    return _milvus_config(data)


def _env_text(base: Path, name: str, root: Path) -> str | None:
    """The text of an env file, "" when it is missing or cannot be read, None when it is not
    inside ``root`` and so not looked up."""
    path = _local(base, name, root)
    return None if path is None else _read_small(path) or ""


def _compose_env(
    service: Mapping[str, Any], read_env: Callable[[str], dict[str, str] | None], work: _Work
) -> tuple[dict[str, str], list[str]]:
    """A compose service's environment: its ``env_file`` files (when readable), then
    ``environment`` (a mapping or ``KEY=value`` list), which wins; and a problem for each env
    file outside the root (``read_env`` gives None)."""
    env: dict[str, str] = {}
    problems: list[str] = []

    def read(name: str) -> dict[str, str]:
        found = read_env(name)
        if found is None:
            problems.append(f"env file {show(name, 60)} is outside the scanned folder")
            problems[-1] += ": it could not be read here"
        work.spend(10 * len(found or {}))
        return found or {}

    known = read_env(".env") or {}
    refs = service.get("env_file", [])
    refs = [refs] if isinstance(refs, str | Mapping) else refs if isinstance(refs, list) else []
    for ref in refs:
        work.spend(10)
        name = ref.get("path") if isinstance(ref, Mapping) else ref
        if isinstance(name, str):
            env.update(read(_interpolated(name, known, work)))
    env.update({k: "" if v is None else str(v) for k, v in _env_map(service, work).items()})
    project = read(".env")
    filled = {k: _interpolated(v, project, work) for k, v in env.items()}
    return filled, list(dict.fromkeys(problems))


def _env_map(service: Mapping[str, Any], work: _Work) -> dict[str, Any]:
    """A service's ``environment`` (a mapping or ``KEY=value`` list) as a mapping."""
    # Scalars only: str() of an aliased list would expand a YAML alias bomb.
    raw = service.get("environment", {})
    if isinstance(raw, Mapping | list):
        work.spend(10 * len(raw))
    if isinstance(raw, Mapping):
        return {str(k): v for k, v in raw.items() if v is None or isinstance(v, _VDB_SCALARS)}
    if isinstance(raw, list):
        work.spend(sum(len(item) for item in raw if isinstance(item, str)))
        return dict(item.partition("=")[::2] for item in raw if isinstance(item, str))
    return {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [] if value is None else [value]


def _merged_service(base: Any, over: Any, work: _Work) -> Any:
    """Compose's merge of one service: ``environment`` per key, ``volumes`` and ``env_file``
    appended (a later mount on the same target wins in _bind_mounts), other keys replaced.
    ``!reset`` removes a key (or one environment entry), ``!override`` replaces it whole."""
    if not isinstance(base, Mapping) or not isinstance(over, Mapping):
        return base if over is None else over
    work.spend(10 * (len(base) + len(over)))
    out = dict(base)
    for k, v in over.items():
        if v is _RESET:
            out.pop(k, None)
        elif isinstance(v, _OverrideDict | _OverrideList):
            out[k] = v
        elif k == "environment":
            env = {**_env_map(base, work), **_env_map(over, work)}
            dropped = {n for n, x in v.items() if x is _RESET} if isinstance(v, Mapping) else set()
            out[k] = {n: x for n, x in env.items() if n not in dropped}
        elif k in ("volumes", "env_file"):
            first, then = _as_list(base.get(k)), _as_list(v)
            work.spend(10 * (len(first) + len(then)))
            out[k] = first + then
        else:
            out[k] = v
    return out


# Compose reads the first of these next to the first of _COMPOSE_BASES, unasked.
_COMPOSE_BASES = ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml")
_COMPOSE_OVERRIDES = (
    "compose.override.yml",
    "compose.override.yaml",
    "docker-compose.override.yml",
    "docker-compose.override.yaml",
)
_EXTENDS_DEPTH = 4  # also what stops a cycle


def _compose_services(folder: Path, name: str, root: Path, work: _Work) -> Any:
    """The ``services`` mapping of the compose file ``name`` from ``folder``, when it is inside
    ``root`` and parses; else None."""
    path = _local(folder, name, root)
    if path is None:
        return None
    cache = work.shared.services
    if path not in cache:
        text = _read_small(path)
        work.spend(0, parsed=len(text or ""))
        cache[path] = None
        with contextlib.suppress(ValueError, RecursionError, yaml.YAMLError):
            data = _vdb_yaml(text) if text else None
            services = data.get("services") if isinstance(data, Mapping) else None
            cache[path] = services if isinstance(services, Mapping) else None
    return cache[path]


def _compose_pair(folder: Path, root: Path, work: _Work) -> tuple[str, str] | None:
    """The base compose file and the override Compose merges into it, as named in ``folder``,
    when both parse with a ``services`` mapping. Names match in any case (Windows and macOS
    find ``Compose.yaml``); a linked base counts as absent, as the walk never reads it. With
    no pair, the override is scanned on its own."""
    try:
        names = {n.casefold(): n for n in sorted(os.listdir(folder))}
    except OSError:
        return None
    over = next((names[o] for o in _COMPOSE_OVERRIDES if o in names), None)
    if over is None or _compose_services(folder, over, root, work) is None:
        return None
    for b in _COMPOSE_BASES:
        base = names.get(b)
        if base is None or (folder / base).is_symlink():
            continue
        if _compose_services(folder, base, root, work) is not None:
            return base, over
    return None


def _extended(
    services: Mapping[str, Any],
    name: str,
    base: Path,
    root: Path,
    project: Mapping[str, str] | None,
    work: _Work,
    depth: int = 0,
) -> Any:
    """A service with its ``extends:`` (same file, or ``file:`` inside ``root``, from the folder
    ``base`` of the file that names it) merged in. It keeps an ``extends`` key when a parent
    could not be read or is too many levels away. ``project`` is the project's ``.env``, None
    when that could not be read."""
    service = services.get(name)
    if not isinstance(service, Mapping):
        return service
    ext = service.get("extends")
    if ext is None or depth >= _EXTENDS_DEPTH:
        return service
    parent_name: Any
    file: Any
    if isinstance(ext, str):
        parent_name, file = ext, None
    elif isinstance(ext, Mapping):
        parent_name, file = ext.get("service"), ext.get("file")
    else:
        return service
    if not isinstance(parent_name, str) or not isinstance(file, str | None):
        return service
    if project is None and "$" in parent_name + (file or ""):
        return service
    parent_name = _interpolated(parent_name, project or {}, work)
    if file is not None:
        work.spend(_LOOKUP)
        # shortcut: the parent's relative volume and env_file paths are read from the first
        # file's folder, not its own; upgrade if extends across folders turns up in practice.
        path = _local(base, _interpolated(file, project or {}, work), root)
        found = _compose_services(path.parent, path.name, root, work) if path else None
        if path is None or found is None:
            return service
        services, base = found, path.parent
    parent = _extended(services, parent_name, base, root, project, work, depth + 1)
    if not isinstance(parent, Mapping):
        return service
    over = {k: v for k, v in service.items() if k != "extends"}
    return _merged_service(parent, over, work)


def _unread_parent(service: Any) -> bool:
    return isinstance(service, Mapping) and service.get("extends") not in (None, _RESET)


def _overridden(service: Any, over: Any, extended: Any, work: _Work) -> Any:
    """``service`` with ``over``, the override file's own entry, merged in as Compose does: with
    its parents (``extended``) first, so a ``!reset`` in it still removes what the base sets."""
    if isinstance(over, Mapping):
        over = {k: v for k, v in over.items() if k != "extends"}
    return _merged_service(_merged_service(service, extended, work), over, work)


def _is_walked(file: Path, root: Path) -> bool:
    """Whether the walk of ``root`` reads ``file`` (inside it) as YAML."""
    top = folder = Path(os.path.abspath(root))
    *folders, name = file.relative_to(top).parts or ("",)
    for part in folders:
        if _linked(folder / part) or _vdb_skip(top, str(folder), part):
            return False
        folder /= part
    return name.casefold().endswith(_YAML_SUFFIXES) and not _linked(file) and file.is_file()


def _include_problems(
    include: Any,
    base: Path,
    root: Path,
    walked: bool,
    project: Mapping[str, str] | None,
    work: _Work,
) -> list[str]:
    """What a Compose ``include:`` brings in that the scan of the included file on its own does
    not cover: a file the walk does not read, or one that gets other variables or paths there."""
    problems: dict[str, None] = {}
    refs: dict[str, None] = {}
    for entry in _as_list(include):
        spec = entry if isinstance(entry, Mapping) else {"path": entry}
        paths = _as_list(spec.get("path"))
        ref = paths[0] if paths and isinstance(paths[0], str) else ""
        if len(paths) == 1 and ref and not (spec.get("env_file") or spec.get("project_directory")):
            refs[ref] = None
        else:
            detail = "is merged, or given an env_file or project_directory, by include"
            problems[f"{show(ref, 60) or 'a file'} {detail}: not checked"] = None
    for ref in refs:
        unknown = project is None and "$" in ref
        work.spend(_LOOKUP)
        file = None if unknown else _local(base, _interpolated(ref, project or {}, work), root)
        if file is None or not walked or not _is_walked(file, root):
            problems[f"includes {show(ref, 60)}, which this scan does not read: not checked"] = None
            continue
        text = _read_small(file) or ""
        work.spend(len(text))  # one file has many spellings
        if "$" in text:
            # The including project's variables win over the .env next to the included file.
            own = _env_text(file.parent, ".env", root) or ""
            work.spend(len(own))
            for key, value in _dotenv(own).items():
                if project is None or project.get(key, value) != value:
                    detail = "whose variables this project's .env changes: not checked"
                    problems[f"includes {show(ref, 60)}, {detail}"] = None
    return list(problems)


_VAR_NAME = re.compile(r"\w+")
_INTERPOLATION_DEPTH = 8


def _interpolated(value: str, project: Mapping[str, str], work: _Work | None = None) -> str:
    """A value with each Compose ``${NAME}`` (anywhere in it, defaults nested) read from the
    project's ``.env`` as Compose does; unset there, it may be empty at deploy time, so it
    reads as empty (and ``${A}${B}`` with both unset is empty). ``${NAME:?err}`` stops Compose
    when unset, so it counts as set. A ``${`` that never closes leaves the value as written.
    One pass, left to right: linear in the value's length."""
    work = work or _Work()
    work.spend(len(value))
    text, end = _compose_interpolate(value, 0, project, 0, work)
    return value if end < 0 else text


def _compose_interpolate(
    s: str, i: int, project: Mapping[str, str], depth: int, work: _Work
) -> tuple[str, int]:
    """The text from ``i`` up to the ``}`` closing this level (any depth but 0) or the end,
    and the index after it; -1 when a nested ``${`` never closes."""
    parts: list[str] = []
    n = len(s)
    while i < n:
        c = s[i]
        if c == "}" and depth:
            return "".join(parts), i + 1
        if c != "$" or i + 1 == n:
            parts.append(c)
            i += 1
            continue
        if s[i + 1] == "$":  # Compose's escape for a literal $
            parts.append("$")
            i += 2
            continue
        braced = s[i + 1] == "{"
        name = _VAR_NAME.match(s, i + 2 if braced else i + 1)
        if name is None or (braced and depth >= _INTERPOLATION_DEPTH):
            parts.append(c)
            i += 1
            continue
        j, key = name.end(), name.group()
        work.spend(len(project.get(key, "")))  # before it is joined: a value may repeat often
        if not braced:
            parts.append(project.get(key, ""))
            i = j
            continue
        op = s[j : j + 2] if s[j : j + 2] in (":-", ":?", ":+") else s[j : j + 1]
        if op not in (":-", ":?", ":+", "-", "?", "+", "}"):
            parts.append(c)
            i += 1
            continue
        if op == "}":
            default, i = "", j + 1
        else:
            default, i = _compose_interpolate(s, j + len(op), project, depth + 1, work)
            if i < 0:
                return "", -1
        found, has = project.get(key, ""), key in project
        is_set = bool(found) if op.startswith(":") else has
        if op.endswith("?"):
            parts.append(found if is_set else "<required>")
        elif op.endswith("-"):
            parts.append(found if is_set else default)
        elif op.endswith("+"):
            parts.append(default if is_set else "")
        else:
            parts.append(found)
    return "".join(parts), (-1 if depth else n)


def _vdb_example_keys(env: Mapping[str, str]) -> list[str]:
    return [
        f"{name} holds an example key from the product's docs: replace it with a secret"
        for name in _VDB_KEY_NAMES
        if any(v.strip() in _VDB_EXAMPLE_KEYS for v in env.get(name, "").split(","))
    ]


_MILVUS_AUTH_ENV = (
    "COMMON_SECURITY_AUTHORIZATIONENABLED",
    "MILVUS_CONF_COMMON_SECURITY_AUTHORIZATIONENABLED",
)
_MILVUS_PASSWORD_ENV = (
    "COMMON_SECURITY_DEFAULTROOTPASSWORD",
    "MILVUS_CONF_COMMON_SECURITY_DEFAULTROOTPASSWORD",
)


def _milvus_env_auth(env: Mapping[str, str]) -> bool | None:
    """authorizationEnabled as the service environment sets it (Milvus reads it over
    milvus.yaml, both ways; Go's ParseBool takes 1, t, true), or None when it is not set."""
    value = next((env[k] for k in _MILVUS_AUTH_ENV if k in env), None)
    return None if value is None else value.strip().lower() in {"1", "t", "true"}


def _vdb_service(
    kind: str,
    image: str,
    service: Mapping[str, Any],
    env: Mapping[str, str],
    base: Path,
    root: Path,
    project: Mapping[str, str],
    work: _Work,
) -> list[str]:
    found: list[str] = []
    mounts = _bind_mounts(service, base, root, project, work)
    if kind == "qdrant" and not env.get("QDRANT__SERVICE__API_KEY", "").strip():
        # A config mounted over Qdrant's own may set service.api_key: it is read and checked.
        qdrant = _config_mounts(mounts, "qdrant", env, root)
        mounted = _mounted_problems(qdrant, "Qdrant", _qdrant_key_problems, work)
        if mounted is not None:
            return mounted + _vdb_example_keys(env)
        found.append(
            "Qdrant with no QDRANT__SERVICE__API_KEY: it accepts every request from anyone "
            "who can reach it. Set an API key (and enable TLS); a ${VAR} not set in the "
            "project .env counts as empty, so write ${VAR:?} to make Compose refuse to start"
        )
    elif kind == "weaviate" and _truthy(
        env.get("AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED", "true"), _VDB_OPEN_TRUE
    ):
        found.append(
            "Weaviate with AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED true (its default): anyone "
            "who reaches it can read and write. Set it to false and enable "
            "AUTHENTICATION_APIKEY_ENABLED or OIDC, plus authorization (RBAC)"
        )
    elif kind == "milvus" and _milvus_env_auth(env) is False:
        found.append(
            "Milvus with common.security.authorizationEnabled off in the environment "
            "(COMMON_SECURITY_AUTHORIZATIONENABLED), which overrides milvus.yaml: it takes "
            "requests without credentials"
        )
    elif kind == "milvus":
        configs = _config_mounts(mounts, "milvus", env, root)
        env_on = _milvus_env_auth(env) is True
        password = next((env[k] for k in _MILVUS_PASSWORD_ENV if k in env), None)

        def problems(data: Mapping[str, Any]) -> list[str]:
            if not env_on:
                return _milvus_auth_problems(data)
            # On in the environment, whatever the file says; the password may come from either.
            common = data.get("common")
            security = common.get("security") if isinstance(common, Mapping) else None
            security = dict(security) if isinstance(security, Mapping) else {}
            security["authorizationEnabled"] = True
            if password is not None:
                security["defaultRootPassword"] = password
            return _milvus_config({"common": {"security": security}})

        mounted = _mounted_problems(configs, "Milvus", problems, work)
        if mounted is not None:
            found += mounted
        elif env_on:
            found += problems({})
        else:
            found.append(
                "Milvus with no milvus.yaml mounted: common.security.authorizationEnabled is "
                "false by default, so it takes requests without credentials. Mount a "
                "milvus.yaml that sets it to true"
            )
    elif kind == "chroma":
        match = _VDB_IMAGES["chroma"].search(image)
        tag = (match.group(1) if match else None) or "latest"
        provider = env.get("CHROMA_SERVER_AUTHN_PROVIDER") or env.get("CHROMA_SERVER_AUTH_PROVIDER")
        if not tag.startswith("0."):
            found.append(
                f"Chroma {show(tag, 30)} has no built-in authentication (removed in 1.0; the "
                "CHROMA_SERVER_AUTHN_* settings do nothing): publish its port only behind an "
                "authenticating proxy, never directly"
            )
        elif not provider:
            found.append("Chroma with no CHROMA_SERVER_AUTHN_PROVIDER: no authentication")
        if _truthy(env.get("CHROMA_ALLOW_RESET", env.get("ALLOW_RESET", "false")), _VDB_OPEN_TRUE):
            found.append("Chroma with CHROMA_ALLOW_RESET true: any client can wipe the database")
    return found + _vdb_example_keys(env)


def _milvus_config(data: Mapping[str, Any]) -> list[str]:
    common = data.get("common")
    security = common.get("security") if isinstance(common, Mapping) else None
    if not isinstance(security, Mapping):
        return []
    if not _truthy(security.get("authorizationEnabled", False)):
        return ["Milvus common.security.authorizationEnabled is false: no credentials needed"]
    if security.get("defaultRootPassword", "Milvus") == "Milvus":
        return [
            "Milvus root keeps the default password Milvus: set "
            "common.security.defaultRootPassword (or change it with update_password)"
        ]
    return []


def _qdrant_config(data: Mapping[str, Any], named: bool = False) -> list[str]:
    """A Qdrant config: a ``service`` section with Qdrant's ``grpc_port``, or its ``http_port``
    or ``host`` in a file with a ``storage`` section or under a path naming Qdrant."""
    service = data.get("service")
    if not isinstance(service, Mapping):
        return []
    likely = named or isinstance(data.get("storage"), Mapping)
    if "grpc_port" not in service and not (
        likely and {"http_port", "host", "api_key"} & set(service)
    ):
        return []
    key = service.get("api_key")
    if not isinstance(key, str) or not key.strip():
        return ["Qdrant config with no service.api_key: every request is accepted"]
    if key.strip() in _VDB_EXAMPLE_KEYS:
        return ["Qdrant service.api_key is an example key from its docs: replace it"]
    return []


def _vdb_file(
    path: Path, rel: str, root: Path | None = None, shared: _Shared | None = None
) -> list[ConfigFinding]:
    name = path.name.casefold()
    compose = bool(_VDB_COMPOSE.fullmatch(path.name))
    dotenv = name == ".env" or name.endswith(".env") or name.startswith(".env.")
    if not (compose or dotenv or name.endswith(_YAML_SUFFIXES)):
        return []
    found: list[ConfigFinding] = []
    work = _Work(shared)
    try:
        raw = read_regular(path, MAX_FILE_BYTES)
        if raw is None:  # a FIFO would block the scan, a device never end
            return [ConfigFinding(rel, "unparsed", "not a regular file")]
        if len(raw) > MAX_FILE_BYTES:
            return [ConfigFinding(rel, "oversized", f"over {MAX_FILE_BYTES} bytes")]
        text = raw.decode("utf-8-sig")
        if dotenv:
            env = _dotenv(text)
            details = _vdb_example_keys(env)
            if _truthy(env.get("AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED", "false"), _VDB_OPEN_TRUE):
                details.append("AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED true: Weaviate is open")
            return [ConfigFinding(rel, "vectordb", d) for d in details]
        if not compose and not _may_hold(text):
            return []  # most YAML in a repo is none of these: not parsed at all
        # Compose files use anchors and aliases, which the pinning loader refuses: read only.
        try:
            data = _vdb_yaml(text)
        except yaml.parser.ParserError:
            if compose or not text.lstrip("\ufeff \t\r\n").startswith("{#"):
                raise
            return []  # a Jinja template: "{#" opened no YAML mapping after all
        if not isinstance(data, dict):
            raise ValueError("top level is not a mapping")
        # Any YAML with a services mapping is read as Compose: docker-compose-dev.yml, a
        # stack file, qdrant-compose.yml. Valid YAML can still be a recursive alias.
        compose = compose or isinstance(data.get("services"), Mapping)
        walked, root = root is not None, root or path.parent
        if compose and data.get("include") is not None:
            env_text = _env_text(path.parent, ".env", root)
            project = None if env_text is None else _dotenv(env_text)
            problems = _include_problems(data["include"], path.parent, root, walked, project, work)
            found += [ConfigFinding(f"{rel}#include", "unparsed", p) for p in problems]
        pair = _compose_pair(path.parent, root, work) if name in _COMPOSE_OVERRIDES else None
        if pair is not None and pair[1] == path.name:
            compose = False  # read as merged into its base file
        _vdb_findings(data, rel, path, compose, root, found, work)
        return found
    except _TooMuch:
        detail = "variables, env files, mounts, extends or includes expand to too much (YAML "
        detail += "aliases repeat them), here or in all files of the scan: the rest not checked"
        return [*found, ConfigFinding(rel, "unparsed", detail)]
    except (OSError, UnicodeDecodeError, ValueError, RecursionError, yaml.YAMLError) as exc:
        return [ConfigFinding(rel, "unparsed", f"not valid: {type(exc).__name__}")]


def _vdb_findings(
    data: Mapping[str, Any],
    rel: str,
    path: Path,
    compose: bool,
    root: Path,
    found: list[ConfigFinding],
    work: _Work,
) -> None:
    """Add what ``data`` leaves open to ``found``, as it goes: what was found stays when the
    budget runs out."""
    qdrant = "qdrant" in rel.casefold()
    found += [
        ConfigFinding(rel, "vectordb", d)
        for d in _milvus_config(data) + _qdrant_config(data, qdrant)
    ]
    services = data.get("services") if compose else None

    @functools.cache  # YAML aliases can repeat one env_file thousands of times
    def read_env(name: str) -> dict[str, str] | None:
        text = _env_text(path.parent, name, root)
        work.spend(_LOOKUP + len(text or ""))  # one file has many spellings
        return None if text is None else _dotenv(text)

    project = read_env(".env")
    pair = _compose_pair(path.parent, root, work) if isinstance(services, Mapping) else None
    over: Mapping[str, Any] = {}
    if isinstance(services, Mapping) and pair is not None and pair[0] == path.name:
        over = _compose_services(path.parent, pair[1], root, work)
        rel = f"{rel}+{pair[1]}"
    if not isinstance(services, Mapping):
        services = {}
    for sname in {**services, **over}:
        # As Compose does, each file's own extends first, then the two merged.
        service = _extended(services, sname, path.parent, root, project, work)
        unread = _unread_parent(service)
        if sname in over:
            extended = _extended(over, sname, path.parent, root, project, work)
            unread = unread or _unread_parent(extended)
            service = _overridden(service, over[sname], extended, work)
        image = service.get("image") if isinstance(service, Mapping) else None
        # image: ${QDRANT_IMAGE:-qdrant/qdrant:v1.12.0} names its image through Compose.
        written = image if isinstance(image, str) else ""
        image = _interpolated(written, project or {}, work)
        known = any(p.search(image) for p in _VDB_IMAGES.values())  # _compose_env reports those
        if project is None and "$" in written and not known:
            detail = f"image {show(written, 60)} may be set by a .env outside the scanned folder"
            detail += ": it could not be read here"
            found.append(ConfigFinding(f"{rel}#services.{sname}", "unparsed", detail))
        if unread and (known or not written):  # another image is no vector DB
            detail = f"extends a service that could not be read here or is over {_EXTENDS_DEPTH} "
            detail += "levels away: not checked"
            found.append(ConfigFinding(f"{rel}#services.{sname}", "unparsed", detail))
        elif data.get("include") and isinstance(service, Mapping) and not written:
            if "build" not in service:
                detail = "sets no image: it may change a service from include: not checked"
                found.append(ConfigFinding(f"{rel}#services.{sname}", "unparsed", detail))
        for kind, pattern in _VDB_IMAGES.items():
            if pattern.search(image):
                env, problems = _compose_env(service, read_env, work)
                problems += _vdb_service(
                    kind, image, service, env, path.parent, root, project or {}, work
                )
                item = f"{rel}#services.{sname}"
                found += [ConfigFinding(item, "vectordb", d) for d in problems]


def _vdb_skip(root: Path, parent: str, name: str) -> bool:
    """Folders not walked: .git, caches, and installed dependencies, by what they hold rather
    than their name (a folder only named venv or node_modules could hide a compose file): a
    virtualenv has pyvenv.cfg, and a package under node_modules has package.json."""
    if name in _VDB_SKIP_DIRS:
        return True

    def holds(file: str) -> bool:
        path = Path(parent, name, file)
        return not _linked(path) and path.is_file()

    if name in (".venv", "venv"):
        return holds("pyvenv.cfg")
    in_modules = name == "node_modules" or "node_modules" in Path(parent).relative_to(root).parts
    return in_modules and holds("package.json")


def scan_vector_dbs(root: str | Path) -> list[ConfigFinding]:
    """Compose files, ``.env`` files and Qdrant or Milvus config files under ``root`` that run
    a vector database with authentication off or an example credential (``vectordb``
    findings). A compose or config file that does not parse is ``unparsed``, never skipped."""
    root = Path(root)
    if not root.exists():
        raise FileNotFoundError(f"no such file or directory: {root}")
    if root.is_file():
        return _vdb_file(root, root.name)
    findings: list[ConfigFinding] = []
    shared = _Shared()

    def unreadable(exc: OSError) -> None:
        raise exc  # a folder it cannot list would hide its files: the run fails (exit 2)

    for dirpath, dirnames, filenames, _ in _walk(root, unreadable):  # links are not read
        dirnames[:] = sorted(d for d in dirnames if not _vdb_skip(root, dirpath, d))
        for name in sorted(filenames):
            path = Path(dirpath, name)
            findings += _vdb_file(path, path.relative_to(root).as_posix(), root, shared)
    return findings
