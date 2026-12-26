"""Inventory, scan and pin the files that steer a coding agent.

A coding agent takes instructions and runs commands from files in the working tree: MCP server
lists, hooks and settings, and instruction files such as ``AGENTS.md``. Whoever can write one
of them (a malicious package's install script, a cloned repository, a pull request) controls
the agent. :func:`scan_config` finds those files, runs the injection and secret scanners over
them, and fingerprints every entry so :func:`check_pins` can report what was added, changed or
removed since a human last reviewed it.

The content scan is the same heuristic tripwire as everywhere else in the toolkit: a hook that
runs ``curl ... | sh`` contains no injection phrase and no secret. The pins are the control.
Keep the pin file where the agent cannot write and require review for changes to it.
"""

# The package is split by concern; this module keeps every name callers and tests import or
# patch from agentsec.configscan. A test that patches a module-level name patches it on the
# submodule that reads it (agentsec.configscan.scanner.MAX_WALK), not here.
import os as os
import stat as stat

from agentsec.configscan import reader
from agentsec.configscan._base import (
    AGENT_DIRS,
    MAX_FILE_BYTES,
    MAX_SCANNED_CHARS,
    PIN_FILE_VERSION,
    ConfigFinding,
    ConfigItem,
    ConfigScan,
    _YamlLoader,
    show,
)
from agentsec.configscan.hooks import (
    _HOOK_COMMAND,
    _SHELL,
    _bad_hook_args,
    _names_agentsec_hook,
)
from agentsec.configscan.loaders import (
    _MAX_ENV_SECRETS,
    _MAX_SCAN_SECRETS,
    _load_env,
    _load_jsonc,
    _node_dotenv,
    _py_variables,
    _python_dotenv,
    _secret_digest,
)
from agentsec.configscan.pins import (
    ACCEPTABLE,
    acceptance,
    check_pins,
    load_accepted,
    load_pins,
    save_pins,
    split_accepted,
)
from agentsec.configscan.reader import ENTRY_CHECKS
from agentsec.configscan.scanner import (
    MAX_IMPORTS,
    MAX_WALK,
    _imports,
    _isjunction,
    _isjunction_311,
    _link_leaves,
    _linked,
    _read_small,
    _through_link,
    _within,
    linked,
    read_small,
    scan_config,
    through_link,
    walk,
    within,
)

# --- infra registration point ----------------------------------------------------------
# The infra linters (docker, compose, llama.cpp, Ollama, vector DBs) ship in the agentsec-scan
# distribution. No core submodule imports them; scan_config runs the model server check on each
# config entry through reader.ENTRY_CHECKS, registered here when agentsec-scan is installed.
try:
    from agentsec.configscan.infra.modelservers import (
        _any_origin,
        _check_model_servers,
        _llama_findings,
    )
    from agentsec.configscan.infra.shell import _docker_options, _split_command
    from agentsec.configscan.infra.vectordb import _interpolated, scan_vector_dbs
except ImportError as _missing:
    # ImportError too: an agentsec-scan from another release must not break every command.
    if isinstance(_missing, ModuleNotFoundError) and not (_missing.name or "").startswith(
        "agentsec.configscan.infra"
    ):
        raise
    INFRA = False
else:
    INFRA = True
    reader.ENTRY_CHECKS.append(_check_model_servers)

__all__ = [
    "ACCEPTABLE",
    "AGENT_DIRS",
    "ConfigFinding",
    "ConfigItem",
    "ConfigScan",
    "ENTRY_CHECKS",
    "INFRA",
    "MAX_FILE_BYTES",
    "MAX_IMPORTS",
    "MAX_SCANNED_CHARS",
    "MAX_WALK",
    "PIN_FILE_VERSION",
    "_HOOK_COMMAND",
    "_MAX_ENV_SECRETS",
    "_MAX_SCAN_SECRETS",
    "_SHELL",
    "_YamlLoader",
    "_bad_hook_args",
    "_imports",
    "_isjunction",
    "_isjunction_311",
    "_link_leaves",
    "_linked",
    "_load_env",
    "_load_jsonc",
    "_names_agentsec_hook",
    "_node_dotenv",
    "_py_variables",
    "_python_dotenv",
    "_read_small",
    "_secret_digest",
    "_through_link",
    "_within",
    "acceptance",
    "check_pins",
    "linked",
    "load_accepted",
    "load_pins",
    "read_small",
    "save_pins",
    "scan_config",
    "show",
    "split_accepted",
    "through_link",
    "walk",
    "within",
]

if INFRA:
    __all__ += [
        "_any_origin",
        "_check_model_servers",
        "_docker_options",
        "_interpolated",
        "_llama_findings",
        "_split_command",
        "scan_vector_dbs",
    ]
