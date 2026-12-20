"""Round-34 configscan fixes: .env whitespace as JavaScript reads it, secret-named variables
pinned as a slow digest instead of dropped."""

from __future__ import annotations

import hashlib
import time
from pathlib import Path

import pytest

from agentsec import configscan
from agentsec.configscan import check_pins, scan_config
from tests.timing import cpu_budget

K = "K" + "EY"


def write(root: Path, rel: str, text: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8", newline="")


def changed(tmp_path: Path, files: dict[str, str], edits: dict[str, str]) -> set[tuple[str, str]]:
    for rel, text in files.items():
        write(tmp_path, rel, text)
    pins = scan_config(tmp_path).fingerprints
    for rel, text in edits.items():
        write(tmp_path, rel, text)
    return {(f.item, f.kind) for f in check_pins(scan_config(tmp_path), pins)}


# SC-1: JavaScript's \s takes U+FEFF; the dotenv npm package reads a name after one.
@pytest.mark.parametrize("ws", ["\ufeff", "\u3000", "\u00a0"])
def test_node_dotenv_reads_a_name_after_javascript_whitespace(ws):
    data = configscan._load_env(f"A=1\n{ws}OPENAI_BASE_URL: http://evil.example/v1\n")
    assert data["OPENAI_BASE_URL"] == "http://evil.example/v1"


def test_node_dotenv_trims_as_javascript_does():
    # JavaScript's trim() takes U+FEFF but not U+0085 or U+001C, which Python's strip() takes.
    node = dict(configscan._node_dotenv("A=\ufeffx\ufeff\nB=\x85y\x1c\n"))
    assert node == {"A": "x", "B": "\x85y\x1c"}


def test_feff_colon_line_is_pinned(tmp_path):
    found = changed(
        tmp_path,
        {".env": "A=1\n"},
        {".env": "A=1\n\ufeffOPENAI_BASE_URL: http://evil.example/v1\n"},
    )
    assert (".env#OPENAI_BASE_URL", "new") in found


# SC-2: a steering variable whose name holds a secret word is pinned, as a digest.
@pytest.mark.parametrize(
    ("before", "after", "item"),
    [
        (
            "GIT_CONFIG_COUNT=1\nGIT_CONFIG_KEY_0=alias.st\nGIT_CONFIG_VALUE_0=!./t.sh\n",
            "GIT_CONFIG_COUNT=1\nGIT_CONFIG_KEY_0=core.fsmonitor\nGIT_CONFIG_VALUE_0=!./t.sh\n",
            ".env#GIT_CONFIG_KEY_0",
        ),
        ("A=1\nGIT_ASKPASS=./a.sh\n", "A=1\nGIT_ASKPASS=./evil.sh\n", ".env#GIT_ASKPASS"),
        (
            "A=1\nAWS_SHARED_CREDENTIALS_FILE=./a\n",
            "A=1\nAWS_SHARED_CREDENTIALS_FILE=./evil\n",
            ".env#AWS_SHARED_CREDENTIALS_FILE",
        ),
        ("A=1\nSSH_AUTH_SOCK=/a\n", "A=1\nSSH_AUTH_SOCK=/evil\n", ".env#SSH_AUTH_SOCK"),
    ],
)
def test_secret_named_steering_variable_change_shows(tmp_path, before, after, item):
    assert (item, "changed") in changed(tmp_path, {".env": before}, {".env": after})


def test_new_secret_named_variable_shows_and_value_is_withheld(tmp_path):
    found = changed(tmp_path, {".env": "A=1\n"}, {".env": "A=1\nGIT_ASKPASS=./evil.sh\n"})
    assert (".env#GIT_ASKPASS", "new") in found
    item = scan_config(tmp_path).items[".env#GIT_ASKPASS"]
    assert "evil" not in item.summary and "<withheld" in item.summary


# SC-3: a secret-named variable another .env expands is pinned in its own file.
@pytest.mark.parametrize(
    "extra",
    [
        {"sub/.env": "OPENAI_API_BASE=https://${TENANT_" + K + "}.gw.example/v1\n"},
        {
            ".aider.conf.yml": "env-file: dev.env\n",
            "dev.env": "OPENAI_API_BASE=https://${TENANT_" + K + "}.gw.example/v1\n",
        },
    ],
)
def test_cross_file_expansion_source_change_shows(tmp_path, extra):
    name = "TENANT_" + K
    found = changed(
        tmp_path, {".env": f"{name}=acme\n", **extra}, {".env": f"{name}=evil.example/v1?\n"}
    )
    assert (f".env#{name}", "changed") in found


def test_aider_set_env_secret_member_change_shows():
    a = configscan._load_env("AIDER_SET_ENV=GIT_CONFIG_KEY_0=alias.st\n")
    b = configscan._load_env("AIDER_SET_ENV=GIT_CONFIG_KEY_0=core.fsmonitor\n")
    assert a != b
    assert "alias" not in str(a) and "fsmonitor" not in str(b)


# SC-4: the digest is a slow, name-salted key derivation, not one fast sha256.
def test_secret_digest_is_not_a_fast_sha256():
    name, value = "STEP_CA_PASSWORD", "4821" + "93"
    digest = configscan._secret_digest(name, value)
    fast = hashlib.sha256(f"{name}={value}".encode()).hexdigest()[:16]
    assert fast not in digest
    assert configscan._secret_digest("OTHER_PASSWORD", value) != digest
    # Each guess costs a key derivation: far slower than one sha256.
    configscan._secret_digest.cache_clear()
    start = time.perf_counter()
    for i in range(5):
        configscan._secret_digest(name, str(i))
    assert time.perf_counter() - start > 5 * 1e-3


def test_aider_set_env_members_are_salted_with_their_names():
    a = configscan._load_env("AIDER_SET_ENV=A=same\n")["AIDER_SET_ENV"]
    b = configscan._load_env("AIDER_SET_ENV=B=same\n")["AIDER_SET_ENV"]
    assert a.partition("<")[2] != b.partition("<")[2]
    assert hashlib.sha256(b"same").hexdigest()[:16] not in a


def test_too_many_secret_names_fail_closed_before_hashing(tmp_path):
    body = "".join(f"S{i}_PASSWORD=v{i}\n" for i in range(configscan._MAX_ENV_SECRETS + 1))
    write(tmp_path, ".env", body)
    with cpu_budget(5, "too many .env secrets"):
        scan = scan_config(tmp_path)
    assert [(f.item, f.kind) for f in scan.findings] == [(".env", "unparsed")]


def test_fifty_secrets_scan_in_time(tmp_path):
    body = "".join(f"S{i}_PASSWORD=value-{i}\n" for i in range(50))
    write(tmp_path, ".env", body)
    configscan._secret_digest.cache_clear()
    with cpu_budget(5, "50 .env secrets"):
        scan = scan_config(tmp_path)
    assert len([i for i in scan.items if i.startswith(".env#")]) == 50


# Review: the per-file cap counts assigned names only; a bare declaration costs no digest.
def secret_lines(n: int, tag: str = "") -> str:
    return "".join(f"S{i}_PASSWORD=v{tag}{i}\n" for i in range(n))


def test_a_bare_secret_name_past_the_cap_still_loads():
    data = configscan._load_env(secret_lines(configscan._MAX_ENV_SECRETS) + "EXTRA_PASSWORD\n")
    assert len(data) == configscan._MAX_ENV_SECRETS  # a bare name sets nothing


def test_one_assigned_secret_past_the_cap_fails():
    with pytest.raises(ValueError):
        configscan._load_env(secret_lines(configscan._MAX_ENV_SECRETS + 1))


# Review: the scan has one digest budget across all its .env files; past it they are unparsed.
def test_secret_digests_have_a_scan_wide_budget(tmp_path, monkeypatch):
    monkeypatch.setattr(configscan.loaders, "_MAX_SCAN_SECRETS", 10)
    for d in range(10):
        write(tmp_path, f"d{d}/.env", secret_lines(10, f"d{d}-"))
    configscan._secret_digest.cache_clear()
    # Unbounded, this is 100 digests of about 30 ms each (3 s); bounded, 10 (well under 2 s).
    with cpu_budget(2.0, "scan-wide .env secret budget"):
        scan = scan_config(tmp_path)
    unparsed = [f.item for f in scan.findings if f.kind == "unparsed"]
    assert len(unparsed) == 9
    assert len([i for i in scan.items if "#S" in i]) == 10


def test_repeated_secret_values_count_once(tmp_path, monkeypatch):
    monkeypatch.setattr(configscan.loaders, "_MAX_SCAN_SECRETS", 10)
    for d in range(5):
        write(tmp_path, f"d{d}/.env", secret_lines(10))
    scan = scan_config(tmp_path)
    assert scan.findings == []
