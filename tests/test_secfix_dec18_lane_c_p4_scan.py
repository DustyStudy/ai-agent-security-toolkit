"""Dec 18 lane C pass 4: shell words the model-server parser read wrongly; YAML 1.1 line breaks."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agentsec.configscan import scan_config
from agentsec.workflowscan import scan_workflows

IMAGE = "ghcr.io/ggml-org/llama.cpp:server"


def _modelserver(tmp_path: Path, argv: list[str]) -> list[str]:
    cfg = {"mcpServers": {"m": {"command": argv[0], "args": argv[1:]}}}
    (tmp_path / ".mcp.json").write_text(json.dumps(cfg), encoding="utf-8")
    return [f.detail for f in scan_config(tmp_path).findings if f.kind == "modelserver"]


@pytest.mark.parametrize(
    "argv",
    [
        ["sh", "-c", "llama-server --ho\\st 0.0.0.0 --api-key k"],
        ["sh", "-c", "llama-serv\\er --host 0.0.0.0 --api-key k"],
        ["sh", "-c", "llama-server --ho\\\nst 0.0.0.0 --api-key k"],
        ["sh", "-c", f"docker run \\-p 8080:8080 {IMAGE} --api-key k"],
        ["sh", "-c", f"docker run -p 8080:8080 {IMAGE[:-1]}\\r --api-key k"],
    ],
)
def test_sh_backslash_is_removed_before_the_checks(tmp_path, argv):
    found = _modelserver(tmp_path, argv)
    assert any(" listens beyond" in d or "container publishes 8080:8080" in d for d in found)


@pytest.mark.parametrize(
    "argv",
    [
        ["sh", "-c", "llama-server $'--host' 0.0.0.0 --api-key k"],
        ["sh", "-c", "llama-server --{host,host}=0.0.0.0 --api-key k"],
        ["sh", "-c", "llama-server $FLAGS 0.0.0.0 --api-key k"],
        ["sh", "-c", "$'llama-server' --host 0.0.0.0 --api-key k"],
        ["sh", "-c", f"IMG={IMAGE}; docker run -p 8080:8080 $IMG --api-key k"],
        ["sh", "-c", f"docker run $'-p' 8080:8080 {IMAGE} --api-key k"],
        ["cmd", "/c", "llama-server --ho^st 0.0.0.0 --api-key k"],
        ["pwsh", "-Command", "llama-server --ho`st 0.0.0.0 --api-key k"],
        ["llama-serv\\er --host 0.0.0.0 --api-key k"],  # shell unknown: sh would drop the \
    ],
)
def test_words_not_worked_out_are_reported(tmp_path, argv):
    assert any("agentsec does not work out" in d for d in _modelserver(tmp_path, argv))


@pytest.mark.parametrize(
    "argv",
    [
        ["sh", "-c", 'llama-server --host 127.0.0.1 --api-key "a key" -m "$HOME/m.gguf"'],
        ["sh", "-c", "llama-server --host '127.0.0.1' --api-key $KEY -m $HOME/m.gguf"],
        ["sh", "-c", f"docker run -v $HOME/m:/m -p 127.0.0.1:8080:8080 {IMAGE} --api-key k"],
        ["sh", "-c", "echo $HOME/llama.txt; ls {a,b}"],
        ["cmd", "/c", "C:\\llama\\llama-server.exe --host 127.0.0.1 --api-key %KEY%"],
        ["C:\\llama\\llama-server.exe --host 127.0.0.1 --api-key k"],
    ],
)
def test_ordinary_lines_stay_clean(tmp_path, argv):
    assert _modelserver(tmp_path, argv) == []


def test_plain_exposed_server_still_flagged(tmp_path):
    found = _modelserver(tmp_path, ["sh", "-c", "llama-server --host 0.0.0.0 --api-key k"])
    assert any(d.startswith("llama-server --host 0.0.0.0 listens") for d in found)
    assert not any("does not work out" in d for d in found)


HEAD = "on: issue_comment\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n"
STEP = "      - name: x{sep}        if: github.actor == 'me'\n        run: npx claude -p hi\n"


def _workflow(tmp_path: Path, text: str) -> list[tuple[str, str]]:
    folder = tmp_path / ".github" / "workflows"
    folder.mkdir(parents=True)
    (folder / "t.yml").write_text(text, encoding="utf-8", newline="")
    return [(f.kind, f.detail) for f in scan_workflows(tmp_path)]


@pytest.mark.parametrize("sep", ["\x85", "\u2028", "\u2029"])
def test_workflow_with_a_yaml11_line_break_is_not_checked(tmp_path, sep):
    found = _workflow(tmp_path, HEAD + STEP.format(sep=sep))
    assert [k for k, _ in found] == ["unparsed"]


def test_workflow_without_them_is_read_as_before(tmp_path):
    assert _workflow(tmp_path, HEAD + STEP.format(sep="\n")) == []
    found = _workflow(tmp_path / "b", HEAD + "      - run: npx claude -p hi\n")
    assert [k for k, _ in found] == ["agent_untrusted_input"]


# Round 2: a substitution glued to a word, an opaque program with llama-only options, and
# the docker image as the first positional only.
@pytest.mark.parametrize(
    "script",
    [
        "llama-$(echo server) --host 0.0.0.0 --api-key-file /k --no-prefill-assistant",
        "llama-`echo server` --host 0.0.0.0 --api-key-file /k --no-prefill-assistant",
        "$(echo llama)-server --host 0.0.0.0 --api-key-file /k --no-prefill-assistant",
        'S=llama-server; "$S" --host 0.0.0.0 --api-key-file /k --no-prefill-assistant',
        "$S --host 0.0.0.0 -m /m/model.gguf --api-key k",
        "$S --host 0.0.0.0 -ngl 99 --api-key k",
        "LLAMA_ARG_HOST=0.0.0.0 $S --port 8080",
    ],
)
def test_opaque_program_read_as_llama_server(tmp_path, script):
    found = _modelserver(tmp_path, ["sh", "-c", script])
    assert any(d.startswith("llama-server line holds") for d in found), found


@pytest.mark.parametrize(
    "script",
    [
        "$CMD --host 0.0.0.0",
        '"$EDITOR" file',
        "$EDITOR notes.gguf",
        "echo $(echo server) --host 0.0.0.0",
        "llama-server --host 127.0.0.1 --api-key-file /k --no-prefill-assistant $(cat extra)",
    ],
)
def test_opaque_without_llama_sign_stays_clean(tmp_path, script):
    assert _modelserver(tmp_path, ["sh", "-c", script]) == []


def test_glued_substitution_still_runs_as_its_own_line(tmp_path):
    found = _modelserver(tmp_path, ["sh", "-c", "x$(llama-server --host 0.0.0.0)"])
    assert any(d.startswith("llama-server --host 0.0.0.0 listens") for d in found)


@pytest.mark.parametrize(
    "script",
    [
        f"docker run -p 8080:8080 alpine echo {IMAGE}",
        f"docker run -p 8080:8080 --rm alpine echo {IMAGE}",
        f"docker run -p 8080:8080 --name x alpine echo {IMAGE}",
        "docker run -p 8080:8080 alpine echo $IMG",
    ],
)
def test_image_is_the_first_positional_only(tmp_path, script):
    assert _modelserver(tmp_path, ["sh", "-c", script]) == []


@pytest.mark.parametrize(
    "script",
    [
        f"docker run -p 8080:8080 {IMAGE} --api-key k",
        f"docker run -p 8080:8080 --name x {IMAGE} --api-key k",
        f"docker run --rm -it -p 8080:8080 {IMAGE} --api-key k",
    ],
)
def test_image_after_options_still_found(tmp_path, script):
    found = _modelserver(tmp_path, ["sh", "-c", script])
    assert any("container publishes 8080:8080" in d for d in found), found


def test_opaque_first_positional_image_still_reported(tmp_path):
    found = _modelserver(tmp_path, ["sh", "-c", "docker run -p 8080:8080 $IMG --api-key k"])
    assert any("$IMG" in d for d in found), found
