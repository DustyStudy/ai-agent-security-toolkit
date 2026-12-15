"""``agentsec model pin`` / ``verify``: model files pinned by size and SHA-256."""

import hashlib
import json
import os

import pytest

from agentsec.cli import main
from agentsec.configscan import save_pins
from agentsec.modelpin import load_model_pins, save_model_pins


def _models(tmp_path):
    root = tmp_path / "models"
    (root / "sub").mkdir(parents=True)
    (root / "a.gguf").write_bytes(b"GGUF fake weights")
    (root / "sub" / "b.safetensors").write_bytes(b"fake tensors")
    (root / "README.md").write_text("not a model")
    return root, tmp_path / "pins.json"


def _kinds(capsys):
    return {(f["item"], f["kind"]) for f in json.loads(capsys.readouterr().out)["findings"]}


def test_pin_then_verify_passes(tmp_path, capsys):
    root, pins = _models(tmp_path)
    assert main(["model", "pin", str(root), "--pins", str(pins), "--source", "hf.co/x/y"]) == 0
    saved = load_model_pins(pins)
    assert set(saved) == {"a.gguf", "sub/b.safetensors"}
    assert saved["a.gguf"] == {
        "size": 17,
        "sha256": hashlib.sha256(b"GGUF fake weights").hexdigest(),
        "source": "hf.co/x/y",
    }
    assert main(["model", "verify", str(root), "--pins", str(pins)]) == 0
    # A re-pin without --source keeps the source of an unchanged file.
    assert main(["model", "pin", str(root), "--pins", str(pins)]) == 0
    assert load_model_pins(pins)["a.gguf"]["source"] == "hf.co/x/y"


def test_a_changed_byte_fails(tmp_path, capsys):
    root, pins = _models(tmp_path)
    assert main(["model", "pin", str(root), "--pins", str(pins)]) == 0
    (root / "a.gguf").write_bytes(b"GGUF fake weightz")  # same size
    capsys.readouterr()
    assert main(["model", "verify", str(root), "--pins", str(pins), "--json"]) == 1
    assert _kinds(capsys) == {("a.gguf", "changed")}


def test_an_extra_unpinned_file_fails(tmp_path, capsys):
    root, pins = _models(tmp_path)
    assert main(["model", "pin", str(root), "--pins", str(pins)]) == 0
    (root / "swap.GGUF").write_bytes(b"new")
    capsys.readouterr()
    assert main(["model", "verify", str(root), "--pins", str(pins), "--json"]) == 1
    assert _kinds(capsys) == {("swap.GGUF", "new")}


def test_a_missing_file_fails(tmp_path, capsys):
    root, pins = _models(tmp_path)
    assert main(["model", "pin", str(root), "--pins", str(pins)]) == 0
    (root / "sub" / "b.safetensors").unlink()
    capsys.readouterr()
    assert main(["model", "verify", str(root), "--pins", str(pins), "--json"]) == 1
    assert _kinds(capsys) == {("sub/b.safetensors", "removed")}


def test_ollama_blob_name_must_match_its_content(tmp_path, capsys):
    blobs = tmp_path / "blobs"
    blobs.mkdir()
    good = b"layer"
    (blobs / f"sha256-{hashlib.sha256(good).hexdigest()}").write_bytes(good)
    bad = blobs / f"sha256-{hashlib.sha256(b'claimed').hexdigest()}"
    bad.write_bytes(b"swapped")
    pins = tmp_path / "pins.json"
    assert main(["model", "pin", str(blobs), "--pins", str(pins), "--json"]) == 1
    assert _kinds(capsys) == {(bad.name, "mismatch")}
    assert not pins.exists()  # nothing is pinned while a blob lies about its digest
    bad.unlink()
    assert main(["model", "pin", str(blobs), "--pins", str(pins)]) == 0
    # A blob swapped after pinning fails twice: against its pin and against its own name.
    name = f"sha256-{hashlib.sha256(good).hexdigest()}"
    (blobs / name).write_bytes(b"LAYER")
    capsys.readouterr()
    assert main(["model", "verify", str(blobs), "--pins", str(pins), "--json"]) == 1
    assert _kinds(capsys) == {(name, "changed"), (name, "mismatch")}


def _link(link, target, directory=False):
    try:
        os.symlink(target, link, target_is_directory=directory)
    except (OSError, NotImplementedError):
        if not (directory and os.name == "nt"):
            pytest.skip("cannot create symlinks here")
        import _winapi  # a junction needs no privilege

        _winapi.CreateJunction(str(target), str(link))


@pytest.mark.parametrize("directory", [False, True])
def test_a_link_out_of_the_root_is_refused(tmp_path, capsys, directory):
    root, pins = _models(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "evil.gguf").write_bytes(b"outside")
    if directory:
        _link(root / "linked", outside, directory=True)
        item = "linked"
    else:
        _link(root / "evil.gguf", outside / "evil.gguf")
        item = "evil.gguf"
    assert main(["model", "pin", str(root), "--pins", str(pins), "--json"]) == 1
    assert _kinds(capsys) == {(item, "link")}
    assert not pins.exists()


def test_a_link_inside_the_root_is_not_a_finding(tmp_path, capsys):
    root, pins = _models(tmp_path)
    _link(root / "alias", root / "sub", directory=True)
    assert main(["model", "pin", str(root), "--pins", str(pins)]) == 0
    assert set(load_model_pins(pins)) == {"a.gguf", "sub/b.safetensors"}


def test_nothing_found_and_bad_pin_files_exit_2(tmp_path, capsys):
    empty = tmp_path / "empty"
    empty.mkdir()
    pins = tmp_path / "pins.json"
    assert main(["model", "pin", str(empty), "--pins", str(pins)]) == 2
    assert main(["model", "verify", str(tmp_path / "nope"), "--pins", str(pins)]) == 2
    pins.write_text('{"version": 2, "items": {}}')  # a scan-config pin file
    assert main(["model", "verify", str(empty), "--pins", str(pins)]) == 2
    pins.write_text('{"version": 1, "models": {"a.gguf": {"size": 1, "sha256": "x"}}}')
    assert main(["model", "verify", str(empty), "--pins", str(pins)]) == 2
    assert "bad entry" in capsys.readouterr().err


def test_a_file_named_directly_is_pinned_by_name(tmp_path, capsys):
    root, pins = _models(tmp_path)
    assert main(["model", "pin", str(root / "a.gguf"), "--pins", str(pins)]) == 0
    assert set(load_model_pins(pins)) == {"a.gguf"}
    assert main(["model", "verify", str(root / "a.gguf"), "--pins", str(pins)]) == 0


def test_a_size_change_fails_and_a_name_found_twice_is_an_error(tmp_path, capsys):
    root, pins = _models(tmp_path)
    assert main(["model", "pin", str(root), "--pins", str(pins)]) == 0
    (root / "a.gguf").write_bytes(b"GGUF")
    capsys.readouterr()
    assert main(["model", "verify", str(root), "--pins", str(pins), "--json"]) == 1
    assert _kinds(capsys) == {("a.gguf", "changed")}
    args = ["model", "pin", str(root / "a.gguf"), str(root), "--pins", str(pins)]
    assert main(args) == 2
    assert "found under two of the paths" in capsys.readouterr().err


@pytest.mark.parametrize("directory", [False, True])
def test_a_link_named_as_a_path_is_not_followed(tmp_path, capsys, directory):
    root, pins = _models(tmp_path)
    link = tmp_path / "named"
    _link(link, root if directory else root / "a.gguf", directory=directory)
    assert main(["model", "pin", str(link), "--pins", str(pins), "--json"]) == 1
    assert _kinds(capsys) == {(str(link).replace("\\", "\\\\"), "link")}
    assert not pins.exists()


def test_a_model_file_under_git_is_pinned(tmp_path):
    root, pins = _models(tmp_path)
    (root / ".git").mkdir()
    (root / ".git" / "hidden.gguf").write_bytes(b"in .git")
    assert main(["model", "pin", str(root), "--pins", str(pins)]) == 0
    assert ".git/hidden.gguf" in load_model_pins(pins)


def test_an_ollama_manifest_pointed_at_another_pinned_blob_fails(tmp_path, capsys):
    models = tmp_path / "models"
    (models / "blobs").mkdir(parents=True)
    digests = []
    for layer in (b"good model", b"other model"):
        digest = hashlib.sha256(layer).hexdigest()
        (models / "blobs" / f"sha256-{digest}").write_bytes(layer)
        digests.append(digest)
    tag = models / "manifests" / "registry.ollama.ai" / "library" / "m" / "latest"
    tag.parent.mkdir(parents=True)
    tag.write_text(json.dumps({"layers": [{"digest": f"sha256:{digests[0]}"}]}))
    pins = tmp_path / "pins.json"
    assert main(["model", "pin", str(models), "--pins", str(pins)]) == 0
    assert "manifests/registry.ollama.ai/library/m/latest" in load_model_pins(pins)
    tag.write_text(json.dumps({"layers": [{"digest": f"sha256:{digests[1]}"}]}))
    capsys.readouterr()
    assert main(["model", "verify", str(models), "--pins", str(pins), "--json"]) == 1
    assert _kinds(capsys) == {("manifests/registry.ollama.ai/library/m/latest", "changed")}


def _unencodable(obj, **kwargs):
    return "{\ud800"  # a lone surrogate fails while the file is written, after any truncation


@pytest.mark.parametrize("save", [save_model_pins, save_pins])
def test_a_failed_pin_write_keeps_the_old_file(tmp_path, monkeypatch, save):
    pins = tmp_path / "pins.json"
    pins.write_text("old pins")
    monkeypatch.setattr(json, "dumps", _unencodable)
    with pytest.raises(UnicodeEncodeError):
        save(pins, {})
    assert pins.read_text() == "old pins"
    assert [p.name for p in tmp_path.iterdir()] == ["pins.json"]


def test_a_manifest_of_a_model_named_manifests_is_pinned(tmp_path, capsys):
    models = tmp_path / "models"
    (models / "blobs").mkdir(parents=True)
    tag = models / "manifests" / "registry.ollama.ai" / "manifests" / "x" / "latest"
    tag.parent.mkdir(parents=True)
    tag.write_text('{"layers": []}')
    pins = tmp_path / "pins.json"
    assert main(["model", "pin", str(models), "--pins", str(pins)]) == 0
    item = "manifests/registry.ollama.ai/manifests/x/latest"
    assert item in load_model_pins(pins)
    tag.write_text('{"layers": [{}]}')
    capsys.readouterr()
    assert main(["model", "verify", str(models), "--pins", str(pins), "--json"]) == 1
    assert _kinds(capsys) == {(item, "changed")}
    # Only a blobs folder inside the path given counts: nothing above it is looked at.
    assert main(["model", "pin", str(models / "manifests"), "--pins", str(pins)]) == 2
