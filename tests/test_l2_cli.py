import argparse
import io

from agentsec.commands import honeytoken as cli_l2


def _run(argv, stdin="", monkeypatch=None):
    p = argparse.ArgumentParser()
    cli_l2.register(p.add_subparsers(dest="command", required=True))
    args = p.parse_args(argv)
    if monkeypatch is not None:
        monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    return args.func(args)


def test_generate_appends_and_check_finds(tmp_path, capsys, monkeypatch):
    f = tmp_path / "ht.json"
    assert _run(["honeytoken", "generate", str(f), "--count", "2"]) == 0
    assert _run(["honeytoken", "generate", str(f), "--kind", "url"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 3
    value = lines[0].split("\t")[2]
    assert _run(["honeytoken", "check", str(f)], f"leak: {value}", monkeypatch) == 1
    assert lines[0].split("\t")[0] in capsys.readouterr().out
    assert _run(["honeytoken", "check", str(f)], "nothing here", monkeypatch) == 0
