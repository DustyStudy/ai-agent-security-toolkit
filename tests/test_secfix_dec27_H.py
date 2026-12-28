"""Dec 27 round 1, lane H: anchor retries, blank options, OTel timestamps, cut heredocs."""

from __future__ import annotations

import gc
import io
import json
import random
import time

import pytest

from agentsec.cli import main
from agentsec.middleware import anchor
from agentsec.middleware.anchor import (
    Anchoring,
    WormDirAnchor,
    generate_signing_key,
    sign_checkpoint,
)
from agentsec.middleware.audit import (
    MAX_OPEN_HEREDOCS,
    AuditLogger,
    FileSink,
    MemorySink,
    _open_heredocs,
    verify_file,
)
from agentsec.middleware.otel import _ns, span_name_and_attributes
from agentsec.pdp.engine import Engine
from agentsec.sandbox.policy import Policy

DENY = {"verdict": "deny", "tool": "rm"}


class Store:
    def __init__(self):
        self.up, self.got = False, []

    def put(self, checkpoint):
        if not self.up:
            raise OSError("down")
        self.got.append(checkpoint)


@pytest.fixture
def outage(monkeypatch):
    """A store that is down, with a retry every 0.05 s."""
    monkeypatch.setattr(anchor, "RETRY_S", 0.05)
    store = Store()
    return store, Anchoring([store], every=10**6, interval_s=1e9)


def _until_done(anchoring):
    deadline = time.monotonic() + 10
    while "retry" in anchoring._handed and time.monotonic() < deadline:
        time.sleep(0.01)
    assert not anchoring._handed


# ------------------------------------------------------- H1: a block logged during an outage


@pytest.mark.parametrize("sink", [MemorySink, None])
def test_a_block_by_a_bound_logger_is_anchored_after_an_outage(tmp_path, outage, sink):
    """The gateway and LiteLLM bind() a logger for each request; it is gone when the store is up."""
    store, anchoring = outage
    log = AuditLogger(
        sink() if sink else FileSink(tmp_path / "a.jsonl"), anchoring=anchoring, replica_id="pod-7"
    )
    log.bind(actor="alice").log("tool_decision", **DENY)
    gc.collect()
    time.sleep(0.2)  # several wake-ups while it is down
    assert "retry" in anchoring._handed
    store.up = True
    _until_done(anchoring)
    assert [(c["seq"], c["replica_id"]) for c in store.got] == [(0, "pod-7")]
    assert store.got[0]["hash"] == log.checkpoint()["hash"]


def test_a_retry_moves_on_to_the_chain_head_in_use(tmp_path, monkeypatch):
    """A logger that dies with its chain head must not take the one retry with it."""
    monkeypatch.setattr(anchor, "RETRY_S", 0.5)
    store = Store()
    anchoring = Anchoring([store], every=10**6, interval_s=1e9)
    path = tmp_path / "a.jsonl"
    AuditLogger(FileSink(path), anchoring=anchoring).log("tool_decision", **DENY)
    gc.collect()
    log = AuditLogger(FileSink(path), anchoring=anchoring)
    log.log("tool_decision", **DENY)  # within the first one's wait
    time.sleep(0.7)
    store.up = True
    _until_done(anchoring)
    assert [c["seq"] for c in store.got] == [1]


@pytest.fixture
def pdp(tmp_path, monkeypatch):
    monkeypatch.setattr(anchor, "RETRY_S", 0.05)
    monkeypatch.delenv("AGENTSEC_STATE_URL", raising=False)
    monkeypatch.setenv("AGENTSEC_AUDIT_ANCHOR_DIR", str(tmp_path / "worm"))
    path = tmp_path / "pdp.jsonl"
    engine = Engine(Policy.from_dict({"tools": {"search": {}}}), tmp_path / "state", audit=path)
    return engine, path


CALL = {"tool": "search", "arguments": {}, "session_id": "s"}


def test_a_pdp_deny_in_an_outage_is_anchored_without_a_later_request(tmp_path, pdp):
    engine, path = pdp
    worm = tmp_path / "worm"
    worm.write_text("down")  # a file where the directory should be
    assert engine.check_tool_call("ci", {**CALL, "tool": "rm"})["action"] == "block"
    gc.collect()
    anchoring = engine._last_log.anchoring
    time.sleep(0.2)
    worm.unlink()
    _until_done(anchoring)
    head = len(path.read_bytes().splitlines()) - 1
    assert max(int(p.stem) for p in worm.rglob("*.json")) == head


def test_an_idle_pdp_still_reads_the_end_of_its_log_for_each_request(pdp):
    """Another process (clear-session) may have written to it: no kept logger writes."""
    engine, path = pdp
    engine.check_tool_call("ci", CALL)
    other = path.with_name("copy.jsonl")
    other.write_bytes(path.read_bytes())
    AuditLogger(FileSink(other), anchoring=None).log("pdp_session_cleared")
    path.write_bytes(other.read_bytes())
    engine.check_tool_call("ci", CALL)
    result = verify_file(path)
    assert result.ok and result.records_checked == len(path.read_bytes().splitlines())


# ------------------------------------------------------------------------ H3: blank options


@pytest.fixture
def cut_log(tmp_path, monkeypatch):
    """A log with its tail cut, its real anchors, and a forged unsigned checkpoint of the rest."""
    key = tmp_path / "chain.key"
    key.write_text("ab" * 32)
    monkeypatch.setenv("AGENTSEC_AUDIT_KEY", f"file:{key}")
    path, private_public = tmp_path / "a.jsonl", generate_signing_key()
    worm = tmp_path / "worm"
    log = AuditLogger(FileSink(path), anchoring=None)
    for n in range(6):
        if n == 3:
            forged = tmp_path / "forged.json"
            forged.write_text(json.dumps(log.checkpoint()))
        log.log("e", n=n)
    WormDirAnchor(worm).put(sign_checkpoint(log.checkpoint(), private_public[0]))
    path.write_bytes(b"".join(path.read_bytes().splitlines(keepends=True)[:3]))
    pub = tmp_path / "cp.pub"
    pub.write_bytes(private_public[1])
    return str(path), str(worm / "default"), str(forged), str(pub)


@pytest.mark.parametrize("command", [["audit", "verify"], ["audit", "summary"], ["audit-export"]])
@pytest.mark.parametrize("blank", ["", "  "])
def test_a_blank_checkpoint_or_pubkey_is_an_error(cut_log, capsys, command, blank):
    path, worm, forged, pub = cut_log
    run = [*command, path]
    assert main([*run, "--checkpoint", worm, "--pubkey", pub]) == 1  # the cut is seen
    capsys.readouterr()
    for args, name in (
        (["--checkpoint", blank], "--checkpoint"),
        (["--checkpoint", blank, "--pubkey", pub], "--checkpoint"),
        (["--checkpoint", forged, "--pubkey", blank], "--pubkey"),
        (["--pubkey", blank], "--pubkey"),
    ):
        assert main([*run, *args]) == 2
        out = capsys.readouterr()
        assert f"{name} is empty" in out.err and not out.out
    assert main(run) == 0  # left out: as before
    assert main([*run, "--checkpoint", forged]) == 0


class _Stop(Exception):
    pass


@pytest.fixture
def serve(tmp_path, monkeypatch):
    seen: list = []

    def stop(address, engine, tokens, **kw):
        seen.append(engine)
        raise _Stop

    monkeypatch.setattr("agentsec.pdp.server.PdpServer", stop)
    monkeypatch.delenv("AGENTSEC_STATE_URL", raising=False)
    (tmp_path / "policy.yaml").write_text("tools:\n  search: {}\n")
    (tmp_path / "tokens").write_text("ci " + "t" * 40 + "\n")
    base = ["pdp", "serve", "--policy", str(tmp_path / "policy.yaml")]
    base += ["--state-dir", str(tmp_path / "state"), "--tokens-file", str(tmp_path / "tokens")]
    return base, seen


@pytest.mark.parametrize(
    "option",
    ["--audit", "--client-ca", "--tenants", "--signing-key", "--session-key", "--tokens-file"]
    + ["--tls-cert", "--state-dir", "--host", "--envoy-identity-header"],
)
@pytest.mark.parametrize("blank", ["", " "])
def test_pdp_serve_refuses_a_blank_option(serve, capsys, option, blank):
    base, seen = serve
    assert main([*base, option, blank]) == 2
    assert f"{option} is empty" in capsys.readouterr().err and not seen


def test_pdp_serve_without_the_options_starts(serve):
    base, seen = serve
    with pytest.raises(_Stop):
        main(base)
    assert seen[0].audit is None


@pytest.mark.parametrize(("extra", "code"), [([], 0), (["--audit", ""], 2), (["--audit", " "], 2)])
def test_the_hook_blocks_on_a_blank_audit(tmp_path, monkeypatch, capsys, extra, code):
    (tmp_path / "policy.yaml").write_text("tools:\n  search: {}\n")
    event = {"hook_event_name": "PreToolUse", "session_id": "s"}
    raw = json.dumps({**event, "tool_name": "search", "tool_input": {}}).encode()
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(raw)))
    args = ["hook", "--policy", str(tmp_path / "policy.yaml"), "--state-dir", str(tmp_path / "s")]
    assert main([*args, *extra]) == code
    assert ("--audit is empty" in capsys.readouterr().err) == bool(extra)


# ------------------------------------------------------------------------------ H4: OTel


@pytest.mark.parametrize(
    "ts",
    ["0001-01-01T00:00:00", "9999-12-31T23:59:59.999999", "1960-01-01T00:00:00+00:00"]
    + ["2700-01-01T00:00:00+00:00", "0001-01-01T00:00:00+14:00", "nan", "", None, 5, []],
)
def test_a_time_otlp_cannot_hold_is_left_out(ts):
    assert _ns(ts) is None


def test_normal_times_and_numbers_are_kept():
    assert _ns("2026-12-27T00:00:00+00:00") == 1_798_329_600 * 10**9
    record = AuditLogger(MemorySink(), chain_key=None).log("e")
    assert span_name_and_attributes(record)[1]["agentsec.audit.seq"] == 0
    for seq in (2**63, -(2**63) - 1):  # an edited record: over OTLP's int64
        assert "agentsec.audit.seq" not in span_name_and_attributes({**record, "seq": seq})[1]


# ------------------------------------------------------------- H5: a heredoc open at the cut

RND = random.Random(27)
ALNUM = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
LINES = ["".join(RND.choices(ALNUM, k=76)) for _ in range(120)]
BODY = "\n".join(LINES)
NAME = "client_" + "secret"


def _output(value, **options):
    log = AuditLogger(MemorySink(), chain_key=None, anchoring=None, **options)
    return log.log("tool_result", output=value)["data"]["output"]


def _shown(value) -> int:
    text = json.dumps(_output(value))
    return sum(line[:20] in text or line[-20:] in text for line in LINES)


HEREDOCS = {
    "hcl": f"{NAME} = <<EOT\n{BODY}\nEOT\n",
    "indented": f"{NAME} = <<-EOT\n  " + BODY.replace("\n", "\n  ") + "\n  EOT\n",
    "squiggly": f"{NAME} = <<~EOT.chomp\n{BODY}\nEOT\n",
    "php": f"${NAME} = <<<'EOT'\n{BODY}\nEOT;\n",
    "shell": f"export SIGNING_KEY=$(cat <<'EOF'\n{BODY}\nEOF\n)\n",
    "shell in quotes": f"export SIGNING_KEY=\"$(cat <<'EOF'\n{BODY}\nEOF\n)\"\n",
    "crlf": f"{NAME} = <<EOT\r\n" + BODY.replace("\n", "\r\n") + "\r\nEOT\r\n",
    "no last newline": f"{NAME} = <<EOT\n{BODY}\nEOT",
    "after others": "a = <<A\nx\nA\nb = <<EOT\ny\nEOT\n" + f"{NAME} = <<EOT\n{BODY}\nEOT\n",
    "another word in it": f"{NAME} = <<EOT\nb = <<B\n{BODY}\nB\nEOT\n",
    "two open": f"x = <<A\n{NAME} = <<EOT\n{BODY}\nEOT\nA\n",
    "after a script": "echo hi\n" * 50 + f"{NAME} = <<EOT\n{BODY}\nEOT\n",
}


@pytest.mark.parametrize("text", HEREDOCS.values(), ids=HEREDOCS)
def test_a_heredoc_secret_closed_past_the_cut_leaves_no_line(text):
    assert _shown(text) == 0
    assert _shown(json.dumps({"content": text})) == 0
    assert _shown(json.dumps({"content": json.dumps({"c": text})})) == 0
    go = json.dumps({"content": text}).replace("<", "\\u003c")  # as Go's encoder writes it
    assert _shown(go) == 0
    assert _shown({"note": text}) == 0


def test_too_many_open_heredocs_keep_nothing():
    decoys = "".join(f"a = <<W{i}\n" for i in range(MAX_OPEN_HEREDOCS))
    assert _output(decoys + HEREDOCS["hcl"])["truncated"] == ""


@pytest.mark.parametrize(
    "text",
    [
        "cat <<EOF > notes.txt\n" + "a line about the key\n" * 600,
        "motd = <<EOT\n" + "a line about the key\n" * 600,
        "motd = <<EOT\nhello\nEOT\n" + "a line about the key\n" * 600,
        "".join(f"#define KEY_{i} (1<<SHIFT_{i})\n" for i in range(600)),
    ],
)
def test_other_long_text_keeps_its_preview(text):
    out = _output(text)
    assert out["truncated"] == text[:4000] and out["length"] == len(text)


def test_open_heredocs_reads_the_end_as_the_rule_does():
    assert _open_heredocs("a = <<A\nx\n  A;)\nb: <<B\n") == ["B"]
    assert _open_heredocs("a = <<A\r\nx\r\nA\r\n") == []
    assert _open_heredocs("a = <<A\nx\nA\na = <<A\nAB\nA b\n") == ["A"]


@pytest.mark.parametrize("unit", ["=<<A\n", "=<<A", "= ", "<", "A\n", " \t", "=$(cat ", "\\\\"])
def test_open_heredocs_is_linear(unit):
    def cost(n):
        text = unit * (n // len(unit))
        best = 9.0
        for _ in range(3):
            start = time.perf_counter()
            _open_heredocs(text)
            best = min(best, time.perf_counter() - start)
        return best

    assert cost(80_000) < 10 * cost(20_000) + 0.05
