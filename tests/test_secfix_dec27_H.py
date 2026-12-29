"""Dec 27 round 1, lane H: anchor retries, blank options, OTel timestamps, cut heredocs."""

from __future__ import annotations

import gc
import html
import io
import json
import os
import random
import time
import weakref
from urllib.parse import quote, quote_plus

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
    AuditLogger,
    FileSink,
    MemorySink,
    _env_anchoring,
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


def _other_key(tmp_path, monkeypatch, name):
    key = tmp_path / name
    key.write_text(os.urandom(32).hex())
    key.chmod(0o600)
    monkeypatch.setenv("AGENTSEC_AUDIT_KEY", f"file:{key}")
    return bytes.fromhex(key.read_text())


CALL = {"tool": "search", "arguments": {}, "session_id": "s"}


def test_a_pdp_deny_in_an_outage_is_anchored_without_a_later_request(tmp_path, pdp):
    engine, path = pdp
    worm = tmp_path / "worm"
    worm.write_text("down")  # a file where the directory should be
    assert engine.check_tool_call("ci", {**CALL, "tool": "rm"})["action"] == "block"
    gc.collect()
    anchoring = _env_anchoring(FileSink(path).chain_key)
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


def test_an_idle_pdp_takes_a_rotated_key(tmp_path, pdp, monkeypatch):
    engine, path = pdp
    old = _other_key(tmp_path, monkeypatch, "k1")
    engine.check_tool_call("ci", CALL)
    other = path.with_name("copy.jsonl")  # as audit-rotate in a process of its own
    other.write_bytes(path.read_bytes())
    new = _other_key(tmp_path, monkeypatch, "k2")
    AuditLogger(FileSink(other), chain_key=old, anchoring=None).rotate_key(new)
    path.write_bytes(other.read_bytes())
    assert engine.check_tool_call("ci", CALL)["action"] == "allow"
    assert verify_file(path, keys=[old, new]).status == "keyed"
    monkeypatch.setenv("AGENTSEC_AUDIT_KEY", "none")  # still no downgrade
    with pytest.raises(RuntimeError, match="keyed"):
        engine.check_tool_call("ci", CALL)


def test_an_idle_pdp_starts_a_keyed_log_when_the_unkeyed_one_is_moved_aside(
    tmp_path, pdp, monkeypatch
):
    engine, path = pdp
    monkeypatch.delenv("AGENTSEC_AUDIT_KEY", raising=False)
    monkeypatch.setenv("AGENTSEC_STATE_DIR", str(tmp_path / "keys"))
    AuditLogger(FileSink(path), chain_key=None, anchoring=None).log("old")
    engine.check_tool_call("ci", CALL)
    path.rename(tmp_path / "old.jsonl")
    assert engine.check_tool_call("ci", CALL)["action"] == "allow"
    assert "key_id" in json.loads(path.read_text().splitlines()[-1])


def test_a_live_logger_still_holds_the_log_to_its_key(tmp_path, pdp, monkeypatch):
    """Such as the one `pdp serve` keeps from its start."""
    engine, path = pdp
    _other_key(tmp_path, monkeypatch, "k1")
    serve = AuditLogger(FileSink(path))
    engine.check_tool_call("ci", CALL)
    _other_key(tmp_path, monkeypatch, "k2")
    with pytest.raises(RuntimeError, match="different chain_key"):
        engine.check_tool_call("ci", CALL)
    assert serve.checkpoint()["seq"] >= 0


def test_a_live_chain_head_keeps_its_sink():
    """A sink with no file is known by its id(), which must not be used again meanwhile."""
    sink = MemorySink()
    head, gone = AuditLogger(sink)._head, weakref.ref(sink)
    del sink
    gc.collect()
    assert gone() is not None
    del head
    gc.collect()
    assert gone() is None


# ------------------------------------------------------------------------ H3: blank options


@pytest.mark.parametrize("blank", ["", " "])
def test_check_feed_refuses_a_blank_public_key(tmp_path, capsys, blank):
    feed = tmp_path / "feed.txt"
    feed.write_text("evil.example\n")
    check = ["egress", "check-feed", str(feed), "--kind", "domain", "--name", "n"]
    assert main([*check, "--public-key", blank]) == 1
    out = capsys.readouterr()
    assert "--public-key is empty" in out.err and not out.out
    assert main(check) == 0  # left out: the format only, as before


@pytest.fixture
def cut_log(tmp_path, monkeypatch):
    """A log with its tail cut, its real anchors, and a forged unsigned checkpoint of the rest."""
    key = tmp_path / "chain.key"
    key.write_text("ab" * 32)
    key.chmod(0o600)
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
    with pytest.raises(SystemExit) as stop:
        main([*base, option, blank])
    assert stop.value.code == 2
    assert f"{option}: is empty" in capsys.readouterr().err and not seen


def test_pdp_serve_refuses_a_client_ca_without_tls(serve, capsys):
    """It would answer callers with no client certificate, over plain HTTP."""
    base, seen = serve
    for extra in ([], ["--allow-plain-http"]):
        assert main([*base, "--client-ca", "ca.pem", *extra]) == 2
        assert "--client-ca needs --tls-cert" in capsys.readouterr().err and not seen


def test_pdp_serve_with_a_client_ca_and_tls_starts(serve, monkeypatch):
    base, seen = serve
    got = []
    monkeypatch.setattr("agentsec.pdp.server.tls_context", lambda *a: got.append(a))
    with pytest.raises(_Stop):
        main([*base, "--tls-cert", "c.pem", "--tls-key", "k.pem", "--client-ca", "ca.pem"])
    assert got == [("c.pem", "k.pem", "ca.pem")] and seen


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
    assert ("--audit: is empty" in capsys.readouterr().err) == bool(extra)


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


@pytest.mark.parametrize("bad", ["\ud800", "\udfff", "\udc00\ud800", "x\ud800", "\ud800x"])
def test_a_lone_surrogate_does_not_reach_the_exporter(bad):
    """OTLP's strings are UTF-8: one such span would lose the whole batch, denies and all."""
    data = {"tool": bad, "tool_call_id": bad, "verdict": "deny", "reason_code": bad, "risk": bad}
    record = {"event": "tool_decision", "seq": 1, "data": data, "hash": bad, "session_id": bad}
    record |= {"actor": bad, "agent_id": bad, "replica_id": bad}
    for event in ("tool_decision", bad):
        name, attrs = span_name_and_attributes({**record, "event": event})
        for text in (name, *(v for v in attrs.values() if isinstance(v, str))):
            text.encode()
        assert "\ufffd" in name and attrs["enduser.id"].count("x") == bad.count("x")


def test_other_text_reaches_the_exporter_as_it_is():
    for tool in ("search", "caf\u00e9", "\U0001f600", "\ufeffx", "a\x00b", "\ufffd"):
        name, attrs = span_name_and_attributes({"event": "tool_result", "data": {"tool": tool}})
        assert name == f"execute_tool {tool}" and attrs["gen_ai.tool.name"] == tool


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
    "zero-width": f"{NAME} = <\u200b<\u200bEOT\n{BODY}\nEOT\n",
    "fullwidth": f"{NAME} = \uff1c\uff1cEOT\n{BODY}\nEOT\n",
    "greek letter": f"{NAME} = <<\u0395OT\n{BODY}\n\u0395OT\n",
    "coloured =": f"{NAME} \x1b[38;5;203m=\x1b[39m <<EOT\n{BODY}\nEOT\n",
    "coloured word": f"{NAME} = \x1b[32m<<EOT\x1b[0m\n{BODY}\nEOT\n",
    "coloured name": f"client_\x1b[1msec\x1b[0mret = <<\x1b[32mEOT\x1b[0m\n{BODY}\nEOT\n",
    "coloured cat": f"export SIGNING_KEY=$(\x1b[32mcat\x1b[0m <<EOF\n{BODY}\nEOF\n)\n",
    "coloured lines": f"{NAME} = <<EOT\n"
    + "".join(f"\x1b[32m{line}\x1b[0m\n" for line in LINES)
    + "EOT\n",
    "word that is a name": f"password = <<secret = <<EOT\n{BODY}\nEOT\n",
    "word that is a name, closed": f"password = <<secret = <<EOT\nx\nsecret\n{BODY}\nEOT\n",
    "in a subscript": f"ENV['{NAME}'] = <<EOT\n{BODY}\nEOT\n",
    "in bold": f"**{NAME}** = <<EOT\n{BODY}\nEOT\n",
    "in camel case": f"adminPassword2: <<~EOT\n{BODY}\nEOT\n",
    "after placeholders": "a: <<b>>\n" * 20 + f"{NAME} = <<EOT\n{BODY}\nEOT\n",
    "bell": f"{NAME} = <<\x07EOT\n{BODY}\nEOT\n",
    "backspace": f"{NAME} = <\x08<EOT\n{BODY}\nEOT\n",
    "file separator": f"{NAME} = <<\x1cEOT\n{BODY}\nEOT\n",
    "8-bit colour": f"{NAME} = \x9b32m<<EOT\x9b0m\n{BODY}\nEOT\n",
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


def _html_with_breaks(text):
    return html.escape(text).replace("\r", "&#13;").replace("\n", "&#10;")


# How a web page or a form writes a text: the rules read it decoded.
ENCODINGS = {
    "html": html.escape,
    "html page": lambda t: f"<html><body><pre>{html.escape(t)}</pre></body></html>",
    "html twice": lambda t: html.escape(html.escape(t)),
    "html decimal": lambda t: t.replace("<", "&#60;").replace("'", "&#39;").replace('"', "&#34;"),
    "html line breaks": _html_with_breaks,
    "html line breaks twice": lambda t: html.escape(_html_with_breaks(t)),
    "percent": quote,
    "percent twice": lambda t: quote(quote(t)),
    "form": quote_plus,
}


@pytest.mark.parametrize("encode", ENCODINGS.values(), ids=ENCODINGS)
@pytest.mark.parametrize("name", ["hcl", "shell", "crlf"])
def test_an_encoded_heredoc_secret_leaves_no_line(name, encode):
    # A "+", a "<" and a quote in each line, so that every encoding writes some of it.
    text = HEREDOCS[name]
    for line in LINES:
        text = text.replace(line, line + '+<"')
    text = encode(text)
    assert _shown(text) == 0
    assert _shown(json.dumps({"body": text})) == 0


@pytest.mark.parametrize("name", ["html line breaks", "html line breaks twice", "percent", "form"])
def test_an_encoded_heredoc_cut_inside_an_escape_leaves_no_line(name):
    encode = ENCODINGS[name]
    # In an attribute, as XML writes a text of several lines.
    text = f'<input value="{encode(HEREDOCS["shell"].replace(chr(10), chr(13) + chr(10)))}">'
    end = text.rindex(encode("\r\n"), 0, 8000)  # a line break, cut at each of its characters
    for at in range(end, end + len(encode("\r\n")) + 1):
        assert _shown("#" * (8095 - at) + "\n" + text) == 0


def test_an_html_heredoc_with_its_next_reference_past_the_cut_leaves_no_line():
    """The rules read a text decoded only near a reference: here one line in 25 has one."""
    lines = [f"{line}&amp;" if i % 25 == 0 else line for i, line in enumerate(LINES * 2)]
    text = f"{NAME} = &lt;&lt;EOT\n" + "\n".join(lines) + "\nEOT\n"
    for pad in range(0, 2400, 300):
        assert _shown("#" * 70 + "\n" + "x\n" * (pad // 2) + text) == 0


def test_a_heredoc_of_over_256_lines_keeps_its_preview():
    """As docs/AUDIT.md section 5 says: no rule reads it to its end, cut or not."""
    out = _output(f"{NAME} = <<EOT\n" + "a short line of it\n" * 480 + "EOT\n")
    assert "[REDACTED" in out["truncated"] and "a short line of it" in out["truncated"]


@pytest.mark.parametrize("before", [0, 1, 20, 36, 37, 38, 39, 40, 41, 60, 100, 300])
@pytest.mark.parametrize("blank", [0, 40])
@pytest.mark.parametrize("decoy", ["a", "pw_"])
def test_a_long_heredoc_after_other_open_ones_leaves_no_line(before, blank, decoy):
    """The rule reads 256 lines: a word written after the text must come within them."""
    short = ["".join(RND.choices(ALNUM, k=36)) for _ in range(240)]
    decoys = "".join(f"{decoy}{i} = <<W{i}\n" for i in range(before))
    text = decoys + f"{NAME} = <<EOT\n" + "\n" * blank + "\n".join(short) + "\nEOT\n"
    for value in (text, json.dumps({"c": text})):
        shown = json.dumps(_output(value))
        assert not [line for line in short if line[:20] in shown]


@pytest.mark.parametrize("quote", ["'", '"'])
@pytest.mark.parametrize("levels", [1, 2])
def test_a_heredoc_with_crlf_in_json_cut_between_the_two_leaves_no_line(levels, quote):
    ends = set()
    for pad in range(90):
        # A quote in each line: without one no rule leaves such a line in.
        text = "#" * pad + "\n" + HEREDOCS["crlf"].replace("\r\n", f"\r\n{quote}")
        text = text.replace(f"{quote}EOT", "EOT")
        for _ in range(levels):
            text = json.dumps({"c": text})
        if text[:8096].endswith(("\\", "\\r")):
            ends.add(text[8088:8096].lstrip(ALNUM))
            assert _shown(text) == 0
    assert "\\" * levels + "r\\" in ends


@pytest.mark.parametrize("tail", ["", "E", "EO"])
def test_a_heredoc_of_256_lines_cut_at_its_word_leaves_no_line(tail):
    short = ["".join(RND.choices(ALNUM, k=25)) for _ in range(256)]
    head = f"{NAME} = <<EOT\n" + "\n".join(short) + "\n"
    pad = 8096 - len(head) - len(tail)
    text = "#" * (pad - 1) + "\n" + head + "EOT\n" + "x\n" * 400
    assert text[:8096].endswith("\n" + tail)
    shown = json.dumps(_output(text))
    assert not [line for line in short if line[:20] in shown]


def test_open_heredocs_on_one_line_keep_nothing_when_their_words_do_not_fit():
    decoys = "".join(f"pw = <<W{i} " for i in range(200)) + "\n"
    assert _open_heredocs(decoys + "x\n" * 40)
    assert _output(decoys + HEREDOCS["hcl"])["truncated"] == ""


def test_open_heredocs_puts_the_longest_first():
    assert _open_heredocs("pw = <<A\n1\npw = <<B\n2\npw = <<A\n") == ["A", "B"]
    gone = "pw = <<A\n" + "x\n" * 300  # read to its end by no rule, cut or not
    assert _open_heredocs(gone + "pw = <<B\nx\npw = <<A\n") == ["B", "A"]


@pytest.mark.parametrize(
    "text",
    [
        "cat <<EOF > notes.txt\n" + "a line about the key\n" * 600,
        "motd = <<EOT\n" + "a line about the key\n" * 600,
        "motd = <<EOT\nhello\nEOT\n" + "a line about the key\n" * 600,
        "".join(f"#define KEY_{i} (1<<SHIFT_{i})\n" for i in range(600)),
        # Placeholders and stereotypes: the opener 257 lines before the cut is one.
        "".join(f"site_{i}: <<SITE_{i}>>\n" for i in range(600)),
        "".join(f"user {i}: <<redacted>>\n" for i in range(600)),
        "".join(f"Order{i} : <<service>>\n" for i in range(600)),
        "the key:\n" + "".join(f"user {i}: <<redacted>>\n" for i in range(600)),
        "motd = &lt;&lt;EOT\n" + "a line about the key &amp; more\n" * 600,
        "GET /?token_type=1&amp;q=%3C%3CEOT%2B%0A\n" * 300,
    ],
)
def test_other_long_text_keeps_its_preview(text):
    out = _output(text)
    assert out["truncated"] == text[:4000] and out["length"] == len(text)


def test_open_heredocs_reads_the_end_as_the_rule_does():
    assert _open_heredocs("pw = <<A\nx\n  A;)\npw: <<B\n") == ["B"]
    assert _open_heredocs("pw = <<A\r\nx\r\nA\r\n") == []
    assert _open_heredocs("pw = <<A\nx\nA\npw = <<A\nAB\nA b\n") == ["A"]


def test_only_a_heredoc_under_a_credential_name_is_open():
    assert _open_heredocs("a = <<A\nx\npw = <<'B'\ny\nkeys: <<C\n") == ["B"]


@pytest.mark.parametrize(
    "unit",
    ["=<<A\n", "=<<A", "= ", "<", "A\n", " \t", "=$(cat ", "\\\\"]
    + ["\n", "=<<A \x1b[1m", "\u0395=<<A\n", "\x1b]"]
    + ["pw=<<A\n", "pw=<<pw", "pw ", "secret", "api key", "token\\"]
    + ["pw=&lt;&lt;A\n", "&amp;", "&#0", "&", "%25", "pw%3D%3C%3CA%0A", "%"],
)
def test_open_heredocs_is_linear(unit):
    def cost(n):
        text = "a=<<A\n" + unit * (n // len(unit))
        best = 9.0
        for _ in range(3):
            start = time.perf_counter()
            _open_heredocs(text)
            best = min(best, time.perf_counter() - start)
        return best

    assert cost(80_000) < 10 * cost(20_000) + 0.05
