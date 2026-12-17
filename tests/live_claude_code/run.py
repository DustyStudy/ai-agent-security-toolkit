"""Run `agentsec hook` inside the pinned Claude Code release, with no model and no API key.

Claude Code is pointed (ANTHROPIC_BASE_URL) at a local server that plays the model: it answers
each Messages API request with the next scripted tool call, and records the tool results
Claude Code sends back. The hook is registered the way docs/SANDBOX.md says, on
examples/claude-code.policy.yaml, so a Claude Code change to the hook's event shape, to what
exit code 2 or an `ask` answer means, or to `onFailure` fails this script.

Usage (CI runs it after `npm ci` in this folder):
    python tests/live_claude_code/run.py
Needs Python 3.12+ and `agentsec` on PATH. Exits 1 with the failed checks listed. To debug: LIVE_DEBUG=1 prints
the requests and tool results, LIVE_WORK=<folder> keeps each run's Claude Code debug log there,
LIVE_TIMEOUT=<seconds> limits each run (default 180).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
POLICY = HERE.parents[1] / "examples" / "claude-code.policy.yaml"
UNLISTED = "ToolSearch"  # a built-in tool the example policy does not list


def claude_binary() -> Path:
    """The pinned release's native binary from node_modules, never a `claude` from PATH."""
    scope = HERE / "node_modules" / "@anthropic-ai"
    for pkg in sorted(scope.glob("claude-code-*")):
        for name in ("claude", "claude.exe"):
            if (pkg / name).is_file():
                return pkg / name
    sys.exit(f"no Claude Code binary under {scope}: run `npm ci` in {HERE}")


class FakeModel(ThreadingHTTPServer):
    """Answers /v1/messages with the scripted tool calls, then with a plain end_turn."""

    def __init__(self, steps: list[tuple[str, dict[str, Any]]]) -> None:
        super().__init__(("127.0.0.1", 0), Handler)
        self.steps = steps
        self.last: dict[str, Any] | None = None  # last request that carried tools


class Handler(BaseHTTPRequestHandler):
    server: FakeModel

    def log_message(self, *args: Any) -> None:
        pass

    def do_HEAD(self) -> None:
        self.send_response(200)
        self.end_headers()

    def do_GET(self) -> None:
        self.send_response(404)
        self.end_headers()

    def do_POST(self) -> None:
        body = json.loads(self.rfile.read(int(self.headers.get("content-length", 0))) or b"{}")
        if os.environ.get("LIVE_DEBUG"):
            print(
                "request",
                self.path,
                [t.get("name") for t in body.get("tools") or []],
                len(body.get("messages", [])),
                file=sys.stderr,
            )
        if not self.path.startswith("/v1/messages") or "count_tokens" in self.path:
            self.send_response(404)
            self.end_headers()
            return
        blocks: list[dict[str, Any]] = [{"type": "text", "text": "done"}]
        stop = "end_turn"
        if body.get("tools"):  # the agent loop; side requests (titles, summaries) get "done"
            self.server.last = body
            done = sum(
                1
                for m in body["messages"]
                if m["role"] == "assistant"
                and isinstance(m["content"], list)
                and any(b.get("type") == "tool_use" for b in m["content"])
            )
            if done < len(self.server.steps):
                name, args = self.server.steps[done]
                blocks = [
                    {"type": "tool_use", "id": f"toolu_{done:02d}", "name": name, "input": args}
                ]
                stop = "tool_use"
        message = {
            "id": f"msg_{uuid.uuid4().hex}",
            "type": "message",
            "role": "assistant",
            "model": body.get("model", "fake"),
            "content": blocks,
            "stop_reason": stop,
            "stop_sequence": None,
            "usage": {"input_tokens": 1, "output_tokens": 1},
        }
        if not body.get("stream"):
            data = json.dumps(message).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.end_headers()
        events: list[dict[str, Any]] = [
            {"type": "message_start", "message": {**message, "content": [], "stop_reason": None}}
        ]
        for i, block in enumerate(blocks):
            if block["type"] == "text":
                events += [
                    {
                        "type": "content_block_start",
                        "index": i,
                        "content_block": {"type": "text", "text": ""},
                    },
                    {
                        "type": "content_block_delta",
                        "index": i,
                        "delta": {"type": "text_delta", "text": block["text"]},
                    },
                ]
            else:
                start = {**block, "input": {}}
                delta = {"type": "input_json_delta", "partial_json": json.dumps(block["input"])}
                events += [
                    {"type": "content_block_start", "index": i, "content_block": start},
                    {"type": "content_block_delta", "index": i, "delta": delta},
                ]
            events.append({"type": "content_block_stop", "index": i})
        events += [
            {
                "type": "message_delta",
                "delta": {"stop_reason": stop, "stop_sequence": None},
                "usage": {"output_tokens": 1},
            },
            {"type": "message_stop"},
        ]
        for event in events:
            self.wfile.write(f"event: {event['type']}\ndata: {json.dumps(event)}\n\n".encode())
        self.wfile.flush()


def tool_results(request: dict[str, Any] | None) -> dict[str, tuple[bool, str]]:
    """tool_use_id -> (is_error, text) from every tool_result Claude Code sent back."""
    out: dict[str, tuple[bool, str]] = {}
    for message in (request or {}).get("messages", []):
        if message["role"] != "user" or not isinstance(message["content"], list):
            continue
        for block in message["content"]:
            if block.get("type") != "tool_result":
                continue
            content = block.get("content", "")
            if isinstance(content, list):
                content = "".join(c.get("text", "") for c in content if isinstance(c, dict))
            out[block["tool_use_id"]] = (bool(block.get("is_error")), str(content))
    return out


def session(
    name: str, hook: dict[str, Any], steps: list[tuple[str, dict[str, Any]]], work: Path
) -> tuple[int, dict[str, tuple[bool, str]]]:
    """One `claude -p` run with `hook` as its only PreToolUse handler: its exit code and tool results."""
    config = work / name / "config"
    project = work / "project"
    config.mkdir(parents=True)
    settings = {"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [hook]}]}}
    (config / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
    server = FakeModel(steps)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    env = {k: v for k, v in os.environ.items() if not k.startswith(("ANTHROPIC_", "CLAUDE_"))} | {
        "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{server.server_address[1]}",
        "ANTHROPIC_API_KEY": "fake-key-for-the-local-fake-model",  # never leaves this machine
        "CLAUDE_CONFIG_DIR": str(config),
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
        "DISABLE_AUTOUPDATER": "1",
        "NO_PROXY": "127.0.0.1",  # a proxy setting on the host must not catch the fake model
    }
    cmd = [
        str(claude_binary()), "-p", "go",
        "--model", "claude-sonnet-5-5",
        "--setting-sources", "user",
        "--debug-file", str(work / name / "debug.log"),
        # Claude Code's own rules let these run, so only the hook can stop them.
        "--allowedTools", "Read", "Bash(echo *)", UNLISTED,
    ]  # fmt: skip
    try:
        proc = subprocess.run(
            cmd,
            cwd=project,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=float(os.environ.get("LIVE_TIMEOUT", 180)),
            check=False,
        )
    finally:
        server.shutdown()
    print(f"--- {name}: claude exit {proc.returncode}")
    if proc.returncode != 0 or os.environ.get("LIVE_DEBUG"):
        print(proc.stdout[-2000:], proc.stderr[-2000:], sep="\n")
    results = tool_results(server.last)
    if os.environ.get("LIVE_DEBUG"):
        print(json.dumps(results, indent=1))
    return proc.returncode, results


def main() -> int:
    agentsec = shutil.which("agentsec")
    if agentsec is None:
        sys.exit("agentsec is not on PATH")
    failures: list[str] = []

    def check(ok: bool, what: str, result: tuple[bool, str] | None) -> None:
        print(("PASS " if ok else "FAIL ") + what)
        if not ok:
            failures.append(f"{what}: got {result!r}")

    keep = os.environ.get("LIVE_WORK")  # a folder to keep the runs' debug logs in
    with tempfile.TemporaryDirectory(dir=keep, delete=not keep) as tmp:
        work = Path(tmp)
        project = work / "project"
        project.mkdir()
        (project / "notes.txt").write_text("READ-MARKER\n", encoding="utf-8")
        # The example policy as shipped, with its placeholder checkout swapped for this one.
        policy = work / "policy.yaml"
        policy.write_text(
            POLICY.read_text(encoding="utf-8").replace("/home/me/project", project.as_posix()),
            encoding="utf-8",
        )

        def hook_cmd(run: str) -> str:  # each run keeps its own taint state
            return f'"{agentsec}" hook --policy "{policy}" --state-dir "{work / run / "state"}"'

        read = ("Read", {"file_path": str(project / "notes.txt")})
        # The shell expands $((...)), so the sum shows up only if the command really ran.
        first = ("Bash", {"command": "echo FIRST-$((40+2))"})
        second = ("Bash", {"command": "echo SECOND-$((40+3))"})
        unlisted = (UNLISTED, {"query": "select:Read"})

        hook = {
            "type": "command",
            "onFailure": "block",
            "command": hook_cmd("block-approvals") + " --block-approvals",
        }
        code, got = session("block-approvals", hook, [read, unlisted, first, second], work)
        check(code == 0, "claude -p exits 0", None)
        r = got.get("toolu_00")
        check(r is not None and not r[0] and "READ-MARKER" in r[1], "allowed Read runs", r)
        r = got.get("toolu_01")
        check(
            r is not None and r[0] and "agentsec policy: tool not in policy" in r[1],
            "unlisted tool is blocked by exit 2 and the model sees the reason",
            r,
        )
        r = got.get("toolu_02")
        check(r is not None and not r[0] and "FIRST-42" in r[1], "untainted shell runs", r)
        r = got.get("toolu_03")
        check(
            r is not None and r[0] and "SECOND-43" not in r[1] and "untrusted content" in r[1],
            "after the shell taints the session, the next shell call is blocked (--block-approvals)",
            r,
        )

        hook = {"type": "command", "onFailure": "block", "command": hook_cmd("ask")}
        code, got = session("ask", hook, [first, second], work)
        check(code == 0, "claude -p exits 0", None)
        r = got.get("toolu_00")
        check(r is not None and not r[0] and "FIRST-42" in r[1], "untainted shell runs", r)
        r = got.get("toolu_01")
        check(
            r is not None and r[0] and "SECOND-43" not in r[1] and "untrusted content" in r[1],
            "without --block-approvals the hook's `ask` is refused in headless mode",
            r,
        )

        # onFailure: a handler that crashes (exit 1, not 2) must block when registered to.
        # SystemExit with a message prints it to stderr and exits 1; the marker shows the
        # block came from this handler's failure, not from some other refusal.
        crash = f'"{sys.executable}" -c "raise SystemExit(\'HOOK-CRASHED\')"'
        hook = {"type": "command", "onFailure": "block", "command": crash}
        code, got = session("on-failure", hook, [read], work)
        check(code == 0, "claude -p exits 0", None)
        r = got.get("toolu_00")
        check(
            r is not None and r[0] and "READ-MARKER" not in r[1] and "HOOK-CRASHED" in r[1],
            'onFailure "block" blocks a crashed hook',
            r,
        )

    if failures:
        print("\n".join(["", "Live Claude Code hook checks failed:", *failures]))
        return 1
    print("\nAll live Claude Code hook checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
