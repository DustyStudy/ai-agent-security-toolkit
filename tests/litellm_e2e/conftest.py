"""Docker end-to-end harness for the agentsec LiteLLM plugin (opt-in; see README.md).

The ``stack`` session fixture builds the agentsec LiteLLM image, starts Postgres, a
deterministic fake model (fake_upstream.py) and the proxy under compose project
``agentsec-litellm-e2e`` on 127.0.0.1:4010, and removes everything (``down -v``) at the end.

Secrets: the master key, the Postgres password and the DLP fingerprint key are generated here
and written to an owner-only env file in a temp folder outside the repository; the values stay
in memory and are never printed. The LiteLLM Enterprise license is read by compose only, from
the env file named by AGENTSEC_E2E_LICENSE_ENV_FILE; this code never opens it.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
PROJECT = "agentsec-litellm-e2e"
IMAGE = "agentsec-litellm:e2e"
DOCKERFILE = REPO / "examples" / "litellm" / "docker" / "Dockerfile"
PORT = int(os.environ.get("AGENTSEC_E2E_PORT", "4010"))
BASE_URL = f"http://127.0.0.1:{PORT}"
ENABLED = os.environ.get("AGENTSEC_E2E") == "1" and shutil.which("docker") is not None
LICENSED = bool(os.environ.get("AGENTSEC_E2E_LICENSE_ENV_FILE"))


def base_image() -> str:
    """The LiteLLM image (tag@digest) the Dockerfile builds on: the version under test.
    AGENTSEC_E2E_LITELLM_IMAGE overrides the Dockerfile default (version matrix)."""
    if os.environ.get("AGENTSEC_E2E_LITELLM_IMAGE"):
        return os.environ["AGENTSEC_E2E_LITELLM_IMAGE"]
    for line in DOCKERFILE.read_text(encoding="utf-8").splitlines():
        if line.startswith("ARG LITELLM_IMAGE="):
            return line.split("=", 1)[1].strip()
    raise AssertionError("no ARG LITELLM_IMAGE in the Dockerfile")


@dataclass
class Reply:
    status: int
    headers: dict[str, str]
    text: str

    def json(self) -> Any:
        return json.loads(self.text)

    def events(self) -> list[Any]:
        """JSON payloads of the SSE ``data:`` lines (``[DONE]`` and non-JSON skipped)."""
        out = []
        for line in self.text.splitlines():
            if line.startswith("data:"):
                try:
                    out.append(json.loads(line[5:].strip()))
                except ValueError:
                    pass
        return out


def http(
    method: str,
    path: str,
    body: Any = None,
    key: str | None = None,
    content_type: str = "application/json",
) -> Reply:
    headers = {"Content-Type": content_type}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(BASE_URL + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=120) as r:  # noqa: S310 - fixed local URL
            return Reply(r.status, {k.lower(): v for k, v in r.headers.items()}, r.read().decode())
    except urllib.error.HTTPError as e:
        return Reply(e.code, {k.lower(): v for k, v in e.headers.items()}, e.read().decode())


class Stack:
    """The running compose project. Only the ``litellm`` service is ever recreated."""

    def __init__(self, env_file: Path, master_key: str, generated: list[str]) -> None:
        self.env = {**os.environ, "AGENTSEC_E2E_ENV_FILE": str(env_file)}
        self.env["AGENTSEC_E2E_PORT"] = str(PORT)
        self.master_key = master_key
        self.secrets = list(generated)  # values that must never show up in logs or artifacts
        self.config: str | None = None
        self.image: str | None = None
        self.old_logs: list[str] = []  # logs of every litellm container this run replaced

    # ---- docker ----------------------------------------------------------------------
    def compose(self, *args: str, config: str = "config.yaml", image: str = IMAGE) -> str:
        env = {**self.env, "AGENTSEC_E2E_CONFIG": config, "AGENTSEC_LITELLM_IMAGE": image}
        cmd = ["docker", "compose", "-p", PROJECT, "-f", str(HERE / "compose.yaml"), *args]
        p = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=900)  # noqa: S603
        if p.returncode != 0:
            raise AssertionError(f"docker compose {' '.join(args)} failed: {p.stderr[-2000:]}")
        return p.stdout

    def container(self) -> str:
        cid = self.compose("ps", "-a", "-q", "litellm").strip()
        assert cid, "no litellm container"
        return cid

    def state(self) -> tuple[str, int]:
        out = subprocess.run(  # noqa: S603
            ["docker", "inspect", "-f", "{{.State.Status}} {{.State.ExitCode}}", self.container()],
            capture_output=True, text=True, check=True,
        ).stdout.split()  # fmt: skip
        return out[0], int(out[1])

    def logs(self) -> str:
        p = subprocess.run(  # noqa: S603
            ["docker", "logs", self.container()], capture_output=True, text=True, errors="replace"
        )
        return p.stdout + p.stderr

    def all_logs(self) -> str:
        return "\n".join([*self.old_logs, self.logs()])

    # ---- lifecycle -------------------------------------------------------------------
    def wait(self, timeout: float = 300) -> str:
        """'healthy', or 'exited:<code>' when the proxy refused to start."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            status, code = self.state()
            if status in ("exited", "dead"):
                return f"exited:{code}"
            try:
                if http("GET", "/health/liveliness").status == 200:
                    return "healthy"
            except OSError:
                pass
            time.sleep(2)
        raise AssertionError(
            "litellm neither healthy nor exited; see `docker compose logs litellm`"
        )

    def start(self, config: str, image: str = IMAGE) -> str:
        """Recreate only the litellm service with another config file and/or image."""
        self.old_logs.append(self.logs())
        self.compose(
            "up", "-d", "--no-deps", "--force-recreate", "litellm", config=config, image=image
        )
        self.config, self.image = config, image
        return self.wait()

    def use(self, config: str = "config.yaml", image: str = IMAGE) -> None:
        """Make sure the proxy runs this config and image, healthy."""
        if (self.config, self.image) == (config, image) and self.state()[0] == "running":
            return
        assert self.start(config, image) == "healthy", f"{config} did not start"

    def restart(self) -> str:
        self.compose("restart", "litellm", config=self.config or "config.yaml")
        return self.wait()

    # ---- evidence --------------------------------------------------------------------
    def upstream_log(self) -> list[dict[str, Any]]:
        """Every request body the fake model received, in order."""
        out = self.compose("exec", "-T", "upstream", "sh", "-c", "cat /log/upstream.jsonl || true")
        return [json.loads(line) for line in out.splitlines() if line.strip()]

    def upstream_saw(self, marker: str) -> list[dict[str, Any]]:
        return [e for e in self.upstream_log() if marker in json.dumps(e)]

    def audit_files(self, dest: Path) -> list[Path]:
        """Copy the audit volume out of the litellm container (works when it has exited)."""
        if dest.exists():
            shutil.rmtree(dest)
        subprocess.run(  # noqa: S603
            ["docker", "cp", f"{self.container()}:/var/log/agentsec/.", str(dest)],
            capture_output=True, check=True,
        )  # fmt: skip
        return sorted(dest.glob("*.jsonl"))

    def audit_records(self, dest: Path) -> list[dict[str, Any]]:
        recs = []
        for f in self.audit_files(dest):
            recs += [json.loads(x) for x in f.read_text(encoding="utf-8").splitlines() if x]
        return recs

    def api(self, method: str, path: str, body: Any = None) -> Reply:
        """A management call with the master key."""
        return http(method, path, body, key=self.master_key)


def _write_env(path: Path, values: dict[str, str]) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
        f.writelines(f"{k}={v}\n" for k, v in values.items())


@pytest.fixture(scope="session")
def stack() -> Iterator[Stack]:
    if not ENABLED:
        pytest.skip("Docker e2e suite: set AGENTSEC_E2E=1 (needs Docker)")
    secret_dir = Path(tempfile.mkdtemp(prefix="agentsec-e2e-"))  # outside the repository
    master = "sk-" + secrets.token_hex(24)
    pg, fp = secrets.token_hex(24), secrets.token_hex(32)
    env_file = secret_dir / "generated.env"
    _write_env(
        env_file,
        {
            "LITELLM_MASTER_KEY": master,
            "POSTGRES_PASSWORD": pg,
            "DATABASE_URL": f"postgresql://llm:{pg}@db:5432/litellm",
            "AGENTSEC_DLP_FINGERPRINT_KEY": fp,
        },
    )
    st = Stack(env_file, master, [master, pg, fp])
    keep = os.environ.get("AGENTSEC_E2E_KEEP") == "1"
    try:
        st.compose("down", "-v", "--remove-orphans")
        if os.environ.get("AGENTSEC_E2E_SKIP_BUILD") != "1":
            p = subprocess.run(  # noqa: S603
                ["docker", "build", "-f", str(DOCKERFILE), "-t", IMAGE,
                 "--build-arg", f"LITELLM_IMAGE={base_image()}", str(REPO)],
                capture_output=True, text=True, timeout=1800,
            )  # fmt: skip
            assert p.returncode == 0, f"image build failed: {p.stderr[-3000:]}"
        st.compose("up", "-d")
        st.config, st.image = "config.yaml", IMAGE
        assert st.wait() == "healthy", "the proxy did not start with config.yaml"
        yield st
    finally:
        if not keep:
            try:
                st.compose("down", "-v", "--remove-orphans")
            finally:
                shutil.rmtree(secret_dir, ignore_errors=True)
