"""SafeCommandRunner(network="none"): no network, DNS included, for every command.

DNS tunnelling got data out of agent sandboxes that blocked TCP but left the resolver open
(CSA research notes, 2026-03-20 on Bedrock AgentCore and 2026-09-30 on an OpenAI agent).
"""

from __future__ import annotations

import os
import sys

import pytest

import agentsec.sandbox.subprocess_runner as runner_mod
from agentsec.sandbox import ExecRule, SafeCommandRunner

_PROBE = """
import socket, sys
try:
    socket.getaddrinfo("example.com", 443)
    print("dns ok")
except OSError as e:
    print("dns refused", type(e).__name__)
try:
    socket.create_connection(("192.0.2.1", 53), timeout=2).close()
    print("tcp ok")
except OSError as e:
    print("tcp refused", type(e).__name__)
"""

isolation = runner_mod._no_network_prefix()
# CI sets AGENTSEC_REQUIRE_NETNS so a runner that lost namespace support fails instead of skipping.
needs_isolation = pytest.mark.skipif(
    isolation is None and not os.environ.get("AGENTSEC_REQUIRE_NETNS"),
    reason="no unprivileged network namespaces on this host",
)


def _runner(tmp_path, **kwargs):
    return SafeCommandRunner(
        {"py": ExecRule(executable=sys.executable)},
        cwd_roots=[str(tmp_path)],
        timeout=10,
        **kwargs,
    )


@needs_isolation
def test_no_network_blocks_dns_and_tcp(tmp_path):
    script = tmp_path / "probe.py"
    script.write_text(_PROBE)
    out = _runner(tmp_path, network="none").run("py", [str(script)])
    assert out.returncode == 0, out.stderr
    assert "dns refused" in out.stdout and "tcp refused" in out.stdout


_UNIX_PROBE = """
import ctypes, os, socket, sys
path, host_pid = sys.argv[1], sys.argv[2]
try:
    s = socket.socket(socket.AF_UNIX)
    s.connect(path)
    s.sendall(b"secret")
    print("unix ok")
except OSError as e:
    print("unix refused", type(e).__name__)
# /proc/<pid>/root of a host process would lead back to the host's /run.
print("host proc visible" if os.path.exists(f"/proc/{host_pid}") else "host proc hidden")
libc = ctypes.CDLL(None, use_errno=True)
print("umount ok" if libc.umount2(b"/run", 2) == 0 else "umount refused")
"""


@pytest.fixture
def run_socket():
    """A listening Unix socket in a writable directory under /run or /var/run."""
    import socket
    import tempfile

    # /run/lock is world-writable on Debian and Ubuntu; WSL has no /run/user/<uid>.
    candidates = [
        os.environ.get("XDG_RUNTIME_DIR", ""),
        f"/run/user/{os.getuid()}",
        "/run/lock",
        "/var/run/lock",
        "/var/run",
    ]
    run_dir = next(
        (
            d
            for d in candidates
            if os.path.realpath(d).startswith(("/run/", "/var/run/"))
            and os.access(d, os.W_OK | os.X_OK)
        ),
        None,
    )
    if run_dir is None:
        pytest.skip("no writable directory under /run or /var/run")
    sock_dir = os.path.realpath(tempfile.mkdtemp(dir=run_dir))
    path = os.path.join(sock_dir, "s")
    listener = socket.socket(socket.AF_UNIX)
    try:
        listener.bind(path)
        listener.listen()
        yield sock_dir, path
    finally:
        listener.close()
        os.unlink(path)
        os.rmdir(sock_dir)


@needs_isolation
def test_no_network_hides_host_unix_sockets_under_run(tmp_path, run_socket):
    # A network namespace does not scope pathname Unix sockets. systemd-resolved's varlink
    # socket and nscd live under /run, so nss-resolve or nscd would resolve
    # <data>.attacker.example in the host namespace and leak data over DNS.
    _, path = run_socket
    script = tmp_path / "unix.py"
    script.write_text(_UNIX_PROBE)
    out = _runner(tmp_path, network="none").run("py", [str(script), path, str(os.getpid())])
    assert out.returncode == 0, out.stderr
    assert "unix refused" in out.stdout
    assert "host proc hidden" in out.stdout
    assert "umount refused" in out.stdout  # the command cannot peel the mask off


@needs_isolation
def test_no_network_refuses_a_workdir_under_run(tmp_path, run_socket):
    # The cwd Popen sets is a handle on the host's /run, so "s" relative to it would reach the
    # host socket under the mask. The prefix re-enters the workdir by path and fails instead.
    sock_dir, _ = run_socket
    script = tmp_path / "unix.py"
    script.write_text(_UNIX_PROBE)
    r = SafeCommandRunner(
        {"py": ExecRule(executable=sys.executable)},
        cwd_roots=[sock_dir],
        timeout=10,
        network="none",
    )
    out = r.run("py", [str(script), "s", str(os.getpid())])
    assert out.returncode == 125, (out.stdout, out.stderr)
    assert "unix ok" not in out.stdout


@needs_isolation
def test_no_network_timeout_kills_a_command_that_left_its_session(tmp_path):
    # PID 1 of the namespace is not a group leader, so it can setsid() out of the group the
    # timeout kills; --kill-child takes it (and the namespace) down with unshare.
    import time

    marker = tmp_path / "survived"
    script = tmp_path / "s.py"
    script.write_text(
        "import os, sys, time\nos.setsid()\ntime.sleep(2)\nopen(sys.argv[1], 'w').close()\n"
    )
    r = _runner(tmp_path, network="none")
    r.timeout = 0.5
    out = r.run("py", [str(script), str(marker)])
    assert out.timed_out
    time.sleep(3)
    assert not marker.exists()


@needs_isolation
def test_no_network_still_runs_the_command_in_its_workdir(tmp_path):
    script = tmp_path / "w.py"
    script.write_text("import os; open('made.txt', 'w').write('x'); print(os.getcwd())")
    out = _runner(tmp_path, network="none").run("py", [str(script)])
    assert out.returncode == 0, out.stderr
    assert (tmp_path / "made.txt").read_text() == "x"
    # The allowlisted command, no prefix: its directory resolved, its own name kept.
    exe_dir, exe_name = os.path.split(sys.executable)
    assert out.argv[0] == os.path.join(os.path.realpath(exe_dir), exe_name)


def test_no_network_refuses_a_link_the_agent_could_replace(tmp_path, monkeypatch):
    """Under network='none' the link itself is started by path, so it must sit outside cwd_roots."""
    link = tmp_path / ("py" + os.path.splitext(sys.executable)[1])
    try:
        os.symlink(os.path.realpath(sys.executable), link)
    except OSError:
        pytest.skip("cannot create symlinks here")
    monkeypatch.setattr(
        runner_mod, "_no_network_prefix", lambda: [os.path.realpath(sys.executable)]
    )
    monkeypatch.setattr(runner_mod, "_ISOLATION_HELPERS", ())
    with pytest.raises(ValueError, match="starting it looks up a link in"):
        SafeCommandRunner(
            {"py": ExecRule(executable=str(link))}, cwd_roots=[str(tmp_path)], network="none"
        )


posix_links = pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks")


def _fake_isolation(monkeypatch):
    monkeypatch.setattr(
        runner_mod, "_no_network_prefix", lambda: [os.path.realpath(sys.executable)]
    )
    monkeypatch.setattr(runner_mod, "_ISOLATION_HELPERS", ())


@posix_links
def test_no_network_refuses_a_link_chain_that_passes_through_cwd_roots(tmp_path, monkeypatch):
    # /usr/local/bin/py -> /srv/repo/.venv/bin/python -> /usr/bin/python3: both ends sit
    # outside the repo, but the agent can swap the middle link before unshare follows it.
    repo, outside = tmp_path / "repo", tmp_path / "outside"
    (repo / ".venv").mkdir(parents=True)
    outside.mkdir()
    os.symlink(os.path.realpath(sys.executable), repo / ".venv" / "python")
    os.symlink(repo / ".venv" / "python", outside / "py")
    _fake_isolation(monkeypatch)
    with pytest.raises(ValueError, match="starting it looks up a link in"):
        SafeCommandRunner(
            {"py": ExecRule(executable=str(outside / "py"))}, cwd_roots=[str(repo)], network="none"
        )
    # The same link without the detour is fine.
    os.symlink(os.path.realpath(sys.executable), outside / "py2")
    SafeCommandRunner(
        {"py": ExecRule(executable=str(outside / "py2"))}, cwd_roots=[str(repo)], network="none"
    )


@posix_links
def test_no_network_refuses_a_link_through_a_directory_link_in_cwd_roots(tmp_path, monkeypatch):
    repo, outside = tmp_path / "repo", tmp_path / "outside"
    repo.mkdir()
    outside.mkdir()
    os.symlink(os.path.dirname(os.path.realpath(sys.executable)), repo / "bin")
    exe = os.path.basename(os.path.realpath(sys.executable))
    os.symlink(f"../repo/bin/{exe}", outside / "py")  # relative, via a swappable directory link
    _fake_isolation(monkeypatch)
    with pytest.raises(ValueError, match="starting it looks up a link in"):
        SafeCommandRunner(
            {"py": ExecRule(executable=str(outside / "py"))}, cwd_roots=[str(repo)], network="none"
        )


@posix_links
def test_isolation_helpers_keep_their_names_for_busybox(tmp_path, monkeypatch):
    # On Alpine sh and mount are links to busybox, which started as "busybox -c" fails.
    for name in runner_mod._ISOLATION_HELPERS:
        os.symlink(os.path.realpath(sys.executable), tmp_path / name)
    monkeypatch.setattr(runner_mod.sys, "platform", "linux")
    monkeypatch.setattr(runner_mod, "_find_executable", lambda n: str(tmp_path / n))
    monkeypatch.setattr(
        runner_mod.subprocess, "run", lambda *a, **k: runner_mod.subprocess.CompletedProcess(a, 0)
    )
    prefix = runner_mod._no_network_prefix()
    real = os.path.realpath(tmp_path)
    assert prefix is not None
    assert prefix[0] == os.path.join(real, "unshare")
    assert prefix[prefix.index("-c") - 1] == os.path.join(real, "sh")
    assert f"{os.path.join(real, 'mount')} -t tmpfs" in prefix[prefix.index("-c") + 1]


@posix_links
def test_no_network_refuses_a_helper_linked_through_cwd_roots(tmp_path, monkeypatch):
    repo, outside = tmp_path / "repo", tmp_path / "outside"
    repo.mkdir()
    outside.mkdir()
    os.symlink(os.path.realpath(sys.executable), repo / "sh")
    os.symlink(repo / "sh", outside / "sh")
    monkeypatch.setattr(runner_mod, "_ISOLATION_HELPERS", ("sh",))
    monkeypatch.setattr(runner_mod, "_find_executable", lambda n: str(outside / n))
    with pytest.raises(ValueError, match="starting 'sh' looks up a link in"):
        SafeCommandRunner({}, cwd_roots=[str(repo)], network="none")


def test_no_network_fails_closed_when_isolation_is_unavailable(tmp_path, monkeypatch):
    monkeypatch.setattr(runner_mod, "_no_network_prefix", lambda: None)
    with pytest.raises(ValueError, match="network='none' needs"):
        _runner(tmp_path, network="none")


def test_unknown_network_mode_is_refused(tmp_path):
    with pytest.raises(ValueError, match="network must be"):
        _runner(tmp_path, network="off")


def test_default_inherits_the_host_network(tmp_path):
    r = _runner(tmp_path)
    assert r.network == "inherit" and r._prefix == []
