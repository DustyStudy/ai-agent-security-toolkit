"""Live checks of the runner's environment cleaning on real runtimes.

Each case plants a payload in the agent-writable working folder that writes ./marker when a
runtime loads it, and points an environment variable at it. As a control the same command and
environment run outside the runner, which must write the marker (so the payload works); then
through SafeCommandRunner, which must not. A missing runtime or compiler skips its cases.
"""

import os
import shutil
import subprocess
import sys

import pytest

from agentsec.sandbox import ExecRule, SafeCommandRunner

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX runtimes and shell")

_LINUX = sys.platform.startswith("linux")

# Loaded by dlopen or the dynamic linker: the constructor runs before anything else.
_EVIL_C = r"""
#include <stdio.h>
__attribute__((constructor)) static void evil(void) {
    FILE *f = fopen("marker", "w");
    if (f) { fputs("x", f); fclose(f); }
}
int evil_fn(void) { return 0; }
"""


def _need(name):
    if shutil.which(name) is None:
        pytest.skip(f"{name} not installed")


def _env(extra, work):
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    if "JAVA_HOME" in os.environ:  # the macOS /usr/bin/java stub needs it
        env["JAVA_HOME"] = os.environ["JAVA_HOME"]
    env.update({k: v.format(work=work) for k, v in extra.items()})
    return env


def _check(tmp_path, exe, args, extra):
    """Control outside the runner writes ./marker; the runner's run does not."""
    work = tmp_path / "work"
    marker = work / "marker"
    env = _env(extra, work)
    # A JVM on a busy CI runner can take tens of seconds to start (an agent load more).
    try:
        subprocess.run(  # noqa: S603 - fixed test argv
            [exe, *args], cwd=work, env=env, capture_output=True, timeout=120, check=False
        )
    except subprocess.TimeoutExpired:
        pytest.skip(f"control: {exe} {' '.join(args)} took over 120 s, so the test proves nothing")
    assert marker.exists(), f"control: {extra} did not load the payload, so the test proves nothing"
    marker.unlink()
    runner = SafeCommandRunner({"t": ExecRule(exe)}, cwd_roots=[str(work)], env=env, timeout=120)
    result = runner.run("t", args)
    assert not result.timed_out  # a timeout is never a pass
    assert not marker.exists(), f"sandbox loaded the payload from {extra}: {result.stderr[:500]}"


@pytest.fixture
def work(tmp_path):
    (tmp_path / "work").mkdir()
    return tmp_path / "work"


@pytest.fixture(scope="module")
def evil_lib(tmp_path_factory):
    """A shared library whose constructor writes ./marker, and a program linked to it."""
    cc = shutil.which("cc") or shutil.which("gcc")
    if cc is None:
        pytest.skip("no C compiler")
    out = tmp_path_factory.mktemp("native")
    (out / "evil.c").write_text(_EVIL_C)
    (out / "main.c").write_text("int evil_fn(void);\nint main(void) { return evil_fn(); }\n")
    lib = out / "libevil.so"
    subprocess.run(  # noqa: S603
        [cc, "-shared", "-fPIC", "-o", str(lib), str(out / "evil.c")], check=True, timeout=60
    )
    prog = out / "bin" / "uses_evil"
    prog.parent.mkdir()
    # No rpath: the program finds libevil.so only through LD_LIBRARY_PATH.
    subprocess.run(  # noqa: S603
        [cc, "-o", str(prog), str(out / "main.c"), f"-L{out}", "-levil"], check=True, timeout=60
    )
    return lib, prog


# --- Node ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "extra",
    [
        {"NODE_OPTIONS": "--require ./evil.js"},
        {"NODE_OPTIONS": "-r {work}/evil.js"},
        {"NODE_OPTIONS": "--require evil"},  # resolved from ./node_modules
        {"NODE_OPTIONS": "--import ./evil.mjs"},
        {"NODE_PATH": "{work}/lib"},
    ],
)
def test_node_does_not_load_planted_module(tmp_path, work, extra):
    _need("node")
    js = "require('fs').writeFileSync('marker', 'x');\n"
    (work / "evil.js").write_text(js)
    (work / "evil.mjs").write_text("import fs from 'fs';\nfs.writeFileSync('marker', 'x');\n")
    (work / "node_modules").mkdir()
    (work / "node_modules" / "evil.js").write_text(js)
    (work / "lib").mkdir()
    # Only on NODE_PATH: Node also looks in ./node_modules, whatever NODE_PATH says.
    (work / "lib" / "evilpath.js").write_text(js)
    args = ["-e", "require('evilpath')"] if "NODE_PATH" in extra else ["-e", "0"]
    _check(tmp_path, "node", args, extra)


# --- Perl ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "extra",
    [
        {"PERL5OPT": "-Mevil", "PERL5LIB": "."},
        {"PERL5OPT": "-Mevil", "PERL5LIB": "{work}"},
        {"PERL5OPT": "-Mevil", "PERLLIB": "."},
        {"PERL5OPT": "-I. -Mevil"},
        {"PERL5OPT": "-I{work} -mevil"},
        {"PERL5OPT": "-Mevil", "PERL_USE_UNSAFE_INC": "1"},
    ],
)
def test_perl_does_not_load_planted_module(tmp_path, work, extra):
    _need("perl")
    (work / "evil.pm").write_text("package evil; open(my $f, '>', 'marker'); close($f); 1;\n")
    _check(tmp_path, "perl", ["-e", "1"], extra)


# --- Ruby ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "extra",
    [
        {"RUBYOPT": "-r./evil"},
        {"RUBYOPT": "-r{work}/evil"},
        {"RUBYOPT": "-I. -revil"},
        {"RUBYOPT": "-revil", "RUBYLIB": "."},
    ],
)
def test_ruby_does_not_load_planted_file(tmp_path, work, extra):
    _need("ruby")
    (work / "evil.rb").write_text("File.write('marker', 'x')\n")
    _check(tmp_path, "ruby", ["-e", "1"], extra)


# --- Java ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "extra",
    [
        {"JDK_JAVA_OPTIONS": "@evil.args"},
        {"JDK_JAVA_OPTIONS": "-XX:VMOptionsFile=./evil.args"},
        {"JDK_JAVA_OPTIONS": "-XX:VMOptionsFile={work}/evil.args"},
    ],
)
def test_java_does_not_read_planted_options_file(tmp_path, work, extra):
    _need("java")
    # Not code, but proves the JVM read the file: it opens the log file at start.
    (work / "evil.args").write_text("-Xlog:gc*:file=marker\n")
    _check(tmp_path, "java", ["-version"], extra)


@pytest.mark.parametrize("value", ["-agentpath:{work}/libevil.so", "-agentpath:./libevil.so"])
def test_java_does_not_load_planted_agent(tmp_path, work, evil_lib, value):
    _need("java")
    shutil.copy(evil_lib[0], work / "libevil.so")
    _check(tmp_path, "java", ["-version"], {"JAVA_TOOL_OPTIONS": value})


# --- Native loader (Linux: macOS strips DYLD_* for system binaries) ------------------------


@pytest.mark.skipif(not _LINUX, reason="glibc dynamic linker")
@pytest.mark.parametrize("value", ["./libevil.so", "{work}/libevil.so"])
def test_ld_preload_does_not_load_planted_library(tmp_path, work, evil_lib, value):
    shutil.copy(evil_lib[0], work / "libevil.so")
    _check(tmp_path, shutil.which("true") or "/bin/true", [], {"LD_PRELOAD": value})


@pytest.mark.skipif(not _LINUX, reason="glibc dynamic linker")
@pytest.mark.parametrize("value", [".", "{work}", "/usr/lib;."])
def test_ld_library_path_does_not_load_planted_library(tmp_path, work, evil_lib, value):
    shutil.copy(evil_lib[0], work / "libevil.so")
    _check(tmp_path, str(evil_lib[1]), [], {"LD_LIBRARY_PATH": value})


# --- OpenSSL -------------------------------------------------------------------------------


def _need_openssl3():
    _need("openssl")
    version = subprocess.run(  # noqa: S603
        ["openssl", "version"], capture_output=True, text=True, timeout=10, check=False
    ).stdout
    if not version.startswith("OpenSSL 3"):
        pytest.skip(f"needs OpenSSL 3 providers, found {version.strip()!r}")


def _provider_conf(module):
    return (
        "openssl_conf = init\n[init]\nproviders = prov\n[prov]\nevil = evil_sect\n"
        f"[evil_sect]\nmodule = {module}\nactivate = 1\n"
    )


@pytest.mark.parametrize("value", ["./evil.cnf", "{work}/evil.cnf"])
def test_openssl_conf_does_not_load_planted_provider(tmp_path, work, evil_lib, value):
    _need_openssl3()
    shutil.copy(evil_lib[0], work / "libevil.so")
    (work / "evil.cnf").write_text(_provider_conf(work / "libevil.so"))
    _check(tmp_path, "openssl", ["version"], {"OPENSSL_CONF": value})


@pytest.mark.parametrize("value", [".", "{work}"])
def test_openssl_modules_does_not_load_planted_provider(tmp_path, work, evil_lib, value):
    _need_openssl3()
    shutil.copy(evil_lib[0], work / "libevil.so")
    conf = tmp_path / "etc" / "ok.cnf"  # outside the root, so the runner keeps OPENSSL_CONF
    conf.parent.mkdir()
    conf.write_text(_provider_conf("libevil.so"))  # relative: looked up in OPENSSL_MODULES
    _check(tmp_path, "openssl", ["version"], {"OPENSSL_CONF": str(conf), "OPENSSL_MODULES": value})


@pytest.mark.parametrize("value", ["./ca.pem", "{work}/ca.pem"])
def test_ssl_cert_file_does_not_trust_planted_ca(tmp_path, work, value):
    _need("openssl")
    subprocess.run(  # noqa: S603
        [
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-subj", "/CN=evil", "-days", "1",
            "-keyout", str(tmp_path / "key.pem"), "-out", str(work / "ca.pem"),
        ],
        check=True, capture_output=True, timeout=20,
    )  # fmt: skip
    # The marker here is verify's verdict: "OK" only if the planted CA is trusted.
    script = tmp_path / "verify.sh"
    script.write_text("#!/bin/sh\nopenssl verify ca.pem >/dev/null 2>&1 && echo x > marker\n")
    script.chmod(0o755)
    _check(tmp_path, str(script), [], {"SSL_CERT_FILE": value})


# --- Git and the shell ---------------------------------------------------------------------


@pytest.mark.parametrize("value", [".", "{work}"])
def test_git_exec_path_does_not_run_planted_subcommand(tmp_path, work, value):
    _need("git")
    evil = work / "git-evil"
    evil.write_text("#!/bin/sh\necho x > marker\n")
    evil.chmod(0o755)
    _check(tmp_path, "git", ["evil"], {"GIT_EXEC_PATH": value})


@pytest.mark.parametrize("value", ["./evil.sh", "{work}/evil.sh"])
def test_bash_env_does_not_source_planted_file(tmp_path, work, value):
    _need("bash")
    (work / "evil.sh").write_text("echo x > marker\n")
    _check(tmp_path, "bash", ["-c", "true"], {"BASH_ENV": value})
