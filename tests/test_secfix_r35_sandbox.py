"""Round 35 sandbox fixes.

The option-variable check split values on whitespace and matched flag spellings the runtimes
don't use: Node reads "_" in a flag name as "-" and drops double quotes (with backslash escapes
inside them), the JVM drops single and double quotes, and Perl and Ruby take switches without a
leading "-". glibc splits LD_LIBRARY_PATH on ";" as well as ":". More variables name files or
directories a runtime loads at start.
"""

import os

import pytest

from agentsec.sandbox import SafeCommandRunner


def _kept(tmp_path, name, value):
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    out = tmp_path / "lib"
    value = value.format(work=work, out=out, qout=str(out).replace("\\", "\\\\"), sep=os.pathsep)
    runner = SafeCommandRunner({}, cwd_roots=[str(work)], env={name: value})
    return runner._env.get(name) == value


@pytest.mark.parametrize(
    ("name", "value", "kept"),
    [
        # Node: "_" is "-" in a flag name; quotes are dropped; unreadable values go.
        ("NODE_OPTIONS", "--experimental_loader ./evil.mjs", False),
        ("NODE_OPTIONS", "--experimental_loader=./evil.mjs", False),
        ("NODE_OPTIONS", '"--require" ./evil.js', False),
        ("NODE_OPTIONS", '--require "./evil.js"', False),
        ("NODE_OPTIONS", '--require "./e v.js"', False),
        ("NODE_OPTIONS", '--require "unclosed', False),
        ("NODE_OPTIONS", '--title "a\\', False),
        ("NODE_OPTIONS", '--require "{qout}/x.js"', True),
        ("NODE_OPTIONS", '--title "my app" --max-old-space-size=4096', True),
        ("NODE_OPTIONS", "--env-file=.env", False),
        ("NODE_OPTIONS", "--env-file-if-exists {out}/.env", True),
        ("NODE_OPTIONS", "--env_file {work}/.env", False),
        ("NODE_OPTIONS", "--experimental-config-file node.config.json", False),
        ("NODE_OPTIONS", "--experimental-default-config-file", False),
        ("NODE_OPTIONS", "--experimental_default_config_file", False),
        # JVM: quotes dropped; argument files and launcher path options.
        ("JAVA_TOOL_OPTIONS", "'-javaagent:./a.jar'", False),
        ("JAVA_TOOL_OPTIONS", '"-javaagent:./a.jar"', False),
        ("JAVA_TOOL_OPTIONS", '-Dmsg="a b" -Xmx2g', True),
        ("JAVA_TOOL_OPTIONS", '-Dmsg="unclosed', False),
        ("JAVA_TOOL_OPTIONS", "-XX:VMOptionsFile=opts.txt", False),
        ("JAVA_TOOL_OPTIONS", "-XX:VMOptionsFile={out}/opts.txt", True),
        ("JDK_JAVA_OPTIONS", "--class-path lib", False),
        ("JDK_JAVA_OPTIONS", "-cp {out}", True),
        ("JDK_JAVA_OPTIONS", "-classpath {out}{sep}lib", False),
        ("JDK_JAVA_OPTIONS", "--module-path=mods", False),
        ("JDK_JAVA_OPTIONS", "-p mods", False),
        ("JDK_JAVA_OPTIONS", "-Xmx2g -p {out}", True),
        ("JDK_JAVA_OPTIONS", "--upgrade-module-path {out}", True),
        ("JDK_JAVA_OPTIONS", "--patch-module java.base=patch", False),
        ("JDK_JAVA_OPTIONS", "--patch-module=java.base={out}", True),
        # Perl and Ruby: the leading "-" is optional; a consumed value is not a switch.
        ("PERL5OPT", "I.", False),
        ("PERL5OPT", "Mstrict I.", False),
        ("PERL5OPT", "Mstrict", True),
        ("PERL5OPT", "-I {out}/Img -Mstrict", True),
        ("RUBYOPT", "I.", False),
        ("RUBYOPT", "r./x", False),
        ("RUBYOPT", "rjson", True),
        ("RUBYOPT", "-I {out}{sep}lib", False),
        ("RUBYOPT", "-I {out}", True),
        # Files and directories loaded at start.
        ("OPENSSL_CONF", "openssl.cnf", False),
        ("OPENSSL_CONF", "{out}/openssl.cnf", True),
        ("OPENSSL_MODULES", "{work}", False),
        ("OPENSSL_ENGINES", "engines", False),
        ("SSL_CERT_FILE", "cert.pem", False),
        ("SSL_CERT_DIR", "{out}{sep}certs", False),
        ("SSL_CERT_DIR", "{out}", True),
        ("DOTNET_STARTUP_HOOKS", "{out}/h.dll{sep}Hook", False),
        ("DOTNET_STARTUP_HOOKS", "{out}/h.dll", True),
        ("CORECLR_PROFILER_PATH", "p.dll", False),
        ("CORECLR_PROFILER_PATH_32", "{work}/p.dll", False),
        ("CORECLR_PROFILER_PATH_64", "{out}/p.dll", True),
        ("COR_PROFILER_PATH", "p.dll", False),
        ("COR_PROFILER_PATH_32", "p.dll", False),
        ("COR_PROFILER_PATH_64", "{work}/p.dll", False),
        ("GIT_EXEC_PATH", ".", False),
        ("GIT_TEMPLATE_DIR", "{work}/t", False),
        ("GIT_TEMPLATE_DIR", "{out}", True),
    ],
)
def test_option_and_startup_variables_are_read_like_their_runtime(tmp_path, name, value, kept):
    assert _kept(tmp_path, name, value) is kept


@pytest.mark.skipif(os.name != "nt", reason="Windows paths")
@pytest.mark.parametrize(
    ("value", "kept"),
    [
        # Outside quotes Node keeps the backslash; inside them "\\" is one backslash.
        ("--require {out}\\start.js", True),
        ('--require "{qsp}\\\\start.js"', True),
        # Node reads this as "C:Program Files..." (drive-relative: the cwd of drive C:).
        ('--require "{sp}\\start.js"', False),
    ],
)
def test_node_options_windows_paths(tmp_path, value, kept):
    work = tmp_path / "work"
    work.mkdir()
    sp = str(tmp_path / "Program Files" / "Example")
    value = value.format(out=tmp_path / "lib", sp=sp, qsp=sp.replace("\\", "\\\\"))
    runner = SafeCommandRunner({}, cwd_roots=[str(work)], env={"NODE_OPTIONS": value})
    assert (runner._env.get("NODE_OPTIONS") == value) is kept


@pytest.mark.skipif(os.name != "posix", reason="glibc LD_LIBRARY_PATH syntax")
def test_ld_library_path_is_split_on_semicolons_too(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    runner = SafeCommandRunner({}, cwd_roots=[str(work)], env={"LD_LIBRARY_PATH": "/usr/lib;."})
    assert runner._env["LD_LIBRARY_PATH"] == "/usr/lib"


# r35 review: the JDK's own debugger agent is kept; any other bare -agentlib name is not.
@pytest.mark.parametrize(
    ("value", "kept"),
    [
        ("-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:5005", True),
        ("-agentlib:jdwp", True),
        ("-agentlib:evil=x", False),
        ("-agentlib:jdwpx=transport=dt_socket", False),
        ("-agentlib:jdwp -agentlib:evil", False),
    ],
)
def test_java_agentlib_jdwp_is_kept(tmp_path, value, kept):
    # Windows keeps the cwd on java.library.path, so jdwp is only kept elsewhere.
    assert _kept(tmp_path, "JAVA_TOOL_OPTIONS", value) is (kept and os.name == "posix")
