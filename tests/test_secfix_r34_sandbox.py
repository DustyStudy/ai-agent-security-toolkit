"""Round 34 sandbox fixes.

On Windows a PATH entry was checked by its realpath only, so a junction inside a root that the
entry goes through could be repointed after the check, and UNC or device spellings of a
directory inside a root were kept because the roots check refuses them rather than placing
them. Other search-path variables (PYTHONPATH and the like) passed through uncleaned.
"""

import os
import stat
import sys

import pytest

from agentsec.sandbox import ExecRule, SafeCommandRunner
from agentsec.sandbox import subprocess_runner as sr

nt_only = pytest.mark.skipif(os.name != "nt", reason="Windows junctions and path forms")


def _junction(target, link):
    import _winapi

    _winapi.CreateJunction(str(target), str(link))


@nt_only
def test_path_entry_through_a_junction_inside_roots_is_dropped(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    _junction(outside, work / "tools")  # resolves outside now; the agent can repoint it
    raw = os.pathsep.join([str(work / "tools"), str(outside)])
    runner = SafeCommandRunner({}, cwd_roots=[str(work)], env={"PATH": raw})
    assert runner._env["PATH"] == str(outside)


@nt_only
def test_path_entry_resolving_outside_through_a_junction_in_a_root_is_dropped(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    real = tmp_path / "real"
    real.mkdir()
    _junction(real, work / "j")  # in a root: the agent can repoint it
    _junction(work, tmp_path / "out")  # outside, leads into the root
    raw = os.pathsep.join([str(tmp_path / "out" / "j"), str(real)])
    runner = SafeCommandRunner({}, cwd_roots=[str(work)], env={"PATH": raw})
    assert runner._env["PATH"] == str(real)


@nt_only
def test_unc_and_device_spellings_of_an_entry_inside_roots_are_dropped(tmp_path):
    work = tmp_path / "work"
    (work / "bin").mkdir(parents=True)
    outside = str(tmp_path / "outside")
    b = str(work / "bin")
    raw = ";".join(["\\\\?\\" + b, "\\\\localhost\\" + b[0] + "$" + b[2:], "\\\\.\\" + b, outside])
    runner = SafeCommandRunner({}, cwd_roots=[str(work)], env={"PATH": raw})
    assert runner._env["PATH"] == outside


@nt_only
def test_short_name_spelling_of_an_entry_inside_roots_is_still_dropped(tmp_path):
    import ctypes

    work = tmp_path / "work-with-a-long-name"
    (work / "bin").mkdir(parents=True)
    buf = ctypes.create_unicode_buffer(32768)
    if not ctypes.windll.kernel32.GetShortPathNameW(str(work / "bin"), buf, len(buf)):
        pytest.skip("no short names on this volume")
    if buf.value.lower() == str(work / "bin").lower():
        pytest.skip("no short names on this volume")
    outside = str(tmp_path / "outside")
    runner = SafeCommandRunner({}, cwd_roots=[str(work)], env={"PATH": buf.value + ";" + outside})
    assert runner._env["PATH"] == outside


def test_search_path_variables_lose_relative_empty_and_in_root_entries(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    outside = str(tmp_path / "lib")
    sep = os.pathsep
    env = {
        "PYTHONPATH": outside + sep,  # trailing empty entry: the cwd
        "NODE_PATH": sep.join([str(work), "node_modules", outside]),
        "CLASSPATH": str(work / "x.jar"),
        "PERL5LIB": outside,  # a correct absolute value is kept as is
    }
    runner = SafeCommandRunner({}, cwd_roots=[str(work)], env=env)
    assert runner._env["PYTHONPATH"] == outside
    assert runner._env["NODE_PATH"] == outside
    assert "CLASSPATH" not in runner._env
    assert runner._env["PERL5LIB"] == outside


def test_preload_variable_naming_a_root_file_is_removed(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    lib = str(tmp_path / "ok.so")
    env = {"LD_PRELOAD": lib + " " + str(work / "evil.so"), "DYLD_INSERT_LIBRARIES": lib}
    runner = SafeCommandRunner({}, cwd_roots=[str(work)], env=env)
    assert "LD_PRELOAD" not in runner._env
    assert runner._env["DYLD_INSERT_LIBRARIES"] == lib


def test_pinned_python_does_not_import_a_module_planted_in_the_cwd(tmp_path, monkeypatch):
    tools = tmp_path / "tools"
    tools.mkdir()
    script = tools / "tool.py"
    script.write_text("import json\nprint('json ok')\n")
    work = tmp_path / "work"
    work.mkdir()
    (work / "json.py").write_text("print('AGENT CODE RAN')\n")
    monkeypatch.setenv("PYTHONPATH", str(tools) + os.pathsep)
    rule = ExecRule(executable=sys.executable, exact_args=[[str(script)]], cwd=str(work))
    names = ("PATH", "SystemRoot", "PYTHONPATH")
    runner = SafeCommandRunner({"t": rule}, cwd_roots=[str(work)], inherit_env=names)
    out = runner.run("t").stdout
    assert "AGENT CODE RAN" not in out and "json ok" in out


# --- r34 review -------------------------------------------------------------------------------
def test_startup_file_variables_are_split_by_their_own_syntax(monkeypatch):
    monkeypatch.setattr(os, "name", "posix")
    assert sr._startup_files("PYTHONSTARTUP", "/opt/My Tools/start.py") == [
        "/opt/My Tools/start.py"
    ]
    lib = "/Library/Application Support/a.dylib"
    assert sr._startup_files("DYLD_INSERT_LIBRARIES", lib + ":/b.dylib") == [lib, "/b.dylib"]
    assert sr._startup_files("LD_PRELOAD", "/a.so /b.so:/c.so") == ["/a.so", "/b.so", "/c.so"]


@pytest.mark.skipif(os.name != "posix", reason="POSIX preload syntax")
def test_startup_file_with_a_space_outside_roots_is_kept(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    start = str(tmp_path / "My Tools" / "start.py")
    runner = SafeCommandRunner({}, cwd_roots=[str(work)], env={"PYTHONSTARTUP": start})
    assert runner._env["PYTHONSTARTUP"] == start


class _FakeStat:
    st_mode = 0o040755
    st_file_attributes = stat.FILE_ATTRIBUTE_REPARSE_POINT

    def __init__(self, tag):
        self.st_reparse_tag = tag


@pytest.mark.parametrize(("tag", "kept"), [(0x9000101A, True), (0x9000001A, True),
                                           (0x80000013, True), (0x8000001B, False)])  # fmt: skip
def test_cloud_and_dedup_reparse_points_are_ordinary_directories(tmp_path, monkeypatch, tag, kept):
    work = tmp_path / "work"
    work.mkdir()
    cloud = tmp_path / "OneDrive"
    cloud.mkdir()
    real_lstat = os.lstat
    monkeypatch.setattr(
        os, "lstat", lambda p, *a, **k: _FakeStat(tag) if str(p) == str(cloud) else real_lstat(p)
    )
    runner = SafeCommandRunner({}, cwd_roots=[str(work)], env={"PATH": str(cloud / "bin")})
    assert (runner._env["PATH"] == str(cloud / "bin")) is kept


def test_startup_option_variables_that_load_code_from_cwd_or_roots_are_removed(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    out = tmp_path / "lib"
    bad = {
        "NODE_OPTIONS": "--require ./x.js",
        "RUBYOPT": "-w -r./x",
        "PERL5OPT": "-I. -MFoo",
        "JAVA_TOOL_OPTIONS": "-Xmx2g -javaagent:./a.jar",
        "_JAVA_OPTIONS": f"-javaagent:{work / 'a.jar'}=opts",
        "BASH_ENV": "x.sh",
        "ENV": str(work / "rc"),
        "PYTHONUSERBASE": ".",
        "LUA_PATH": f"{out / '?.lua'};;",  # the empty entry is the default path, with ./?.lua
    }
    good = {
        "NODE_OPTIONS": f"--max-old-space-size=4096 --require={out / 'x.js'}",
        "RUBYOPT": "-w -rjson",
        "PERL5OPT": "-Mstrict",
        "JAVA_TOOL_OPTIONS": f"-Xmx2g -javaagent:{out / 'a.jar'}",
        "PYTHONHOME": str(out),
        "LUA_CPATH": str(out / "?.so"),
    }
    assert not set(bad) & set(SafeCommandRunner({}, cwd_roots=[str(work)], env=bad)._env)
    runner = SafeCommandRunner({}, cwd_roots=[str(work)], env=good)
    assert {k: runner._env.get(k) for k in good} == good


@pytest.mark.parametrize(
    ("name", "value", "kept"),
    [
        ("JDK_JAVA_OPTIONS", "-javaagent:./a.jar", False),
        ("JDK_JAVA_OPTIONS", "@args.txt", False),
        ("JAVA_TOOL_OPTIONS", "@{work}/args.txt", False),
        ("JDK_JAVA_OPTIONS", "@{out}/args.txt", True),
        ("_JAVA_OPTIONS", "-Djava.library.path=lib", False),
        ("JAVA_TOOL_OPTIONS", "-Dsun.boot.library.path={out}{sep}{work}", False),
        ("JDK_JAVA_OPTIONS", "-Djava.class.path={out}", True),
        ("JDK_JAVA_OPTIONS", "-Xmx2g -Dfile.encoding=UTF-8", True),
        ("PERL_USE_UNSAFE_INC", "0", False),
        ("PERL_USE_UNSAFE_INC", "1", False),
    ],
)
def test_java_argfiles_path_properties_and_unsafe_inc(tmp_path, name, value, kept):
    work = tmp_path / "work"
    work.mkdir()
    value = value.format(work=work, out=tmp_path / "lib", sep=os.pathsep)
    runner = SafeCommandRunner({}, cwd_roots=[str(work)], env={name: value})
    assert (runner._env.get(name) == value) is kept
