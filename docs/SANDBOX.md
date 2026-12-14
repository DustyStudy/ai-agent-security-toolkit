# Sandbox: async use, framework adapters and the command runner

Detail for [`agentsec.sandbox`](../src/agentsec/sandbox) and [`agentsec.integrations`](../src/agentsec/integrations). The [README](../README.md#2-constrain-tool-calls) has the short version.

## Async applications

Every entry point has an async form, so the guard fits FastAPI, the MCP Python SDK, LangGraph and other `asyncio` code without blocking the event loop:

```python
guard = ToolGuard(Policy.from_yaml("policy.yaml"), approver=ask_a_human)   # approver may be sync or async
session = Session()

search = guard.awrap("search_docs", search_docs, session)   # search_docs may be async def or a plain function
await search(query="Q3 revenue")

results = await arun_anthropic_tool_uses(guard, session, blocks, registry)   # or arun_openai_tool_calls
out = await runner.arun("git", ["status"])                    # SafeCommandRunner
```

- `aauthorize`, `aexecute` and `awrap` mirror `authorize`, `execute` and `wrap`, with the same policy, taint, limit and audit behavior.
- Plain (non-`async`) tools and approvers run in a worker thread so a blocking tool or a human-approval prompt cannot stall the loop. DNS-resolving URL checks run off the loop too.
- Limits stay exact under concurrent tasks (`asyncio.gather` over many calls cannot exceed `max_calls`), and the session is tainted even if an untrusted-content tool raises or its task is cancelled.
- An approver must return a `bool`: only `True` approves. Any other answer (`"n"` from `input()`, `1`, an object) refuses the call, and so does an approver that raises or times out. Each refusal is audited.
- `ToolGuard(..., approval_timeout_s=300)` refuses a call whose approver has not answered in time, in the sync and async APIs (audited as a refused approval, reason `approver failed (TimeoutError)`). An `async def` approver is cancelled; a sync approver is asked in a worker thread that is left running, and its late answer is ignored. Any answer that arrives after the limit refuses the call, even an `async def` approver that blocked the event loop or swallowed the cancellation. Without it, a sync approver can wait forever; the async API can also use `asyncio.wait_for`.
- The sync API **fails closed** on async pieces instead of misreading them: an `async def` approver used with `authorize()` is refused, and `execute()` on an `async def` tool raises `TypeError` instead of returning a coroutine.
- `arun_*_tool_uses` run one model turn's calls in the order given, so taint from a read applies to a later side-effecting call in the same turn. For concurrency, call `aexecute` yourself.
- A worker thread cannot be interrupted: if a task is cancelled while a plain tool runs, the tool may still finish. Prefer `async def` tools where cancellation matters.
- `AuditLogger` / `FileSink` do a small synchronous append. For latency-sensitive loops, use a `CallbackSink` that hands records to a queue.

Complete loop: [`examples/async_agent_loop.py`](../examples/async_agent_loop.py).

## LangChain and LangGraph

`guard_tool` / `guard_tools` return tools with the same name, description and argument schema whose every call goes through the guard first, for both `invoke` and `ainvoke`:

```python
from agentsec.integrations.langchain import guard_tools
from langgraph.prebuilt import create_react_agent

agent = create_react_agent(model, guard_tools([search_docs, send_email], guard, session))
```

A refused call comes back to the model as readable text ("Tool call refused by security policy: ...") instead of crashing the run, and the original tool never runs. The caller's run configuration (callbacks, tags) is passed through to the original tool. `pip install "ai-agent-security-toolkit[langchain]"`.

The guard sees the arguments after LangChain's own validation, including defaults LangChain fills in, so the policy must allow every argument in the tool's schema. They reach the guard as JSON-shaped data (a nested model becomes a dict, a set a list), so argument checks and DLP see every string inside them; an argument that cannot be turned into JSON-shaped data, or does not validate against the schema in that form, is refused (a refusal message, not a crash). Tools with injected arguments (`InjectedState`, `InjectedToolCallId`) and tool artifacts (`content_and_artifact`) are not supported. Tested against real `langchain-core` and a LangGraph `ToolNode` in CI; not run against a live model.

## MCP servers

MCP servers describe their own tools and return content your model then reads, so both are attacker-influenceable: **tool poisoning** hides instructions in a description or parameter schema, and a **rug pull** swaps a reviewed description later. `GuardedMCPClient` wraps an MCP client (the SDK's `Client` or `ClientSession`) so the guard sits in front of it:

```python
from agentsec.integrations.mcp import GuardedMCPClient, ToolPins, result_text

pins = ToolPins.load("mcp-pins.json")           # reviewed fingerprints; ToolPins() to start fresh
client = GuardedMCPClient(mcp_client, guard, session, pins=pins)

tools = await client.list_tools()               # hides tools outside the policy, changed or suspicious ones
result = await client.call_tool("lookup", {"customer": "acme"})   # allowlist, argument checks, audit
text = result_text(result)                      # untrusted: pass through middleware.screen_input
pins.save("mcp-pins.json")
```

- `list_tools` shows the model only tools the policy allows, drops tools whose definition changed since it was pinned, and drops tools whose name, description or parameter schema looks like an injection (`scan_tool_definitions`). A dropped tool cannot be called through the wrapper. Findings are collected in `client.findings` and written to the audit log; `on_finding="raise"` raises `ToolManifestError` instead.
- `call_tool` goes through `ToolGuard.aexecute`, and the session is tainted afterward because MCP results are third-party content (`taint_results=False` to opt out). A call the guard refuses never reaches the server and does not taint.
- Pins are trust-on-first-use by default (`pin_new=False` treats unpinned tools as findings). Save them where the agent cannot write, and review a tool before pinning it. A tool that fails the scan is never pinned.
- Attributes other than `list_tools` and `call_tool` are deliberately **not** forwarded, so the wrapper cannot be used to reach an unguarded call.
- A tool can only be called after it passed the checks in a `list_tools()` listing, with or without pins: otherwise its definition was never scanned.
- To guard tools you *serve*, wrap them: `server.tool()(guard.awrap("lookup", lookup, session))` (the signature is preserved for the schema). Without a session the wrapper uses the guard's process-wide `default_session` and warns: every client then shares one taint flag and one set of call counts.

The adapter imports nothing from `mcp`. It uses only `list_tools()` and `call_tool()` and reads both the 1.x (`inputSchema`, `isError`) and 2.x (`input_schema`, `is_error`) spellings. It is tested against fakes of both shapes and, in CI, against the real SDK 2.x over its in-memory transport (`pip install "ai-agent-security-toolkit[mcp]"`). It has not been run against a remote MCP server. The scan is a heuristic tripwire, so pinning and human review of tool descriptions still matter.

## Claude Code hook

The gateway enforces policy on the calls it makes. A coding agent's shell, file and fetch tools run on the developer's machine and never pass through it, so text planted in a tool result (a forged error event, a fetched web page) can lead straight to a shell command. `agentsec hook` puts the same policy and taint in front of those tools, as a Claude Code `PreToolUse` hook:

```json
{"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{
  "type": "command", "onFailure": "block",
  "command": "agentsec hook --policy /etc/agentsec/claude-code.policy.yaml --state-dir /var/lib/agentsec/hook --audit /var/log/agentsec/hook.jsonl"
}]}]}}
```

Start from [`examples/claude-code.policy.yaml`](../examples/claude-code.policy.yaml). Tool names are Claude Code's (`Bash`, `Read`, `Edit`, `Write`, `WebFetch`, `mcp__<server>__<tool>`), and arguments are the tool's input fields.

| Policy result | What the hook does |
|---|---|
| Allowed | Prints nothing. Claude Code's own permission rules and prompts still apply; the hook never approves a call for the user. |
| Denied (not in the policy, a bad argument, a limit, taint with `action: deny`) | Exit code 2: the call is blocked and the model is shown the reason. |
| Needs approval (`require_approval`, or taint with `action: approve`) | Answers `ask`, so the human decides in Claude Code's permission prompt, with the reason. With `--block-approvals`: exit code 2, as for a denial. |

- **Register it on every tool, failing closed.** The registration above is the hardened one. A matcher narrower than `"*"` (`"Bash"`), or an `if` filter on the handler, means the hook never sees the other tools: `Read`, `WebFetch` and every MCP tool then run with no policy and no taint. Without `"onFailure": "block"` (Claude Code 2.1.295 or later) a hook that times out or crashes lets the call run. `agentsec scan-config` reports the first as `unguarded` and the second as `failopen`, on the settings file that registers the hook. A handler with `"async"` or `"asyncRewake"` set runs in the background and can never block a call, so it is reported as `failopen` too, as is a command line with shell syntax anywhere in it (`|| true` after the hook, `true ||` or `echo` before it, `#`, a redirect). So is one that does not start the `agentsec` program itself, from `PATH` or by an absolute path: `python -m agentsec.cli hook` puts the working directory, which is the repository, first on `sys.path`, so a `json.py` planted there runs instead of the hook and exits 0; a relative path, `uvx` or `env` hand the choice of code to the repository in the same way. It recognises a handler whose own command line is `agentsec hook`, not a wrapper script that runs it, and a `"disableAllHooks": true` in the same settings file is reported as `unguarded`. A hook switched off in another file is not seen.
- **`--block-approvals`: when `ask` is not enough.** Add it to the hook command when nobody can answer a prompt (CI, `claude -p`), or when a `permissions.deny` rule must hold on a Claude Code version you have not checked. It was reported (anthropics/claude-code issue 39344) that a hook answering `ask` made Claude Code skip a matching `permissions.deny` rule. The hooks documentation now says deny and ask rules "are still evaluated regardless of what the hook returns"; we have not tested either claim against a build. With the flag a call that needs approval is blocked and not counted, so the only way through is to change the policy.

- **What taints is the policy's choice.** The example marks web fetches, web searches, MCP tools and the shell `returns_untrusted`, and not `Read`: an agent reads files first thing, so every session would be tainted. A planted file in a repository you did not write is therefore not covered until you set `returns_untrusted: true` on `Read`. The shell is marked because its output can carry third-party text (`curl`, `gh`, `git log`); the cost is that after the first shell command every later shell command, file write and fetch asks. `Edit` and `Write` are `side_effects`, and files that steer the agent or run code (`CLAUDE.md`, `AGENTS.md`, `.mcp.json`, `.claude/`, `.vscode/`, `.husky/`, `.github/workflows/`, `.github/actions/`, `.git/`, a `.git` file, which redirects git to another folder in worktrees and submodules, and any file named `HEAD`, which a planted bare repository needs) are denied outright, since a planted one acts in a later, untainted session.
- **Taint.** A call to a tool marked `returns_untrusted` taints the session when the hook lets it through, not when it returns. One hook event is then enough, and a missing `PostToolUse` registration cannot turn taint off. A call the human then declines has still tainted the session. To clear it, start a new session.
- **State.** Every hook run is a new process, so taint and call counts are kept in one append-only file per session under `--state-dir`. Runs are serialised with a file lock, so parallel tool calls cannot pass a call limit together or fork the audit chain.
- **Fails closed, if you register it that way.** A missing or invalid policy, unreadable input and corrupt state all exit 2. So does an input that names a tool under any event name but `PreToolUse` (missing, misspelt, unknown); only `PostToolUse` and `PostToolUseFailure` are ignored. A URL host that does not resolve within five seconds is denied. The lookup runs outside the lock, and only for a call that nothing else blocks or asks about (taint, DLP, a limit, a bad argument, `require_approval`): the query itself carries the model-chosen name to that domain's name server. Claude Code lets a call through when a hook times out or exits with any other code, which is why the registration above sets `"onFailure": "block"`.

Limits:

- The agent runs as the same user as the hook. A shell command can delete the state file or edit the policy, and a test asserts that deleting the state clears the taint. Keep the policy, the state directory and the settings file that registers the hook outside every path the policy lets the agent write, mark shell access `side_effects`, and pin the registration with `agentsec scan-config`. A managed settings file the user cannot edit is stronger.
- A call that gets `ask` is not looked up, since the hook cannot run after the answer, so its URL's address is not checked at all; the prompt says so. Pair the hook with an egress proxy that blocks non-public ranges, or use `--block-approvals` or a `hosts` allowlist on URL arguments where that matters.
- A call that is looked up is checked against the answer the hook got, not the one the tool gets. The hook resolves the host and exits; Claude Code's tool then resolves it again, so a name whose answer changes in between (DNS rebinding, a short TTL) reaches an address the hook never saw. A pre-call hook cannot close this gap, since it never sees the tool's connection. Enforce private-range blocking at the network layer as well: an egress proxy that refuses non-public ranges, or host or container egress rules (see [Network](#network)).
- Path rules are checked when the hook runs; the tool opens the path afterwards, so the race described under [Path arguments](#path-arguments) applies and the resolved path is not handed to the tool.
- A shell command is one string. The policy can bound and pattern-match it, but cannot tell what it does; taint, not `deny_patterns`, is the control for the shell.
- A file `deny_patterns` entry checks the path argument, not the files a folder search visits. `Grep` and `Glob` take a folder, so the rule never sees the files inside it. The example makes `path` required on both, refuses a `Glob` pattern that starts outside that folder, climbs with `..` or uses braces, and does not allow `Grep` a `glob` argument. Any ripgrep glob that matches a file overrides `.gitignore` for it, so every allowed glob, even `[!.]*.json`, would reach a git-ignored `service-account.json` or `secrets.yaml` that `Read` is denied. Filter by `type` instead (`type: "py"`): ripgrep still skips git-ignored files then. The example cannot stop a plain `Grep` reading a secret file that ripgrep does not skip, and a tainted session does not ask first. That is a file which is not git-ignored, or any file when the folder is not a git checkout. Keep secret files git-ignored or outside `read_roots`, or set `require_approval: true` on `Grep`.
- Run once, by hand, inside Claude Code 2.1.317 in headless mode (`claude -p`), with a test policy that marks `Read` untrusted. An allowed shell command ran; an unlisted tool was blocked and the model was shown the reason; after a file read the next shell command got `ask`, which headless mode refuses because nobody is there to answer; and a subagent's file read tainted the parent, because a subagent's calls carry the parent's `session_id`. The audit chain verified across the four sessions. The interactive permission prompt that `ask` raises was not exercised, and CI does not run Claude Code. Other agents' hook formats (Cursor, Codex) are not supported.

## Command runner

`SafeCommandRunner` runs external commands with no shell, an executable/argument allowlist, a scrubbed environment, a pinned working directory, a timeout, and an output cap. It is **not** an OS sandbox. Put it inside a container or microVM for untrusted code.

The runner starts the file the executable resolves to, with symlinks followed, but keeps the allowlisted name in `argv[0]`, because some programs choose what to do from it. On Alpine `/bin/cat` is a link to busybox, which, started as `busybox`, runs the applet its first argument names, so `cat sh notes.sh` would run a shell script. `rbash`, `xzcat` and `rview` are links to `bash`, `xz` and `vim` that are restricted, decompress-only or read-only only under their own name. Interpreters also resolve `argv[0]` themselves: CPython follows its symlinks to find its prefix, standard library, `sitecustomize` and `pyvenv.cfg`. So in every network mode the constructor follows each link and directory on the way to the executable, and refuses one whose resolution looks up a name in a directory inside `cwd_roots`, even when the chain starts and ends outside them (`/usr/local/bin/py -> /srv/repo/.venv/bin/python -> /usr/bin/python3`, or a `.venv/bin/python` in the repository found first on `PATH`): the agent could replace the link in the middle and have the allowlisted interpreter load its code. Allowlist such an interpreter by its real path instead.

No shell does not mean no injection. A value the agent passes as data (a git ref, a file name, a search term) that starts with `-` is read by the program as an option, so `git diff --output=/tmp/x` writes a file instead of naming a revision. That is how [CVE-2026-97662](https://aws.amazon.com/security/security-bulletins/2026-121-aws/) in AWS `security-agent-mcp-server` worked. Set `allowed_options` on every `ExecRule` that takes agent-supplied arguments:

```python
runner = SafeCommandRunner(
    {"git": ExecRule(executable="git", allowed_subcommands=["diff"], allowed_options=["--stat", "--"])},
    cwd_roots=["/srv/repo"],
)
runner.run("git", ["diff", "--stat", "--", agent_supplied_ref])   # ref is positional after "--"
runner.run("git", ["diff", "--output=/tmp/x"])                     # CommandDenied
```

Every argument that starts with `-` must then be a listed flag, exactly or as `--flag=value`. Short options with an attached value (`-ofile`) and look-alikes (`--stats`) are refused. List `--` to let a caller end option parsing; arguments after it are not checked as options, so put `--` in your own argv before untrusted values. A `--` that comes right after an option does not end the check: the program may read it as that option's value (Python reads `-W -- -c code` as `-W` with the value `--`, then `-c`), so the arguments after it are still checked as options. Put a positional argument or nothing before `--` when a value after it starts with `-`. On every platform, a rule that checks its arguments (`allowed_options`, `deny_args` or `arg_pattern`) also refuses any argument that starts with `@`, even after `--`: gcc and clang, binutils, `java`/`javac` and `rustc` read `@file` as a response file of more arguments, and the agent can write that file in its workspace (`@build.rsp` holding `-wrapper sh,-c,cmd` makes gcc run a command). Put an `@` argument the command needs in `exact_args`. Such a rule likewise refuses any argument that starts with `--=`: argparse and `getopt_long` read the empty name as an abbreviation of every long option, so `--=/tmp/x` reaches a sole `--output` past both `allowed_options: ["--"]` and `deny_args`. Leaving `allowed_options` unset keeps the old behavior (options unchecked). The check knows the POSIX `-` convention only; Windows programs that take `/flag` options need an `arg_pattern` or `deny_args` instead. On Windows the runner refuses programs built on the Cygwin or MSYS runtime (those that load `cygwin1.dll` or `msys-2.0.dll`, such as the tools in Git for Windows' `usr\bin`), as it refuses batch files: they re-parse their own command line after the check, so `*` or `{-c,x}` expands into option names, `'-c'` loses its quotes and `@file` inserts the file's lines as arguments, and setting `MSYS=noglob` stops only the first two. That file check cannot see through native launchers and shims that pass their command line on to such a program (Git for Windows' `bin\bash.exe`, `bin\sh.exe` and `git-bash.exe`, scoop and chocolatey shims), so on Windows a rule that checks its arguments (`allowed_options`, `deny_args` or `arg_pattern`) also refuses any argument containing `*`, `?`, `[`, `]`, `{`, `}`, `(`, `)`, `'`, `"`, a carriage return or a line feed, or starting with `@` or `~`. Each of those characters but `]` makes the program run its glob step, which also strips backslash escapes, so `\--x)` would arrive as the option `--x)`; refusing them keeps a backslash literal. The program splits words on CR and LF, which the Windows command line does not quote, so `x\n-c` would arrive as `x` and `-c`. The same rules on Windows also refuse an argument whose conversion to the ANSI code page would add ASCII syntax the check never saw. A program whose `main()` takes ANSI arguments (every MinGW or msvcrt-built tool, such as Git for Windows' `mingw64\bin\curl.exe`) gets its command line converted to that code page with best-fit mapping, after the check: the fullwidth hyphen U+FF0D and the minus sign U+2212 become `-`, the fullwidth quote U+FF02 becomes `"`, the ideographic space U+3000 becomes a space and the fullwidth U+FF20 becomes `@`. So `－－output` would pass `allowed_options` and `deny_args` as a positional argument and arrive as `--output`, and a U+3000 or U+FF02 would split one checked argument into several. So any character the code page cannot hold exactly and that best-fit maps to an ASCII character other than `?` is refused, letters included (Greek `α` becomes `a`, so `-α` would arrive as `-a`). Characters the code page holds exactly (on code page 1252 that includes `é` and the en dash) are allowed. A character with no mapping arrives as the default character `?`, which is allowed, so CJK and Cyrillic text in a commit message or a path still works on a Western code page, except where the `?` comes first or follows a leading `-`, `/`, `\` or `~`: a program built with wildcard expansion globs `?` against files the agent can create, so `修正` (`??`) could arrive as a file named `-o`. After a fixed ordinary first character (`fix: 修正`, `docs/修正.md`) a glob can only match file names with that prefix. Arguments from the rule's own `exact_args` are not checked this way. `deny_args` is only a backstop: it also catches a denied short flag inside a cluster (`-Ic` for `-c`), but a list of what is forbidden cannot anticipate every spelling a program accepts.

**Installs from the lock file only.** An agent that runs `pip install <name>` installs whatever a README or a tool result named. `locked_install_rules` returns rules that allow one exact command per package manager and nothing else:

```python
from agentsec.sandbox import SafeCommandRunner, locked_install_rules

runner = SafeCommandRunner(
    locked_install_rules(
        ["pip", "uv"], requirements="requirements/requirements-runtime.txt", cwd="/srv/repo"
    ),
    cwd_roots=["/srv/repo"],
    inherit_env=["PATH"],
)
runner.run("pip-install")                 # pip install --require-hashes -r /srv/repo/requirements/requirements-runtime.txt
runner.run("uv-install")                  # uv sync --locked
runner.run("pip-install", ["install", "left-pad"])   # CommandDenied
```

| Tool | The one command allowed |
|---|---|
| `pip` | `pip install --require-hashes -r <requirements>` |
| `uv` | `uv sync --locked` |
| `npm` | `npm ci --ignore-scripts` |
| `pnpm` | `pnpm install --frozen-lockfile --ignore-scripts` |

`<requirements>` is made absolute against `cwd` (default: the process's working directory) and the commands run in `cwd`, so an `exact_args` rule of your own must list the absolute path. It is built on `ExecRule(exact_args=[[...]])`, which requires the whole argument list to equal one of the listed ones; use it directly for any command with a single safe spelling. This pins what is installed to the lock file; it does not vouch for the lock file, so review changes to it. `pip` and `uv` still run build scripts of source distributions the lock file names. The preset leaves out `pip install --only-binary :all:` and `uv sync --no-build` because both fail on a lock file that names a package published only as a source distribution, and `uv sync --no-build` still builds the project itself; add them in your own `exact_args` rule if every dependency has a wheel. On Windows `npm` is a batch file (`npm.cmd`), which the runner refuses, and so is the `pnpm.cmd` shim npm creates; pnpm 12 also ships a native `pnpm.exe`, which the runner starts when that is what `pnpm` resolves to on `PATH`.

What was checked: every flag was read in the tool's own documentation (pip.pypa.io, docs.astral.sh, docs.npmjs.com, pnpm.io) and, for the three tools installed on the development machine, in its `--help`: pip 26.2.1, uv 0.12.19 and npm 11.19.1. `uv sync --locked` was also dry-run (`--dry-run`) against a current, a stale and a missing `uv.lock`, and refused the last two; `--frozen` accepts a stale one, which is why the preset does not use it.

What was run: each command once against the real tool on Windows 11 (build 26300), in a throwaway project whose lock file names two small packages (`six` and `idna` for pip and uv; `is-number`, `ms` and a local tarball with `preinstall` and `postinstall` scripts for npm and pnpm). pip 26.3, uv 0.12.19 and pnpm 12.21.0 (its native `pnpm.exe`) were started by `SafeCommandRunner` with only `PATH` inherited and `timeout=180`; npm 11.19.1 on Node.js 24.22.1 is a batch file there, so the same argument list was run directly. All four installed from the lock file. All four refused with a non-zero exit once the manifest named a package the lock file did not (for pip, a requirement with no hash). With `--ignore-scripts`, neither the project's nor the dependency's install scripts ran under npm or pnpm; without it npm ran both and pnpm ran the project's. `["install", "left-pad"]` was denied for the three the runner started. Not run: Linux or macOS, npm through the runner, other versions of the tools, a lock file that names a source distribution or a native build, and a private index. The runner's default `timeout` is 10 seconds, so set a longer one for a real lock file. The tests check the rules and the denial logic, not the package managers.

The child gets an empty environment unless you pass `env`. Tools that need a few host variables (git on Windows needs `PATH` and `SystemRoot`) can name them: `SafeCommandRunner(..., inherit_env=["PATH", "SystemRoot"])`. Nothing is inherited by default, so secrets in the agent's environment never reach the command.

On Windows the runner always sets `NoDefaultCurrentDirectoryInExePath=1` in the child's environment, after `env` and `inherit_env`, so a command that starts a helper by bare name (`hostname`) does not pick up a `hostname.exe` the agent planted in the working directory. Limit: DLL loads that fall back to the current directory are not closed by this, so a program that loads a DLL by bare name can still load one planted in its working directory.

On every OS the runner also rebuilds the child's `PATH` (any case of the name on Windows) after `env` and `inherit_env`, keeping only absolute entries. Relative entries (`.`, `bin`, `node_modules\.bin`), drive-relative or rooted Windows entries (`C:bin`, `\tools`) and empty POSIX entries (a leading, trailing or doubled `:`) resolve against the agent-writable working directory (or its drive), so a helper started by bare name would run one planted there even with `NoDefaultCurrentDirectoryInExePath` set. An absolute entry is dropped too when looking up a name in it reaches a directory inside `cwd_roots`, through any symlink or, on Windows, junction or other reparse point on the way: the agent could repoint a link that sits in a root after the check. On Windows only plain drive paths (`C:\...`) are kept; UNC and device spellings (`\\?\C:\...`, `\\localhost\C$\...`) are dropped, as are entries with a stream (`:`) or a trailing dot or space.

The same cleaning applies to other search-path variables in the child's environment: `PYTHONPATH`, `NODE_PATH`, `PERL5LIB`, `PERLLIB`, `RUBYLIB`, `GEM_PATH`, `CLASSPATH`, `PSModulePath`, `LD_LIBRARY_PATH`, `DYLD_LIBRARY_PATH` and `DYLD_FALLBACK_LIBRARY_PATH` (split on `os.pathsep`, and `LD_LIBRARY_PATH` on POSIX on `;` as well, as glibc does; any case of the name on Windows). Relative, empty and in-root entries are dropped (`PYTHONPATH="C:\lib;"` ends in an empty entry, the working directory, so an allowlisted `python tool.py` would import a `json.py` the agent wrote there), and a variable with no entry left is removed. `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `PYTHONSTARTUP`, `BASH_ENV`, `ENV`, `PYTHONHOME`, `PYTHONUSERBASE`, `OPENSSL_CONF`, `OPENSSL_MODULES`, `OPENSSL_ENGINES`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, `DOTNET_STARTUP_HOOKS`, `CORECLR_PROFILER_PATH` and `COR_PROFILER_PATH` (and their `_32`/`_64` forms), `GIT_EXEC_PATH` and `GIT_TEMPLATE_DIR` name files or directories loaded at start: if any path in one is relative or inside `cwd_roots`, the whole variable is removed. `SSL_CERT_DIR` and `DOTNET_STARTUP_HOOKS` are split on `os.pathsep`. The rest are split by their own syntax on POSIX: `LD_PRELOAD` on spaces and colons, `DYLD_INSERT_LIBRARIES` and `PYTHONHOME` on colons, the others not at all (so `/opt/My Tools/start.py` is one path); on Windows each is one path. `BASH_ENV` and `ENV` are also removed when they contain `$` or a backtick, since the shell expands them. `LUA_PATH`, `LUA_CPATH` and their `_5_x` forms are `;`-separated templates: the variable is removed if any entry is relative, empty (`;;` stands for the default path, which includes `./?.lua`) or inside the roots. A value whose entries are all absolute and outside the roots is passed on unchanged.

Option variables are split the way their runtime splits them, then checked by their code-loading flags. `NODE_OPTIONS` is split as Node does it: on spaces outside double quotes, quotes dropped, and inside quotes a backslash takes the next character literally, so a quoted Windows path needs doubled backslashes (`"C:\\Program Files\\x.js"`; Node reads `"C:\Program Files\x.js"` as the drive-relative `C:Program Filesx.js`, which is removed), while outside quotes `C:\tools\x.js` keeps its backslashes. Node also reads `_` in a flag name as `-` (`--experimental_loader`). The Java variables are split on whitespace outside single or double quotes, which are dropped. A value with an unclosed quote or a trailing escape is removed. The flags: `NODE_OPTIONS` (`-r`, `--require`, `--import`, `--loader`, `--experimental-loader`, `--env-file`, `--env-file-if-exists`, `--experimental-config-file`; `--experimental-default-config-file` removes the variable whenever present, since it reads `node.config.json` from the working directory), `RUBYOPT` (`-r`, `-I`, whose value is split on `os.pathsep`) and `PERL5OPT` (`-M`, `-m`, `-I`), where every word is a switch cluster with or without its leading `-` (`I.`, `Mstrict I.`), `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS` and `JDK_JAVA_OPTIONS` (`-javaagent:`, `-agentpath:`, `-agentlib:`, `-Xbootclasspath`, `@argfile`, `-XX:VMOptionsFile=`, the launcher options `--class-path`/`-cp`/`-classpath`, `--module-path`/`-p`, `--upgrade-module-path` and `--patch-module <module>=<paths>`, and the path-list properties `-Djava.library.path=`, `-Dsun.boot.library.path=`, `-Djava.class.path=`, `-Djava.ext.dirs=`, `-Djava.endorsed.dirs=`, each entry checked). `PERL_USE_UNSAFE_INC` is removed whenever it is set, whatever its value, since it puts `.` back on Perl's `@INC`. The value is taken attached (`-r./x`, `--require=./x`, `-javaagent:./a.jar=opts`, clustered `-wr./x`) or from the next word; the whole variable is removed unless every such value is an absolute path outside the roots. Ruby `-r` and Perl `-M`/`-m` may also name a module (`-rjson`, `-MDevel::Cover`), which is looked up on the already cleaned search path; Node resolves a bare `--require x` from `./node_modules` and Java finds `-agentlib` names on a path that can include the working directory, so those are removed, except `-agentlib:jdwp`, the JDK's own debugger agent, on Linux and macOS (on Windows the JVM's library path includes the working directory, so it is removed there too). Other flags are not checked: do not pass option variables you did not write yourself to a command the agent can steer.

On Windows a reparse point counts as a link for these checks, except OneDrive cloud placeholders (`IO_REPARSE_TAG_CLOUD` and `CLOUD_1` to `CLOUD_F`) and deduplicated files (`IO_REPARSE_TAG_DEDUP`), which are ordinary entries. Any other reparse point that cannot be read as a link makes the entry count as inside the roots.

### Network

By default a command has the host's network. A command the agent can steer can then send data out, and DNS counts: a lookup of `<data>.attacker.example` delivers the data to whoever runs that domain's name server, even when every TCP port is blocked. Data has left agent sandboxes this way when DNS was left open (CSA research notes, 2026-03-20 and 2026-09-30).

`SafeCommandRunner(..., network="none")` runs every command in a new, empty network namespace. The only interface is a loopback that is down, so the command can open no TCP or UDP connection and send no DNS query itself. Socket families that a network namespace does not scope are not cut off: `AF_VSOCK` still connects to services on the hypervisor host (CID 2) under WSL2, Firecracker, Kata and Nitro-style parents, where host-side proxies, agents and log forwarders may listen, and `AF_BLUETOOTH` still reaches local radios. The runner applies no seccomp filter, so where a VM host or Bluetooth matters, run the agent in a container or sandbox whose seccomp profile refuses `socket()` for those families.

A network namespace does not cover Unix sockets that have a path in the filesystem, and some host daemons listening on one resolve names or connect for the caller: systemd-resolved (glibc's `nss-resolve`, the Fedora default), nscd, the D-Bus system bus, `docker.sock`. So the command also gets its own mount namespace with an empty tmpfs over `/run` (and `/var/run` where it is not a link to `/run`), where those sockets live, and its own PID namespace and `/proc`, so `/proc/<host pid>/root` cannot lead back to the host's `/run`. The command runs in a nested user namespace in which those mounts are locked, so it cannot unmount them. Unix sockets elsewhere stay reachable: `/tmp` (tmux, X11, ssh-agent), the home directory (an ssh `ControlMaster` socket in `~/.ssh` lets `git` over ssh reuse an open connection), and `cwd_roots`. A working directory under `/run` or `/var/run` is refused at run time (exit code 125): the directory the command starts in would otherwise reach every host socket under the mask by relative path. Where that matters, run the agent as a dedicated user that has no such sockets, or in a container. Inside, the command runs as uid 0 of its user namespace (your own uid on the host) and as PID 1 of its PID namespace. PID 1 is killed when `unshare` dies, so a timeout or output-cap kill ends the whole namespace, including a command that called `setsid()` to leave the process group.

It needs Linux, util-linux `unshare` and `mount`, and unprivileged user, mount and PID namespaces. Where those are missing (macOS, Windows, a kernel or AppArmor policy that blocks user namespaces, or a container whose masked `/proc` stops a new one being mounted) the constructor raises `ValueError` instead of running commands with the network on. Commands that need the network, such as `locked_install_rules`, need a second runner with `network="inherit"`. The constructor also refuses an `unshare`, `sh` or `mount` (or the `true` it probes with) found inside `cwd_roots`, where an agent could have planted one. These helpers, and the allowlisted command inside the namespace, are started through the name they were found as, so the kernel follows every symlink again at that moment, and a busybox-based system such as Alpine still runs the right applet. The constructor therefore follows each link and directory on the way, and refuses any whose resolution looks up a name in a directory inside `cwd_roots`, as it does for the allowlisted command in every mode (see [Command runner](#command-runner)).

```python
runner = SafeCommandRunner(rules, cwd_roots=["/srv/repo"], network="none")
```

Without `network="none"`, deny egress on the host or container that runs the agent. Block DNS as well as TCP:

| Where it runs | Rule |
|---|---|
| Docker | `docker run --network none`, or a user-defined network with `internal: true` |
| Kubernetes | A `NetworkPolicy` with `policyTypes: [Egress]` and no egress rules, or one that allows only the proxy. Port 53 to kube-dns is not allowed unless listed. |
| Linux host (nftables) | Drop output from the agent's user: `nft add rule inet filter output meta skuid agent drop`, then allow only the proxy's address |
| Any | Send HTTP through an allowlisting proxy, and run a resolver that answers only allowlisted names (or none) |

Test the rules from inside the sandbox: `getent hosts example.com` and `curl -m 5 https://example.com` should both fail.

## Path arguments

A `path` argument is resolved (symlinks and `..` included) and must sit under one of its `roots`. `execute`, `aexecute` and everything built on them pass the tool that resolved path, re-checked just before the call, not the raw string. The recheck resolves the path once and runs the roots, folder rules and deny patterns on exactly the path the tool gets. A symlink retargeted after authorization therefore cannot redirect the tool. On Windows, a UNC or device path (`\\host\share\...`, `\\?\...`, `\\.\...`) is refused before it is resolved, unless a root is on that same share, so checking an argument never connects to (or sends NTLM credentials to) a host the argument names. On every platform a path whose lexical form (made absolute, with `..` collapsed) is not under a root, or under the resolved form of a root, is refused before it is resolved, and so is one that passes outside the roots on the way, before a later `..` brings it back (`root/../../net/<host>/x/../../../root/f`): checking it with `..` collapsed after each component, every step must stay under a root or on the way down to one. On Linux and macOS a `..` that would step back over a symlink is refused too, since realpath climbs from the link's target and not from the text: with `root/.venv/bin/python` a link to `/usr/bin/python3`, `root/.venv/bin/python/../../../net/<host>/x` would look up `/net/<host>`. A directory whose lookup fails for any reason but not existing counts as a symlink here, since realpath resolves one component at a time and gets past the 40-link limit: with `root/S` a link to `.`, `root/S/S/...` (60 times) `/../../net/<host>` would climb from the root itself. A `..` that pops only plain directories, or stays below the link, still works (Windows collapses `..` before it looks anything up). Resolving looks up each directory on the path, and on a host with an automounter a lookup under `/net/<host>` or AFS `/afs/<cell>` makes the automount daemon resolve and contact that host even when the call is then denied. A path that reaches a root only through a symlink outside the roots is therefore refused. A symlink below a root is not handed to realpath blindly either: each one on the path is read with lstat and readlink, and its target plus the rest of the path must pass the same checks before it is followed (at most 40 links), so a link in a root that points at `/`, into `/net` or at a UNC share is refused without being looked up. A link that leaves the roots and comes back through another link outside them is refused too. A link swapped in between that check and the resolve can still be followed once, so on such a host do not let anyone else write links into a root. A path longer than 4096 characters or with more than 256 components is refused before it is resolved, since Windows resolves a deep missing path in quadratic time.

A race remains if the tool calls plain `open()`: someone who can write inside a root can replace a directory on the resolved path with a symlink between that last check and the open. Open files in the tool with `agentsec.sandbox.open_within_roots(path, roots, mode)` instead. Pass it the path the guard handed the tool, which is fully resolved: it opens that path as given and never resolves it again, so a symlink or junction anywhere on it is refused, even one that points to another file inside the roots. A root may itself be a symlink, but pass the resolved path, not one through the link. Re-resolving would follow a link swapped in after the guard's check to a file its deny patterns or narrower roots refused; that includes a narrower root itself (`write_roots` `/srv/repo/out` inside `read_roots` `/srv/repo`) replaced with a link by anyone who can write in its parent. On Linux and macOS it walks from `/` one component at a time with `O_NOFOLLOW` (`O_PATH` on Linux, so only search permission is needed on the directories above the root), so a symlink swapped onto the path, the root's own path included, makes the open fail instead of being followed. On Windows it asks the system, after opening, for the final path of the open handle itself (with every symlink and junction resolved) and requires it to be the checked path, so a junction flipped back and forth around the open cannot pass. It truncates only after that check. It opens regular files only, so a FIFO cannot hang the tool.

```python
from agentsec.sandbox import open_within_roots

def read_doc(path: str) -> str:
    with open_within_roots(path, ["/srv/docs"]) as f:
        return f.read()
```

It does not cover a hard link inside a root that points at a file outside it. Hard links cannot cross file systems, so keep roots on a file system that holds nothing else sensitive, or isolate the tool at the OS level.

**Folder rules for every tool.** A top-level `files` section limits which folders the agent can read and write, so a new tool with a path argument cannot open the rest of the disk:

```yaml
files:
  read_roots: [/srv/repo]               # every path argument of a read-only tool
  write_roots: [/srv/repo/out]          # path arguments of side_effects tools (default: read_roots)
  deny_patterns: ['(^|[\\/])\.env', '\.pem$']   # added to every path argument
```

A path argument without its own `roots` gets the folder rules. One with its own `roots` must sit inside them, or the policy does not load. Every call is also checked against the folder rules themselves, so retargeting a symlinked tool root after the policy loads does not move its paths outside them. Symlinks are resolved before the check, as above. Rules apply to arguments declared `type: path` only, so declare every path a tool takes (Claude Code's `Read`, `Grep` and `Glob` in [the example](../examples/claude-code.policy.yaml)) and avoid `allow_extra_args` on such tools. A path that names a folder is checked as a folder: a tool that searches it reads files no rule looked at, so make the path required and constrain the tool's other arguments, as the [Claude Code hook](#claude-code-hook) limits describe.

`deny_patterns` on a path match case-insensitively, because Windows and macOS file systems ignore case.
