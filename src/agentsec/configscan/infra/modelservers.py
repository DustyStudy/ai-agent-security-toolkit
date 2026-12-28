"""llama.cpp's llama-server and Ollama as a config entry starts or configures them."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Iterator, Mapping
from typing import Any

from agentsec.configscan._base import ConfigFinding, ConfigScan, show
from agentsec.configscan.infra.shell import (
    ASSIGNMENT as _ASSIGNMENT,
)
from agentsec.configscan.infra.shell import (
    LOOSE as _LOOSE,
)
from agentsec.configscan.infra.shell import (
    Env as _Env,
)
from agentsec.configscan.infra.shell import (
    assignments as _assignments,
)
from agentsec.configscan.infra.shell import (
    command as _command,
)
from agentsec.configscan.infra.shell import (
    command_lines as _command_lines,
)
from agentsec.configscan.infra.shell import (
    docker_parse as _docker_parse,
)
from agentsec.configscan.infra.shell import (
    env_of as _env_of,
)
from agentsec.configscan.infra.shell import (
    env_values as _env_values,
)
from agentsec.configscan.infra.shell import (
    opaque as _opaque,
)
from agentsec.configscan.infra.shell import (
    program as _program,
)

# llama.cpp's llama-server (default host 127.0.0.1, no API key) and Ollama, as a config entry
# starts or configures them. An option's environment form (README: "env: ...") counts as it.
_LLAMA_SERVER = re.compile(r"llama-server(?:\.exe)?", re.IGNORECASE)
# The llama.cpp server images; the server-cuda, server-vulkan ... tags hold the same program.
_LLAMA_IMAGE = re.compile(r"ghcr\.io/ggml-org/llama\.cpp:server[\w.-]*(?:@sha256:[0-9a-f]+)?")
_LLAMA_HOST = ("--host", "LLAMA_ARG_HOST")
_LLAMA_KEY_FLAGS = ("--api-key", "--api-key-file")
_LLAMA_KEY_ENV = ("LLAMA_API_KEY", "LLAMA_ARG_API_KEY_FILE")
# Options that fetch model weights at start (--*-default presets: "can download weights").
_LLAMA_DOWNLOAD = (
    *("-hf", "-hfr", "--hf-repo", "-hff", "--hf-file", "-mu", "--model-url", "-dr"),
    *("--docker-repo", "-hfd", "-hfrd", "--hf-repo-draft", "--spec-draft-hf", "-hfv", "-hfrv"),
    *("--hf-repo-v", "-hffv", "--hf-file-v", "-mmu", "--mmproj-url", "--embd-gemma-default"),
    *("--fim-qwen-1.5b-default", "--fim-qwen-3b-default", "--fim-qwen-7b-default"),
    *("--fim-qwen-7b-spec", "--fim-qwen-14b-spec", "--fim-qwen-30b-default"),
    *("--gpt-oss-20b-default", "--gpt-oss-120b-default", "--vision-gemma-4b-default"),
    *("--vision-gemma-12b-default", "LLAMA_ARG_HF_REPO", "LLAMA_ARG_HF_FILE"),
    *("LLAMA_ARG_MODEL_URL", "LLAMA_ARG_DOCKER_REPO", "LLAMA_ARG_HF_REPO_V"),
    *("LLAMA_ARG_HF_FILE_V", "LLAMA_ARG_SPEC_DRAFT_HF_REPO", "LLAMA_ARG_MMPROJ_URL"),
)
_LLAMA_VERBOSE = ("-v", "--verbose", "--log-verbose")
# A verbosity threshold (default 3 = info): 4 (trace) and up, or a non-number, is reported.
_LLAMA_VERBOSITY = ("-lv", "--verbosity", "--log-verbosity", "LLAMA_ARG_LOG_VERBOSITY")
# Server-side agent tools (exec_shell_command, write_file, ...) and the web UI's CORS proxy.
_LLAMA_TOOLS: tuple[str, ...] = ("--tools", "LLAMA_ARG_TOOLS", "-ag", "--agent", "LLAMA_ARG_AGENT")
_LLAMA_TOOLS += ("--ui-mcp-proxy", "--webui-mcp-proxy", "LLAMA_ARG_UI_MCP_PROXY")
_LLAMA_FALSE = frozenset({"", "0", "false", "off", "disabled"})
# Assistant prefill (on by default): a request ending in an assistant turn has the model
# continue text the caller wrote (sockpuppeting). --no-prefill-assistant turns it off.
_LLAMA_PREFILL = ("--prefill-assistant", "--no-prefill-assistant", "LLAMA_ARG_PREFILL_ASSISTANT")
# Every llama-server option that takes the next word as its value, and every one that does
# not, from `llama-server --help` (build 9994). A valued option takes the next word whatever
# it is (`--alias --api-key` names the model "--api-key"); an option in neither list is read
# both ways. --control-vector-layer-range takes two words.
_LLAMA_VALUED = frozenset(
    (
        "--adaptive-decay --adaptive-target --alias --api-key --api-key-file --api-prefix "
        "--batch-size --cache-ram --cache-reuse --cache-type-k --cache-type-k-draft --cache-type-v "
        "--cache-type-v-draft --chat-template --chat-template-file --chat-template-kwargs "
        "--checkpoint-min-step --control-vector --control-vector-layer-range "
        "--control-vector-scaled --cpu-mask --cpu-mask-batch --cpu-mask-batch-draft "
        "--cpu-mask-draft --cpu-range --cpu-range-batch --cpu-range-draft --cpu-strict "
        "--cpu-strict-batch --cpu-strict-batch-draft --cpu-strict-draft --ctx-checkpoints "
        "--ctx-size --defrag-thold --device --device-draft --docker-repo --draft --draft-max "
        "--draft-min --draft-n --draft-n-min --draft-p-min --draft-p-split --dry-allowed-length "
        "--dry-base --dry-multiplier --dry-penalty-last-n --dry-sequence-breaker --dynatemp-exp "
        "--dynatemp-range --embd-normalize --fit --fit-ctx --fit-target --flash-attn "
        "--frequency-penalty --gpu-layers --gpu-layers-draft --grammar --grammar-file --hf-file "
        "--hf-file-v --hf-repo --hf-repo-draft --hf-repo-v --hf-token --host --image-max-tokens "
        "--image-min-tokens --json-schema --json-schema-file --keep --log-colors --log-file "
        "--log-prompts-dir --log-verbosity --logit-bias --lookup-cache-dynamic "
        "--lookup-cache-static --lora --lora-scaled --main-gpu --media-path --min-p --mirostat "
        "--mirostat-ent --mirostat-lr --mmproj --mmproj-url --model --model-draft --model-url "
        "--model-vocoder --models-dir --models-max --models-preset --mtmd-batch-max-tokens "
        "--n-cpu-moe --n-cpu-moe-draft --n-gpu-layers --n-gpu-layers-draft --n-predict --numa "
        "--override-kv --override-tensor --override-tensor-draft --parallel --path --poll "
        "--poll-batch --poll-batch-draft --poll-draft --pooling --port --predict --presence-penalty "
        "--prio --prio-batch --prio-batch-draft --prio-draft --reasoning --reasoning-budget "
        "--reasoning-budget-message --reasoning-format --repeat-last-n --repeat-penalty "
        "--reverse-prompt --rope-freq-base --rope-freq-scale --rope-scale --rope-scaling --rpc "
        "--sampler-seq --samplers --sampling-seq --seed --sleep-idle-seconds "
        "--slot-prompt-similarity --slot-save-path --spec-draft-cpu-mask "
        "--spec-draft-cpu-mask-batch --spec-draft-cpu-range --spec-draft-cpu-strict "
        "--spec-draft-cpu-strict-batch --spec-draft-device --spec-draft-hf --spec-draft-model "
        "--spec-draft-n-cpu-moe --spec-draft-n-max --spec-draft-n-min --spec-draft-ncmoe "
        "--spec-draft-ngl --spec-draft-override-tensor --spec-draft-p-min --spec-draft-p-split "
        "--spec-draft-poll --spec-draft-poll-batch --spec-draft-prio --spec-draft-prio-batch "
        "--spec-draft-threads --spec-draft-threads-batch --spec-draft-type-k --spec-draft-type-v "
        "--spec-ngram-map-k-min-hits --spec-ngram-map-k-size-m --spec-ngram-map-k-size-n "
        "--spec-ngram-map-k4v-min-hits --spec-ngram-map-k4v-size-m --spec-ngram-map-k4v-size-n "
        "--spec-ngram-min-hits --spec-ngram-mod-n-match --spec-ngram-mod-n-max "
        "--spec-ngram-mod-n-min --spec-ngram-simple-min-hits --spec-ngram-simple-size-m "
        "--spec-ngram-simple-size-n --spec-ngram-size-m --spec-ngram-size-n --spec-type "
        "--split-mode --sse-ping-interval --ssl-cert-file --ssl-key-file --swa-checkpoints --tags "
        "--temp --temperature --tensor-split --threads --threads-batch --threads-batch-draft "
        "--threads-draft --threads-http --timeout --tools --top-k --top-n-sigma --top-nsigma "
        "--top-p --typical --typical-p --ubatch-size --ui-config --ui-config-file --verbosity "
        "--webui-config --webui-config-file --xtc-probability --xtc-threshold --yarn-attn-factor "
        "--yarn-beta-fast --yarn-beta-slow --yarn-ext-factor --yarn-orig-ctx -C -Cb -Cbd -Cd -Cr "
        "-Crb -Crd -a -b -c -cms -cram -ctk -ctkd -ctv -ctvd -ctxcp -dev -devd -dr -dt -fa -fit "
        "-fitc -fitt -hf -hfd -hff -hffv -hfr -hfrd -hfrv -hft -hfv -j -jf -l -lcd -lcs -lv -m -md "
        "-mg -mm -mmu -mu -mv -n -ncmoe -ncmoed -ngl -ngld -np -ot -otd -r -rea -s -sm -sps -t -tb "
        "-tbd -td -to -ts -ub "
    ).split()
)
# Valued options whose value is an on/off switch, bare flags in older builds.
_LLAMA_SWITCHES = frozenset({"-fa", "--flash-attn", "-fit", "--fit", "--log-colors"})
_LLAMA_SWITCHES |= {"-rea", "--reasoning"}
_LLAMA_SWITCH_VALUES = frozenset({"on", "off", "auto", "enabled", "disabled"})
_LLAMA_SWITCH_VALUES |= {"true", "false", "1", "0"}
_LLAMA_FLAGS = frozenset(
    (
        "--agent --backend-sampling --cache-idle-slots --cache-list --cache-prompt --check-tensors "
        "--completion-bash --cont-batching --context-shift --cpu-moe --cpu-moe-draft --direct-io "
        "--embd-gemma-default --embedding --embeddings --escape --fim-qwen-1.5b-default "
        "--fim-qwen-14b-spec --fim-qwen-30b-default --fim-qwen-3b-default --fim-qwen-7b-default "
        "--fim-qwen-7b-spec --gpt-oss-120b-default --gpt-oss-20b-default --help --ignore-eos "
        "--jinja --kv-offload --kv-unified --list-devices --log-disable --log-prefix "
        "--log-timestamps --log-verbose --lora-init-without-apply --metrics --mlock --mmap "
        "--mmproj-auto --mmproj-offload --models-autoload --no-agent --no-cache-idle-slots "
        "--no-cache-prompt --no-cont-batching --no-context-shift --no-direct-io --no-escape "
        "--no-host --no-jinja --no-kv-offload --no-kv-unified --no-log-prefix --no-log-timestamps "
        "--no-mmap --no-mmproj --no-mmproj-auto --no-mmproj-offload --no-models-autoload "
        "--no-op-offload --no-perf --no-prefill-assistant --no-reasoning-preserve --no-repack "
        "--no-skip-chat-parsing --no-slots --no-spec-draft-backend-sampling --no-ui "
        "--no-ui-mcp-proxy --no-warmup --no-webui --no-webui-mcp-proxy --offline --op-offload "
        "--perf --prefill-assistant --props --reasoning-preserve --repack --rerank --reranking "
        "--reuse-port --skip-chat-parsing --slots --spec-default --spec-draft-backend-sampling "
        "--spec-draft-cpu-moe --special --spm-infill --swa-full --tts-use-guide-tokens --ui "
        "--ui-mcp-proxy --usage --verbose --version --vision-gemma-12b-default "
        "--vision-gemma-4b-default --warmup --webui --webui-mcp-proxy -ag -bs -cb -cl -cmoe -cmoed "
        "-dio -e -h -kvo -kvu -ndio -nkvo -no-ag -no-kvu -nocb -nr -sp -v "
    ).split()
)


# The environment variables the llama-server rules read.
_LLAMA_ENV_NAMES = frozenset(
    n
    for names in (
        _LLAMA_HOST,
        _LLAMA_KEY_ENV,
        _LLAMA_DOWNLOAD,
        _LLAMA_VERBOSITY,
        _LLAMA_TOOLS,
        _LLAMA_PREFILL,
    )
    for n in names
    if n.startswith("LLAMA_")
)


def _loopback(host: str, *, socket: bool = False) -> bool:
    """127.0.0.0/8, ::1 or localhost; with ``socket``, also a Unix socket path, as llama-server
    reads a --host ending in .sock (Ollama does not)."""
    host = host.strip().strip("[]")
    if host.casefold() == "localhost" or (socket and host.endswith(".sock")):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _ollama_host(value: str) -> str:
    """The host part of OLLAMA_HOST (``0.0.0.0``, ``http://[::]:11434``, ``:11434``)."""
    rest = value.strip()
    rest = rest.partition("://")[2] if "://" in rest else rest
    rest = rest.split("/", 1)[0]
    if rest.startswith("["):
        return rest[1:].partition("]")[0]
    return rest.partition(":")[0] if rest.count(":") == 1 else rest


def _ollama_var(value: str) -> str:
    """An Ollama setting as Ollama reads it: spaces, then quotes, trimmed from the ends."""
    return value.strip().strip("\"'")


# Shared-hosting and public suffixes under which anyone can get a host name.
# shortcut: a short list, not the Public Suffix List; add suffixes as reports show them.
_SHARED_SUFFIXES = frozenset(
    (
        "github.io gitlab.io pages.dev workers.dev vercel.app netlify.app herokuapp.com web.app "
        "firebaseapp.com appspot.com azurewebsites.net cloudfront.net ngrok.io ngrok-free.app "
        "ngrok.app glitch.me onrender.com fly.dev repl.co replit.app trycloudflare.com "
        "blogspot.com co.uk org.uk com.au co.jp co.in com.br co.nz co.za com.cn"
    ).split()
)


def _any_origin(origin: str) -> bool:
    """An OLLAMA_ORIGINS entry a web page anyone can publish matches. Ollama's CORS matches
    one ``*`` as any text, so a ``*`` in an http(s) host (or in an entry with no scheme)
    matches attacker sites unless the text after it is ``.`` and a domain someone owns:
    ``*``, ``http://*``, ``http*``, ``http://localhost*``, ``https://*.com`` and
    ``https://*.github.io`` do; ``https://*.example.com``, ``*://localhost``,
    ``http://localhost:*`` and ``chrome-extension://*`` do not."""
    origin = origin.strip()
    if "*" not in origin:
        return False
    if origin.count("*") > 1:
        return True  # not one pattern Ollama matches as written: read as the widest
    scheme, sep, rest = origin.partition("://")
    if sep:
        if "*" in scheme:
            return False  # any scheme, the host given
        if scheme.casefold() not in ("http", "https"):
            return False  # an app or extension origin, not a web page
        host = re.split(r"[:/]", rest, maxsplit=1)[0]
        if "*" not in host:
            return False  # the port or a path
        after = host.partition("*")[2]
    else:
        after = re.split(r"[:/]", origin.partition("*")[2], maxsplit=1)[0]
    domain = after[1:].casefold().rstrip(".")
    if not after.startswith("."):
        return True  # the * reaches into the name: localhost.evil.example
    if domain == "localhost":
        return False
    return "." not in domain or domain in _SHARED_SUFFIXES


def _published_host(spec: str) -> str:
    """The host address of a docker ``-p`` spec, ``""`` (every address) when it has none."""
    spec = spec.partition("/")[0]
    if spec.startswith("["):
        return spec[1:].partition("]")[0]
    parts = spec.split(":")
    return parts[0] if len(parts) == 3 else ""


# docker/podman run's long options that take no value; any other --name without "=" may take
# the next word, so the word after it may be its value or the image.
_DOCKER_SWITCHES = frozenset(
    "--detach --interactive --tty --rm --init --privileged --read-only --publish-all "
    "--no-healthcheck --oom-kill-disable --sig-proxy --disable-content-trust --quiet --help "
    "--replace --rmi --env-host --http-proxy --read-only-tmpfs --use-api-socket".split()
)


def _verbose_level(value: str) -> bool:
    """A llama.cpp verbosity threshold that logs request bodies (>= 4), or one we can't read."""
    digits = value.strip().lstrip("0")
    return not value.strip().isdigit() or len(digits) > 1 or digits >= "4"


def _published(options: list[tuple[str, str]]) -> list[str]:
    published = [v for o, v in options if o in ("-p", "--publish", "-P")]
    return published + [""] * any(o == "--publish-all" for o, _ in options)


class _TooMany(Exception):
    """A docker line has more places its ``run`` may stand than :data:`_MAX_DOCKER_RUNS`."""


_MAX_DOCKER_RUNS = 16


def _llama_args(words: list[str]) -> tuple[list[str], list[str] | None, list[str]] | None:
    """(llama-server's arguments, docker -p specs, words not worked out) when the line runs
    llama-server: directly (specs None) or as a llama.cpp server image in ``docker run`` /
    ``podman run``. A program or image word the shell still changes (``$'llama-server'``,
    ``$IMG``) may be the server: the line is read as one, with that word reported."""
    for i, word in enumerate(words):
        if _LLAMA_SERVER.fullmatch(re.split(r"[/\\]", word)[-1]):
            return words[i + 1 :], None, []
    assigns, words = _command(words)  # sudo docker run ...
    if words and _opaque(words[0]):
        named = "llama" in _LOOSE.sub("", words[0]).lower()
        if named or _llama_signs(assigns, words[1:]):
            return words[1:], None, [words[0]]
    if words and _program(words[0]) in ("docker", "podman"):
        runs = _docker_runs(words)
        for run in runs[:_MAX_DOCKER_RUNS]:  # each reads the rest of the line again
            found = _docker_run_args(words, run)
            if found is not None:
                return found
        if len(runs) > _MAX_DOCKER_RUNS:
            raise _TooMany
    return None


# docker/podman global options (before the subcommand) that take the next word as a value,
# and those that take none. Any other option may take one: both readings are tried.
_DOCKER_GLOBAL_VALUED = frozenset(
    "--config -c --context -H --host -l --log-level --tlscacert --tlscert --tlskey "
    "--connection --url --identity --root --runroot --storage-driver --cgroup-manager".split()
)
_DOCKER_GLOBAL_SWITCHES = frozenset("-D --debug --tls --tlsverify -v --version -h --help".split())


def _docker_runs(words: list[str]) -> list[int]:
    """Where the words of ``docker [global options] run|create`` (or ``container run|create``)
    start: global options and their values are skipped, so ``docker --config run run`` reads
    the second ``run``. An unknown option may or may not take the next word: both are tried."""
    starts: list[int] = []
    todo, seen = [1], set()
    while todo:
        i = todo.pop()
        if i >= len(words) or i in seen:
            continue
        seen.add(i)
        word = words[i]
        if word in ("run", "create"):  # docker create ... then docker start: the same container
            starts.append(i + 1)
        elif word == "container" and words[i + 1 : i + 2] in (["run"], ["create"]):
            starts.append(i + 2)
        elif not word.startswith("-"):
            continue  # another subcommand (docker start, docker ps)
        elif "=" in word or word in _DOCKER_GLOBAL_SWITCHES:
            todo.append(i + 1)
        elif word in _DOCKER_GLOBAL_VALUED:
            todo.append(i + 2)
        else:
            todo += [i + 1, i + 2]
    return sorted(starts)


def _docker_run_args(
    words: list[str], run: int
) -> tuple[list[str], list[str] | None, list[str]] | None:
    """_llama_args for the docker run words starting at ``run``."""
    # The image is docker run's first positional word; the words after it are the
    # container's command. A word after a --name docker may read as a value is also
    # taken as the image when it is one.
    parsed = _docker_parse(words[run:])
    unread: list[str] = []
    for k, (name, value, index) in enumerate(parsed):
        if name:
            continue
        if _LLAMA_IMAGE.fullmatch(value):
            options = [(o, v) for o, v, _ in parsed[:k]]
            unread += [v for o, v in options if not o and _opaque(v)]
            return words[run + index + 1 :], _published(options), list(dict.fromkeys(unread))
        if _opaque(value):
            unread.append(value)
            continue  # $'-p' may be an option: the word after it may still be the image
        option, given, _ = parsed[k - 1] if k else ("", "", 0)
        if _opaque(given) and not option:
            continue  # the value of $'-p' 8080:8080
        if not option.startswith("--") or given or option in _DOCKER_SWITCHES:
            break
    # The image is not worked out (docker run -p 8080:8080 $IMG): fail closed if published.
    options = [(o, v) for o, v, _ in parsed]
    if unread and _published(options):
        return [], _published(options), unread
    return None


# Options and settings only llama-server (llama.cpp) reads, so an opaque program word with
# one of them ("$S" --api-key-file /k) is read as llama-server.
# shortcut: a fixed list of llama.cpp-only names; a launch using only generic options
# ("$CMD --host 0.0.0.0 --port 8080") is not read as llama-server.
_LLAMA_SIGNS = frozenset(
    "--api-key-file --no-prefill-assistant --prefill-assistant -ngl --n-gpu-layers --gpu-layers "
    "--mmproj --mmproj-url -mmu -hf -hfr --hf-repo -hff --hf-file --jinja --chat-template-file "
    "-ctk -ctv --cache-type-k --cache-type-v -ncmoe --n-cpu-moe --cpu-moe -ot --override-tensor "
    "--models-dir --models-preset --ui-mcp-proxy --webui-mcp-proxy --no-webui".split()
)


def _llama_signs(assigns: list[str], args: list[str]) -> bool:
    """Whether a line's NAME=value prefixes or arguments carry a llama-server-only sign: an
    option in _LLAMA_SIGNS, a .gguf model file, or a LLAMA_ARG_* / LLAMA_API_KEY setting."""
    if any(a.upper().startswith(("LLAMA_ARG_", "LLAMA_API_KEY")) for a in assigns):
        return True
    previous = ""
    for word in args:
        name, eq, _ = word.partition("=")
        name = name.replace("_", "-") if name.startswith("--") else name
        if name in _LLAMA_SIGNS:
            return True
        # A .gguf model as an option's value: -m m.gguf, --model=m.gguf.
        if word.casefold().endswith(".gguf") and (eq or previous.startswith("-")):
            return True
        previous = word
    return False


def _llama_opts(
    args: list[str], env: Mapping[str, list[str]], unknown_valued: bool
) -> tuple[_Env, list[str], list[str]]:
    """llama-server's options as name -> values, the options it does not know, and the words
    not worked out in an option's place. ``unknown_valued`` decides whether an unknown option
    takes the next word."""
    opts: _Env = {k: list(env[k]) for k in _LLAMA_ENV_NAMES if env.get(k)}
    unknown: list[str] = []
    unread: list[str] = []
    i = 0
    while i < len(args):
        word, i = args[i], i + 1
        if _opaque(word):
            unread.append(word)  # $'--host', --{host,x}=: a value is skipped before here
        name, eq, value = word.partition("=")
        if not name.startswith("-"):
            continue
        if name.startswith("--"):
            name = name.replace("_", "-")  # llama.cpp reads --api_key as --api-key
        known = name in _LLAMA_VALUED or name in _LLAMA_FLAGS
        if not known:
            unknown.append(name)
        if eq:
            pass
        elif name in _LLAMA_SWITCHES:
            # Older builds (and tutorials) use these as bare flags: a value only if it is one.
            if i < len(args) and args[i].casefold() in _LLAMA_SWITCH_VALUES:
                value, i = args[i], i + 1
        elif name in _LLAMA_VALUED or (unknown_valued and not known):
            value = args[i] if i < len(args) else ""
            i += 2 if name == "--control-vector-layer-range" else 1
        opts.setdefault(name, []).append(value)
    return opts, unknown, unread


def _llama_findings(
    args: list[str],
    published: list[str] | None,
    env: Mapping[str, list[str]],
    unread: Iterable[str] = (),
) -> Iterator[str]:
    opts, unknown, odd = _llama_opts(args, env, unknown_valued=False)
    other_opts, _, other_odd = _llama_opts(args, env, unknown_valued=True)
    # Reported when no reading of the unknown options makes the word a value.
    both = set(other_odd)
    unread = [*unread, *(w for w in odd if w in both)]
    if unread:
        yield (
            f"llama-server line holds {show(' '.join(dict.fromkeys(unread)), 60)}: an escape, "
            "expansion or variable agentsec does not work out, in the place of the program, "
            "image or an option, so what runs and with which options is unknown. Write it plainly"
        )
    found = dict.fromkeys(_llama_rules(opts, published))
    if unknown:
        other = dict.fromkeys(_llama_rules(other_opts, published))
        if other.keys() != found.keys():
            yield (
                f"llama-server {show(' '.join(dict.fromkeys(unknown)), 60)} is not an option "
                "agentsec knows: whether it takes the next word as its value changes what the "
                "rest of the line does, so the line is ambiguous and both readings are reported"
            )
            found.update(other)
    yield from found


def _llama_rules(opts: _Env, published: list[str] | None) -> Iterator[str]:
    shared = False  # others can reach it: then prefill is theirs to use
    if published is None:
        # --host takes a comma-separated list; any address beyond loopback exposes the server.
        for flag in _LLAMA_HOST:
            hosts = [h for v in opts.get(flag, []) for h in v.split(",")]
            bad = [h for h in hosts if not _loopback(h, socket=True)]
            if bad:
                shared = True
                yield (
                    f"llama-server {flag} {show(','.join(bad), 60)} listens beyond this "
                    "machine: anyone who reaches the port can use the model. Bind 127.0.0.1"
                )
    else:
        # In a container the server must listen on the container's address; what decides
        # who reaches it is the published port.
        bad = [p for p in published if not _loopback(_published_host(p))]
        if bad:
            shared = True
            yield (
                f"llama-server container publishes {show(','.join(bad) or '-P', 60)} beyond "
                "this machine: anyone who reaches the port can use the model. Publish on "
                "127.0.0.1 (-p 127.0.0.1:8080:8080)"
            )
    # A flag overrides its environment form; an empty key (--api-key=) is no key.
    keys = [v for f in _LLAMA_KEY_FLAGS for v in opts.get(f, [])]
    keys = keys or [v for e in _LLAMA_KEY_ENV for v in opts.get(e, [])]
    if not keys or not all(k.strip() for k in keys):
        yield (
            "llama-server runs without a non-empty --api-key or --api-key-file: any process or "
            "web page that reaches its port can use the model"
        )
    for flag in (f for f in _LLAMA_DOWNLOAD if f in opts):
        yield (
            f"llama-server {flag} downloads a model at start: an unreviewed file it parses "
            "before anything checks it. Download it once, record its SHA-256, check the hash "
            "before each start and pass the file with -m"
        )
    for flag in _LLAMA_TOOLS:
        values = opts.get(flag, [])
        if flag.startswith("LLAMA_"):
            values = [v for v in values if v.strip().casefold() not in _LLAMA_FALSE]
        if values:
            yield (
                f"llama-server {flag} turns on its server-side agent tools (shell commands, "
                "file writes) or the web UI's MCP CORS proxy: whoever reaches the port, or any "
                "text the model reads, can drive them"
            )
    env_off = all(
        v.strip().casefold() in _LLAMA_FALSE for v in opts.get("LLAMA_ARG_PREFILL_ASSISTANT", ["1"])
    )
    if shared and (
        "--prefill-assistant" in opts or not ("--no-prefill-assistant" in opts or env_off)
    ):
        yield (
            "llama-server prefills the assistant (the default): a request whose last message "
            "is the assistant's has the model continue text the caller wrote, which steers "
            "it past its refusals (sockpuppeting) for anyone who reaches the port. Pass "
            "--no-prefill-assistant"
        )
    verbosity = [f for f in _LLAMA_VERBOSITY if any(_verbose_level(v) for v in opts.get(f, []))]
    for flag in [*(f for f in _LLAMA_VERBOSE if f in opts), *verbosity]:
        yield (
            f"llama-server {flag} logs requests and responses in full: prompts, tool output "
            "and any secrets in them end up in the log"
        )


def _merge(*envs: Mapping[str, list[str]]) -> _Env:
    """The union of ``envs``: every value each name has in any of them."""
    merged: _Env = {}
    for env in envs:
        for n, values in env.items():
            merged.setdefault(n, []).extend(values)
    return {n: list(dict.fromkeys(values)) for n, values in merged.items()}


# What one file's llama-server lines may spend on settings they share with other lines, which
# every such line is checked with: the file's and the entry's environment, an earlier `export`
# and the variables before a shell launcher. See _cost.
_SHARED_BUDGET = 2_000_000


class _FileState:
    """The file's ``env`` settings llama-server reads, and what is left of its budget."""

    def __init__(self, file_env: Any) -> None:
        env: _Env = {}
        _env_values(file_env if isinstance(file_env, Mapping) else {}, env)
        self.env = _llama_env(env)
        self.left = _SHARED_BUDGET


def _cost(values: Iterable[str]) -> int:
    """Characters, and more for each item of a list: every address in it is parsed."""
    return sum(10 + len(v) + 10 * v.count(",") for v in values)


def _llama_env(env: Mapping[str, list[str]]) -> _Env:
    return {n: list(dict.fromkeys(env[n])) for n in _LLAMA_ENV_NAMES if n in env}


def _check_model_servers(scan: ConfigScan, item: str, keyed: Any, file_env: Any) -> None:
    """Flag a llama-server that listens beyond loopback, takes no API key, downloads its model
    at start or logs prompts in full, and an Ollama listening beyond loopback or open to every
    web origin. Read from the entry's command lines and environment, never run."""
    env: _Env = {}
    _env_values(keyed, env)
    # Claude Code's settings "env" also reaches the commands its hooks start.
    if scan._servers is None:
        scan._servers = _FileState(file_env)
    file: _FileState = scan._servers
    llama_own = _llama_env(env)  # before the lines below add to env
    llama_shared: _Env | None = None  # merged with the file's at the first server line
    cost = 0
    details: dict[str, None] = {}
    # A carried assignment (export X=1) holds for the entry's later lines; X=1 cmd for cmd
    # only. Every value that may hold is checked (a subshell's export can't hide an outer one):
    # each carried value once, at the next server line, plus the latest, so this stays linear.
    latest: dict[str, str] = {}
    pending: _Env = {}
    for words, scope in _command_lines(keyed):
        own, carried = _assignments(words, env)
        for n, values in carried.items():
            if n in _LLAMA_ENV_NAMES:
                pending.setdefault(n, []).extend(values)
                latest[n] = values[-1]
        try:
            found = _llama_args(words)
        except _TooMany:
            details[
                f"docker line can be read in over {_MAX_DOCKER_RUNS} ways (options agentsec does "
                "not know before run): not checked for a llama-server. Write it plainly"
            ] = None
            continue
        if found is not None:
            if llama_shared is None and file.left >= 0:
                cost = _cost(v for e in (llama_own, file.env) for vs in e.values() for v in vs)
            if file.left >= 0:
                file.left -= cost + _cost(latest.values())
                file.left -= _cost(v for n in _LLAMA_ENV_NAMES for v in scope.get(n, []))
            if file.left < 0:
                details[
                    "llama-server lines and the LLAMA_* settings they share are too many to "
                    "check together: the rest of this file's lines are not checked"
                ] = None
                continue
            if llama_shared is None:
                llama_shared = _merge(llama_own, file.env)
            args, published, unread = found
            if published is None:  # every NAME=value before llama-server, whatever wraps it
                before = words[: len(words) - len(args) - 1]
                own = _merge(own, _env_of([w for w in before if _ASSIGNMENT.fullmatch(w)]))
            own = {n: own.get(n, []) + scope.get(n, []) for n in _LLAMA_ENV_NAMES}
            line_env = _merge(llama_shared, own, pending, {n: [v] for n, v in latest.items()})
            pending = {}
            details.update(dict.fromkeys(_llama_findings(args, published, line_env, unread)))
    for host in env.get("OLLAMA_HOST", []):
        if _ollama_var(host) and not _loopback(_ollama_host(_ollama_var(host))):
            details[
                f"OLLAMA_HOST {show(host, 60)} makes Ollama listen beyond this machine: it has "
                "no authentication, so anyone who reaches the port can use, pull and delete "
                "models. Use 127.0.0.1"
            ] = None
    for value in env.get("OLLAMA_ORIGINS", []):
        if wild := [o.strip() for o in _ollama_var(value).split(",") if _any_origin(o)]:
            details[
                f"OLLAMA_ORIGINS {show(','.join(wild), 60)} matches web origins anyone can "
                "set up: any such page the user opens can call the local Ollama API"
            ] = None
    scan.findings += [ConfigFinding(item, "modelserver", d) for d in details]
