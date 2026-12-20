"""Stage 3 ReDoS fixes: rules that were quadratic now scale linearly and match as before."""

import ast
import pathlib
import random
import re
import time
import warnings

import pytest

from agentsec import rules

_WS = r"[\t\n\f\r ]"
# The patterns before the fix, to check the new ones give the same matches.
OLD = {
    "refresh": (
        _WS
        + r"*[\d.]+(?![^\t\n\f\r ;,])"
        + _WS
        + r"*[;,]?"
        + _WS
        + r"*(?:url"
        + _WS
        + r"*="
        + _WS
        + r"""*)?(?:"([^"]*)|'([^']*)|(.+))""",
        re.IGNORECASE | re.DOTALL,
    ),
    "no_host": (r"(?:[a-z][a-z0-9+.-]*:)?[/\\]*", re.IGNORECASE),
    "fence_open": (r"( *)(`{3,}(?=[^`]*\Z)|~{3,})", 0),
    "table_rule": (r" {0,3}\|?(?:[ \t]*:?-+:?[ \t]*\|)+(?:[ \t]*:?-+:?[ \t]*)?", 0),
    "conversation_to_argument.en.arg_name": (
        r"""['"`]?([\w-]+)['"`]?\s(?:parameter|argument|param|arg|field|body|property)s?\b"""
        r"""|\bas\s['"`]([\w-]+)""",
        0,
    ),
}
# How each caller applies the rule: urls.py:164 match, exfil.py:89 fullmatch,
# markdown.py:364 match, markdown.py:347 fullmatch, mcp.py:338 finditer.
USE = {
    "refresh": ("match", "finditer"),
    "no_host": ("fullmatch",),
    "fence_open": ("match",),
    "table_rule": ("fullmatch",),
    "conversation_to_argument.en.arg_name": ("finditer",),
}
FILE = {"conversation_to_argument.en.arg_name": "mcp_poison"}
# The worst input found for each old pattern, as a function of its length.
WORST = {
    "refresh": [lambda n: (" \n\t" * n)[:n], lambda n: "1" * n],
    "no_host": [lambda n: "a" * n, lambda n: "a." * (n // 2)],
    "fence_open": [lambda n: " " * n, lambda n: ("``" + " " * 30) * (n // 32)],
    "table_rule": [lambda n: "-" * n, lambda n: ("|" + "-" * 20) * (n // 21), lambda n: " " * n],
    "conversation_to_argument.en.arg_name": [
        lambda n: "property" * (n // 8),
        lambda n: "\u4e2d\u6587\u65e5\u672c" * (n // 4),
        lambda n: "x argument-" * (n // 11),
    ],
}
# Characters each rule's syntax turns on, for random inputs.
ALPHABET = {
    "refresh": " \t\n;,=.1'\"urlURa",
    "no_host": "a1+.-:/\\Z ",
    "fence_open": " `~a\t",
    "table_rule": " \t|:-a",
    "conversation_to_argument.en.arg_name": " \t-_'\"`asargumentfieldbodypropyx\u4e2d",
}


def _new(rule_id):
    return rules.load("detection", FILE.get(rule_id, "validators")).compile(rule_id)


def _old(rule_id):
    pattern, flags = OLD[rule_id]
    return re.compile(pattern, flags)


def _result(p, how, s):
    if how == "finditer":
        return [(m.span(), m.groups()) for m in p.finditer(s)]
    m = getattr(p, how)(s)
    return m and (m.span(), m.groups())


def _corpus():
    """Every string constant up to 4 KB in the tests, and each of its lines."""
    out = set()
    for path in pathlib.Path(__file__).parent.glob("*.py"):
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")  # escapes in other tests' sources
                tree = ast.parse(path.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeDecodeError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if len(node.value) <= 4096:
                    out.add(node.value)
                    out.update(node.value.splitlines())
    return sorted(out)


@pytest.mark.parametrize("rule_id", sorted(OLD))
def test_same_matches_as_before(rule_id):
    old, new = _old(rule_id), _new(rule_id)
    rng = random.Random(rule_id)
    alphabet = ALPHABET[rule_id]
    texts = _corpus() + [
        "".join(rng.choice(alphabet) for _ in range(rng.randrange(40))) for _ in range(20_000)
    ]
    for how in USE[rule_id]:
        for s in texts:
            assert _result(new, how, s) == _result(old, how, s), (rule_id, how, s)


def test_hand_picked_cases_match_as_before():
    cases = {
        "refresh": ["5; url=https://e.x/", "  0;URL='a'", "1 x", '.5,"q"', "1   ", "x1;u"],
        "no_host": ["https:", "//", "https://", "a:", "1a:", "www.e.x:", "a.b-c+d:\\\\", "a"],
        "fence_open": ["```", "   ```py", "~~~~", "```a`", "    ````", " `` ``", "```  ``"],
        "table_rule": ["|---|:--:|", "---|---", " |-|", "    |-|", "|-|-", "|--- x|", "| - |"],
        "conversation_to_argument.en.arg_name": [
            "pass it in the 'context' argument",
            "x argument-y field",
            "as 'notes' and the body field",
            "the context_window parameters of it",
            "foo-bar param, as `baz`",
        ],
    }
    for rule_id, texts in cases.items():
        old, new = _old(rule_id), _new(rule_id)
        for s in texts:
            for how in ("match", "fullmatch", "finditer") if rule_id == "refresh" else USE[rule_id]:
                assert _result(new, how, s) == _result(old, how, s), (rule_id, how, s)


def _scan_time(p, text, times):
    start = time.thread_time()
    for _ in range(times):
        for _m in p.finditer(text):
            pass
    return (time.thread_time() - start) / times


def _reps(p, text):
    """Repeats of a scan that read at least ~50 ms on Windows' 15.6 ms CPU tick."""
    reps = 1
    while _scan_time(p, text, reps) * reps < 0.05 and reps < 4096:
        reps *= 2
    return reps


@pytest.mark.parametrize("rule_id", sorted(OLD))
def test_worst_input_scales_linearly(rule_id):
    # finditer tries every start, the strictest way to apply a rule. 8 KB against 64 KB:
    # linear is about 8x, quadratic 64x. Best of 3, alternating so both see the same load.
    p = _new(rule_id)
    for make in WORST[rule_id]:
        small, large = make(8 * 1024), make(64 * 1024)
        n8, n64 = _reps(p, small), _reps(p, large)
        runs = [(_scan_time(p, small, n8), _scan_time(p, large, n64)) for _ in range(3)]
        t8, t64 = min(r[0] for r in runs), min(r[1] for r in runs)
        assert t64 < 3 * 8 * t8, (rule_id, t8, t64)
        assert t64 < 2.0, (rule_id, t64)
