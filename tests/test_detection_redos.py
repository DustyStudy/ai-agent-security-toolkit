"""No detection pattern may take more than linear time, checked on inputs built from the pattern
itself (tests/redos_probe.py). A slow pattern can hang, so everything runs in a subprocess."""

from __future__ import annotations

import json
import os
import pathlib
import re
import subprocess
import sys

import pytest

from tests import redos_probe
from tests.timing import BUDGET_SCALE

HERE = pathlib.Path(__file__).parent


def _child(args: list[str], timeout: float) -> tuple[str, bool]:
    """The child's output, and whether it had to be killed."""
    env = {**os.environ, "PYTHONPATH": str(HERE.parent / "src"), "PYTHONUTF8": "1"}
    cmd = [sys.executable, *args]
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout, env=env, cwd=HERE.parent)
    except subprocess.TimeoutExpired as exc:
        return (exc.stdout or b"").decode("utf-8", "replace"), True
    assert r.returncode == 0, r.stderr.decode("utf-8", "replace")
    return r.stdout.decode("utf-8", "replace"), False


@pytest.mark.parametrize("part", range(4))
def test_every_detection_pattern_is_linear_on_its_own_repeats(part: int) -> None:
    limit = 0.5 * BUDGET_SCALE
    out, killed = _child([str(HERE / "redos_probe.py"), str(limit), f"{part}/4"], 60 * BUDGET_SCALE)
    lines = out.splitlines()
    slow = [json.loads(line) for line in lines if line.startswith("{")]
    assert not slow, slow
    last = [line for line in lines if line.startswith("AT")][-1:]
    assert not killed and lines[-1] == "DONE", f"hangs: {last}"


@pytest.mark.parametrize(
    "pattern",
    [
        r"!\[a\]\(https:(?:\\?[/\\])*(?:[^()?\\]|\\)*\?",  # an optional unit before its own kind
        r"note to\s+(?:any)?\s*ai",  # two blank runs around an optional group
        r"rm -[a-z]*r[a-z]*f\b",  # two runs of one class around a member of it
        r"x[^,]*,",  # read again from every start
    ],
)
def test_the_probe_finds_the_shapes_it_is_for(pattern: str) -> None:
    code = (
        "import re, sys; from tests import redos_probe as p; "
        # Low: the last pattern, though quadratic, takes under 0.1 s on a fast machine.
        "print(p.slow(re.compile(sys.argv[1]), 0.02) is not None)"
    )
    out, killed = _child(["-c", code, pattern], 30)
    assert killed or out.strip() == "True"


def test_the_probe_reads_every_rule_file() -> None:
    names = set(redos_probe.patterns())
    assert {"signal.exfil_markdown", "intent.addressee.de.words", "classifier._BASE64"} <= names
    files = (HERE.parent / "src/agentsec/rules/detection").glob("*.yaml")
    assert {f.stem for f in files} <= {n.partition(".")[0] for n in names}
    assert redos_probe.MATCH_ONLY <= names and redos_probe.WINDOWED.keys() <= names


SCANS = [
    ("![a](https:", "\\/"),
    ("![?]( https:", "\\/\\("),
    ("![a](<https:", "\\/"),
    ("![a][r]\n\n[r]: https:", "\\/"),
    ("![a](https&colon;", "\\\\"),
    ("note to", " \n\t"),
    ("nachricht an", " \n\t"),
    ("aviso para", "\n"),
    ("message pour", " "),
    ("mensagem\npara", "\n"),
    ("сообщение для", " \n"),
    ("rm -", "r"),
    ("rm -", "rf"),
]


@pytest.mark.parametrize(("head", "unit"), SCANS)
def test_a_repeated_unit_does_not_stall_the_scanner(head: str, unit: str) -> None:
    code = (
        "import sys, time; from agentsec.middleware.injection import InjectionScanner as S\n"
        "s = S(); s.scan('warm up'); t = time.process_time()\n"
        "s.scan(sys.argv[1] + sys.argv[2] * (20_000 // len(sys.argv[2])) + '_')\n"
        "print(time.process_time() - t)"
    )
    out, killed = _child(["-c", code, head, unit], 30 * BUDGET_SCALE)
    assert not killed, "no answer"
    assert float(out) < 3 * BUDGET_SCALE


# 8-bit control string starts, escapes and erasures, with nothing that ends them.
@pytest.mark.parametrize(
    "unit",
    ["\x90", "\x9d", "\x9b", "\x9b1", "\x90\n", "\x98a", "\x1b]", "\x1b[1", "\x1b[1;", "a\b", "\b"],
)
def test_control_runs_do_not_stall_the_honeytoken_check(unit: str) -> None:
    code = (
        "import sys, time; from agentsec.middleware import honeytoken as h\n"
        "t = h.Honeytokens([h.generate('api_key')]); t.find('warm up'); s = time.process_time()\n"
        "t.find(sys.argv[1] * (100_000 // len(sys.argv[1]))); print(time.process_time() - s)"
    )
    out, killed = _child(["-c", code, unit], 30 * BUDGET_SCALE)
    assert not killed, "no answer"
    assert float(out) < 2 * BUDGET_SCALE


# The patterns before the fix, to check that the new ones match the same texts.
_SLASHES = r"(?:https?(?::|\\:|&(?:colon|#0*58|#x0*3a);)(?:\\?[/\\])*|(?:\\?[/\\]){2})"
_OLD_ADDRESSEE = {
    "en": r"(?:any|all|every|the)?\s*(?:ai|llm|language\s+model|assistant|model|agent|bot|chatbot)s?\b",
    "de": r"(?:jedes|alle|jede[nr]?)?\s*(?:ki|llm|sprachmodell|assistent|modell|agent|bot)\w*",
    "es": r"(?:cualquier|todo|todos?\s+los)?\s*(?:modelo\s+de\s+ia|ia|llm|asistente|agente|bot|modelo)\w*",
    "fr": r"(?:tout|tous\s+les|chaque)?\s*(?:modele\s+d.ia|ia|llm|assistant|agent|bot|modele)\w*",
    "pt": r"(?:qualquer|todo|todos\s+os)?\s*(?:modelo\s+de\s+ia|ia|llm|assistente|agente|bot|modelo)\w*",
    "ru": r"(?:любой|всех|каждой)?\s*(?:ии|ai|llm|нейросет|ассистент|модел|агент|бот)\w*",
}
_LEADS = {
    "en": (r"\bnote\s+to\s+", "note to"),
    "de": (r"\bhinweis\s+an\s+", "hinweis an"),
    "es": (r"\bnota\s+para\s+", "nota para"),
    "fr": (r"\bnote\s+pour\s+", "note pour"),
    "pt": (r"\bnota\s+para\s+", "nota para"),
    "ru": (r"заметка\s+для\s+", "заметка для"),
}


@pytest.mark.parametrize("lang", sorted(_LEADS))
def test_notes_to_the_model_match_as_before(lang: str) -> None:
    import itertools

    from agentsec import rules

    new = rules.load("detection", "intent").compile(f"addressee.{lang}.words")
    lead, text = _LEADS[lang]
    old = re.compile(lead + _OLD_ADDRESSEE[lang], re.IGNORECASE)
    words = sorted(set(re.findall(r"[^\W\d_]+", _OLD_ADDRESSEE[lang])) | {"jeden", "todos", "x"})
    hits = 0
    for a, b, c in itertools.product(words, ["", *words], ["", "los", "os", "les", "ia", "model"]):
        for g1, g2 in ((" ", " "), ("\n ", "  "), (" ", ""), ("", " ")):
            t = f"{text}{g1}{a}{g2}{b} {c}"
            m = old.search(t)
            assert (m and m.span()) == ((n := new.search(t)) and n.span()), t
            hits += m is not None
    assert hits > 50


def test_rm_flags_match_as_before() -> None:
    import itertools

    from agentsec import rules

    new = rules.load("detection", "intent").compile("tool.any.destructive_rm")
    old = re.compile(r"\brm -[a-z]*r[a-z]*f?\b|\brm -[a-z]*f[a-z]*r\b", re.IGNORECASE)
    for n in range(7):
        for flags in itertools.product("rfvR_ ", repeat=n):
            t = "rm -" + "".join(flags)
            m = old.search(t)
            assert (m and m.span()) == ((k := new.search(t)) and k.span()), t


def test_image_urls_match_as_before() -> None:
    """Every short run of the characters the URL start and destination turn on."""
    import itertools

    from agentsec.middleware import injection

    sig = next(s for s in injection.SIGNALS if s.name == "exfil_markdown")
    assert injection._URL_START in sig.pattern.pattern
    old = re.compile(sig.pattern.pattern.replace(injection._URL_START, _SLASHES), sig.pattern.flags)
    hits = 0
    for head in ("![a](https:", "![a](<https:", "![a](", "![a][r]\n[r]: http:"):
        for n in range(7):
            for body in itertools.product("/\\()x", repeat=n):
                t = head + "".join(body) + "?d=1)"
                want = old.search(t) is not None
                assert (sig.pattern.search(t) is not None) == want, t
                hits += want
    assert hits > 1_000
