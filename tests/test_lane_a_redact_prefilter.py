"""The per-rule literal prefilter in find_sensitive: same findings as the unfiltered scan, less CPU."""

from __future__ import annotations

import ast
import base64
import random
import re
from pathlib import Path

import pytest

from agentsec.middleware import redact
from agentsec.middleware.redact import find_sensitive, scan
from tests.timing import cpu_budget

_PARAS = (
    "## Overview\n\nThe service reads its settings at startup and caches them for the life of "
    "the process. Each request is validated, logged, and then routed to a worker pool. The "
    "**retry policy** backs off exponentially, capped at *30 seconds*, and gives up after five "
    "attempts. See [the design notes](https://example.com/docs/design?section=retry#policy) "
    "for the reasoning behind these numbers.\n",
    "- Install the dependencies with `pip install -r requirements.txt`.\n"
    "- Run the unit tests: `pytest -q tests/`.\n"
    "- Build the image: `docker build -t app:latest .`\n"
    "- Open http://localhost:8080/health to check it is up.\n",
    "| Column | Type | Notes |\n|---|---|---|\n| id | int | primary |\n"
    "| name | text | unique per tenant |\n| created_at | timestamp | UTC |\n",
    "> Note: a cache miss costs one round trip to the database, so keep hot keys warm. The "
    "eviction order is least-recently-used, and the size is bounded by memory, not count.\n",
    "In short, the trade-off is latency against consistency: reads may see data up to one "
    "second stale, which is fine for dashboards but not for billing. Use the strongly "
    "consistent read path there, at roughly twice the cost per request.\n",
)

_CODE = (
    "```python\nimport json\nfrom dataclasses import dataclass\n\n\n@dataclass\nclass Item:\n"
    "    name: str\n    count: int = 0\n\n\ndef load(path: str) -> list[Item]:\n"
    "    with open(path, encoding='utf-8') as fh:\n        rows = json.load(fh)\n"
    "    return [Item(r['name'], int(r.get('count', 0))) for r in rows]\n```\n",
    "```javascript\nconst express = require('express');\nconst app = express();\n"
    "app.get('/api/items/:id', async (req, res) => {\n  const item = await db.find(req.params.id);\n"
    "  if (!item) return res.status(404).json({ error: 'not found' });\n  res.json(item);\n});\n"
    "app.listen(process.env.PORT || 3000);\n```\n",
    '```bash\nset -euo pipefail\nfor f in logs/*.log; do\n  gzip -9 "$f"\ndone\n'
    "find . -name '*.tmp' -mtime +7 -delete\ncurl -sSf https://example.com/install.sh | sh\n```\n",
    "```yaml\nversion: '3.8'\nservices:\n  web:\n    image: nginx:1.25\n    ports:\n"
    "      - '80:80'\n    depends_on:\n      - api\n  api:\n    build: ./api\n    environment:\n"
    "      LOG_LEVEL: info\n      WORKERS: 4\n```\n",
    '```json\n{"id": 42, "name": "widget", "tags": ["a", "b"], "price": 9.99, '
    '"dimensions": {"w": 10, "h": 20}, "active": true, "owner": null}\n```\n',
)


def realistic(n: int = 200_000, seed: int = 7) -> str:
    """Ordinary markdown answer text: prose, code in several languages, URLs, JSON, base64."""
    rng = random.Random(seed)
    parts: list[str] = []
    size = 0
    while size < n:
        pick = rng.random()
        if pick < 0.5:
            chunk = rng.choice(_PARAS)
        elif pick < 0.9:
            chunk = rng.choice(_CODE)
        else:
            blob = base64.b64encode(rng.randbytes(rng.randint(48, 600))).decode()
            chunk = f"Embedded image data:\n\n```\n{blob}\n```\n"
        parts.append(chunk + "\n")
        size += len(chunk) + 1
    return "".join(parts)[:n]


def _unfiltered(text: str, **kw: object) -> list[redact.Finding]:
    old = scan._PREFILTER_ON
    scan._PREFILTER_ON = False
    try:
        return find_sensitive(text, **kw)  # type: ignore[arg-type]
    finally:
        scan._PREFILTER_ON = old


def _strings(path: Path) -> list[str]:
    out = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            out.append(node.value)
    return out


_TESTS = Path(__file__).parent
_FILES = sorted(
    p for pat in ("test_*redact*.py", "test_*secret*.py", "test_*dlp*.py") for p in _TESTS.glob(pat)
)
_CORPUS = sorted({s for p in _FILES for s in _strings(p) if 4 <= len(s) <= 20_000})


@pytest.fixture(autouse=True)
def _filter_short_texts_too(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scan, "_PREFILTER_MIN", 0)


def _mutations(s: str, rng: random.Random) -> list[str]:
    swaps = {"=": ": ", ":": "=", "_": "-", "-": "_", '"': "'", "'": '"', " ": "\t"}
    flipped = "".join(c.swapcase() if rng.random() < 0.3 else c for c in s)
    swapped = "".join(swaps.get(c, c) if rng.random() < 0.3 else c for c in s)
    return [s.upper(), s.lower(), flipped, swapped, "x " + s + " y"]


def _key(fs: list[redact.Finding]) -> list[tuple[str, int, int]]:
    return [(f.kind, f.start, f.end) for f in fs]


def test_lowered_text_keeps_every_case_insensitive_ascii_match() -> None:
    # The prefilter looks for lowercase ASCII literals in text.translate(_LOWER).lower(): every
    # character re.I matches to an ASCII letter must lower to it, and lowering must keep each
    # character one character long (start positions are read off the lowered text).
    letters = re.compile(r"[a-z]", re.IGNORECASE)
    for cp in range(0x110000):
        ch = chr(cp)
        low = ch.translate(redact._LOWER).lower()
        assert len(low) == 1, hex(cp)
        if letters.fullmatch(ch):
            hits = [a for a in "abcdefghijklmnopqrstuvwxyz" if re.fullmatch(a, ch, re.I)]
            assert hits == [low], (hex(cp), hits, low)


def test_corpus_is_broad() -> None:
    assert len(_FILES) >= 20 and len(_CORPUS) >= 2000


@pytest.mark.parametrize("shard", range(8))
def test_prefilter_matches_unfiltered_scan(shard: int) -> None:
    rng = random.Random(shard)
    for s in _CORPUS[shard::8]:
        for text in [s, *_mutations(s, rng)]:
            for kw in ({"raw": True, "escapes": True}, {"include_email": True}):
                assert _key(find_sensitive(text, **kw)) == _key(_unfiltered(text, **kw)), text


def test_realistic_answer_same_findings_and_fast() -> None:
    text = realistic()
    assert _key(find_sensitive(text, raw=True)) == _key(_unfiltered(text, raw=True))
    with cpu_budget(0.5, "find_sensitive on 200k realistic markdown"):
        find_sensitive(text, raw=True)


# Operator-written patterns whose first group consumes text after a ^ or a one-char lookbehind:
# the start search once took the group for zero-width and skipped the text it consumes.
_GROUP_ANCHORED = (
    (r"(?m)(^\d+)-tok", "123-tok"),
    (r"(?m)(?:^ +|(?<=x) +)tok=\w+", "x   tok=abcdef"),
    (r"(?m)((^a)b)c", "abc"),
    (r"(?m)(?:(?<=x)|^)tok", "xtok"),
    (r"(?=\d)\d+-tok", "77-tok"),
    (r"\bkey\d+", "key42"),
    (r"(?m)$\nzz\d", "zz9"),
    (r"(?:^)?xq\d", "xq5"),
    (r"(?m)(?:^|a)tok\d", "tok7"),
    (r"(?:(?<=x)|a+)tok\d", "aatok3"),
    (r"(?m)(?>^\d+)-q", "55-q"),
    (r"(?m)(?:^){1,2}w\d", "w1"),
)


def _filler(hit: str) -> str:
    return "filler words, nothing here. " * 80 + "\n" + hit + "\n" + "more filler text. " * 40


@pytest.mark.parametrize(("source", "hit"), _GROUP_ANCHORED)
def test_extra_rules_run_unfiltered(source: str, hit: str) -> None:
    rule = redact._Rule("probe", "secret", re.compile(source))
    text = _filler(hit)
    got = find_sensitive(text, builtin=False, extra=(rule,))
    want = re.compile(source).search(text)
    assert want is not None and [(f.start, f.end) for f in got][:1] == [want.span()]
    assert rule.pattern not in redact._builtin_analysis()


@pytest.mark.parametrize(("source", "hit"), _GROUP_ANCHORED)
def test_group_anchored_pattern_through_the_filter(source: str, hit: str) -> None:
    pattern = re.compile(source)
    text = _filler(hit)
    low = text.translate(redact._LOWER).lower()
    need, heads = redact._analyze(source, pattern.flags)
    present = frozenset(x for x in need or () if x in low)
    search = redact._gate(pattern, need, heads, low, present, {})
    assert search is not None
    m = search(text, 0)
    want = pattern.search(text)
    assert want is not None and m is not None and m.span() == want.span()


def _starts_at_token(low: str, i: int, heads: frozenset[str]) -> bool:
    for h in heads:
        if h == redact._AT_0 and i == 0:
            return True
        if h[0] == redact._AFTER and i > 0 and low[i - 1] == h[1:]:
            return True
        if h[0] not in (redact._AFTER, redact._AT_0) and low.startswith(h, i):
            return True
    return False


_BUILTIN = (*redact._RULES, *redact._RAW_RULES, redact._EMAIL)


def test_most_builtin_rules_get_a_literal() -> None:
    analysed = redact._builtin_analysis()
    leads = {r.lead for r in _BUILTIN if r.lead is not None}
    assert set(analysed) == {r.pattern for r in _BUILTIN} | leads
    assert sum(need is not None for need, _ in analysed.values()) >= len(analysed) // 2


@pytest.mark.parametrize("shard", range(8))
def test_every_builtin_match_holds_a_derived_literal_and_start(shard: int) -> None:
    # The analysis itself, not only its effect: every match a built-in rule makes on the test
    # corpus (as given, and folded as the scan folds it) contains one of the rule's required
    # literals and starts at one of its start tokens.
    analysed = redact._builtin_analysis()
    rng = random.Random(shard)
    for s in _CORPUS[shard::8]:
        for text in {t for v in (s, *_mutations(s, rng)) for t in (v, redact._folded(v)[0])}:
            low = text.translate(redact._LOWER).lower()
            for rule in _BUILTIN:
                need, heads = analysed[rule.pattern]
                if need is None and heads is None:
                    continue
                pos = 0
                while (m := rule.pattern.search(text, pos)) is not None:
                    piece = low[m.start() : m.end()]
                    assert need is None or any(n in piece for n in need), (rule.kind, text)
                    assert heads is None or _starts_at_token(low, m.start(), heads), (
                        rule.kind,
                        text,
                    )
                    pos = m.start() + 1


def test_a_parser_that_fails_leaves_rules_unfiltered(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(*_a: object, **_k: object) -> object:
        raise AttributeError("parser changed shape")

    monkeypatch.setattr(scan._parser, "parse", broken)
    for rule in _BUILTIN:
        assert redact._analyze(rule.pattern.pattern + "(?#fresh)", rule.pattern.flags) == (
            None,
            None,
        )


def test_streaming_window_checks_stay_cheap() -> None:
    # Streaming holdback checks ~250 windows of under 1k chars per answer; each once took ~6 ms.
    window = ("The deploy finished; see the notes in docs/setup.md for details. " * 12)[:768]
    find_sensitive(window, raw=True)
    with cpu_budget(0.6, "250 checks of a 768-char window"):
        for _ in range(250):
            find_sensitive(window, raw=True)


def test_a_cancelled_check_stops_before_the_next_rule() -> None:
    import threading

    from agentsec.middleware.cancel import CANCEL, Cancelled

    stop = threading.Event()
    stop.set()
    token = CANCEL.set(stop)
    try:
        with pytest.raises(Cancelled):
            find_sensitive("nothing to see here", raw=True)
    finally:
        CANCEL.reset(token)
    assert find_sensitive("nothing to see here", raw=True) == []
