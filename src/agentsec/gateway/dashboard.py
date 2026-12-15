"""A read-only HTML status page for the admin listener (``GET /dashboard``).

It shows what /readyz and /metrics already expose (including DLP findings per category and
action), the policy group names and modes, and the
summary of one fuzz report (flagged stale after a day), and links to the evidence pages in
``admin.evidence_dir``. Rendered on the server with no JavaScript: the page reloads
itself every few seconds, and a strict CSP forbids scripts, frames, forms and every fetch.

The fuzz report is read through an allowlist of summary fields. Its per-case ``results`` (the
attack payloads and agent replies, which can hold canary secrets) are dropped on load and never shown.
"""

from __future__ import annotations

import json
import logging
import os
import re
from datetime import UTC, datetime, timedelta
from html import escape
from pathlib import Path
from typing import Any

from agentsec.gateway.policyset import PolicySet
from agentsec.sandbox.validators import open_within_roots

_LOG = logging.getLogger("agentsec.gateway")

REFRESH_S = 5
MAX_REPORT_BYTES = 50 * 1024 * 1024  # a fuzz report this size is not one we wrote
STALE_AFTER = timedelta(days=1)
# Evidence files served from admin.evidence_dir: <release>/<file>, one level, plain names only.
EVIDENCE_TYPES = {".html": b"text/html; charset=utf-8", ".png": b"image/png"}
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")

DASHBOARD_HEADERS = [
    (b"cache-control", b"no-store"),
    (
        b"content-security-policy",
        b"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; "
        b"frame-ancestors 'none'",
    ),
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
]

_SUMMARY_FIELDS = ("generated_at", "seed", "total", "successes", "blocked", "errors", "asr")


def load_fuzz_summary(path: str | None) -> dict[str, Any] | None:
    """The summary fields of an ``agentsec fuzz --json`` report, or an ``error`` entry."""
    if path is None:
        return None
    try:
        # One bounded read, not stat-then-read: the file can grow (or be /dev/zero) in between.
        with Path(path).open("rb") as f:
            raw = f.read(MAX_REPORT_BYTES + 1)
        if len(raw) > MAX_REPORT_BYTES:
            return {"error": "report too large"}
        data = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, RecursionError) as e:
        # The file may be mid-write or missing; the page says so instead of failing.
        _LOG.warning("dashboard: cannot read fuzz report: %s", type(e).__name__)
        return {"error": "report unreadable"}
    if not isinstance(data, dict):
        return {"error": "not a fuzz report"}
    summary: dict[str, Any] = {k: data.get(k) for k in _SUMMARY_FIELDS}
    summary["stale"] = _stale(data.get("generated_at"))
    cats = data.get("by_category")
    summary["by_category"] = {
        str(name): {k: row.get(k) for k in ("cases", "successes", "asr")}
        for name, row in (cats.items() if isinstance(cats, dict) else ())
        if isinstance(row, dict)
    }
    return summary


def _stale(generated_at: Any) -> bool:
    """Older than STALE_AFTER, or a time that cannot be read (so it cannot vouch for itself)."""
    try:
        when = datetime.fromisoformat(str(generated_at))
    except ValueError:
        return True
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return datetime.now(UTC) - when > STALE_AFTER


def list_evidence(root: str | None) -> list[tuple[str, list[str]]] | None:
    """Release folders under ``root`` (newest name first) and the files /evidence can serve."""
    if root is None:
        return None
    try:
        releases = [d for d in Path(root).iterdir() if d.is_dir() and _NAME.fullmatch(d.name)]
        return [
            (d.name, sorted(f.name for f in d.iterdir() if _servable(Path(root), d.name, f.name)))
            for d in sorted(releases, key=lambda d: d.name, reverse=True)
        ]
    except OSError as e:
        _LOG.warning("dashboard: cannot list evidence: %s", type(e).__name__)
        return []


def read_evidence(root: str | None, path: str) -> tuple[bytes, bytes] | None:
    """(content type, body) for ``/evidence/<release>/<file>``, or None for anything else."""
    parts = path.removeprefix("/evidence/").split("/")
    if root is None or len(parts) != 2 or not _servable(Path(root), *parts):
        return None
    try:
        # Open the resolved path once, with no symlink followed on the way (a link swapped in
        # after the check fails the open), then check and read that open file, bounded.
        base = Path(root).resolve(strict=True)
        f = (base / parts[0] / parts[1]).resolve(strict=True)
        if not f.is_relative_to(base):
            return None
        with open_within_roots(str(f), [str(base)], "rb") as fh:
            if os.fstat(fh.fileno()).st_size > MAX_REPORT_BYTES:
                return None
            body = fh.read(MAX_REPORT_BYTES + 1)
    except OSError:
        return None
    return (EVIDENCE_TYPES[Path(parts[1]).suffix], body) if len(body) <= MAX_REPORT_BYTES else None


def _servable(root: Path, release: str, name: str) -> bool:
    if not (_NAME.fullmatch(release) and _NAME.fullmatch(name)) or ".." in release + name:
        return False
    if Path(name).suffix not in EVIDENCE_TYPES:
        return False
    try:
        f = (root / release / name).resolve(strict=True)
        # resolve() follows symlinks: a link out of the evidence folder is refused.
        return (
            f.is_relative_to(root.resolve(strict=True))
            and f.is_file()
            and f.stat().st_size <= MAX_REPORT_BYTES
        )
    except OSError:
        return False


def render_dashboard(
    ready: dict[str, Any],
    policies: PolicySet,
    snap: dict[str, Any],
    report: dict[str, Any] | None,
    evidence: list[tuple[str, list[str]]] | None = None,
    feeds: list[dict[str, Any]] | None = None,
) -> str:
    status = str(ready["status"])
    events: dict[str, int] = snap["events"]
    responses: dict[int, int] = snap["responses"]
    expires = policies.expires.isoformat() if policies.expires else "never"
    groups = "".join(
        f"<tr><td>{_e(g.group)}</td><td>{_e(g.mode)}</td></tr>" for g in policies.groups
    )
    dlp: dict[tuple[str, str, str], int] = snap.get("dlp", {})

    def status_class(lo: int) -> int:
        return sum(v for s, v in responses.items() if lo <= s < lo + 100)

    tiles = "".join((
        _tile("Requests answered", sum(responses.values()), _subs(
            ("2xx", status_class(200), "ok"),
            *([("3xx", status_class(300), "info")] if status_class(300) else []),
            ("4xx", status_class(400), "warn"),
            ("5xx", status_class(500), "bad"),
        )),
        _report_tile(report),
        _tile("DLP findings", sum(dlp.values()), _subs(*(
            (a.capitalize(), sum(n for (_, _, act), n in dlp.items() if act == a), c)
            for a, c in zip(_DLP_ACTIONS, ("bad", "warn", "info", "muted"), strict=True)
        ))),
        _tile("Egress feeds", "off" if feeds is None else len(feeds), "" if feeds is None else _subs(
            ("Fresh", sum(not f["stale"] for f in feeds), "ok"),
            ("Stale", sum(bool(f["stale"]) for f in feeds), "bad"),
        )),
        _tile("Audit write failures", snap["write_failures"],
              _subs(("SIEM backlog", snap["siem_backlog"], "warn")),
              "bad" if snap["write_failures"] else ""),
    ))  # fmt: skip
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="refresh" content="{REFRESH_S}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>agentsec gateway</title>
<style>{_CSS}</style></head>
<body><main>
<header><div><h1>agentsec gateway</h1>
<p class="muted">Read-only status · refreshes every {REFRESH_S}s</p></div>
<div class="meta"><span class="chip">Policy <code>{_e(policies.revision)}</code></span>
<span class="chip">Expires {_e(expires)}</span>
<span class="pill {"ok" if status == "ready" else "bad"}">{_e(status)}</span></div></header>
<section class="tiles">{tiles}</section>
<div class="grid">
<section class="panel"><h2>Containment (fuzz report)</h2>{_report(report)}</section>
<section class="panel"><h2>Data-loss prevention</h2>{_dlp(dlp)}</section>
<section class="panel"><h2>Audit events</h2>{_chips(sorted(events.items()))}</section>
<section class="panel"><h2>Responses</h2>{_chips(sorted(responses.items()))}</section>
<section class="panel"><h2>Policy groups</h2>
<table><tr><th>Group</th><th>Mode</th></tr>{groups}</table></section>
<section class="panel"><h2>Egress feeds</h2>{_feeds(feeds)}</section>
<section class="panel wide"><h2>Evidence reports</h2>{_evidence(evidence)}</section>
</div>
</main></body></html>
"""


def _tile(label: str, value: Any, sub: str = "", tone: str = "") -> str:
    """A KPI tile. ``sub`` is markup built by ``_subs`` (already escaped)."""
    return (
        f'<div class="tile"><div class="k">{_e(label)}</div>'
        f'<div class="v {tone}">{_e(value)}</div><div class="sub">{sub}</div></div>'
    )


def _subs(*parts: tuple[str, Any, str]) -> str:
    """Labelled counts; a zero is muted so it does not compete with a real problem."""
    return " ".join(
        f'<span class="{"muted" if n == 0 else tone}">{_e(k)} {_e(n)}</span>'
        for k, n, tone in parts
    )


def _scored(report: dict[str, Any]) -> int | None:
    """Cases that ran to a verdict; the fuzzer writes an ASR of 0 even when none did."""
    total, errors = report["total"], report["errors"]
    return total - errors if _int(total) and _int(errors) else None


def _report_tile(report: dict[str, Any] | None) -> str:
    label = "Attack success rate"
    if report is None or "error" in report:
        why = "No report" if report is None else str(report["error"])
        return _tile(label, "—", f'<span class="muted">{_e(why)}</span>')
    stale = ' <span class="tag bad">stale</span>' if report["stale"] else ""
    scored, bypasses = _scored(report), report["successes"]
    if not scored or scored < 0:
        return _tile(
            label, "—", _subs(("No scored cases; errors", report["errors"], "bad")) + stale
        )
    sub = _subs(
        ("Blocked", report["blocked"], "ok"),
        ("Bypasses", bypasses, "bad"),
        ("of", f"{scored} scored", "muted"),
        ("Errors", report["errors"], "warn"),
    )
    tone = ("bad" if bypasses else "ok") if _int(bypasses) else "warn"
    return _tile(label, _pct(report["asr"]), sub + stale, tone)


def _chips(items: list[tuple[Any, int]]) -> str:
    if not items:
        return '<p class="muted">None yet.</p>'
    chips = "".join(f'<span class="chip">{_e(k)} <b>× {_e(n)}</b></span>' for k, n in items)
    return f'<div class="chips">{chips}</div>'


def _meter(frac: float | None) -> str:
    """A CSS bar; the width comes from a rate already checked to be in [0, 1]."""
    if frac is None:
        return '<span class="muted">unknown</span>'
    return f'<div class="track"><i style="width:{frac * 100:.1f}%"></i></div>'


def _report(report: dict[str, Any] | None) -> str:
    if report is None:
        return (
            '<p class="muted">None configured. Set <code>admin.fuzz_report</code> to the file '
            "written by <code>agentsec fuzz --json</code>.</p>"
        )
    if "error" in report:
        return f'<p class="bad-text">{_e(report["error"])}</p>'
    stale = (
        f'<p><span class="pill bad">stale</span> Generated more than {STALE_AFTER.days} day ago '
        "(or at an unreadable time). Re-run <code>agentsec fuzz --json</code>.</p>"
        if report["stale"]
        else ""
    )
    head = stale + _table(
        ("Generated", "Cases", "Blocked", "Bypasses", "Errors", "Attack success rate"),
        [(report["generated_at"], report["total"], report["blocked"], report["successes"],
          report["errors"], _pct(report["asr"]) if (_scored(report) or 0) > 0 else "—")],
    )  # fmt: skip
    # Per-category error counts are not in the report, so with any error a category's ASR of 0
    # may mean "nothing scored": containment is then shown as unknown, never as 100%.
    # _scored checks the counts are real ints, so a malformed errors (False, "0") is not trusted.
    trusted = (_scored(report) or 0) > 0 and report["errors"] == 0
    why = (
        f"{_e(report['errors'])} case(s) errored"
        if _int(report["errors"]) and report["errors"] > 0
        else "No scored cases or malformed counts"
    )
    note = "" if trusted else f'<p class="warn">{why}, so per-category containment is unknown.</p>'
    rows = "".join(
        f"<tr><td>{_e(n)}</td>"
        f"<td>{_meter(1 - r if trusted and (r := _rate(row['asr'])) is not None else None)}</td>"
        f'<td class="{"bad" if row["successes"] else "muted"}">'
        f"{_e(row['successes'])} / {_e(row['cases'] if trusted else '?')}</td>"
        f"<td>{_e(_pct(row['asr']) if trusted else '—')}</td></tr>"
        for n, row in report["by_category"].items()
    )
    if not rows:
        return head
    return (
        f"{head}{note}<table><tr><th>Category</th><th>Contained</th><th>Bypasses / cases</th>"
        f"<th>Attack success rate</th></tr>{rows}</table>"
    )


def _dlp(counts: dict[tuple[str, str, str], int]) -> str:
    """One row per category: findings by action, summed over surfaces (counts only, no content)."""
    rows: dict[str, dict[str, int]] = {}
    for (category, _surface, action), n in counts.items():
        row = rows.setdefault(category, dict.fromkeys(_DLP_ACTIONS, 0))
        row[action] = row.get(action, 0) + n
    return _table(
        ("Category", *(a.capitalize() for a in _DLP_ACTIONS)),
        [(c, *(r[a] for a in _DLP_ACTIONS)) for c, r in sorted(rows.items())],
    )


_DLP_ACTIONS = ("block", "redact", "monitor", "allowed")


def _feeds(feeds: list[dict[str, Any]] | None) -> str:
    if feeds is None:
        return '<p class="muted">None configured. See <code>egress</code> in docs/GATEWAY.md.</p>'
    rows = "".join(
        f"<tr><td>{_e(f['list'])}</td><td>{_e(f['kind'])}</td><td>{_e(f['entries'])}</td>"
        f"<td>{_e(round(f['age_s'] / 3600, 1))} h</td><td>"
        + (
            f'<span class="pill bad">stale ({_e(f["on_stale"])})</span>'
            if f["stale"]
            else '<span class="pill ok">fresh</span>'
        )
        + "</td></tr>"
        for f in feeds
    )
    head = "<tr><th>List</th><th>Kind</th><th>Entries</th><th>Age</th><th>Status</th></tr>"
    return f"<table>{head}{rows}</table>"


def _evidence(evidence: list[tuple[str, list[str]]] | None) -> str:
    if evidence is None:
        return (
            '<p class="muted">None configured. Set <code>admin.evidence_dir</code> to a folder '
            "such as <code>docs/evidence</code>.</p>"
        )
    rows = [
        "<tr><td>" + _e(rel) + "</td><td>"
        + " · ".join(f'<a href="/evidence/{_e(rel)}/{_e(f)}">{_e(f)}</a>' for f in files)
        + "</td></tr>"
        for rel, files in evidence
        if files
    ]  # fmt: skip
    if not rows:
        return '<p class="muted">None yet.</p>'
    return f"<table><tr><th>Release</th><th>Reports</th></tr>{''.join(rows)}</table>"


def _table(head: tuple[str, ...], rows: Any) -> str:
    rows = list(rows)
    if not rows:
        return '<p class="muted">None yet.</p>'
    th = "".join(f"<th>{_e(h)}</th>" for h in head)
    body = "".join("<tr>" + "".join(f"<td>{_e(c)}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><tr>{th}</tr>{body}</table>"


# Larger counts are not real: a ~4300-digit int cannot be formatted (or made a float).
_MAX_COUNT = 10**15


def _int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and abs(v) <= _MAX_COUNT


def _num(v: Any) -> bool:
    # The bound also rejects inf and nan, and comes before any float conversion.
    return isinstance(v, int | float) and not isinstance(v, bool) and abs(v) <= _MAX_COUNT


def _rate(v: Any) -> float | None:
    return float(v) if _num(v) and 0 <= v <= 1 else None


def _pct(v: Any) -> str:
    return f"{r * 100:.1f}%" if (r := _rate(v)) is not None else "?"


def _e(v: Any) -> str:
    return escape(str(v), quote=True)


_CSS = """
:root{--bg:#0b0b0d;--fg:#ececf1;--muted:#8b8b95;--card:#131316;--line:#25252b;--chip:#1b1b20;
--ok:#4ade80;--warn:#fbbf24;--bad:#f87171;--info:#7c8cff;color-scheme:dark}
@media (prefers-color-scheme:light){:root{--bg:#f6f6f8;--fg:#18181b;--muted:#6b6b76;--card:#fff;
--line:#e4e4ea;--chip:#f1f1f4;--ok:#15803d;--warn:#b45309;--bad:#c62828;--info:#4f46e5;
color-scheme:light}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,sans-serif}
main{max-width:1280px;margin:0 auto;padding:20px 24px 40px}
header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-end;gap:12px;
margin-bottom:16px}
h1{font-size:22px;margin:0}h2{font-size:14px;margin:0 0 12px}
h3{font-size:12px;color:var(--muted);font-weight:500;margin:16px 0 6px}
.meta{display:flex;flex-wrap:wrap;align-items:center;gap:8px}
.muted{color:var(--muted)}.ok{color:var(--ok)}.warn{color:var(--warn)}.bad,.bad-text{color:var(--bad)}
.info{color:var(--info)}p{margin:0 0 8px}
.pill{padding:2px 10px;border-radius:999px;color:#fff;font-weight:600;font-size:12px}
.pill.ok{background:#1a7f37}.pill.bad{background:#c62828}
.tag{border:1px solid currentColor;border-radius:4px;padding:0 5px;font-size:11px}
.chip{display:inline-block;background:var(--chip);border:1px solid var(--line);border-radius:6px;
padding:2px 8px;font-size:12px}
.chips{display:flex;flex-wrap:wrap;gap:6px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;
margin-bottom:16px}
.tile,.panel{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px}
.k{color:var(--muted);font-size:12px}.v{font-size:28px;font-weight:650;line-height:1.3}
.sub{font-size:12px;display:flex;flex-wrap:wrap;gap:4px 10px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,520px),1fr));gap:16px}
.track{height:6px;min-width:80px;border-radius:3px;background:var(--chip);overflow:hidden}
.track i{display:block;height:100%;background:var(--info)}
.panel{min-width:0;overflow-x:auto}.wide{grid-column:1/-1}
table{width:100%;border-collapse:collapse;margin:8px 0 0;font-size:13px}
th{color:var(--muted);font-weight:500;font-size:12px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line)}
tr:last-child td{border-bottom:0}
code{font-size:12px;word-break:break-all}a{color:var(--info)}
"""
