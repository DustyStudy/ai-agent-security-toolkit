"""Credentials in tables: a credential column named in a Markdown, CSV, TSV or HTML header."""

from __future__ import annotations

import itertools
import re
from collections.abc import Iterator

from agentsec.middleware.redact.formats import _QUALIFIER
from agentsec.middleware.redact.fragments import _CREDENTIAL_NAME, _KEY_START, _PW_NAME
from agentsec.middleware.redact.rule import _PATTERNS
from agentsec.middleware.redact.values import _PLACEHOLDER, _REFERENCE

# Tables the row rules cannot read: a credential column named in the header row (| user |
# password |, CSV/TSV "username,password") holds the values of the rows below it, and a GFM
# row may have no outer pipes (Password | x). Both need the table's other lines.
_TABLE_LABEL = re.compile(
    r"[^|,\t]{0,64}?(?:(" + _PW_NAME + r")|" + _CREDENTIAL_NAME + r")" + _QUALIFIER
)
# GFM's delimiter row, psql's (----+----) and a MySQL border (+----+----+). Matched on the
# stripped line: blanks at both ends split quadratically.
_DELIM_ROW = _PATTERNS.compile("named.delim_row")
DELIM_ROW = _DELIM_ROW
# A header column holds credentials only under an unambiguous name: a bare token, secret,
# key or sig column is often a word list (| Token | ID |, CSV "token,count").
_HEADER_LABEL = re.compile(
    r"[^|,\t]{0,64}?(?:("
    + _KEY_START
    + r"(?i:(?:pg|ssh|mysql_?)?(?:password|pass[ \t]?phrase|passwd|pwd)))|"
    + _KEY_START
    + r"(?i:api[_ -]?key|client[_ -]?secret|(?:access|auth|refresh|id|identity|bearer)[_ -]?token"
    r"|(?:private|secret|signing|encryption|account|shared[_ -]?access|secret[_ -]?access)"
    r"[_ -]?key))" + _QUALIFIER
)
HEADER_LABEL = _HEADER_LABEL
# A header cell: one name, or up to 4 plain words right after the separator (the AWS console
# CSV's "Secret access key"). Prose after a comma has a blank first ("a token, not a key").
_HEADER_WORD = r"[A-Za-z][\w()/-]{0,63}+"
_CSV_HEADER_CELL = re.compile(
    r"[ \t]*(?:\"[\w .()/#-]{1,64}\"|[\w.()/#-]{1,64})[ \t]*"
    r"|" + _HEADER_WORD + r"(?: " + _HEADER_WORD + r"){1,3}"
)
CSV_HEADER_CELL = _CSV_HEADER_CELL
# sqlite3's a|b|c header, with no delimiter row: one-word cells only, so a shell pipe is not one.
_PSV_HEADER_CELL = _PATTERNS.compile("named.psv_header_cell")
PSV_HEADER_CELL = _PSV_HEADER_CELL
_CSV_CELL = {
    sep: re.compile(r"(?:^|" + sep + r")[ \t]*(\"(?:[^\"\n]|\"\"){0,4096}\"|[^" + sep + r"\n]*)")
    for sep in ",;"
}
_HTML_TABLE_TAG = _PATTERNS.compile("named.html_table_tag")
_HTML_CELL_TEXT = re.compile(r"(?:\s|<[^<>]{0,256}>)*+")
# A type, flag or masked cell, not a value.
_NOT_A_CELL_VALUE = re.compile(
    r"[^\w]*|\[REDACTED:[a-z0-9_]+\]|"
    + _PLACEHOLDER
    + r"|(?i:required|optional|yes|no|none|n/a|null|nil|true|false|string|str|int|integer"
    r"|bool|boolean|number|text|secret|password|sensitive|hidden|masked|redacted|empty|unset)"
)


def _table_cells(line: str, kind: str) -> list[tuple[int, int]]:
    """Each cell's text span (blanks, quotes and Markdown marks trimmed) in one table line."""
    spans: list[tuple[int, int]] = []
    if kind in ("md", "psv"):
        bars = [m.start() for m in re.finditer(r"(?<!\\)\|", line)]
        edges = [-1, *bars, len(line)]
        spans = [(a + 1, b) for a, b in itertools.pairwise(edges)]
        if bars and not line[: bars[0]].strip():
            spans = spans[1:]  # the outer pipe opens the row
        if spans and bars and line[bars[-1] + 1 :].strip() == "":
            spans = spans[:-1]
    elif kind == "tsv":
        edges = [-1, *(i for i, c in enumerate(line) if c == "\t"), len(line)]
        spans = [(a + 1, b) for a, b in itertools.pairwise(edges)]
    else:
        spans = [m.span(1) for m in _CSV_CELL[kind].finditer(line)]
    out = []
    for a, b in spans:
        while a < b and line[a] in " \t*_`":
            a += 1
        while b > a and line[b - 1] in " \t*_`\r":
            b -= 1
        if kind in ",;" and b - a >= 2 and line[a] == line[b - 1] == '"':
            a, b = a + 1, b - 1
        out.append((a, b))
    return out


table_cells = _table_cells


def _value_cell(text: str, a: int, b: int) -> bool:
    value = text[a:b]
    return not _NOT_A_CELL_VALUE.fullmatch(value) and not _REFERENCE.fullmatch(value)


def _table_findings(text: str) -> Iterator[tuple[int, int, str]]:
    lines = text.split("\n")
    starts = list(itertools.accumulate((len(x) + 1 for x in lines), initial=0))
    i = 0
    while i < len(lines):
        line = lines[i]
        kind = None
        bare = line.rstrip("\r")
        if "|" in line:
            if i + 1 < len(lines) and _DELIM_ROW.fullmatch(lines[i + 1].strip()):
                kind = "md"
            elif all(_PSV_HEADER_CELL.fullmatch(c) for c in bare.strip(" \t|").split("|")):
                kind = "psv"
        elif "\t" in line or "," in line or ";" in line:
            sep = "\t" if "\t" in line else "," if "," in line else ";"
            parts = bare.split(sep)
            if parts[-1].strip() == "" and len(parts) > 1:
                parts.pop()  # a trailing separator
            # Two columns at least: "api_key," alone is a line of a Python list or import.
            if len(parts) > 1 and all(_CSV_HEADER_CELL.fullmatch(c) for c in parts):
                kind = "tsv" if sep == "\t" else sep
        if kind is None:
            i += 1
            continue
        header = _table_cells(line, kind)
        columns = {}
        for col, (a, b) in enumerate(header):
            if (m := _HEADER_LABEL.fullmatch(line, a, b)) is not None:
                columns[col] = "password_assignment" if m.group(1) else "secret_assignment"
        if not columns and kind != "md":  # prose with commas: its next line may be a header
            i += 1
            continue
        j = i + (2 if kind == "md" else 1)
        while j < len(lines) and lines[j].strip():
            row = lines[j]
            if kind == "md" and "|" not in row:
                break
            cells = _table_cells(row, kind)
            # Unquoted separators inside a value add cells: a credential column then reads
            # every cell it may have moved to (fail closed). Fewer cells end the table.
            extra = len(cells) - len(header)
            if kind != "md" and (extra < -1 or (extra == -1 and header[-1][0] < header[-1][1])):
                break
            extra = max(extra, 0) if kind != "md" else 0
            base = starts[j]
            for col, (a, b) in enumerate(cells):
                if col in columns and a < b:
                    end = cells[min(col + extra, len(cells) - 1)][1]
                    if _value_cell(row, a, end):
                        yield base + a, base + end, columns[col]
                # A label cell then its value (a pipe-less row the row rule cannot anchor):
                # one token, as the row rule takes.
                if (
                    kind == "md"
                    and col + 1 < len(cells)
                    and (m := _TABLE_LABEL.fullmatch(row, a, b)) is not None
                ):
                    c, d = cells[col + 1]
                    if d - c >= 4 and not re.search(r"\s", row[c:d]) and _value_cell(row, c, d):
                        kind_ = "password_assignment" if m.group(1) else "secret_assignment"
                        yield base + c, base + d, kind_
            j += 1
        i = j
    if "<" in text:
        yield from _html_table_findings(text)


def _html_cell(text: str, a: int, b: int) -> tuple[int, int]:
    """A cell's text span, the blanks and inline tags around it trimmed."""
    a = _HTML_CELL_TEXT.match(text, a, b).end()  # type: ignore[union-attr]
    while b > a:
        if text[b - 1].isspace():
            b -= 1
        elif text[b - 1] == ">" and (k := text.rfind("<", max(a, b - 258), b)) >= 0:
            b = k
        else:
            break
    return a, b


def _html_value_cell(text: str, a: int, b: int) -> bool:
    """One token, as the Markdown row rule takes, and no flag word in brackets: <td>see
    vault</td> and <td>(hidden)</td> are notes, not values."""
    value = text[a:b]
    return (
        not re.search(r"\s", value)
        and _value_cell(text, a, b)
        and not _NOT_A_CELL_VALUE.fullmatch(value.strip("()[]{}"))
    )


def _html_table_findings(text: str) -> Iterator[tuple[int, int, str]]:
    """An HTML table whose <th> header row names a credential column: the <td> cells under
    it in the rows below hold the values."""
    columns: dict[int, str] = {}
    row: list[tuple[int, int]] = []
    header_row = True
    opened: int | None = None
    for m in _HTML_TABLE_TAG.finditer(text):
        tag = m.group(2).lower()
        if opened is not None:  # any table tag ends the open cell
            row.append(_html_cell(text, opened, m.start()))
            opened = None
        if tag in ("td", "th"):
            if not m.group(1):
                opened = m.end()
                header_row = header_row and tag == "th"
            continue
        # A row ends at <tr>, </tr>, <table> or </table>.
        if row and header_row:
            columns = {}
            for col, (a, b) in enumerate(row):
                if (label := _HEADER_LABEL.fullmatch(text, a, b)) is not None:
                    columns[col] = "password_assignment" if label.group(1) else "secret_assignment"
        elif row:
            for col, kind in columns.items():
                if col < len(row) and (span := row[col])[0] < span[1]:
                    if _html_value_cell(text, *span):
                        yield span[0], span[1], kind
        row, header_row = [], True
        if tag == "table":
            columns = {}
    if opened is not None:
        row.append(_html_cell(text, opened, len(text)))
    if row and not header_row:
        for col, kind in columns.items():
            if col < len(row) and row[col][0] < row[col][1] and _html_value_cell(text, *row[col]):
                yield row[col][0], row[col][1], kind
