"""Credentials in tables: a credential column named in a Markdown, CSV, TSV or HTML header."""

from __future__ import annotations

import itertools
import re
from collections.abc import Iterator

from agentsec.middleware.cancel import checkpoint
from agentsec.middleware.redact.formats import _QUALIFIER
from agentsec.middleware.redact.fragments import (
    _CREDENTIAL_NAME,
    _KEY_START,
    _NUM,
    _PW_NAME,
)
from agentsec.middleware.redact.rule import _PATTERNS
from agentsec.middleware.redact.values import _PLACEHOLDER, _REFERENCE

# Tables the row rules cannot read: a credential column named in the header row (| user |
# password |, CSV/TSV "username,password") holds the values of the rows below it, and a GFM
# row may have no outer pipes (Password | x). Both need the table's other lines.
_TABLE_LABEL = re.compile(
    r"[^|,\t]{0,64}?(?:(" + _PW_NAME + r")|" + _CREDENTIAL_NAME + r")" + _QUALIFIER
)
CREDENTIAL_LABEL = "(?:" + _PW_NAME + "|" + _CREDENTIAL_NAME + ")"
# GFM's delimiter row, psql's (----+----) and a MySQL border (+----+----+). Matched on the
# stripped line: blanks at both ends split quadratically.
_DELIM_ROW = _PATTERNS.compile("named.delim_row")
DELIM_ROW = _DELIM_ROW
# A header column holds credentials only under an unambiguous name: a bare token, secret,
# key or sig column is often a word list (| Token | ID |, CSV "token,count"). A credential
# column (group 2) is one too, so it holds only what looks like a secret (_SECRET_SHAPED).
_HEADER_LABEL = re.compile(
    r"[^|,\t]{0,64}?(?:("
    + _KEY_START
    + r"(?i:(?:pg|ssh|mysql_?)?(?:password|pass[ \t]?phrase|passwd|pwd)"
    + _NUM
    + "))|"
    + _KEY_START
    + r"(?i:(?:api[_ .-]?key|(?:app|client)[_ -]?secret|licen[sc]e[ _.-]?key"
    r"|(?:access|auth|refresh|session|id|identity|bearer)[_ -]?token"
    r"|(?:private|secret|signing|encryption|account|shared[_ -]?access|secret[_ -]?access)"
    r"[_ -]?key)" + _NUM + ")|(" + _KEY_START + "(?i:credentials?)" + _NUM + "))" + _QUALIFIER
)
HEADER_LABEL = _HEADER_LABEL
# In a credential column: 6 or more characters in a row with a digit, not "GitHub" or "see vault".
_SECRET_SHAPED = re.compile(r"(?<!\S)(?=\S{6})[^\s\d]*\d")
# psql's unicode borders and other box drawings (rich, tabulate) read as their ASCII forms,
# one character each, so offsets hold.
_BOX = re.compile("[\u2500-\u257f]")
_BOX_ASCII = {
    **{c: "+" for c in range(0x2500, 0x2580)},
    **{ord(c): "-" for c in "\u2500\u2501\u2504\u2505\u2508\u2509\u254c\u254d\u2550"},
    **{ord(c): "|" for c in "\u2502\u2503\u2506\u2507\u250a\u250b\u254e\u254f\u2551"},
}


def box_ascii(text: str) -> str:
    return text if text.isascii() or not _BOX.search(text) else text.translate(_BOX_ASCII)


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
# psql's expanded output (\x, psql -x): "-[ RECORD 1 ]---" (a "+" first with border 2), then a
# "label | value" line per column.
_RECORD_ROW = re.compile(r"\+?-\[ RECORD \d{1,20} \][-+]*+")
RECORD_ROW = _RECORD_ROW
# By table kind: the separator, and the blanks around a cell.
_CSV_SEP = {",": (",", r"[ \t]"), ";": (";", r"[ \t]"), "tsv": (r"\t", " ")}
# A whole quoted cell, line breaks included (RFC 4180): a note of a password manager's export.
# Bounded, and the closing quote must end the cell, so a stray quote does not join rows.
_CSV_QUOTED = {
    kind: r"\"(?:[^\"]|\"\"){0,8192}+\"(?=" + blank + r"*+\r?(?:" + sep + r"|\n|\Z))"
    for kind, (sep, blank) in _CSV_SEP.items()
}
_CSV_CELL = {
    kind: re.compile(
        f"(?:^|{sep}){blank}*({_CSV_QUOTED[kind]}"
        + r"|\"(?:[^\"\n]|\"\"){0,4096}\"|[^"
        + sep
        + r"\n]*)"
    )
    for kind, (sep, blank) in _CSV_SEP.items()
}
_CSV_ROW = {
    kind: re.compile(f"{cell}(?:{sep}{cell})*+")
    for kind, (sep, blank) in _CSV_SEP.items()
    for cell in (rf"{blank}*+(?:{_CSV_QUOTED[kind]}{blank}*+\r?|[^{sep}\n]*+)",)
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

_Findings = Iterator[tuple[int, int, str]]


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
    elif kind == "tsv" and "\n" not in line:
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


_VAGUE = "vague"  # the kind of a credential column: secret_assignment if _SECRET_SHAPED


def _column_kind(label: re.Match[str]) -> str:
    return "password_assignment" if label[1] else _VAGUE if label[2] else "secret_assignment"


def _columns(text: str, header: list[tuple[int, int]]) -> dict[int, str]:
    """The kind of each column of ``header`` that names a credential."""
    found = ((col, _HEADER_LABEL.fullmatch(text, a, b)) for col, (a, b) in enumerate(header))
    return {col: _column_kind(m) for col, m in found if m is not None}


def _held_kind(value: str, kind: str) -> str | None:
    if kind != _VAGUE:
        return kind
    return "secret_assignment" if _SECRET_SHAPED.search(value) else None


def _label_value(line: str, label: tuple[int, int], cell: tuple[int, int]) -> str | None:
    """The kind of a value cell after its label cell: one token, as the row rule takes."""
    m = _TABLE_LABEL.fullmatch(line, *label)
    a, b = cell
    if m is None or b - a < 4 or re.search(r"\s", line[a:b]) or not _value_cell(line, a, b):
        return None
    return "password_assignment" if m.group(1) else "secret_assignment"


# A line that may be a key and its value (db_password,x or sqlite3's db_password|x): one word
# before the separator, and no blank after it (prose has one).
_PAIR_ROW = re.compile(r"[ \t]*+\"?[\w.-]{1,64}+\"?([,;|])(?=\S)")
# A second cell that names a column (password,sha256), and one that may (password,field1).
_COLUMN_NAME = re.compile(
    r"(?i:sha|md|aes|rsa|base|oauth|address|line|email|phone|user)[_-]?\d{1,3}"
)
_NUMBERED_WORD = re.compile(r"[A-Za-z][A-Za-z_-]*\d{1,3}")


def _pair_value(line: str) -> tuple[int, int, str, bool] | None:
    """The secret-shaped value of a key/value row, its kind, and whether the line may be a
    table's header all the same."""
    m = _PAIR_ROW.match(line)
    if m is None:
        return None
    cells = _table_cells(line, "psv" if m[1] == "|" else m[1])
    if len(cells) != 2 or (kind := _label_value(line, *cells)) is None:
        return None
    a, b = cells[1]
    value = line[a:b]
    header = _NUMBERED_WORD.fullmatch(value) is not None
    if (
        not _SECRET_SHAPED.search(value)
        or _COLUMN_NAME.fullmatch(value)
        or _TABLE_LABEL.fullmatch(value)
        # Under a word-list name (token, secret) a count or a column name is no secret.
        or ((header or value.isdigit()) and not _HEADER_LABEL.fullmatch(line, *cells[0]))
    ):
        return None
    return a, b, kind, header


# A reference that may run over a separator: $(cat a,b), and {{ a,b }}, which DLP skips.
_WIDE_REFERENCE = re.compile(_REFERENCE.pattern + r"|\{\{[^{}]*\}\}")


def _windows(
    row: str, cells: list[tuple[int, int]], columns: dict[int, str], extra: int
) -> _Findings:
    """Where each credential column's value may be: its own cell and the ``extra`` after it.
    Overlapping windows of one kind are one span, so a row's cells are read once however many
    credential columns it has.

    One reference may not clear a span of several columns ($(x,SECRET,y): its first column's
    window and the cells after its first are then spans too. One reference holds at most two
    others' openers, so that repeats at most three times."""
    spans: dict[str, list[list[int]]] = {}  # by kind: [first cell, last cell]
    for col, (a, b) in enumerate(cells):
        # Beside extra cells an empty one counts too: the value may start with the separator.
        if (a < b or extra) and (kind := columns.get(col)) is not None:
            end = min(col + extra, len(cells) - 1)
            seen = spans.setdefault(kind, [])
            if seen and col <= seen[-1][1]:
                seen[-1][1] = end
            else:
                seen.append([col, end])
    for kind, seen in spans.items():
        for i, j in seen:
            yield cells[i][0], cells[j][1], kind
            several = j > i + extra
            while several and j > i and _WIDE_REFERENCE.fullmatch(row, cells[i][0], cells[j][1]):
                yield cells[i][0], cells[min(i + extra, j)][1], kind
                i += 1
                yield cells[i][0], cells[j][1], kind


def _record_findings(lines: list[str], starts: list[int], i: int) -> _Findings:
    """The credentials in one psql expanded record, whose header is line ``i``."""
    boxed = lines[i].lstrip().startswith("+")
    kind = None
    for j in range(i + 1, len(lines)):
        checkpoint()
        line = lines[j]
        a, b = len(line) - len(line.lstrip()), len(line.rstrip())
        if boxed and b - a >= 2 and line[a] == line[b - 1] == "|":
            a, b = a + 1, b - 1
        bar = line.find("|", a, b)
        if bar < 0 or _RECORD_ROW.fullmatch(line.strip()):
            return
        # The value is the rest of the line: a "|" in it is its own.
        (la, lb), (va, vb) = _trimmed(line, a, bar), _trimmed(line, bar + 1, b)
        held = va < vb and _value_cell(line, va, vb)
        if la < lb:
            if (m := _HEADER_LABEL.fullmatch(line, la, lb)) is not None:
                kind = _column_kind(m)
            else:
                kind = _label_value(line, (la, lb), (va, vb))
        else:  # the value of the line above goes on (psql ends each broken line with a "+")
            held = va < vb
        if kind is not None and held and (name := _held_kind(line[va:vb], kind)):
            yield starts[j] + va, starts[j] + vb, name


def _trimmed(line: str, a: int, b: int) -> tuple[int, int]:
    while a < b and line[a] in " \t":
        a += 1
    while b > a and line[b - 1] in " \t\r":
        b -= 1
    return a, b


def _table_findings(text: str) -> _Findings:
    text = box_ascii(text)
    lines = text.split("\n")
    starts = list(itertools.accumulate((len(x) + 1 for x in lines), initial=0))
    yield from _line_tables(text, lines, starts, 0, len(lines))
    if "<" in text:
        yield from _html_table_findings(text)


def _line_tables(
    text: str, lines: list[str], starts: list[int], i: int, stop: int, join: bool = True
) -> _Findings:
    """The credentials in the tables of lines ``i`` to ``stop``. ``join``: read a CSV row whose
    quoted cell holds line breaks as one row."""
    while i < stop:
        checkpoint()
        line = lines[i]
        if "[ RECORD " in line and _RECORD_ROW.fullmatch(line.strip()):
            yield from _record_findings(lines, starts, i)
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
        if kind not in ("md", "tsv") and (pair := _pair_value(line)) is not None:
            a, b, name, may_head = pair
            yield starts[i] + a, starts[i] + b, name
            if not may_head:  # not a header: the cells below it are labels
                kind = None
        if kind is None:
            i += 1
            continue
        header = _table_cells(line, kind)
        columns = _columns(line, header)
        if not columns and kind != "md":  # prose with commas: its next line may be a header
            i += 1
            continue
        j = i + (2 if kind == "md" else 1)
        while j < stop and lines[j].strip():
            checkpoint()
            first, base = j, starts[j]
            row = lines[j]
            if kind == "md" and "|" not in row:
                break
            if join and kind in _CSV_ROW and '"' in row:
                end = _CSV_ROW[kind].match(text, base).end()  # type: ignore[union-attr]
                if end > base + len(row):
                    row = text[base:end]
                    j += row.count("\n")
            cells = _table_cells(row, kind)
            # Unquoted separators inside a value add cells: a credential column then reads
            # every cell it may have moved to (fail closed). Fewer cells end the table.
            extra = len(cells) - len(header)
            if kind != "md" and (extra < -1 or (extra == -1 and header[-1][0] < header[-1][1])):
                j = first  # each line of a joined row may head a table of its own
                break
            if j > first:  # as may one inside its quoted cell
                yield from _line_tables(text, lines, starts, first + 1, j + 1, join=False)
            extra = max(extra, 0) if kind != "md" else 0
            for a, b, name in _windows(row, cells, columns, extra):
                if a < b and _value_cell(row, a, b) and (held := _held_kind(row[a:b], name)):
                    yield base + a, base + b, held
            # A label cell then its value (a pipe-less row the row rule cannot anchor).
            for label, cell in itertools.pairwise(cells) if kind == "md" else ():
                if (kind_ := _label_value(row, label, cell)) is not None:
                    yield base + cell[0], base + cell[1], kind_
            j += 1
        i = j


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


def _html_row(text: str, row: list[tuple[int, int]], columns: dict[int, str]) -> _Findings:
    # By cell, not by column: a wide header over many short rows would cost columns x rows.
    for col, (a, b) in enumerate(row):
        if a < b and col in columns and _html_value_cell(text, a, b):
            if kind := _held_kind(text[a:b], columns[col]):
                yield a, b, kind


def _html_table_findings(text: str) -> _Findings:
    """An HTML table whose <th> header row names a credential column: the <td> cells under
    it in the rows below hold the values."""
    columns: dict[int, str] = {}
    row: list[tuple[int, int]] = []
    header_row = True
    opened: int | None = None
    for m in _HTML_TABLE_TAG.finditer(text):
        checkpoint()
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
            columns = _columns(text, row)
        elif row:
            yield from _html_row(text, row, columns)
        row, header_row = [], True
        if tag == "table":
            columns = {}
    if opened is not None:
        row.append(_html_cell(text, opened, len(text)))
    if row and not header_row:
        yield from _html_row(text, row, columns)
