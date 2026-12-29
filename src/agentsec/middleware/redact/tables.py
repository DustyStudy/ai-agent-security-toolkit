"""Credentials in tables: a credential column named in a Markdown, CSV, TSV or HTML header."""

from __future__ import annotations

import bisect
import itertools
import re
from collections.abc import Container, Iterator

from agentsec.middleware.cancel import checkpoint
from agentsec.middleware.redact.fold import _lowered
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
# GFM's delimiter row, psql's (----+----) and a MySQL or grid border (+----+, +====+). Matched on the
# stripped line: blanks at both ends split quadratically.
_DELIM_ROW = _PATTERNS.compile("named.delim_row")
DELIM_ROW = _DELIM_ROW
# A header column holds credentials only under an unambiguous name: a bare token, secret,
# key or sig column is often a word list (| Token | ID |, CSV "token,count"). A credential
# column (group 2) is one too, so it holds only what looks like a secret (_SECRET_SHAPED).
_HEADER_NAME = (
    "(?:("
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
_HEADER_LABEL = re.compile(r"[^|,\t]{0,64}?" + _HEADER_NAME)
# To search a text for one: with what may stand before the name, that costs 64 times as much.
HEADER_LABEL = re.compile(_HEADER_NAME)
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
# sqlite3's a|b|c header, with no delimiter row: one-word cells only, so a shell pipe is not one.
_PSV_HEADER_CELL = _PATTERNS.compile("named.psv_header_cell")
PSV_HEADER_CELL = _PSV_HEADER_CELL
# psql's expanded output (\x, psql -x): "-[ RECORD 1 ]---" (a "+" first with border 2), then a
# "label | value" line per column.
_RECORD_ROW = re.compile(r"\+?-\[ RECORD \d{1,20} \][-+]*+")
# By table kind: the separator, and the blanks around a cell.
_CSV_SEP = {
    ",": (",", r"[ \t]"),
    ";": (";", r"[ \t]"),
    "tsv": (r"\t", " "),
    "psv": (r"\|", r"[ \t]"),
}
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


_Edges = tuple[bool, bool]


def _table_cells(
    line: str, kind: str, outer: _Edges = (True, True), quoted: bool = False
) -> list[tuple[int, int]]:
    """Each cell's text span (blanks, quotes and Markdown marks trimmed) in one table line.
    ``outer``: whether a pipe at the row's start and at its end is a border, not a separator beside
    an empty cell. ``quoted``: read a tab or pipe inside quotes as text, as a header needs it; in a
    row it counts as a separator, since a stray quote may open there (more cells fail closed)."""
    if kind in ",;" or (kind != "md" and (quoted or "\n" in line)):
        spans = [m.span(1) for m in _CSV_CELL[kind].finditer(line)]
    else:
        bar = {"tsv": "\t", "psv": r"\|"}.get(kind, r"(?<!\\)\|")
        edges = [-1, *(m.start() for m in re.finditer(bar, line)), len(line)]
        spans = [(a + 1, b) for a, b in itertools.pairwise(edges)]
    if kind in ("md", "psv") and len(spans) > 1:
        if outer[0] and not line[slice(*spans[0])].strip():
            spans = spans[1:]  # the outer pipe opens the row
        if outer[1] and spans and not line[slice(*spans[-1])].strip():
            spans = spans[:-1]
    out = []
    for a, b in spans:
        while a < b and line[a] in " \t*_`":
            a += 1
        while b > a and line[b - 1] in " \t*_`\r":
            b -= 1
        if kind != "md" and b - a >= 2 and line[a] == line[b - 1] == '"':
            a, b = a + 1, b - 1
        out.append((a, b))
    return out


def _written(line: str, kind: str, cells: list[tuple[int, int]], skip: Container[int] = ()) -> bool:
    """The cells read as a program writes a row, not as prose ("the host, password, and port") or
    a call: no blank before an unquoted one, and no half of a quoted cell or of brackets in one
    (but for the columns in ``skip``)."""
    for col, (a, b) in enumerate(cells):
        cell = line[a:b]
        before = line[a - 1] if a else ""
        if before == '"':
            # Two strings of code ("a": {"b"), read as one cell or as a cell and a rest.
            if _LONE_QUOTE.search(cell) or not _CELL_SEP[kind].match(line, b + 1):
                return False
            continue
        if not cell:
            continue
        if col and kind != "tsv" and before in " \t":
            return False
        if col not in skip and (
            cell.count('"') % 2 or any(cell.count(x) != cell.count(y) for x, y in _BRACKETS)
        ):
            return False
    return True


_CELL_SEP = {
    kind: re.compile(rf"{blank}*+\r?(?:{sep}|\Z)") for kind, (sep, blank) in _CSV_SEP.items()
}
# What _written refuses in a line with no quote, found without splitting it: "a, b".
_PROSE_CELL = {
    kind: re.compile("(?!)" if kind == "tsv" else rf"{sep}[ \t]+[^\s{sep}*_`]")
    for kind, (sep, _) in _CSV_SEP.items()
}
_LONE_QUOTE = re.compile(r"(?<![\"\\])\"(?:\"\")*+(?!\")")
_BRACKETS = (("(", ")"), ("[", "]"), ("{", "}"))


# After a credential's name: its redacted value, or its type or limit (min:8, varchar(255)).
_NOT_A_COLUMN = re.compile(r"\[REDACTED:[a-z0-9_]+\]|[a-z_]++[=:(](?=.*\d)[a-z0-9_=:|(),. -]*+")


# In a line of data: a clock time (not a zone, UTC+01:00) or an address with a port, an IPv6 or
# e-mail address, a path, or a cell that is a number, price or share.
_DATA = re.compile(
    r"(?<![+-])(?<![+-]\d)\d:\d|\d::|::\d|(?<![A-Za-z])[A-Za-z]:[/\\]|[^\s@]@[^\s@,;|]+\.\w"
    r"|(?:\A|(?<=[,;|\t\"]))(?:/|[-+$\u20ac\u00a3]?\d[\d.]*+%?(?=[,;|\t\"\r]|\Z))"
)


def _odd_header(line: str) -> str | None:
    """The kind of a header with a cell that is no plain name (empty, "usage %", "site:url",
    "last, first", more than 4 words), as pandas and R write one: a credential's name is a cell of
    its own. Of two separators, the one that makes more cells."""
    best, most = None, 1
    kinds = [
        kind
        for kind, sep in ((",", ","), (";", ";"), ("tsv", "\t"), ("psv", "|"))
        if sep in line and ('"' in line or not _PROSE_CELL[kind].search(line))
    ]
    if not kinds or _DATA.search(line):  # an event log's row (time,user,password,ok)
        return None
    for kind in kinds:
        cells = _table_cells(line, kind, quoted=True)
        if len(cells) - (cells[-1][0] == cells[-1][1]) <= most or not _written(line, kind, cells):
            continue
        # An unquoted name is one word beside pipes: echo password|x y.
        name = _PSV_HEADER_CELL if kind == "psv" else _CSV_HEADER_CELL
        for col in _columns(line, cells):
            a, b = cells[col]
            after = line[slice(*cells[col + 1])] if col + 1 < len(cells) else ""
            if not _NOT_A_COLUMN.fullmatch(after) and (
                line[a - 1 : a] == '"' or name.fullmatch(line, a, b)
            ):
                best, most = kind, len(cells)
                break
    return best


def _header_kind(line: str, below: str) -> tuple[str | None, bool]:
    """The kind of the table that ``line`` heads (``below``: the line after it; None: it heads
    none), and whether each of its cells reads as a column's name. It may name no credential."""
    bare = line.rstrip("\r")
    if "|" in line:
        if _DELIM_ROW.fullmatch(below.strip()):
            return "md", True
        if all(_PSV_HEADER_CELL.fullmatch(c) for c in bare.strip(" \t|").split("|")):
            return "psv", True
    elif "\t" in line or "," in line or ";" in line:
        sep = "\t" if "\t" in line else "," if "," in line else ";"
        parts = bare.split(sep)
        if parts[-1].strip() == "" and len(parts) > 1:
            parts.pop()  # a trailing separator
        # Two columns at least: "api_key," alone is a line of a Python list or import.
        if len(parts) > 1 and all(_CSV_HEADER_CELL.fullmatch(c) for c in parts):
            return "tsv" if sep == "\t" else sep, True
    else:
        return None, False
    return _odd_header(line) if _names_credential(line) else None, False


def _outer(line: str, below: str, kind: str) -> _Edges:
    """Which edge pipes of a table's rows are borders: those its header has. GFM lets each row
    choose; psql (its delimiter row has a "+") leaves an edge blank for an empty cell."""
    if kind == "md" and "+" not in below:
        return True, True
    bare = line.strip()
    return bare.startswith("|"), bare.endswith("|")


def credential_header(line: str, below: str) -> bool:
    """Whether ``line`` heads a table with a credential column, as _line_tables reads one, or may
    be a part of such a header: a quoted cell can start or end on another line."""
    if _RECORD_ROW.fullmatch(line.strip()):  # psql expanded: any line below may name one
        return True
    lines = [line]
    if line.count('"') % 2:
        lines += ["x" + line[line.index('"') + 1 :], line[: line.rindex('"')] + "x"]
    for x in lines:
        kind, _ = _header_kind(x, below)
        if kind is not None and _columns(x, _table_cells(x, kind, quoted=True)):
            return True
    return False


def _value_cell(text: str, a: int, b: int) -> bool:
    value = text[a:b]
    return not _NOT_A_CELL_VALUE.fullmatch(value) and not _REFERENCE.fullmatch(value)


_VAGUE = "vague"  # the kind of a credential column: secret_assignment if _SECRET_SHAPED
_DOUBTFUL = "doubtful"  # of any column if the header may be a row of data: if _secret_cell


def _column_kind(label: re.Match[str]) -> str:
    return "password_assignment" if label[1] else _VAGUE if label[2] else "secret_assignment"


def _columns(text: str, header: list[tuple[int, int]]) -> dict[int, str]:
    """The kind of each column of ``header`` that names a credential."""
    found = ((col, _HEADER_LABEL.fullmatch(text, a, b)) for col, (a, b) in enumerate(header))
    return {col: _column_kind(m) for col, m in found if m is not None}


def _held_kind(value: str, kind: str) -> str | None:
    if kind == _DOUBTFUL:
        return "secret_assignment" if _secret_cell(value) else None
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


# One of these is in every name _TABLE_LABEL takes: a line without them holds no key/value pair.
_LABEL_WORDS = ("pass", "pw", "key", "secret", "token", "credential", "sig")
_PAIR_LABEL = re.compile(r"\w[\w .-]{0,63}")
_PAIR_CELLS = 8  # a wider row is a table's, not a setting with its id and dates
# A cell that is a name, type, version, date or setting, not a secret: sha256sum, rsa4096,
# us-east-1, md5_hash, 1.0.0-rc1, 2026-12-01, varchar(255), min:8, expires=3600. All its letters
# are small, and between separators its digits stand together (a UUID's or token's do not).
_PLAIN_CELL = re.compile(
    r"(?i:x?oauth|sha|md|aes|rsa|ed|base|utf|[hre]s|bcrypt|(?:n?var|n)?char|int|address|line"
    r"|email|phone|user)[_-]?\d{1,5}(?:sum|url|mb\d)?"
    r"|[a-z]*+\d{0,4}+[a-z]*+(?:[._-][a-z]*+\d{0,4}+[a-z]*+)++"
    r"|v\d{1,4}(?:alpha|beta|rc)\d{1,4}"
    r"|[a-z_]++[=:(][a-z0-9_=:|(),.-]*+"
)
# A value that may be a column's name (password,field1).
_NUMBERED_WORD = re.compile(r"[A-Za-z][A-Za-z_-]*\d{1,3}")
# Where the label may be prose or a word list's (token, a blank by the comma), a value needs more.
_STRONG = re.compile(r"(?=.*[A-Za-z])(?:(?=.*[a-z])(?=.*[A-Z]).{8,}|.{12,})")


def _names_credential(text: str) -> bool:
    low = text.lower()
    return any(word in low for word in _LABEL_WORDS)


def _secret_cell(value: str) -> bool:
    return (
        _SECRET_SHAPED.search(value) is not None
        and _PLAIN_CELL.fullmatch(value) is None
        and _TABLE_LABEL.fullmatch(value.rstrip(")]")) is None
    )


def _pair_values(line: str) -> list[tuple[int, int, int, str]]:
    """A key/value row's secret-shaped values, each right after the cell that names it
    (db_password,x or sqlite3's 2|db_password|x): the name's column, the span and the kind."""
    sep = re.search("[,;|]", line)
    if sep is None or not _names_credential(line):
        return []
    cells = _table_cells(line, "psv" if sep[0] == "|" else sep[0])
    if len(cells) > _PAIR_CELLS:
        return []
    # sqlite3's .mode quote: 'db_password','x'.
    cells = [
        (a + 1, b - 1) if b - a > 2 and line[a] == line[b - 1] == "'" else (a, b) for a, b in cells
    ]
    out = []
    for col, (label, cell) in enumerate(itertools.pairwise(cells)):
        value = line[slice(*cell)]
        if (
            not _PAIR_LABEL.fullmatch(line, *label)
            or not _secret_cell(value)
            or (kind := _label_value(line, label, cell)) is None
        ):
            continue
        # "Admin Password,x" and "db_password, x" may be prose, and with both blanks they are.
        blanks = (" " in line[slice(*label)]) + (" " in line[label[1] : cell[0]])
        sure = not blanks and _HEADER_LABEL.fullmatch(line, *label)
        if sure or (blanks < 2 and _STRONG.fullmatch(value)):
            out.append((col, *cell, kind))
    return out


def _heads_table(
    lines: list[str], i: int, kind: str, outer: _Edges, pairs: list[tuple[int, int, int, str]]
) -> bool:
    """A line that reads as a header and as key/value pairs is a header if a value may be a
    column's name, or if the row below has a secret where the pair has its name."""
    below = _table_cells(lines[i + 1], kind, outer) if i + 1 < len(lines) else []
    return any(
        _NUMBERED_WORD.fullmatch(lines[i], a, b)
        or (col < len(below) and _secret_cell(lines[i + 1][slice(*below[col])]))
        for col, a, b, _ in pairs
    )


# A quote that ends a cell: not a doubled or backslash-escaped one.
_CELL_END = re.compile(r"(?<![\"\\])(?:\"\")*+\"(?= *+\r?(?:[,;|\t]|\Z))")
_CELL_LINES = 256


def _open_row(
    lines: list[str],
    starts: list[int],
    ends: dict[int, int],
    first: int,
    stop: int,
    kind: str,
    outer: _Edges,
) -> tuple[int, list[tuple[int, int]]]:
    """A row whose last cell's quote does not close on its line, read on to the line where one
    ends a cell (``ends``: its number and place): the row's last line and its cells. For what
    _CSV_ROW does not read: backslash escapes, a longer cell, pipes.
    shortcut: a separator after an escaped quote on the row's first line counts as a cell; read
    the escapes in _CSV_CELL if such exports turn up."""
    k, at = first, 0  # at: where line k starts in the row
    cells = _table_cells(lines[first], kind, outer)
    while cells:
        line, a = lines[k], cells[-1][0] - at
        # First the quote before the cell: an empty one ("") starts at its closing quote.
        quote = a - 1 if a > 0 and line[a - 1] == '"' else a
        if line[quote : quote + 1] != '"' or _CELL_END.search(line[quote + 1 :]):
            break
        nxt = next((n for n in range(k + 1, min(stop, first + _CELL_LINES)) if n in ends), None)
        if nxt is None:
            break
        k, at = nxt, starts[nxt] - starts[first]
        cells[-1] = (cells[-1][0], at + ends[k] - 1)
        # The rest of the line, after one character for the cell just closed.
        more = _table_cells("x" + lines[k][ends[k] :], kind, outer)[1:]
        if not more:
            break
        cells += [(a + at + ends[k] - 1, b + at + ends[k] - 1) for a, b in more]
    return k, cells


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
    low = _lowered(text)
    if not any(word in low for word in _LABEL_WORDS):
        return  # a value is one by its column's name or its label
    text = box_ascii(text)
    lines = text.split("\n")
    starts = list(itertools.accumulate((len(x) + 1 for x in lines), initial=0))
    heads = _may_head(low, lines, starts)
    yield from _line_tables(text, lines, starts, 0, len(lines), _names_credential(text), heads)
    if "<" in text:
        yield from _html_table_findings(text)


def _may_head(low: str, lines: list[str], starts: list[int]) -> list[int]:
    """The lines where _line_tables may find something to read, in order: they name a credential,
    open a quoted cell that goes on, or head a psql record or a table with a delimiter row."""
    found = {i for i, x in enumerate(lines) if x.count('"') % 2 or "[ RECORD " in x}
    for word in _LABEL_WORDS:
        at = low.find(word)
        while at >= 0:
            i = bisect.bisect_right(starts, at) - 1
            found.add(i)
            at = low.find(word, starts[i + 1])
    for i, (x, below) in enumerate(itertools.pairwise(lines)):
        if "|" in x and _DELIM_ROW.fullmatch(below.strip()):
            found.add(i)
    return sorted(found)


# How many lines in a row that hold no whole row (blank, short, a note) a table goes on over.
_GAP_LINES = 16
# How many tables may start at a line that another one read over.
_NESTED = 8
# A cell that reads as a column's name rather than as a value.
_NAME_CELL = re.compile(r"[A-Za-z_][A-Za-z_ .-]*+")


def _border(line: str) -> bool:
    return ("+" in line or "|" in line) and _DELIM_ROW.fullmatch(line.strip()) is not None


def _own_header(lines: list[str], i: int) -> bool:
    """Line ``i``, read over by another table, may head a table of its own."""
    line = lines[i]
    if "[ RECORD " in line:
        return True
    kind, _ = _header_kind(line, lines[i + 1] if i + 1 < len(lines) else "")
    return kind == "md" or (
        kind is not None and bool(_columns(line, _table_cells(line, kind, quoted=True)))
    )


def _line_tables(
    text: str,
    lines: list[str],
    starts: list[int],
    i: int,
    stop: int,
    named: bool,
    heads: list[int],
    join: bool = True,
) -> _Findings:
    """The credentials in the tables of lines ``i`` to ``stop``. ``named``: the text holds a
    credential's name. ``heads``: see _may_head. ``join``: read a CSV row whose quoted cell
    holds line breaks as one row."""
    ends: dict[int, int] | None = None  # see _open_row
    # Characters that may still be read in vain, so the cost stays linear: joined rows that turn
    # out short (with none left, a short line ends its table), and headers over several lines.
    row_budget = 16 * len(text)
    header_budget = 64 * len(text)
    reach = nested = 0  # the furthest line a table read, and the tables started before it
    while i < stop:
        checkpoint()
        at = bisect.bisect_left(heads, i)
        if at == len(heads) or heads[at] >= stop:
            return
        i = heads[at]
        line = lines[i]
        below = lines[i + 1] if i + 1 < len(lines) else ""
        if "[ RECORD " in line and _RECORD_ROW.fullmatch(line.strip()):
            yield from _record_findings(lines, starts, i)
        if i + 1 >= stop and not (named and _pair_values(line)):
            return  # no row below it: it heads nothing
        kind, plain = _header_kind(line, below)
        if named and kind not in ("md", "tsv") and (pairs := _pair_values(line)):
            for _, a, b, name in pairs:
                yield starts[i] + a, starts[i] + b, name
            if kind and not _heads_table(lines, i, kind, _outer(line, below, kind), pairs):
                kind = None  # the cells below it are labels
        last = i  # the header's last line
        if kind is None and join and named and line.count('"') % 2:
            # A quoted header cell may hold a line break.
            head = text[starts[i] : starts[i] + 1024]
            for sep_kind, row_of in _CSV_ROW.items() if _names_credential(head) else ():
                header_budget -= len(head)
                if header_budget < 0:
                    break
                whole = row_of.match(head)[0]  # type: ignore[index]
                if "\n" in whole and _odd_header(whole) == sep_kind:
                    kind, line, last = sep_kind, whole, i + whole.count("\n")
                    break
        if kind is None:
            i += 1
            continue
        header = _table_cells(line, kind, quoted=True)
        columns = _columns(line, header)
        if not columns and kind != "md":  # prose with commas: its next line may be a header
            i += 1
            continue
        outer = _outer(line, below, kind)
        if not plain and columns:
            # The row right above has as many cells, or one is a URL: this may be a row of data.
            above = lines[i - 1] if i else ""
            before = _table_cells(above, kind, outer)
            if "://" in line or (len(before) == len(header) and _written(above, kind, before)):
                columns = dict.fromkeys(columns, _DOUBTFUL)
        # A row may lack an empty last column; one with fewer cells is none.
        need = max(len(header) - (header[-1][0] == header[-1][1]), 1) if kind != "md" else 0
        # The first line read over that may head a table of its own.
        again = next((n for n in range(i + 1, last + 1) if _own_header(lines, n)), None)
        j = last + (2 if kind == "md" else 1)
        gap: int | None = None  # the first of the lines just before that held no row
        spaced = j < stop and not lines[j].strip()  # a blank line after each row
        while j < stop:
            checkpoint()
            first, base = j, starts[j]
            row = lines[j]
            if kind == "md":
                # A border between the rows of a grid; after two of them another table starts.
                if _border(row) and j + 1 < stop and "|" in lines[j + 1]:
                    j += 1
                    continue
                if "|" not in row:
                    break
            if join and kind in _CSV_ROW and '"' in row:
                end = _CSV_ROW[kind].match(text, base).end()  # type: ignore[union-attr]
                if end > base + len(row):
                    row = text[base:end]
                    j += row.count("\n")
            cells = _table_cells(row, kind, outer) if row.strip() else []
            if join and kind != "md" and '"' in lines[first] and (j == first or len(cells) < need):
                if ends is None:
                    found = ((k, _CELL_END.search(x)) for k, x in enumerate(lines) if '"' in x)
                    ends = {k: m.end() for k, m in found if m}
                j, cells = _open_row(lines, starts, ends, first, stop, kind, outer)
                row = text[base : starts[j] + len(lines[j])]
            if len(cells) < need:
                gap = first if gap is None else gap
                j = first + 1  # each line of a joined row may be one of its own
                row_budget -= len(row)
                if row_budget < 0 or nested >= _NESTED or j - gap > _GAP_LINES:
                    break
                continue
            odd = first == last + 1 and not plain
            if gap is not None or odd:
                # Enough cells for a row, but the lines before it held none, or it is the first
                # under an odd header: is it written as a row? After a blank line prose or
                # another table may start.
                gap = first if gap is None else gap
                blank = any(not x.strip() for x in lines[gap:first])
                loose = plain and not blank and not _written(line, kind, header)
                skip: Container[int] = columns
                if odd and len(cells) == len(header):
                    # Its count is right: a lone bracket or quote may stand in any cell, and
                    # blanks after the separators too if the column holds a secret ("0, al, x").
                    skip = range(len(cells))
                    loose = any(_secret_cell(row[slice(*cells[col])]) for col in columns)
                if (
                    not (
                        loose
                        or _written(row, kind, _table_cells(row, kind, outer, quoted=True), skip)
                    )
                    or (blank and len(cells) != len(header))
                    or (
                        blank
                        and not spaced
                        and all(_NAME_CELL.fullmatch(row, a, b) for a, b in cells)
                    )
                ):
                    break
                for k in range(gap, first) if named else ():
                    for _, a, b, name in _pair_values(lines[k]):
                        yield starts[k] + a, starts[k] + b, name
                if again is None:
                    again = next(
                        (n for n in range(gap, first + blank) if _own_header(lines, n)), None
                    )
                gap = None
            rows = [(base, row, cells)]
            if j > first:  # as may one inside its quoted cell
                yield from _line_tables(
                    text, lines, starts, first + 1, j + 1, named, heads, join=False
                )
                # Or the quote was a stray one (a ditto mark) and each line is a row.
                each = ((starts[k], lines[k]) for k in range(first + 1, j + 1))
                rows += [
                    (at, x, c)
                    for at, x in each
                    if len(c := _table_cells(x, kind, outer)) >= max(need, 2)
                ]
            for at, x, c in rows:
                # Unquoted separators inside a value add cells: a credential column then reads
                # every cell it may have moved to (fail closed).
                extra = max(len(c) - len(header), 0) if kind != "md" else 0
                for a, b, name in _windows(x, c, columns, extra):
                    if a < b and _value_cell(x, a, b) and (held := _held_kind(x[a:b], name)):
                        yield at + a, at + b, held
            for k in range(first, j + 1) if named and kind not in ("md", "tsv") else ():
                for _, a, b, name in _pair_values(lines[k]):
                    yield starts[k] + a, starts[k] + b, name
            # A label cell then its value (a pipe-less row the row rule cannot anchor).
            for label, cell in itertools.pairwise(cells) if kind == "md" else ():
                if (kind_ := _label_value(row, label, cell)) is not None:
                    yield base + cell[0], base + cell[1], kind_
            j += 1
        j = j if gap is None else gap
        nested = nested if i < reach else 0
        reach = max(reach, j)
        i = j
        if again is not None and again < j:
            i, nested = again, nested + 1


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
