"""rules/detection/validators.yaml: the regexes agentsec.middleware.validators compiles.

FROZEN holds each moved constant's pattern and flags as 0.26.0 compiled them (taken from
origin/main's validators.py before the split), so a YAML edit that changes a pattern fails here
until the freeze and ruleset_version are bumped together. 1.1.0 (stage 3) made refresh,
no_host, fence_open and table_rule linear with the same matches (tests/test_stage3_redos.py).
1.2.0 took the 999-character cap off labels (md_defined, md_label, md_ref_def), read a definition
in a definition list (md_ref_def) and let tag_attr read an attribute right after a quoted
value (tests/test_secfix_dec25_detect.py). 1.3.0 skips control characters before a definition's
destination (md_ref_def): Python-Markdown keeps them and a browser strips them; and reads any
character but a space after a backslash in one, as markdown-it does.
1.4.0 reads "www." after a run of "_" (www, bare_authority): GFM links it.
"""

from __future__ import annotations

import importlib
import re

import pytest

from agentsec import rules

EXPECTED_RULES = 59

# (submodule of agentsec.middleware.validators, constant, pattern, flags)
FROZEN = [
    ("decoding", "_NUM_REF", "&#(?:([xX])0*([0-9a-fA-F]+)|0*([0-9]+))", 32),
    ("decoding", "ENTITY_REF", "&(?:#[0-9]+|#[xX][0-9a-fA-F]+|[A-Za-z][A-Za-z0-9]{1,31});?", 32),
    ("rendering", "_MD_INLINE", "\\\\|`+|<", 32),
    (
        "rendering",
        "_MD_TAG",
        "<[A-Za-z][A-Za-z0-9-]*+(?:\\s++[A-Za-z_:][A-Za-z0-9_.:-]*+(?:\\s*+=\\s*+(?:[^\\s\"'=<>`]++|'[^']*+'|\"[^\"]*+\"))?+)*+\\s*+/?>|</[A-Za-z][A-Za-z0-9-]*+\\s*+>",
        32,
    ),
    (
        "rendering",
        "_MD_AUTOLINK",
        "<([A-Za-z][A-Za-z0-9+.-]{1,31}:[^\\s<>]*+|[^\\s<>@]++@[^\\s<>@]++)>",
        32,
    ),
    (
        "rendering",
        "_LAX_TAG",
        "</?[A-Za-z][^\\t\\n\\f\\r /<>]*+(?:[^<>=]++|=[\\t\\n\\f\\r ]*+(?:\"[^\"<]*+\"|'[^'<]*+')?+)*+>",
        32,
    ),
    ("rendering", "_TAG_NAME", "</?([^\\t\\n\\f\\r />]+)", 32),
    (
        "rendering",
        "_TAG_ATTR",
        "(?:[\\s/]|(?<=[\"']))([^\\s/>=\"']+)(?:\\s*=\\s*([^\\s\"'=<>`]+|'[^']*'|\"[^\"]*\"))?",
        32,
    ),
    (
        "rendering",
        "_HIDING_STYLE",
        "(?:^|;)(?:display:none|visibility:(?:hidden|collapse)|content-visibility:hidden|(?:font-size|opacity|zoom|scale|(?:max-)?(?:width|height)):\\+?(?:0*\\.|0+(?![\\d.]))|color:transparent|position:(?:absolute|fixed)|clip|transform|text-indent:-|(?:left|right|top|bottom|inset|margin[a-z-]*):-)",
        32,
    ),
    ("decoding", "_PCT_RUN", "(?:%[0-9A-Fa-f]{2}|%[uU][0-9A-Fa-f]{4})+", 32),
    ("decoding", "_PCT_U", "%[uU]([0-9A-Fa-f]{4})", 32),
    ("decoding", "_PCT_OVERLONG", "%[Cc]([01])%([89AaBb][0-9A-Fa-f])", 32),
    (
        "decoding",
        "_FORM_RUN",
        "[=?][^\\s&=?+]*\\+|[^\\s&=?+]\\++[^\\s&=?+]+\\++[^\\s&=?+]|[^\\s&=?+]{2}\\+[^\\s&=?+]|[^\\s&=?+]\\+[^\\s&=?+]{2}",
        32,
    ),
    ("bidi", "_BIDI_EXPLICIT", "[\u202a-\u202e\u2066-\u2069]", 32),
    ("bidi", "_BIDI_PARAGRAPH", "([\n\r\u2029\x1c-\x1e\x85])", 32),
    ("bidi", "_BIDI_CONTROL", "[\u061c\u200f\u202a-\u202e\u2066-\u2069]", 32),
    ("markdown", "_MD_DEFINED", "^[ \\t>]*\\[([^\\[\\]]*)\\]:", 40),
    ("markdown", "_MD_ESCAPE", "\\\\([!-/:-@\\[-`{-~])", 32),
    (
        "markdown",
        "_MD_UNESCAPE",
        "\\\\([!-/:-@\\[-`{-~])|&(?:#[xX][0-9a-fA-F]{1,30}|#[0-9]{1,31}|[A-Za-z][A-Za-z0-9]{1,31});",
        32,
    ),
    ("markdown", "_MD_LABEL", "\\[((?:\\\\[\\s\\S]|[^\\[\\]\\\\])*+)\\]", 32),
    ("markdown", "_MD_BRACKET", "\\\\.|!?\\[|\\]", 48),
    ("markdown", "_BLANK_LINE", "(?:\\r\\n|\\r(?!\\n)|\\n)[ \\t]*(?:\\r\\n|\\r|\\n)", 32),
    (
        "markdown",
        "_SPAN_BREAK",
        "(?:\\r\\n|\\r(?!\\n)|\\n)[ \\t]*(?=[<>#=_~+*-]|```|\\d{1,9}[.)]|\\[\\^)|\\|",
        32,
    ),
    (
        "markdown",
        "_MD_REF_DEF",
        "(?:^|(?<=\\r))(?=\\ufeff?(?:[ \\t]*(?:>|[-+*:][ \\t]|\\d{1,9}[.)][ \\t]|\\[\\^(?:\\\\[\\s\\S]|[^\\[\\]\\\\])++\\]:))*[ \\t]*\\[((?:\\\\[\\s\\S]|[^\\[\\]\\\\])*+)\\]:[ \\t]*(?:(?:\\r\\n|\\r|\\n)[ \\t>]*)?(?:<((?:\\\\(?:(?:\\r\\n|[\\r\\n])[ \\t>]*+|[^\\r\\n])|[^<>\\n\\\\])*)>|<*+[\\x00-\\x08\\x0e-\\x1f\\x7f]*+(?=[^\\x00-\\x20\\x7f])((?:\\\\[^ \\r\\n]|[^\\x00-\\x20\\x7f\\\\])*+(?:\\\\[\\r\\n]?+)?+)))",
        40,
    ),
    (
        "urls",
        "_FOREIGN_MARKUP",
        "<!--(?:-?>|[\\s\\S]*?(?:--!?>|\\Z))|<!\\[CDATA\\[|\\]\\]>|<[^<>]*>",
        32,
    ),
    (
        "urls",
        "_FOREIGN_LEAF",
        "<!--(?:-?>|[\\s\\S]*?(?:--!?>|\\Z))|<!\\[CDATA\\[|\\]\\]>|<[A-Za-z][^<>]*/>",
        32,
    ),
    (
        "urls",
        "_CHILD_ELEMENT",
        "<((?!style\\b)[A-Za-z][^\\t\\n\\f\\r /<>]*+)[^<>]*+>[^<]*+</\\1[\\t\\n\\f\\r ]*+>",
        34,
    ),
    ("urls", "_STYLE_START", "<style(?=[\\s/>])", 34),
    ("urls", "_STYLE_END", "</style(?=[\\s/>])", 34),
    ("urls", "_SRCSET_COMMA", ",|&(?:#0*44|#x0*2c);?|&comma;", 34),
    (
        "css",
        "_CSS_URL",
        "url\\([\\t\\n\\f\\r ]*(?:\"((?:\\\\.|[^\"\\\\])*)\"?|'((?:\\\\.|[^'\\\\])*)'?|((?:\\\\.|[^\"')\\\\\\t\\n\\f\\r ])+))",
        50,
    ),
    ("css", "_CSS_IMPORT_STRING", "\"((?:\\\\.|[^\"\\\\])+)|'((?:\\\\.|[^'\\\\])+)", 48),
    ("css", "_CSS_WS", "\\s*", 32),
    (
        "urls",
        "_REFRESH",
        "(?<![\\t\\n\\f\\r \\d.])[\\t\\n\\f\\r ]*+[\\d.]++(?![^\\t\\n\\f\\r ;,])[\\t\\n\\f\\r ]*[;,]?[\\t\\n\\f\\r ]*(?:url[\\t\\n\\f\\r ]*=[\\t\\n\\f\\r ]*)?(?:\"([^\"]*)|'([^']*)|(.+))",
        50,
    ),
    ("css", "_CSS_STRING", "\\\\.|\"((?:\\\\.|[^\"\\\\])*)\"?|'((?:\\\\.|[^'\\\\])*)'?", 48),
    ("css", "_CSS_KEPT", "\\\\(.)", 48),
    ("css", "_CSS_NEWLINE", "\\r\\n?|\\f", 32),
    ("css", "_CSS_ESCAPE", "\\\\(?:([0-9a-fA-F]{1,6})[ \\t\\n\\r\\f]?|\\n|(.))", 48),
    ("urls", "_NO_HOST", "(?<![a-z0-9+.-])(?:[a-z][a-z0-9+.-]*+:)?[/\\\\]*+", 34),
    ("urls", "_URL", "https?://[^\\x00-\\x20<>\\\"')\\]]+", 34),
    ("urls", "_AUTOLINK", "<([a-z][a-z0-9+.-]{1,31}:[^\\x00-\\x20<>]*)>", 34),
    (
        "urls",
        "_WWW",
        "(?=w)(?:(?<![\\w.@/-])|(?<=(?<![\\w/])_)|(?<=(?<![\\w/])__)|(?<=___))www\\.[^\\x00-\\x20<>\\\"')\\]]+",
        34,
    ),
    (
        "urls",
        "_BARE_AUTHORITY",
        "(?:https?://|(?=w)(?:(?<![\\w.@/-])|(?<=(?<![\\w/])_)|(?<=(?<![\\w/])__)|(?<=___))www\\.)([^\\x00-\\x20<>/?#]*)(?:[/?#][^\\x00-\\x20<>\\\"')\\]]*)?",
        34,
    ),
    ("urls", "_DATA_URL", "data:([^,]*),", 34),
    ("urls", "_DATA_BASE64", ";[ ]*base64\\Z", 34),
    ("markdown", "_LINE", "([^\\r\\n]*)(\\r\\n|\\r|\\n|$)", 32),
    ("markdown", "_FENCE_OPEN", "(?<![ `~])( *+)(`{3,}+(?=[^`]*+\\Z)|~{3,}+)", 32),
    ("markdown", "_FENCE_LIKE", "```|~~~", 32),
    (
        "markdown",
        "_TABLE_RULE",
        "(?<![ \\t|:-]) {0,3}\\|?(?:[ \\t]*+:?-++:?[ \\t]*+\\|)++(?:[ \\t]*+:?-++:?[ \\t]*+)?+",
        32,
    ),
    (
        "exfil",
        "_LINK_DATA",
        "(?:[?&;=]|#(?!!?/))(?:(?=[\\w+/-]*\\d)(?=[\\w+/-]*[A-Z])(?=[\\w+/-]*[a-z])[\\w+/-]{12,}|(?=[0-9a-fA-F]*\\d)(?=[0-9a-fA-F]*[a-fA-F])[0-9a-fA-F]{16,})(?![\\w+/-])",
        32,
    ),
    (
        "exfil",
        "_ANY_URL",
        "(?<![a-z0-9+.-])https?:[^\\x00-\\x20<>\\\"'`]+|(?<![\\w.@/-])www\\.[^\\x00-\\x20<>\\\"'`]+",
        34,
    ),
    ("exfil", "_SCHEME_SLASHES", "(?:https?:)?[/\\\\]*", 34),
    ("content", "_CHAR_REF", "&(?=#?[A-Za-z0-9])", 32),
    (
        "bidi",
        "_BIDI_FORMAT",
        "[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]|&#(?:x0*(?:61c|200[ef]|202[a-e]|206[6-9])(?![0-9a-f])|0*(?:1564|820[67]|823[4-8]|829[4-7])(?!\\d));?|&[lr]lm;",
        34,
    ),
    ("bidi", "_BIDI_HINT", "bd[io]|dir|bidi", 34),
    ("bidi", "_BIDI_TAG", "</?bd[io](?=[\\s/>])[^<>]*+>|<[a-z][\\w:-]*+[^<>]*+>", 34),
    ("bidi", "_BIDI_STYLE", "(?<=<style)[^<>]*+>([^<]*+(?:<(?!/style)[^<]*+)*+)", 34),
    (
        "bidi",
        "_BIDI_ATTR",
        "(?<=[\\s\\\"'/])(?:dir|direction|unicode-bidi)\\s*+=\\s*+(?:\\\"[^\\\"]*+\\\"|'[^']*+'|[^\\s>]++)",
        34,
    ),
    ("bidi", "_BIDI_CSS", "(?:direction|unicode-bidi)\\s*+:[^;\\\"'{}<>]*+;?", 34),
]


def test_every_rule_compiles_and_the_count_is_pinned() -> None:
    ruleset = rules.load("detection", "validators")
    assert ruleset.ruleset_version == "1.4.0"
    assert len(ruleset.rules) == EXPECTED_RULES == len(FROZEN)
    for rule in ruleset.rules:
        assert isinstance(rule.compile(), re.Pattern), rule.id


@pytest.mark.parametrize(("module", "name", "pattern", "flags"), FROZEN, ids=[f[1] for f in FROZEN])
def test_constant_matches_its_0_26_0_source(
    module: str, name: str, pattern: str, flags: int
) -> None:
    compiled = getattr(importlib.import_module(f"agentsec.middleware.validators.{module}"), name)
    assert isinstance(compiled, re.Pattern)
    assert compiled.pattern == pattern
    assert compiled.flags == flags
    rule = rules.load("detection", "validators").get(name.lstrip("_").lower())
    assert (rule.pattern, re.compile(rule.pattern, rule.flags).flags) == (pattern, flags)
