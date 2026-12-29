"""The rest of the rule table (vendor tokens, keys, hashes, PII), _RULES and its derived sets."""

from __future__ import annotations

import functools
import re
from dataclasses import replace

from agentsec.middleware.redact.fragments import (
    _AUTH_PARAM,
    _AUTH_PARAMS,
    _CMD_GAP,
    _CURL_USER,
    _EDGE_END,
    _EDGE_START,
    _ESC_QUOTE,
    _HDR_SEP,
    _REDACTED,
    _mixed,
)
from agentsec.middleware.redact.rule import (
    _B64_BEGIN,
    _PATTERNS,
    _b64_head,
    _card_ok,
    _discord_id,
    _in_jwk,
    _Rule,
)
from agentsec.middleware.redact.rules_context import _CONTEXT_RULES, _with_lead
from agentsec.middleware.redact.values import _list_rule, _not_a_reference

# After a scheme: the marks that close Markdown around it, and those that open the value's own.
_SCHEME_END = r"[*_`]{0,3}+\s+[*`]{0,3}+"
# What a token goes on through after a character outside the token set (Laravel Sanctum's
# "7|<token>"): only while more of it follows, so closing punctuation stays, and not into an
# HTML reference or the next field (&user=, ,host:).
_AUTH_TAIL = (
    r"(?:(?!&#?\w{1,10};|[&,;][\w.-]{1,64}(?::|=[^\s=\"']))"
    r"[|!$*@#,;()&^?%]++[._~+/=:-]*+[A-Za-z0-9][A-Za-z0-9._~+/=:-]*+)*+"
)


@functools.cache
def _cookie_to(escapes: int, quote: str, doubled: bool = True) -> re.Pattern[str]:
    """A cookie header's text in a string that ``quote`` after ``escapes`` backslashes closes
    ("": in no string, so to the line end). That quote belongs to the value between two word
    characters (note=it's), as a pair right after the "=" (sid="..."), or written as one in such
    a string (``doubled``: '' and "" in YAML, SQL and CSV, `" in PowerShell, '\\'' and '"'"' in a
    shell) with a later one to close it; any other quote always does. A line folded after a ";"
    goes on."""
    fold = r"(?<=;)\r?\n[ \t]+(?=[^\s=;,:\"']{1,256}=)"
    if not quote:
        return re.compile(r"(?:[^\r\n]|" + fold + ")*+")
    closer = r"\\" * escapes + quote
    char = (
        r"[^\r\n\\"
        + quote
        + "]|"
        # A quote behind more backslashes is one level deeper: content.
        + (rf"\\{{{escapes + 1},}}+{quote}|\\++(?!{quote})" if escapes else r"\\[^\r\n]?")
    )
    if doubled:
        other = '"' if quote == "'" else "'"
        inner = rf"(?:\\{{1,7}}{quote}|\\{{0,7}}{other}\\{{0,7}}{quote}\\{{0,7}}{other})?"
        char += rf"|(?:{closer}{inner}{closer}|(?<=`){closer})(?=(?:{char})*+{closer})"
    return re.compile(
        rf"(?:{char}|{fold}|(?<=\w){closer}(?=\w)"
        rf"|(?<==){closer}(?![\s,;:)}}\]>])(?:{char})*+{closer}(?=[\s,;<)}}\]]|\\{{0,7}}[\"']|\Z))*+"
    )


def _cookie_rest(m: re.Match[str]) -> re.Pattern[str]:
    """The cookies after the first name. The quote that ends them opened right before them, or is
    the last one on the line before the header, if it looks like an opening one."""
    s, start = m.string, m.start()
    if m[1]:
        return _cookie_to(len(m[1]) - 1, m[1][-1])
    floor = max(s.rfind("\n", 0, start) + 1, start - 4096)
    at = max(s.rfind('"', floor, start), s.rfind("'", floor, start))
    if at < 0:
        return _cookie_to(0, "")
    first = at
    while first > floor and at - first < 7 and s[first - 1] == "\\":
        first -= 1
    opens = first == floor or s[first - 1] in " \t=:([{,>+"
    if at + 1 == start or (opens and not s[at + 1].isspace()):
        # A header in a doubled quote ("{""h"": ""Cookie: a=b""}") ends at the next pair.
        return _cookie_to(at - first, s[at], s[at - 1 : at] != s[at])
    return _cookie_to(0, "")


# A cookie header's opening quote (group 1) and first name (group 2). Blanks may stand before the
# "=" (RFC 6265 drops them). On both its sides only in Set-Cookie: "cookie: string = x" is code.
_COOKIE_FIRST = (
    # A cookie already redacted does not clear the ones after it.
    r"(?:[rb]{0,2}(\\{0,7}[\"']))?(?:\[REDACTED:[a-z0-9_]+\][;,][ \t]*)*+"
    + _REDACTED
    + r"([^\s=;,\"'\\]{1,256}(?:=|[ \t]{1,8}=(?![\s=])))"
)

# Also right behind an escaped line break or tab of a JSON string, whose n or t is a letter.
_NUMBER_START = r"(?:(?<![A-Za-z0-9])|(?<=\\[nrt]))"

_VENDOR_RULES: tuple[_Rule, ...] = (
    # smbclient -U user%password.
    _Rule(
        "cli_credential",
        "secret",
        re.compile(
            _EDGE_START
            + r"smbclient\b"
            + _CMD_GAP
            + r"[\s\"'](?:-U|--user)(?:=|[ \t]+)[\"']?[^\s%\"']{1,256}%"
            + _REDACTED
            + r"([^\s\"']+)"
        ),
        check=_not_a_reference,
        group=1,
    ),
    _Rule(
        "password_assignment",
        "secret",
        re.compile(
            r"(?i:identified[ \t]+(?:with[ \t]+\S{1,64}[ \t]+)?by[ \t]+(?!values[ \t]))"
            + _REDACTED
            + r"([^\s'\";]{4,})"
        ),
        check=_not_a_reference,
        group=1,
    ),
    _Rule(
        "cli_credential",
        "secret",
        re.compile(_CURL_USER + r"[^\s:\"']+:" + _REDACTED + r"(?!\$')([^\s\"']+)"),
        group=1,
    ),
    _Rule(
        "cli_credential",
        "secret",
        re.compile(
            # The quote around both, or the password alone (bob:"x").
            _CURL_USER
            + r"(?:\"[^\":\n]*:|[^\s:\"']+:\"(?![\s,;)\]]))"
            + _REDACTED
            + r"((?:[^\"\\\n]|\\.)+)"
        ),
        group=1,
    ),
    _Rule(
        "cli_credential",
        "secret",
        re.compile(
            _CURL_USER + r"(?:'[^':\n]*:|[^\s:\"']+:'(?![\s,;)\]]))" + _REDACTED + r"([^'\n]+)"
        ),
        group=1,
    ),
    _Rule(
        "cli_credential",
        "secret",
        # The shell's $'...', which has backslash escapes.
        re.compile(
            _CURL_USER + r"(?:\$'[^':\n]*:|[^\s:\"']+:\$')" + _REDACTED + r"((?:[^'\\\n]|\\.)+)"
        ),
        group=1,
    ),
    _Rule(
        "cli_credential",
        "secret",
        # In backslash-escaped quotes (a JSON argv array inside a JSON string).
        re.compile(
            _CURL_USER + r"\\{1,7}\"[^\"\\\n:]*:" + _REDACTED + r"((?:[^\"\\\n]|\\(?!\\{0,6}\"))+)"
        ),
        group=1,
    ),
    _Rule(
        "authorization_header",
        "secret",
        # -H "Authorization: Bearer X" with a token shorter than the general rules accept.
        re.compile(
            r"(?:-H|--header)[ \t]*(?:\$(?='))?(?:\\{0,7}[\"'])?(?i:(?:proxy-)?authorization):[ \t]*"
            r"(?:[A-Za-z][A-Za-z0-9-]*[ \t]+)?+"
            + _REDACTED
            + r"("
            + _AUTH_PARAMS
            + r"|(?:[^\s\"'\\]|\\(?!\\{0,6}[\"']))+)"
        ),
        check=_not_a_reference,  # -H "Authorization: Bearer $GITHUB_TOKEN"
        group=1,
    ),
    # Stripe secret/restricted keys use "_", which the OpenAI-style sk- rule does not cover.
    _Rule(
        "stripe_api_key",
        "secret",
        re.compile(_EDGE_START + r"[rs]k_(?:live|test)_[A-Za-z0-9]{16,}"),
    ),
    _Rule(
        "basic_auth",
        "secret",
        re.compile(
            r"(?i)"
            + _EDGE_START
            + r"authorization"
            + _HDR_SEP
            + "basic"
            + _SCHEME_END
            + r"([A-Za-z0-9+/]{8,}={0,2})"
        ),
        group=1,
    ),
    _Rule(
        "authorization_header",
        "secret",
        # A known scheme marks what follows as the credential, however short it is:
        # "Authorization: Bearer abc.def" was left whole by the 12-character rule below.
        re.compile(
            r"(?i)"
            + _EDGE_START
            + r"(?:proxy-)?authorization"
            + _HDR_SEP
            + r"(?:bearer|token|apikey|api-key|key|dpop|digest|hmac|negotiate|ntlm|sso-key)"
            + _SCHEME_END
            + _REDACTED
            + r"(?:\[REDACTED:[a-z0-9_]+\])*+("
            + _AUTH_PARAMS
            + r"|[A-Za-z0-9._~+/=:-]+"
            + _AUTH_TAIL
            + ")"
        ),
        group=1,
    ),
    _Rule(
        "authorization_header",
        "secret",
        # Any other scheme ("Token", "ApiKey", custom) and a bare credential with no scheme.
        re.compile(
            r"(?i)"
            + _EDGE_START
            + r"authorization"
            + _HDR_SEP
            + r"(?:[a-z][a-z0-9-]*"
            + _SCHEME_END
            + ")?"
            + _REDACTED
            + r"(?:\[REDACTED:[a-z0-9_]+\])*+("
            + _AUTH_PARAMS
            + r"|[A-Za-z0-9._~+/=:-]{12,}"
            + _AUTH_TAIL
            + ")"
        ),
        group=1,
    ),
    _Rule(
        "authorization_header",
        "secret",
        # A Digest server's rspauth (curl -v "< Authentication-Info:") is derived from the
        # password like the request's response, so it allows the same offline guessing.
        re.compile(
            r"(?i)"
            + _EDGE_START
            + r"(?:proxy-)?authentication-info"
            + _HDR_SEP
            + _REDACTED
            + r"("
            + _AUTH_PARAMS
            + r")"
        ),
        group=1,
    ),
    # A list of them: the first must look like a credential (a scheme and a value, a long
    # token or auth-params), so a role list such as "authorization": ["read"] stays.
    _list_rule(
        "authorization_header",
        r"(?i)"
        + _EDGE_START
        + r"(?:proxy-)?(?:authorization|authentication-info)"
        + _ESC_QUOTE
        + r"\s*[=:]\s*",
        r"(?=[a-z][a-z0-9-]*[ \t]+[^\s\"'\\]|[A-Za-z0-9._~+/=:-]{12,}|" + _AUTH_PARAM + ")",
    ),
    _Rule("gateway_access_token", "secret", _PATTERNS.compile("rule.gateway_access_token")),
    _Rule(
        "github_token",
        "secret",
        re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}" + _EDGE_END),
    ),
    # Personal access, runner, deploy and feed tokens.
    _Rule(
        "gitlab_token",
        "secret",
        # Also CI build, OAuth app secret, pipeline trigger, agent, incoming mail, feature flag
        # client, SCIM, workspace and routable runner tokens; those newer prefixes need a digit
        # in the body, so a kebab-case slug after the prefix is not one.
        _PATTERNS.compile("rule.gitlab_token"),
    ),
    _Rule(
        "sendgrid_api_key",
        "secret",
        _PATTERNS.compile("rule.sendgrid_api_key"),
    ),
    _Rule(
        "digitalocean_token",
        "secret",
        _PATTERNS.compile("rule.digitalocean_token"),
    ),
    _Rule(
        "shopify_token",
        "secret",
        _PATTERNS.compile("rule.shopify_token"),
    ),
    _Rule(
        "databricks_token",
        "secret",
        _PATTERNS.compile("rule.databricks_token"),
    ),
    _Rule("npm_token", "secret", _PATTERNS.compile("rule.npm_token")),
    _Rule(
        "huggingface_token",
        "secret",
        re.compile(r"hf_[A-Za-z0-9]{30,}" + _EDGE_END),
    ),
    # A PyPI upload token is a macaroon whose base64 starts with its location, pypi.org or
    # test.pypi.org.
    _Rule(
        "pypi_token",
        "secret",
        _PATTERNS.compile("rule.pypi_token"),
    ),
    # The prefix is specific enough to match glued to a word (KEY_tskey-..., xtskey-...).
    _Rule(
        "tailscale_key",
        "secret",
        _PATTERNS.compile("rule.tailscale_key"),
    ),
    # Fixed-prefix tokens that leaked when they stood alone (argv, CLI output, prose): only a
    # credential key name caught them before. Vault service/batch/recovery tokens, Stripe
    # webhook signing secrets, Pulumi, Doppler, Linear, Supabase, Hugging Face org, Atlassian,
    # Figma, Grafana service account, New Relic user key, Heroku, Okta SSWS.
    _Rule(
        "vendor_token",
        "secret",
        re.compile(
            _EDGE_START
            # Bodies a code identifier could also fill need a digit and both letter cases.
            + r"(?:hv[sbr]\."
            + _mixed(r"A-Za-z0-9_+/=-")
            + r"[A-Za-z0-9_+/=-]{20,}+"
            r"|whsec_[A-Za-z0-9+/=]{24,}+"
            r"|pul-[a-f0-9]{40}"
            r"|dp\.(?:pt|st|sa|ct|scim|audit)\.[A-Za-z0-9]{40,}+"
            r"|lin_oauth_[a-f0-9]{64}"
            r"|lin_api_"  # exactly 40, so a longer camelCase name with digits is not one
             + _mixed("A-Za-z0-9") + r"[A-Za-z0-9]{40}"
            r"|sbp_(?:v0_)?[a-f0-9]{40}"
            r"|(?:sb_secret_|figd_|ATATT3|ATCTT3|ATBB|HRKU-)"
            + _mixed(r"A-Za-z0-9_=-")
            + r"[A-Za-z0-9_=-]{20,}+"
            r"|(?:api_org_|glsa_)" + _mixed("A-Za-z0-9_") + r"[A-Za-z0-9_]{30,}+"
            r"|glc_eyJ[A-Za-z0-9+/_=-]{20,}+"  # Grafana Cloud: base64 of a JSON object
            r"|NRAK-(?=[A-Z]{0,26}[0-9])[A-Z0-9]{27}"
            # Groq, Docker Hub, xAI, Perplexity, Replicate, LangSmith, Pinecone, Tavily,
            # Postman, Sentry, Notion, Neon, Netlify, Fly.io, PlanetScale, Alibaba key id.
            r"|gsk_[A-Za-z0-9]{48,52}"
            r"|dckr_pat_[A-Za-z0-9_-]{27,}+"
            r"|xai-" + _mixed("A-Za-z0-9") + r"[A-Za-z0-9]{80}"
            r"|pplx-[A-Za-z0-9]{48}"
            r"|r8_" + _mixed("A-Za-z0-9") + r"[A-Za-z0-9]{37}"
            r"|lsv2_(?:pt|sk)_[a-f0-9]{32}_[a-f0-9]{10}"
            r"|pcsk_[A-Za-z0-9]{5,8}_[A-Za-z0-9]{50,}+"
            r"|tvly-(?:dev-|prod-)?[A-Za-z0-9]{32}"
            r"|PMAK-[a-f0-9]{24}-[a-f0-9]{34}"
            r"|sntrys_[A-Za-z0-9+/=_]{100,}+"
            r"|ntn_[0-9]{11}[A-Za-z0-9]{35}"
            r"|napi_[a-z0-9]{64}"
            r"|nfp_[A-Za-z0-9]{36}"
            r"|fo1_[A-Za-z0-9_-]{43}"
            r"|FlyV1[ \t]++fm[12][ar]?_[A-Za-z0-9+/=_,-]{20,}+"  # current Fly.io tokens
            r"|pscale_(?:tkn|pw|oauth)_[A-Za-z0-9_.-]{43}"
            r"|LTAI" + _mixed("A-Za-z0-9") + r"[A-Za-z0-9]{12,20}"
            # Airtable, Terraform Cloud, Square, Mapbox secret, Cloudflare Origin CA.
            r"|pat[A-Za-z0-9]{14}\.[a-f0-9]{64}"
            r"|[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_=-]{60,}+"
            r"|EAAA" + _mixed("A-Za-z0-9_-") + r"[A-Za-z0-9_-]{60}"
            r"|sq0(?:atp|csp)-[A-Za-z0-9_-]{22,43}"
            r"|sk\.eyJ[A-Za-z0-9_-]{20,}+\.[A-Za-z0-9_-]{22}"
            r"|v1\.0-[a-f0-9]{24}-[a-f0-9]{146}"
            r"|(?i:SSWS)[ \t]++00[A-Za-z0-9_-]{38,}+)" + _EDGE_END
        ),
    ),
    # A JWK's private members (RSA d p q dp dq qi, EC/OKP d, oct k), only near a "kty": JSON
    # (also escaped inside a string), a Python repr ('d': ...), YAML (d: ...) or a JS/YAML flow
    # literal ({kty: 'RSA', d: ...}); the value may sit on the next line.
    _Rule(
        "private_key_block",
        "secret",
        _PATTERNS.compile("rule.private_key_block"),
        check=_in_jwk,
        group=1,
    ),
    # crypt(3) hashes: md5 ($1$, htpasswd $apr1$), bcrypt, sha256/512 (salt as written, not
    # cut at 16), yescrypt and gost-yescrypt (/etc/shadow), scrypt ($7$), argon2 (PHC).
    _Rule(
        "password_hash",
        "secret",
        _PATTERNS.compile("rule.password_hash"),
    ),
    _Rule(
        "github_fine_grained_pat",
        "secret",
        re.compile(r"github_pat_[A-Za-z0-9_]{22,}" + _EDGE_END),
    ),
    # xoxe-: refresh tokens, xapp-: app-level tokens. Possessive, not \b: a token ending in
    # "-" kept its last character in the output.
    _Rule(
        "slack_token",
        "secret",
        _PATTERNS.compile("rule.slack_token"),
    ),
    # The path of an incoming webhook is its credential: anyone holding it can post.
    _Rule(
        "slack_webhook",
        "secret",
        re.compile(
            _EDGE_START
            + r"hooks\.slack(?:-gov)?\.com/((?:services|workflows|triggers)/[A-Za-z0-9/_-]+)"
        ),
        group=1,
    ),
    # Discord webhooks too: the id and token in the path are the credential.
    _Rule(
        "discord_webhook",
        "secret",
        _PATTERNS.compile("rule.discord_webhook"),
        group=1,
    ),
    # Telegram bot token (id:AA...); "bot" glued before it in an API URL.
    _Rule(
        "telegram_bot_token",
        "secret",
        re.compile(
            r"(?<![0-9])[0-9]{8,12}:AA"
            + _mixed("A-Za-z0-9_-")
            + r"[A-Za-z0-9_-]{32,33}(?![A-Za-z0-9_-])"
        ),
    ),
    # Discord bot token: base64 user id (M, N or O), 6-char timestamp, HMAC.
    _Rule(
        "discord_bot_token",
        "secret",
        check=_discord_id,
        pattern=re.compile(
            r"(?<![A-Za-z0-9_.-])[MNO]"
            + _mixed("A-Za-z0-9_-")
            + r"[A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,38}(?![A-Za-z0-9_.-])"
        ),
    ),
    # Entra ID (Azure AD) client secret: 3 characters, a digit, "Q~", then 31-34 more.
    _Rule(
        "azure_client_secret",
        "secret",
        _PATTERNS.compile("rule.azure_client_secret"),
    ),
    _Rule("anthropic_api_key", "secret", _PATTERNS.compile("rule.anthropic_api_key")),
    _Rule("google_oauth_token", "secret", _PATTERNS.compile("rule.google_oauth_token")),
    # Current OpenAI keys are sk-proj-/sk-svcacct-/sk-admin- with "-" and "_" in the body.
    _Rule(
        "openai_style_api_key",
        "secret",
        # Glued to a word ("token" + key) only with the base64 "OpenAI" marker every current
        # key carries: "sk-" ends many words (task-, disk-, flask-).
        re.compile(
            _EDGE_START
            + r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}"
            + r"|sk-[A-Za-z0-9_-]{20,80}?T3BlbkFJ[A-Za-z0-9_-]{20,}"
        ),
    ),
    # A key may end in "-": \b alone then needed a word character after it, so a key at the
    # end of the text or before a quote, space or "." was missed.
    _Rule(
        "google_api_key",
        "secret",
        _PATTERNS.compile("rule.google_api_key"),
    ),
    _Rule(
        "private_key_block",
        "secret",
        # The whole block, not just the BEGIN line: matching only the header would leave the
        # base64 key material itself in the log/output. An unterminated block (truncated
        # output) is redacted to the end of the text rather than left exposed.
        # Also RFC 4716 (SSH2) armor, a PuTTY .ppk file's private lines and MAC, and an age
        # secret key.
        _PATTERNS.compile("rule.private_key_block.2"),
    ),
    _Rule(
        "private_key_block",
        "secret",
        # A PEM private key in base64 (kubeconfig client-key-data): base64 of "-----BEGIN".
        # A certificate (client-certificate-data) is public, so the header must name a key.
        # Wrapped (GNU base64, a YAML block scalar), the whole block goes: each further line
        # must be base64 to its end, so a following "key: value" line stays. A further line
        # never starts a new header: a match the check refuses then ends where the next
        # candidate starts, not at the end of the text (a rescan per header).
        re.compile(
            r"(?:(?<![A-Za-z0-9+/])|(?<=\\[nr]))(?:" + _B64_BEGIN + r")[A-Za-z0-9+/]*+"
            # Line breaks also escaped (\n, \r\n): the block inside a JSON string or bytes repr.
            r"(?:(?:\r?\n|\\r\\n|\\n)[ \t]*+(?!" + _B64_BEGIN + r")[A-Za-z0-9+/]++"
            r"(?==*+[ \t]*+(?:\r?\n|\\r\\n|\\n|\Z|\\{0,7}[\"'])))*+"
            r"=*+"
        ),
        check=lambda m: b"PRIVATE KEY-----" in _b64_head(m.group()),
    ),
    _Rule(
        "jwt",
        "secret",
        # One start per run of token characters ("-" included in the lookbehind): with \b,
        # "eyJ-eyJ-eyJ-..." restarted at every "eyJ" and rescanned the rest of the run. Text
        # glued before it (MY_eyJ..., tokeneyJ..., x-eyJ...) is skipped up to the run's first eyJ.
        _PATTERNS.compile("rule.jwt"),
        group=1,
    ),
    _Rule(
        "bearer_token",
        "secret",
        re.compile(r"(?i)" + _EDGE_START + r"bearer\s+(?:\d{1,20}\|)?[A-Za-z0-9._~+/=-]{20,}"),
    ),
    _Rule(
        "cookie_header",
        "secret",
        # Cookie: sid=...; csrftoken=... and Set-Cookie: sid=...: session cookies are bearer
        # credentials. Only name=value lists match, so prose such as "Cookie: oatmeal" stays.
        re.compile(
            r"(?i)"
            + _EDGE_START
            + r"(?:set-)?cookie"
            + _ESC_QUOTE
            + r"[ \t]*:[ \t]*"
            + _COOKIE_FIRST
        ),
        group=2,
        rest=_cookie_rest,
    ),
    _Rule(
        "cookie_header",
        "secret",
        re.compile(
            r"(?i)"
            + _EDGE_START
            + r"set-cookie"
            + _ESC_QUOTE
            + r"[ \t]*:[ \t]*(\\{0,7}[\"'])?"
            + _REDACTED
            + r"([^\s=;,\"'\\]{1,256}[ \t]{1,8}=[ \t]{1,8})(?=[^\s=;,])"
        ),
        group=2,
        rest=_cookie_rest,
    ),
    _Rule(
        "cookie_header",
        "secret",
        # The CGI variable: HTTP_COOKIE=sid=..., PHP's [HTTP_COOKIE] => and var_dump, phpinfo(),
        # Django's debug page.
        re.compile(
            r"(?i)"
            + _EDGE_START
            + r"http_cookie\\{0,7}[\"']?\]?(?:[ \t]*(?:=>?|:)\s*+"
            + r"|\s*+</t[dh]>\s*+<td(?:\s[^<>]{0,256})?>\s*+(?:<pre>\s*+)?)"
            + r"(?:string\(\d{1,9}\)[ \t]*)?"
            + _COOKIE_FIRST
        ),
        group=2,
        rest=_cookie_rest,
    ),
    _list_rule(
        "cookie_header",
        r"(?i)" + _EDGE_START + r"(?:set-)?cookie" + _ESC_QUOTE + r"[ \t]*:[ \t]*",
        r"(?=[^\s=;,\"'\\]{1,256}[ \t]{0,8}=)",
    ),
    _Rule(
        "us_ssn",
        "pii",
        # 123-45-6789 or 123 45 6789, with the same separator twice.
        re.compile(
            _NUMBER_START + r"(?!000|666|9\d\d)\d{3}([- ])(?!00)\d{2}\1(?!0000)\d{4}" + _EDGE_END
        ),
    ),
    _Rule(
        "us_ssn",
        "pii",
        # A bare 9-digit run only right after a label: bare 9-digit numbers are everywhere.
        re.compile(
            r"(?i)"
            + _EDGE_START
            + r"(?:ssn|social[ _-]?security(?:[ _-]?(?:number|no\.?))?|tin)"
            + _EDGE_END
            + r"[^\d\n]{0,20}?"
            r"(?<!\d)((?!000|666|9\d\d)\d{3}(?!00)\d{2}(?!0000)\d{4})(?!\d)"
        ),
        group=1,
    ),
    _Rule(
        "payment_card",
        "pii",
        # Lazy: the shortest run that ends at a boundary, so a number written right after a
        # card ("<card> 2 items") does not make one too-long candidate.
        # shortcut: a 19-digit card written in groups is read as its first 16 digits; widen
        # the search if 19-digit cards in 4-4-4-4-3 form show up in practice.
        re.compile(_NUMBER_START + r"(?:\d[ -]?){12,18}?\d" + _EDGE_END),
        check=lambda m: _card_ok(m.group()),
    ),
)
_RULES: tuple[_Rule, ...] = (*_CONTEXT_RULES, *map(_with_lead, _VENDOR_RULES))
RULES = _RULES

# Not in _RULES: the audit log redacts _RULES everywhere, and an email address is often the
# actor's own name there. DLP asks for it with include_email=True.
_EMAIL = _Rule(
    "email",
    "pii",
    # One start per run of address characters, bounded parts: linear on "a@a@a@...".
    _PATTERNS.compile("email"),
)
EMAIL = _EMAIL

# _RULES for the unfolded text, with ASCII-only \b, \w and \d: a trailing superscript or
# fullwidth digit is a word character to a Unicode \b, so it would hide the value's end there too.
_SECRET_RULES = tuple(r for r in _RULES if r.category == "secret")
# Vendor-prefixed tokens: next to no false positives, so these alone also run on the decoded
# base64 and the despaced views below (a ghp_ token sent base64-encoded or as "g h p _ ...").
_PREFIXED_KINDS = frozenset(
    {
        "aws_access_key_id",
        "gateway_access_token",
        "github_token",
        "github_fine_grained_pat",
        "gitlab_token",
        "sendgrid_api_key",
        "digitalocean_token",
        "shopify_token",
        "databricks_token",
        "npm_token",
        "huggingface_token",
        "pypi_token",
        "tailscale_key",
        "slack_token",
        "anthropic_api_key",
        "google_oauth_token",
        "openai_style_api_key",
        "google_api_key",
        "stripe_api_key",
    }
)
_PREFIXED_RULES = tuple(
    r for r in _RULES if r.kind in _PREFIXED_KINDS and r.group == 0 and r.check is None
)


@functools.cache
def _ascii(pattern: re.Pattern[str]) -> re.Pattern[str]:
    return re.compile(pattern.pattern, pattern.flags & ~re.UNICODE | re.ASCII)


@functools.cache  # one object per lead: the scan knows it by its id
def _ascii_lead(lead: tuple[re.Pattern[str], ...]) -> tuple[re.Pattern[str], ...]:
    return tuple(map(_ascii, lead))


_RAW_RULES = tuple(replace(r, pattern=_ascii(r.pattern), lead=_ascii_lead(r.lead)) for r in _RULES)
