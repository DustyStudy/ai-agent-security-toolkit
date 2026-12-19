"""Gateway access tokens: for clients that only take a fixed header (IDE MCP configs).

A token is issued to a user who signed in through SSO (``POST /tokens``) and stands in for
that sign-in until it expires or is revoked. Only a SHA-256 hash is stored: a token is 256
random bits, so the hash cannot be reversed and a slow password hash would add nothing.
The user's groups are recorded at issue time, which is one reason lifetimes are short.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import threading
import time
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

PREFIX = "agt_"
ID_PREFIX = "tok_"
_TOKEN_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
TOUCH_INTERVAL_S = 60.0  # last_used is written at most this often per token
PRUNE_AFTER_S = 7 * 86400.0  # expired and revoked rows are deleted this long afterwards

_SCHEMA = """
CREATE TABLE IF NOT EXISTS tokens (
    id TEXT PRIMARY KEY,
    user TEXT NOT NULL,
    groups TEXT NOT NULL,
    hash TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    created REAL NOT NULL,
    expires REAL NOT NULL,
    revoked REAL,
    last_used REAL
);
CREATE INDEX IF NOT EXISTS tokens_user ON tokens (user);
-- source: "scim" (set by SCIM, which SCIM may lift) or "admin" (only `token enable` lifts it)
CREATE TABLE IF NOT EXISTS disabled_users (
    user TEXT PRIMARY KEY,
    disabled_at REAL NOT NULL,
    source TEXT NOT NULL DEFAULT 'admin'
);
CREATE TABLE IF NOT EXISTS disabled_any_case (  -- casefolded names, disabled in any letter case
    user_key TEXT PRIMARY KEY,
    disabled_at REAL NOT NULL,
    source TEXT NOT NULL DEFAULT 'admin'
);
-- casefolded name -> last revoke_user/disable_user: a sign-in identified at or before it
-- cannot mint a token afterwards (a POST /tokens whose body arrives after the revoke).
CREATE TABLE IF NOT EXISTS revoked_users (
    user_key TEXT PRIMARY KEY,
    revoked_at REAL NOT NULL
);
-- (casefolded name, group) -> last revoke_group: a sign-in identified at or before it
-- cannot mint a token with that group (its IdP token still lists the removed group).
CREATE TABLE IF NOT EXISTS revoked_groups (
    user_key TEXT NOT NULL,
    grp TEXT NOT NULL,
    revoked_at REAL NOT NULL,
    PRIMARY KEY (user_key, grp)
);
"""


class TokenError(ValueError):
    pass


class SessionRevoked(TokenError):
    """The user's sessions were revoked after the sign-in asking for a token was identified."""


@dataclass(frozen=True)
class TokenSettings:
    store: str
    default_ttl_s: float = 7 * 86400.0
    max_ttl_s: float = 30 * 86400.0
    max_per_user: int = 20
    offboarding_deadline_s: float = (
        3600.0  # `token offboard` exits 3 for a revocation pending longer
    )


@dataclass(frozen=True)
class TokenInfo:
    id: str
    user: str
    groups: tuple[str, ...]
    name: str
    created: float
    expires: float
    revoked: float | None
    last_used: float | None
    mfa: bool = False  # issued after a sign-in that used multi-factor authentication

    def public(self) -> dict[str, Any]:
        """What a listing shows: never the hash."""
        return {
            "id": self.id,
            "name": self.name,
            "created": self.created,
            "expires": self.expires,
            "revoked": self.revoked,
            "last_used": self.last_used,
        }


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _nfc(user: str) -> str:
    # Names are stored and compared in NFC: "josé" composed and decomposed are one user (an
    # IdP, a proxy and an offboarding export can each send either form).
    return unicodedata.normalize("NFC", user)


def name_key(user: str) -> str:
    """The form a name is matched in when letter case does not count (Unicode caseless)."""
    # For names that match in any letter case, as SCIM userName does (RFC 7643 section 4.1.1):
    # the IdP's directory and its sign-in can differ in case. Unicode canonical caseless
    # matching (D145): NFD before casefold, or a mark it moves (iota subscript) splits forms.
    nfd = unicodedata.normalize("NFD", user)
    return _nfc(unicodedata.normalize("NFD", nfd.casefold()))


def name_keys(user: str) -> tuple[str, str, str, str]:
    """``name_key`` and the keys older releases stored for ``user``; match any of them."""
    # Also the keys stores from before this release wrote: casefold() of the name as the IdP
    # sent it (as given, composed or decomposed), which for a few names (iota subscript) differs
    # from the key. Fails closed.
    nfc, nfd = unicodedata.normalize("NFC", user), unicodedata.normalize("NFD", user)
    old = name_key(user.casefold()), name_key(nfc.casefold()), name_key(nfd.casefold())
    return name_key(user), *old


def owner_key(user: str) -> str:
    """The form a name is matched in when a user acts on their own tokens in any letter case."""
    # lower(), not casefold(): casefold also joins different names ("strasse" and the German
    # sharp-s spelling), and one must not list, revoke or count the other's tokens. Disables and
    # revokes use name_key: matching more there only fails closed.
    return _nfc(_nfc(user).lower())


def _fold(user: str | None) -> str | None:
    return name_key(user) if isinstance(user, str) else user


def _owner_fold(user: str | None) -> str | None:
    return owner_key(user) if isinstance(user, str) else user


def _sql_nfc(user: str | None) -> str | None:
    return _nfc(user) if isinstance(user, str) else user


def _user_match(user: str, any_case: bool) -> tuple[str, tuple[str, ...]]:
    if any_case:
        return "fold(user) = ?", (name_key(user),)
    return "user = ?", (_nfc(user),)


def _owner_match(user: str, any_case: bool) -> tuple[str, tuple[str, ...]]:
    if any_case:  # both: never reaches a name a disable of ``user`` would not
        return "owner_fold(user) = ? AND fold(user) = ?", (owner_key(user), name_key(user))
    return "user = ?", (_nfc(user),)


def looks_like_token(value: str) -> bool:
    return value.startswith(PREFIX)


class TokenStore:
    def __init__(
        self, path: str | Path, *, clock: Callable[[], float] = time.time, create: bool = True
    ) -> None:
        path = Path(path)
        if not create:
            # Offboarding: a missing file means the volume is not mounted on this host, and
            # revoking in a new empty database would report success while the tokens stay live.
            if not path.exists():
                raise FileNotFoundError(f"token store {path} does not exist")
            # mode=rw: SQLite itself refuses to create it, should it vanish after the check.
            self._db = sqlite3.connect(
                path.resolve().as_uri() + "?mode=rw", uri=True, check_same_thread=False, timeout=5.0
            )
        else:
            if not path.exists():
                # Created owner-only before SQLite opens it (POSIX; Windows uses the folder's ACL).
                fd = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
                os.close(fd)
            self._db = sqlite3.connect(str(path), check_same_thread=False, timeout=5.0)
        self._db.create_function("fold", 1, _fold, deterministic=True)
        self._db.create_function("owner_fold", 1, _owner_fold, deterministic=True)
        self._db.executescript(_SCHEMA)
        # Stores from before MFA tracking: their tokens count as issued without MFA. Stores
        # from before disable sources: every disable counts as an admin one (fails closed).
        self._add_column("tokens", "mfa", "INTEGER NOT NULL DEFAULT 0")
        self._add_column("disabled_users", "source", "TEXT NOT NULL DEFAULT 'admin'")
        self._add_column("disabled_any_case", "source", "TEXT NOT NULL DEFAULT 'admin'")
        self._normalize_names()
        self._lock = threading.Lock()
        self._clock = clock

    def _normalize_names(self) -> None:
        # Stores from before NFC matching: a name saved decomposed would no longer match its
        # own disable or revoke. Rows of both forms merge, keeping the stricter: the latest
        # revoke, and an admin disable over a SCIM one (SCIM could otherwise lift it).
        self._db.create_function("nfc", 1, _sql_nfc, deterministic=True)
        admin = "CASE WHEN MAX(source = 'admin') THEN 'admin' ELSE 'scim' END"
        latest = "DO UPDATE SET revoked_at = MAX(revoked_at, excluded.revoked_at)"
        stricter = "DO UPDATE SET source = 'admin' WHERE excluded.source = 'admin'"
        merges = (  # (table, name column, the select of merged rows, conflict target, update)
            ("disabled_users", "user", f"nfc(user), MIN(disabled_at), {admin}", "user", stricter),
            ("disabled_any_case", "user_key", f"fold(user_key), MIN(disabled_at), {admin}",
             "user_key", stricter),
            ("revoked_users", "user_key", "fold(user_key), MAX(revoked_at)", "user_key", latest),
            ("revoked_groups", "user_key", "fold(user_key), grp, MAX(revoked_at)",
             "user_key, grp", latest),
        )  # fmt: skip
        with self._db:
            self._db.execute("BEGIN IMMEDIATE")  # one migration at a time across processes
            self._db.execute("UPDATE tokens SET user = nfc(user) WHERE user != nfc(user)")
            for table, col, select, target, update in merges:
                norm = "nfc" if col == "user" else "fold"
                stale = f"{col} != {norm}({col})"
                group = f"{norm}({col})" + (", grp" if table == "revoked_groups" else "")
                self._db.execute(
                    f"INSERT INTO {table} SELECT {select} FROM {table} WHERE {stale} "  # noqa: S608 - fixed text
                    f"GROUP BY {group} ON CONFLICT ({target}) {update}"
                )
                self._db.execute(f"DELETE FROM {table} WHERE {stale}")  # noqa: S608 - fixed text

    def _add_column(self, table: str, column: str, spec: str) -> None:
        def present() -> bool:
            return column in {r[1] for r in self._db.execute(f"PRAGMA table_info({table})")}

        if present():
            return
        try:
            with self._db:
                self._db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {spec}")
        except sqlite3.OperationalError:
            if not present():  # otherwise another process sharing the file added it first
                raise

    # ---------------------------------------------------------------- issue/revoke
    def issue(
        self,
        user: str,
        groups: tuple[str, ...],
        name: str,
        ttl_s: float,
        max_per_user: int,
        *,
        mfa: bool = False,
        identified_at: float | None = None,
    ) -> tuple[TokenInfo, str]:
        """A new token for ``user``; the plain token is returned once and never stored.

        ``identified_at``: when the sign-in asking for it was checked. A ``revoke_user`` or
        ``disable_user`` of the name (any letter case) at or after then refuses the token, as
        does a ``revoke_group`` of one of ``groups`` for the name.
        """
        sent, user = user, _nfc(user)  # checks also match the keys older stores made of `sent`
        now = self._clock()
        token = PREFIX + secrets.token_urlsafe(32)
        info = TokenInfo(
            # The prefix keeps an id that happens to be 16 digits from reading as a payment
            # card number, which the audit log would redact (about one id in 18,000).
            id=ID_PREFIX + secrets.token_hex(8),
            user=user,
            groups=groups,
            name=name,
            created=now,
            expires=now + ttl_s,
            revoked=None,
            last_used=None,
            mfa=mfa,
        )
        with self._lock:
            # One write-locked transaction for count and insert: the lock above covers one
            # process, this covers every process sharing the file (a second gateway, the CLI).
            self._db.execute("BEGIN IMMEDIATE")
            try:
                # Without this, issue-and-revoke in a loop grows the table and every listing.
                self._db.execute(
                    "DELETE FROM tokens WHERE MIN(expires, COALESCE(revoked, expires)) < ?",
                    (now - PRUNE_AFTER_S,),
                )
                for table in ("revoked_users", "revoked_groups"):
                    self._db.execute(
                        f"DELETE FROM {table} WHERE revoked_at < ?",  # noqa: S608 - fixed text
                        (now - PRUNE_AFTER_S,),
                    )
                if self._disabled(sent):
                    raise TokenError(f"user {user} is disabled; no token can be issued")
                if (
                    identified_at is not None
                    and self._db.execute(
                        "SELECT 1 FROM revoked_users WHERE user_key IN (?, ?, ?, ?) AND revoked_at >= ?",
                        (*name_keys(sent), identified_at),
                    ).fetchone()
                ):
                    raise SessionRevoked(f"sessions of {user} were revoked; sign in again")
                if identified_at is not None and groups:
                    removed = {
                        g for (g,) in self._db.execute(
                            "SELECT grp FROM revoked_groups WHERE user_key IN (?, ?, ?, ?) "
                            "AND revoked_at >= ?",
                            (*name_keys(sent), identified_at),
                        )
                    } & set(groups)  # fmt: skip
                    if removed:
                        raise SessionRevoked(
                            f"{user} was removed from {sorted(removed)}; sign in again"
                        )
                live = self._db.execute(
                    # Every letter case, as the owner lists and revokes them (owner_key).
                    "SELECT COUNT(*) FROM tokens WHERE owner_fold(user) = ? AND fold(user) = ? "
                    "AND revoked IS NULL AND expires > ?",
                    (owner_key(user), name_key(user), now),
                ).fetchone()[0]
                if live >= max_per_user:
                    raise TokenError(f"at most {max_per_user} live tokens per user; revoke one")
                # Only live tokens count above: the user's expired or revoked rows past their
                # newest max_per_user go now, or tokens of a tiny TTL (or issue-and-revoke)
                # grow the table, every listing and every revoke for the 7 days before pruning.
                self._db.execute(
                    "DELETE FROM tokens WHERE id IN (SELECT id FROM tokens WHERE owner_fold(user) = ? "
                    "AND fold(user) = ? AND (revoked IS NOT NULL OR expires <= ?) "
                    "ORDER BY created DESC LIMIT -1 OFFSET ?)",
                    (owner_key(user), name_key(user), now, max_per_user),
                )
                self._db.execute(
                    "INSERT INTO tokens (id, user, groups, hash, name, created, expires, mfa) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (info.id, user, json.dumps(list(groups)), _hash(token), name, now,
                     info.expires, int(mfa)),
                )  # fmt: skip
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            self._db.execute("COMMIT")
        return info, token

    def revoke(self, token_id: str, *, user: str | None = None, any_case: bool = False) -> bool:
        """Revoke one token; with ``user``, only if it is theirs. ``any_case``: in any letter
        case by ``owner_key``, as ``list(as_owner=True)`` and the cap count them. False if
        nothing changed."""
        now = self._clock()
        with self._lock, self._db:
            if user is None:
                cur = self._db.execute(
                    "UPDATE tokens SET revoked = ? WHERE id = ? AND revoked IS NULL",
                    (now, token_id),
                )
            else:
                where, args = _owner_match(user, any_case)
                cur = self._db.execute(
                    f"UPDATE tokens SET revoked = ? WHERE id = ? AND {where} AND revoked IS NULL",  # noqa: S608 - fixed text
                    (now, token_id, *args),
                )
            return cur.rowcount > 0

    def revoke_user(self, user: str, *, any_case: bool = False) -> int:
        """Revoke the user's live tokens; ``any_case`` also those of the name in another case."""
        now = self._clock()
        where, args = _user_match(user, any_case)
        with self._lock, self._db:
            self._mark_revoked(user, now)
            return self._db.execute(
                f"UPDATE tokens SET revoked = ? WHERE {where} AND revoked IS NULL",  # noqa: S608 - fixed text
                (now, *args),
            ).rowcount

    def _mark_revoked(self, user: str, now: float) -> None:
        # In the revoking transaction: an issue() identified before it then cannot insert.
        self._db.execute(
            "INSERT INTO revoked_users (user_key, revoked_at) VALUES (?, ?) ON CONFLICT "
            "(user_key) DO UPDATE SET revoked_at = MAX(revoked_at, excluded.revoked_at)",
            (name_key(user), now),
        )

    def disable_user(self, user: str, *, any_case: bool = False, source: str = "admin") -> int:
        """Revoke the user's tokens and refuse new ones until ``enable_user``. Count revoked.

        ``any_case`` (SCIM, ``/sessions/revoke``): the name in any letter case is disabled, as
        SCIM ``userName`` is case-insensitive. Every caller in the toolkit passes it.
        ``source`` is "scim" for a disable SCIM set, which a SCIM reactivation may lift, or
        "admin" (``/sessions/revoke``, offboarding), which only ``token enable`` lifts. An
        admin disable of a name SCIM already disabled turns it into an admin one.
        """
        if source not in ("admin", "scim"):
            raise ValueError(f"unknown disable source {source!r}")
        with self._lock, self._db:
            return self._disable(user, any_case, source, self._clock())

    def _disable(self, user: str, any_case: bool, source: str, now: float) -> int:
        # Body of disable_user; the caller holds the lock and the transaction.
        where, args = _user_match(user, any_case)
        # An admin disable of a name SCIM disabled makes it an admin one; never the reverse.
        self._db.execute(
            "INSERT INTO disabled_users (user, disabled_at, source) VALUES (?, ?, ?) "
            "ON CONFLICT (user) DO UPDATE SET source = 'admin' WHERE excluded.source = 'admin'",
            (_nfc(user), now, source),
        )
        if any_case:
            self._db.execute(
                "INSERT INTO disabled_any_case (user_key, disabled_at, source) VALUES (?, ?, ?) "
                "ON CONFLICT (user_key) DO UPDATE SET source = 'admin' "
                "WHERE excluded.source = 'admin'",
                (name_key(user), now, source),
            )
        self._mark_revoked(user, now)
        return self._db.execute(
            f"UPDATE tokens SET revoked = ? WHERE {where} AND revoked IS NULL",  # noqa: S608 - fixed text
            (now, *args),
        ).rowcount

    def carry_disable(self, old: str, new: str, *, disable_old: bool = False) -> bool:
        """Carry an admin disable of ``old`` to ``new`` (a SCIM rename). True if carried.

        If ``old`` has an admin-source disable, exact or any-case, ``new`` is disabled as
        ``disable_user(new, any_case=True, source="admin")`` would, in the same transaction.
        SCIM-source disables are not carried. The caller must call it BEFORE disabling the
        old name itself, so the check sees the old name's disable as it was; ``disable_old``
        does that in the same transaction, so an offboarding of ``old`` from another process
        cannot land between the check and the old name's disable.
        """
        with self._lock, self._db:
            # Write-locked before the read: an admin disable of ``old`` by another process
            # sharing the file cannot land between the check and the carry.
            self._db.execute("BEGIN IMMEDIATE")
            row = self._db.execute(
                "SELECT 1 FROM disabled_users WHERE user = ? AND source = 'admin' "
                "UNION ALL SELECT 1 FROM disabled_any_case WHERE user_key IN (?, ?, ?, ?) "
                "AND source = 'admin'",
                (_nfc(old), *name_keys(old)),
            ).fetchone()
            now = self._clock()
            if row is not None:
                self._disable(new, True, "admin", now)
            if disable_old:
                self._disable(old, True, "admin", now)
            return row is not None

    def enable_user(self, user: str, *, any_case: bool = False, source: str | None = None) -> bool:
        """Let ``user`` mint tokens again (revoked ones stay revoked). False if not disabled.

        Lifts every entry that disables ``user``. Lifting an any-case disable, or ``any_case``
        itself, also lifts the exact entries of the name in another letter case. ``source``
        ("scim") lifts only the entries of that source: a SCIM reactivation must not undo
        ``/sessions/revoke`` or offboarding.
        """
        only, extra = ("", ()) if source is None else (" AND source = ?", (source,))
        with self._lock, self._db:
            folded = self._db.execute(
                f"DELETE FROM disabled_any_case WHERE user_key = ?{only}",  # noqa: S608 - fixed text
                (name_key(user), *extra),
            ).rowcount
            where, args = _user_match(user, any_case or folded > 0)
            exact = self._db.execute(
                f"DELETE FROM disabled_users WHERE {where}{only}",  # noqa: S608 - fixed text
                (*args, *extra),
            ).rowcount
            return folded + exact > 0

    def is_user_disabled(self, user: str) -> bool:
        with self._lock:
            return self._disabled(user)

    def _disabled(self, user: str) -> bool:
        row = self._db.execute(
            "SELECT 1 FROM disabled_users WHERE user = ? "
            "UNION ALL SELECT 1 FROM disabled_any_case WHERE user_key IN (?, ?, ?, ?)",
            (_nfc(user), *name_keys(user)),
        ).fetchone()
        return row is not None

    def revoke_group(self, user: str, group: str, *, any_case: bool = False) -> int:
        """Revoke the user's live tokens that were issued with ``group``.

        ``any_case`` matches the user name in any letter case; the group name stays exact.
        A sign-in identified at or before now (an IdP token that still lists the group)
        cannot then be issued a token with ``group``; see ``issue``.
        """
        now = self._clock()
        where, args = _user_match(user, any_case)
        with self._lock, self._db:
            # In the revoking transaction, like _mark_revoked; the cutoff is any letter case.
            self._db.execute(
                "INSERT INTO revoked_groups (user_key, grp, revoked_at) VALUES (?, ?, ?) "
                "ON CONFLICT (user_key, grp) DO UPDATE SET "
                "revoked_at = MAX(revoked_at, excluded.revoked_at)",
                (name_key(user), group, now),
            )
            rows = self._db.execute(
                f"SELECT id, groups FROM tokens WHERE {where} AND revoked IS NULL",  # noqa: S608 - fixed text
                args,
            ).fetchall()
            ids = [(now, i) for i, g in rows if group in json.loads(g)]
            self._db.executemany("UPDATE tokens SET revoked = ? WHERE id = ?", ids)
            return len(ids)

    # ---------------------------------------------------------------- lookups
    def verify(self, token: str) -> TokenInfo:
        """The live token behind ``token``. Raises TokenError (reason for the audit log)."""
        body = token[len(PREFIX) :]
        if not looks_like_token(token) or not 40 <= len(body) <= 64 or set(body) - _TOKEN_CHARS:
            raise TokenError("malformed token")
        now = self._clock()
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM tokens WHERE hash = ?", (_hash(token),)
            ).fetchone()
            if row is None:
                raise TokenError("unknown token")
            info = _info(row)
            if info.revoked is not None:
                raise TokenError(f"token {info.id} is revoked")
            if info.expires <= now:
                raise TokenError(f"token {info.id} has expired")
            if self._disabled(info.user):
                raise TokenError(f"token {info.id} belongs to a disabled user")
            if info.last_used is None or now - info.last_used > TOUCH_INTERVAL_S:
                with self._db:
                    self._db.execute("UPDATE tokens SET last_used = ? WHERE id = ?", (now, info.id))
        return info

    def list(
        self, *, user: str | None = None, any_case: bool = False, as_owner: bool = False
    ) -> list[TokenInfo]:
        """``any_case`` (the admin CLI) lists the tokens ``revoke_user(any_case=True)`` reaches.

        ``as_owner``: the user's own tokens in any letter case (``owner_key``), as ``revoke``
        with ``any_case`` and the cap match them; for a signed-in user listing their tokens.
        """
        with self._lock:
            if user is None:
                rows = self._db.execute("SELECT * FROM tokens ORDER BY created").fetchall()
            else:
                where, args = _owner_match(user, True) if as_owner else _user_match(user, any_case)
                rows = self._db.execute(
                    f"SELECT * FROM tokens WHERE {where} ORDER BY created",  # noqa: S608 - fixed SQL
                    args,
                ).fetchall()
        return [_info(r) for r in rows]

    def close(self) -> None:
        self._db.close()


def _info(row: tuple[Any, ...]) -> TokenInfo:
    token_id, user, groups, _hash_, name, created, expires, revoked, last_used, mfa = row
    return TokenInfo(
        id=token_id,
        user=user,
        groups=tuple(json.loads(groups)),
        name=name,
        created=created,
        expires=expires,
        revoked=revoked,
        last_used=last_used,
        mfa=bool(mfa),
    )
