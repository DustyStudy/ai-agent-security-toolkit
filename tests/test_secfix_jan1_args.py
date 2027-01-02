"""The arguments the policy judged are the ones the tool runs with: a path whose tail the tool
trims, a LangChain schema that drops a value on the second
validation."""

import asyncio
import os
from pathlib import Path

import pytest

from agentsec.integrations.claude_code import BLOCK, handle
from agentsec.sandbox import Policy, Session, ToolDenied, ToolGuard
from agentsec.sandbox.policy import ArgRule
from agentsec.sandbox.validators import check_arg
from agentsec.types import ToolCall

# ------------------------------------------------------------ a path that ends in whitespace

# What JavaScript's trim() removes, and mixed tails.
TAILS = [*"\t\n\v\f\r \xa0\u1680\u2000\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"]
TAILS += ["\ufeff\t", "\t\ufeff", " \ufeff \ufeff"]


def _link_dir(target: Path, link: Path) -> None:
    if os.name == "nt":
        import _winapi

        _winapi.CreateJunction(str(target), str(link))  # needs no privilege
    else:
        link.symlink_to(target, target_is_directory=True)


@pytest.fixture
def project(tmp_path):
    root = (tmp_path / "project").resolve()
    (root / "My Docs").mkdir(parents=True)
    (root / "server.pem").write_text("PEM")
    (root / "a b.txt").write_text("ok")
    (tmp_path / "outside").mkdir()
    _link_dir(tmp_path / "outside", root / "docs")
    return root


@pytest.mark.parametrize("tail", TAILS, ids=ascii)
def test_path_ending_in_whitespace_is_refused(project, tail):
    rule = ArgRule(type="path", roots=(str(project),), deny_patterns=(r"\.pem$",))
    for name in ("server.pem", "docs", "a b.txt"):
        assert check_arg(f"{project / name}{tail}", rule), name


def test_path_ending_in_whitespace_is_refused_by_hook_and_guard(project, tmp_path):
    arg = {"type": "path", "roots": [str(project)], "deny_patterns": [r"\.pem$"]}
    policy = Policy.from_dict({"tools": {"Grep": {"args": {"path": arg}}}})
    event = {"hook_event_name": "PreToolUse", "session_id": "s", "tool_name": "Grep"}
    for name, code in (("server.pem\t", BLOCK), ("docs\xa0", BLOCK), ("a b.txt", 0)):
        got = handle({**event, "tool_input": {"path": str(project / name)}}, policy, tmp_path / "s")
        assert got.exit_code == code, name
    # Resolving drops what follows the whitespace, so the tool would get "server.pem<TAB>".
    for tail in ("\t", "\t/", "\t/.", "\t//", "\t/x/..", " /", "\xa0/", "\ufeff/./"):
        call = ToolCall("Grep", {"path": f"{project / 'server.pem'}{tail}"})
        with pytest.raises(ToolDenied):
            ToolGuard(policy).execute(call, lambda path: path, Session())
    call = ToolCall("Grep", {"path": f"{project / 'My Docs'}/"})
    assert ToolGuard(policy).execute(call, lambda path: path, Session()) == str(project / "My Docs")


def test_spaces_inside_a_path_stay_allowed(project):
    rule = ArgRule(type="path", roots=(str(project),), deny_patterns=(r"\.pem$",))
    for name in ("a b.txt", "My Docs", "My Docs/new file.txt", "caf\xe9\u3000x.txt"):
        assert check_arg(str(project / name), rule) == [], name


# ------------------------------------------------------------ LangChain arguments


def _lc(schema, **policy_args):
    """The tool guarded and bare, each with the list of arguments it ran with, and what the
    approver saw."""
    from langchain_core.tools import StructuredTool

    from agentsec.integrations.langchain import guard_tool

    def make(ran):
        def run(**kwargs):
            ran.append({k: list(v) if hasattr(v, "__next__") else v for k, v in kwargs.items()})
            return "ran"

        return StructuredTool.from_function(run, name="t", description="d", args_schema=schema)

    seen: list[dict[str, object]] = []

    def approve(call, decision):
        seen.append(call.arguments)
        return True

    fields = getattr(schema, "model_fields", None) or schema.__fields__
    args = {name: {"type": "any"} for name in fields} | policy_args
    policy = Policy.from_dict({"tools": {"t": {"require_approval": True, "args": args}}})
    ran: list[dict[str, object]] = []
    bare: list[dict[str, object]] = []
    guarded = guard_tool(make(ran), ToolGuard(policy, approver=approve), Session())

    def call(arguments):
        make(bare).invoke(arguments)
        answers = [guarded.invoke(arguments), asyncio.run(guarded.ainvoke(arguments))]
        return answers, ran, bare * 2, seen

    return call


@pytest.fixture
def pydantic():
    pytest.importorskip("langchain_core")
    return pytest.importorskip("pydantic")


def _nested(pydantic, **field):
    """A schema whose one argument is a model with ``dry_run``, declared with ``field``."""
    options = pydantic.create_model("Opts", dry_run=(bool, pydantic.Field(False, **field)))
    return pydantic.create_model("Args", opts=(options, ...)), options


def test_alias_choices_reach_the_policy_and_the_tool_unchanged(pydantic):
    alias = pydantic.AliasChoices("folderPath", "folder_path")
    schema = pydantic.create_model(
        "Args", folder=(str, pydantic.Field("/srv/all", validation_alias=alias))
    )
    call = _lc(schema, folder={"type": "string", "enum": ["/srv/tmp/old"]})
    for spelling in ("folderPath", "folder_path"):
        answers, ran, bare, _ = call({spelling: "/srv/tmp/old"})
        assert answers == ["ran", "ran"]
        assert ran[-2:] == bare[-2:] == [{"folder": "/srv/tmp/old"}] * 2
    before = len(ran)
    answers = [_lc(schema, folder={"type": "string", "enum": ["/srv/tmp/old"]})({})[0]]
    assert all("not in allowed set" in a for a in answers[0]) and len(ran) == before


@pytest.mark.parametrize("kind", ["path", "alias_and_path"])
def test_top_level_alias_path_is_refused_not_replaced_by_the_default(pydantic, kind):
    extra = {"alias": "f"} if kind == "alias_and_path" else {}
    field = pydantic.Field(
        "/srv/all", validation_alias=pydantic.AliasPath("loc", "folder"), **extra
    )
    call = _lc(pydantic.create_model("Args", folder=(str, field)))
    answers, ran, _, seen = call({"loc": {"folder": "/x"}})
    assert all("do not validate" in a for a in answers) and ran == seen == []


def test_nested_alias_is_refused_when_the_model_keeps_unknown_names(pydantic):
    # The value lands in an extra called dry_run, next to the field at its default.
    field = pydantic.Field(False, validation_alias="dryRun")
    config = pydantic.ConfigDict(extra="allow")
    options = pydantic.create_model("Opts", __config__=config, dry_run=(bool, field))
    call = _lc(pydantic.create_model("Args", opts=(options, ...)))
    answers, ran, _, _ = call({"opts": {"dryRun": True}})
    assert all("do not validate" in a for a in answers) and ran == []


@pytest.mark.parametrize("case", ["string", "choices", "exclude", "list", "dict", "iterable"])
def test_nested_value_the_json_form_would_drop_is_refused(pydantic, case):
    from collections.abc import Iterable

    field = {
        "choices": {"validation_alias": pydantic.AliasChoices("dryRun", "dry")},
        "exclude": {"exclude": True},
        "iterable": {"exclude": True},
    }.get(case, {"validation_alias": "dryRun"})
    schema, options = _nested(pydantic, **field)
    value = {"dry_run" if "exclude" in field else "dryRun": True}
    if case == "list":
        schema, value = pydantic.create_model("Args", opts=(list[options], ...)), [value]
    elif case == "dict":
        schema, value = pydantic.create_model("Args", opts=(dict[str, options], ...)), {"k": value}
    elif case == "iterable":
        box = pydantic.create_model("Box", items=(Iterable[options], ...))
        schema, value = pydantic.create_model("Args", opts=(box, ...)), {"items": [value]}
    answers, ran, _, seen = _lc(schema)({"opts": value})
    assert all("do not validate" in a for a in answers) and ran == seen == []


def test_nested_serialization_alias_keeps_its_value(pydantic):
    schema, _ = _nested(pydantic, serialization_alias="dryRun")
    answers, ran, bare, seen = _lc(schema)({"opts": {"dry_run": True}})
    assert answers == ["ran", "ran"] and ran == bare
    assert seen == [{"opts": {"dry_run": True}}] * 2


def test_nested_alias_runs_when_the_model_also_takes_the_field_name(pydantic):
    field = pydantic.Field(False, validation_alias="dryRun")
    config = pydantic.ConfigDict(populate_by_name=True)
    options = pydantic.create_model("Opts", __config__=config, dry_run=(bool, field))
    call = _lc(pydantic.create_model("Args", opts=(options, ...)))
    answers, ran, bare, _ = call({"opts": {"dryRun": True}})
    assert answers == ["ran", "ran"] and ran == bare


def test_union_member_is_not_swapped(pydantic):
    cat = pydantic.create_model("Cat", name=(str, ...))
    bark = pydantic.Field(False, serialization_alias="isBark")
    dog = pydantic.create_model("Dog", name=(str, ...), bark=(bool, bark))
    call = _lc(pydantic.create_model("Args", pet=(cat | dog, ...)))
    answers, ran, bare, _ = call({"pet": {"name": "a", "bark": True}})
    assert answers == ["ran", "ran"] and ran == bare


def test_secret_str_is_refused_not_passed_as_asterisks(pydantic):
    call = _lc(pydantic.create_model("Args", key=(pydantic.SecretStr, ...)))
    answers, ran, _, _ = call({"key": "hunter2"})
    assert all("do not validate" in a for a in answers) and ran == []


@pytest.mark.filterwarnings("ignore::UserWarning")  # pydantic.v1 warns on Python 3.14
@pytest.mark.filterwarnings("ignore::DeprecationWarning")
def test_pydantic_v1_excluded_field_reaches_policy_and_tool(pydantic):
    v1 = pytest.importorskip("pydantic.v1")

    class Opts(v1.BaseModel):
        dry_run: bool = v1.Field(False, exclude=True)
        to: str = v1.Field("x", alias="recipient")

    class Args(v1.BaseModel):
        opts: Opts

    answers, ran, bare, seen = _lc(Args)({"opts": {"dry_run": True, "recipient": "bob"}})
    assert answers == ["ran", "ran"] and ran == bare
    assert seen == [{"opts": {"dry_run": True, "recipient": "bob"}}] * 2


@pytest.mark.filterwarnings("ignore:Pydantic serializer warnings:UserWarning")
def test_types_whose_json_form_keeps_the_value_still_run(pydantic):
    import datetime
    import decimal
    import enum
    import uuid
    from collections.abc import Iterable, Sequence
    from dataclasses import dataclass, field
    from typing import Any

    class Mode(enum.Enum):
        FAST = "fast"

    class Private(pydantic.BaseModel):
        a: int
        items: Iterable[int] = ()
        timeout: float = 30
        note: str | None = pydantic.Field(None, exclude=True)
        _id: str = pydantic.PrivateAttr(default_factory=lambda: uuid.uuid4().hex)

    @dataclass(frozen=True)
    class Data:
        inner: Private
        tags: list[str] = field(default_factory=list)

    cases = [
        (Iterable[int], [1, 2]),
        (Iterable[Private], [{"a": 1}]),
        (Sequence[int], [1, 2]),
        (set[str], ["b", "a"]),
        (tuple[int, int], [1, 2]),
        (decimal.Decimal, "1.10"),
        (datetime.datetime, "2027-01-01T00:00:00+02:00"),
        (datetime.timedelta, 1.5),
        (Mode, "fast"),
        (Path, "a/b"),
        (pydantic.HttpUrl, "https://a.example"),
        (bytes, "ab"),
        (Any, {"a": [1, None, True]}),
        (Private, {"a": 1, "items": [1, 2]}),
        (list[Private], [{"a": 1}]),
        (Data, {"inner": {"a": 1}, "tags": ["x"]}),
    ]
    for kind, value in cases:
        answers, ran, _, _ = _lc(pydantic.create_model("Args", x=(kind, ...)))({"x": value})
        assert answers == ["ran", "ran"] and len(ran) == 2, kind
    assert ran[0]["x"].tags == ["x"]
    # The first case again: what the tool iterates over is all there.
    _, ran, bare, seen = _lc(pydantic.create_model("Args", x=(Iterable[int], ...)))({"x": [1, 2]})
    assert ran == bare == [{"x": [1, 2]}] * 2 and seen == [{"x": [1, 2]}] * 2


@pytest.mark.filterwarnings("ignore:Pydantic serializer warnings:UserWarning")
def test_defaults_pydantic_does_not_validate_still_run(pydantic):
    schema = pydantic.create_model(
        "Args", timeout=(float, 30), where=(Path, "."), tags=(list[str], ()), on=(bool, 0)
    )
    answers, ran, _, _ = _lc(schema)({})
    assert answers == ["ran", "ran"]
    assert ran == [{"timeout": 30.0, "where": Path("."), "tags": [], "on": False}] * 2


@pytest.mark.filterwarnings("ignore:Pydantic serializer warnings:UserWarning")
def test_default_that_validation_changes_reaches_the_policy_changed(pydantic):
    import datetime
    import decimal
    from dataclasses import dataclass
    from typing import Annotated

    class Inner(pydantic.BaseModel):
        url: pydantic.HttpUrl = "https://a.example"

    class Opts(pydantic.BaseModel):
        dry_run: bool = False
        inner: Inner = {}

    @dataclass
    class Data:
        url: pydantic.HttpUrl = "https://a.example"

    class Split(pydantic.BaseModel):
        x: list[str] = "a,b"

        @pydantic.field_validator("x", mode="before")
        @classmethod
        def split(cls, value):
            return value.split(",") if isinstance(value, str) else value

    url, opts = "https://a.example/", {"dry_run": False, "inner": {"url": "https://a.example/"}}
    clamped = Annotated[int, pydantic.AfterValidator(lambda v: min(v, 10))]
    field = pydantic.Field
    cases = [
        (pydantic.HttpUrl, "https://a.example", url),
        (pydantic.HttpUrl, field(default_factory=lambda: "https://a.example"), url),
        (pydantic.HttpUrl, field("https://a.example", validation_alias="theUrl"), url),
        (decimal.Decimal, 1.1, "1.1"),
        (datetime.timedelta, 30, "PT30S"),
        (datetime.datetime, "2027-01-01", "2027-01-01T00:00:00"),
        (int, "5", 5),
        (clamped, 1000, 10),
        (dict[str, pydantic.HttpUrl], {"k": "https://a.example"}, {"k": url}),
        (Opts, {}, opts),
        (Opts, Opts(), opts),
        (list[Opts], [{}], [opts]),
        (Data, Data(), {"url": url}),
        (set[pydantic.HttpUrl], ["https://a.example"], [url]),
    ]
    schemas = [(pydantic.create_model("Args", x=(k, d)), want) for k, d, want in cases]
    for schema, want in [*schemas, (Split, ["a", "b"])]:
        answers, ran, _, seen = _lc(schema)({})
        assert answers == ["ran", "ran"] and len(ran) == 2, schema.model_fields
        assert seen == [{"x": want}] * 2
    answers, ran, _, seen = _lc(pydantic.create_model("Args", x=(set[str], [*"bacd"])))({})
    assert answers == ["ran", "ran"] and ran == [{"x": {*"abcd"}}] * 2
    assert sorted(seen[0]["x"]) == [*"abcd"]


@pytest.mark.filterwarnings("ignore:Pydantic serializer warnings:UserWarning")
def test_default_the_json_form_would_drop_is_refused(pydantic):
    from typing import Annotated

    class Opts(pydantic.BaseModel):
        dry_run: bool = pydantic.Field(False, exclude=True)

    class Alias(pydantic.BaseModel):
        dry_run: bool = pydantic.Field(False, validation_alias="dryRun")

    cents = Annotated[int, pydantic.AfterValidator(lambda v: v * 100)]
    for kind, default in (
        (Opts, Opts(dry_run=True)),
        (Alias, Alias(dryRun=True)),
        (Alias, {"dryRun": True}),
        (pydantic.SecretStr, pydantic.SecretStr("hunter2")),
        (cents, 1),  # the policy would see 1 and the tool get 100
    ):
        answers, ran, _, _ = _lc(pydantic.create_model("Args", x=(kind, default)))({})
        assert all("do not validate" in a for a in answers) and ran == [], kind


@pytest.mark.filterwarnings("ignore::UserWarning")  # pydantic.v1 warns on Python 3.14
@pytest.mark.filterwarnings("ignore::DeprecationWarning")
def test_pydantic_v1_validator_that_changes_its_output_is_refused(pydantic):
    v1 = pytest.importorskip("pydantic.v1")

    class Cents(v1.BaseModel):
        amount: int

        @v1.validator("amount")
        def cents(cls, value):  # noqa: N805
            return value * 100

    class Nested(v1.BaseModel):
        pay: Cents

    for schema, value in ((Cents, {"amount": 1}), (Nested, {"pay": {"amount": 1}})):
        answers, ran, _, seen = _lc(schema)(value)
        assert all("do not validate" in a for a in answers) and ran == seen == []


@pytest.mark.filterwarnings("ignore::UserWarning")
@pytest.mark.filterwarnings("ignore::DeprecationWarning")
def test_pydantic_v1_schemas_still_run(pydantic):
    import datetime
    import decimal
    import enum
    from collections.abc import Iterable

    v1 = pytest.importorskip("pydantic.v1")

    class Mode(enum.Enum):
        FAST = "fast"

    class Opts(v1.BaseModel):
        dry_run: bool = False
        to: str | None = v1.Field(None, alias="recipient")
        _secret: int = v1.PrivateAttr(default_factory=object)

    class Args(v1.BaseModel):
        who: str = v1.Field(alias="name")
        opts: Opts = {}
        many: list[Opts] = []
        items: Iterable[int] = ()
        tags: set[str] = {"b", "a"}
        mode: Mode = "fast"
        cost: decimal.Decimal = 1.1
        wait: datetime.timedelta = 30
        at: datetime.datetime | None = None
        url: v1.HttpUrl = "https://a.example"
        where: Path = "."

    call = _lc(Args)
    full = {"name": "x", "opts": {"dry_run": True, "recipient": "bob"}, "many": [{}], "items": [1]}
    full |= {"tags": ["c"], "mode": "fast", "cost": "1.10", "wait": 1.5, "where": "a/b"}
    full |= {"at": "2027-01-01T00:00:00+02:00", "url": "https://b.example/x?y=1"}
    for arguments in ({"name": "x"}, full):
        answers, ran, _, seen = call(arguments)
        assert answers == ["ran", "ran"]
        assert ran[-1]["who"] == "x" and isinstance(ran[-1]["opts"], Opts)
    assert ran[0]["opts"] == Opts() and seen[0]["opts"] == {"dry_run": False, "recipient": None}
    assert ran[-1]["opts"].dry_run and ran[-1]["items"] == [1]


def test_argument_nested_too_deep_is_refused_not_a_crash(pydantic):
    from typing import Any

    deep: dict[str, object] = {}
    for _ in range(300):
        deep = {"k": deep}
    answers, ran, _, _ = _lc(pydantic.create_model("Args", x=(Any, ...)))({"x": deep})
    assert all("cannot be checked" in a for a in answers) and ran == []


def test_values_without_equality_still_run(pydantic):
    from collections import deque
    from collections.abc import Iterable

    from pydantic_core import core_schema

    class Plain:
        def __init__(self, value):
            self.value = value

        @classmethod
        def __get_pydantic_core_schema__(cls, source, handler):
            return core_schema.no_info_plain_validator_function(
                lambda v: v if isinstance(v, cls) else cls(v),
                serialization=core_schema.plain_serializer_function_ser_schema(cls.shown),
            )

        def shown(self):
            return self.value

    class Masked(Plain):
        def shown(self):
            return "***"

    class Private(pydantic.BaseModel):
        a: int
        items: Iterable[int] = ()
        _id: object = pydantic.PrivateAttr(default_factory=object)

    def run(kind, value):
        box = pydantic.create_model("Box", y=(kind, ...))
        return _lc(pydantic.create_model("Args", x=(box, ...)))({"x": {"y": value}})

    answers, ran, _, _ = run(Plain, "abc")
    assert answers == ["ran", "ran"] and ran[0]["x"].y.value == "abc"
    answers, ran, _, _ = run(deque[Private], [{"a": 1, "items": [1, 2]}])
    assert answers == ["ran", "ran"] and ran[0]["x"].y[0].a == 1
    answers, ran, _, _ = run(Masked, "abc")
    assert all("do not validate" in a for a in answers) and ran == []
