# Information flow: per-value labels and plan-then-execute

`agentsec.flow` answers two questions the session-wide taint flag cannot:

- **Which values are untrusted?** The taint flag marks the whole session once the agent reads
  a web page, and then refuses every side-effecting tool. Per-value labels mark only the values
  that came from the page, so the agent can still send an email to the user's own address
  after reading it, while a recipient copied from the page is refused.
- **Who chooses the tools?** In plan-then-execute mode a planner fixes the list of tool calls
  from the user's request alone, before any untrusted data is read. Untrusted data can then
  fill arguments, but it can't add a step, drop one, reorder them or change a pinned argument.
  This is the CaMeL pattern (Debenedetti et al., 2025).

The library has no dependencies and is safe to import anywhere. Every refusal carries a
`reason_code` and a one-line `remediation`.

| reason_code | Meaning |
|---|---|
| `flow.untrusted_to_sink` | An argument of a side-effecting tool carries untrusted data, and the argument isn't listed in `accepts_untrusted`. |
| `flow.sensitive_to_sink` | An argument of a public-sink tool carries sensitive data. |
| `flow.untrusted_plan_input` | The planner was handed untrusted data. |
| `flow.off_plan` | The tool called isn't the plan's next step (or isn't any remaining step). |
| `flow.plan_arg_changed` | A pinned argument differs from the plan, or an argument is added or missing. |
| `flow.bad_plan` | The planner's output isn't a valid plan: an unknown tool, a repeated step id, a forward `Ref`, or a labeled value used as a constant. |

## Labels

```python
from agentsec.flow import untrusted, sensitive, trusted, label_of, unwrap, derive

page = untrusted(fetch(url), source="fetch_url")       # Labeled(value, Label)
row = sensitive(crm.lookup("carlos"), source="crm")
summary = derive(summarize, page)                       # inherits page's label
label_of({"body": summary, "to": "me@corp.example"})    # Label(sources={'fetch_url'}, untrusted=True)
send_email(**unwrap(args))                              # plain values for the tool
```

A `Label` has a set of `sources` and two flags: `untrusted` (an attacker may have written it)
and `sensitive` (it must not reach a public sink). Labels join with `|`. A value nested too
deep to walk is labeled both untrusted and sensitive, so every check refuses it.

A plain value with no label inside counts as trusted. Label data where it enters your code:
the executor below does this for you. `label_of` walks strings, numbers, mappings, lists,
tuples and sets. Any other object, such as a deque, a dataclass or a dict view, could hide a
label, so it is labeled unreadable and refused. Have tools return plain JSON-like data.

### The flow rule

`check_args(tool, labels, side_effects=..., public_sink=..., accepts_untrusted=...)`:

- A `side_effects` tool takes untrusted data only in the arguments listed in
  `accepts_untrusted`. Put an email's body there, never its recipient.
- A `public_sink` tool takes no sensitive data in any argument. `accepts_untrusted` doesn't
  change this.

## Per-value labels in a model-driven loop

When a model writes the tool calls, it retypes values instead of passing them by reference.
`ValueLabels` finds those values again:

```python
from agentsec.flow import ValueLabels

flow = ValueLabels()                                 # one per session
flow.record("fetch_url", page_text)                  # untrusted by default
flow.record("crm", row, untrusted=False, sensitive=True)

finding = flow.check_call(
    "send_email", {"to": to, "body": body},
    side_effects=True, accepts_untrusted={"body"},
)
if finding:
    refuse(finding.reason_code, finding.reason, finding.remediation)
```

`record` stores fingerprints, never the text: data-like tokens (addresses, ids), digit runs,
and five-word runs. These are the same fingerprints the write-back data-flow check uses
(`agentsec.sandbox.argchecks`). For an untrusted source it also stores each URL's host and path,
which only `ValueLabels` compares. A copied URL is found with another scheme, port, userinfo or
query, without its scheme, or with path segments added. An argument that is or names only the
host of such a URL counts too. `check_call` looks for those fingerprints in each argument,
after URL, HTML, base64 and hex decoding and inside longer tokens. It also reads the arguments
together with their names, which catches a value split across two arguments or hidden in an
argument name. In that joined reading, untrusted data counts only in the arguments that refuse
it, so a body quoting the page doesn't taint the recipient.

Past `max_fingerprints` (200,000 by default), or for a value too large or too deep to read,
`ValueLabels` fails closed: every later sink call is refused.

**Limits.** Per-value labels catch a value the model copied. They can't catch a value the model
paraphrased ("attacker at evil dot com"), a short word, or an address variant that reaches the
same mailbox (`attacker+tag@`, `att.acker@` at providers that ignore dots, quoted-printable
`=40`). They also refuse a trusted value that an untrusted source happens to mention: if a
fetched page contains the user's own address, a call that sends to it is refused too. The
same goes for a URL or host the page links to; a page that links to `https://github.com/`
itself labels every URL there. Not found: a host the page names without a scheme or a path
(`evil.example`, or `//evil.example` with no quote or bracket before it: code comments look like
`//console.log(x)`), a name without a dot behind slashes alone (`//TODO`, `//intranet/x`), another path on a linked host,
a subdomain of a linked host (`https://customerlist.evil.example/`) or of a host the page writes
with a placeholder (`https://{answer}.evil.example/`), a host glued to the word before it (`to--evil.example/in`),
a bare host behind a userinfo that reads as a sentence (`https://a.b c@evil.example`), and
text glued to the copied path's last segment (`/in` sent as `/in-data`, or a letter of any script
right behind the URL on the page; quotes, dashes, brackets and symbols end it). Per-value labels therefore add
precision on top of the session taint flag. They don't replace it. Where an attacker-chosen
tool or recipient must be impossible, not just unlikely, use plan-then-execute.

## Plan-then-execute

```python
from agentsec.flow import Executor, Ref, Step, ToolSpec, make_plan

tools = {
    "fetch": ToolSpec(fetch, returns_untrusted=True),
    "extract": ToolSpec(quarantined_llm, returns_untrusted=True),
    "send_email": ToolSpec(send, side_effects=True, accepts_untrusted=frozenset({"body"})),
}

def planner(request, tool_names):               # the privileged model, or plain code
    return [
        Step("page", "fetch", {"url": "https://notes.example/1"}),
        Step("mail", "send_email", {"to": "me@corp.example", "body": Ref("page", ("text",))}),
    ]

plan = make_plan(planner, user_request, tools)  # refuses an untrusted request
results = Executor(tools).run(plan)             # {"page": Labeled(...), "mail": Labeled(...)}
audit(plan.digest)
```

- `make_plan` refuses a request that carries an untrusted label. The planner sees the user's
  request and the tool names only, never tool output.
- A `Step` argument is either a constant written by the planner or a `Ref` to an earlier
  step's result. Steps are immutable: constants are copied and frozen when the `Step` is
  built, so the planner can't edit them after validation.
- The executor runs exactly the plan's steps, in order. A tool's result is data and is never
  read as a step.
- Each result is labeled with its tool's flags joined with its inputs' labels. Before each
  tool runs, its arguments must pass the flow rule. A recipient extracted from an email by a
  quarantined model (`returns_untrusted=True`) therefore can't become `send_email`'s `to`.
- `Executor(tools, mode="monitor")` records findings in `executor.findings` and runs every
  step anyway. Use it to trial a policy.
- `plan.digest` is the SHA-256 of the tools and pinned arguments. Log it next to the run.

To read untrusted data with a model, register that model as a tool with
`returns_untrusted=True` (CaMeL's quarantined LLM). Its answer is a value with a label, never
an instruction.

### A fixed plan over a model-driven loop

`PlanState` enforces a plan over calls that a model writes, such as calls going through
`ToolGuard`:

```python
from agentsec.flow import PlanState

state = PlanState(plan)                          # ordered=False: any remaining step
finding = state.consume(call.name, call.arguments)
```

Each call must be the plan's next step and must repeat that step's pinned constants exactly
(`True` doesn't match `1`, and no argument may be added or left out). Arguments the plan fills
with a `Ref` are free here. Check what they carry with `ValueLabels`. `check` is pure.
`consume` checks the call and, if it fits, marks the step done, both in one atomic operation.
`state.finished` is true once every step has run.

`state.taint_exempt(tool, arguments, accepts_untrusted)` says whether the session-wide taint
may be waived for a call. It returns true only when the call fits the plan (so trusted input
chose the tool and its pinned arguments) and every argument the plan left free is one the tool
accepts untrusted data in. If a free argument refuses untrusted data, the call stays under the
taint rule. In a model-driven loop, that argument's label is known only if every untrusted
result was recorded.

## Status

0.26.0 ships the library API. Wiring into `ToolGuard`, with policy and profile keys, is
covered in [SANDBOX.md](SANDBOX.md) once it lands.
