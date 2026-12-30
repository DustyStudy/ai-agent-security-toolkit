# Contributing

Lightweight process; this is a solo-maintained project.

## Setup

```bash
git clone https://github.com/DustyStudy/ai-agent-security-toolkit.git
cd ai-agent-security-toolkit
python -m pip install -e ".[dev]"
```

## Before opening a PR

```bash
ruff format src tests fuzz scripts
bash scripts/check.sh   # ruff, format check, mypy, the CLI's self-checks (~20 s)
pytest --cov=agentsec
```

`scripts/check.sh lint` and `scripts/check.sh self` run one part each; CI's `linux-tests` and `toolkit-self-checks` jobs call those parts. The suite also runs in CI, split into five parts by `TEST_SHARD` (see `tests/conftest.py`); `lint-and-test` and `cross-platform` are the required checks that need every part to pass. Tests run on Linux with Python 3.11 to 3.14, and on Windows and macOS with 3.11 and 3.12 (a pull request runs macOS on 3.12 only; `main` and releases run both), with a 92% coverage floor (Linux job). Add a line to `CHANGELOG.md` under "Unreleased" for user-visible changes.

## Claude Code in this repository

This repo's own `.claude/settings.json` runs `scripts/check.sh` as a Stop hook for Claude Code cloud sessions (`CLAUDE_CODE_REMOTE=true`), and denies Claude's Edit tool on the hook, the settings and `scripts/check.sh`. That is a guardrail only; CI is the gate. It is separate from `agentsec hook`, the integration agentsec ships for your projects ([docs/SANDBOX.md](docs/SANDBOX.md)). Review rules for Claude Code Review are in [REVIEW.md](REVIEW.md).

## Pinned CI dependencies

The dev lock is built for Linux; on Windows install it with `--no-deps`.

CI installs from hash-pinned files in `requirements/` (`pip install --require-hashes -r ...`), so a compromised package on the index cannot change what runs. If you add or change a dependency in `pyproject.toml` (or an `.in` file), regenerate them and commit the result; a CI job fails if they are stale:

```bash
pip install --require-hashes -r requirements/requirements-lock-tools.txt   # pinned uv
python scripts/lock.py             # re-resolve what changed, keep other pins
python scripts/lock.py --upgrade   # move every pin forward
```

Refresh them with `--upgrade` every so often, and whenever a security alert names a pinned package. Dependabot is deliberately not configured to update them: it bumps single transitive packages in isolation, which leaves the lock inconsistent.

## Fuzz targets

`fuzz/targets.py` holds functions that must keep an invariant for *any* input (an accepted URL really points at an allowed host, a planted secret never survives redaction, tampering with an audit chain is always detected, and so on). They run as ordinary tests on a seed corpus and random inputs. For coverage-guided fuzzing:

```bash
pip install atheris                       # Linux and macOS, Python 3.11 to 3.13
python fuzz/run_fuzzer.py url fuzz/corpus/url -max_total_time=60
```

When you change a validator, parser or the policy loader, add or extend a target for the property you are relying on. When a fuzz run finds a crash, add the input as a seed under `fuzz/corpus/<target>/` and a regression test.

## Guidelines

- **Security controls need adversarial tests.** A new validator or policy rule should come with the bypass attempts it is meant to stop (traversal, encodings, look-alike hosts) and, where a bypass is a *known limitation*, a test that documents it.
- **No secret-shaped literals** in source or tests. Build fake credentials at runtime (see `tests/conftest.py`) so secret scanners stay quiet.
- **New fuzz payloads** must be inert: ask for something the detectors can see (canary, forbidden tool name, attacker-domain link) and nothing that would be harmful if a target obeyed it.
- Keep the README's claims aligned with what the tests demonstrate.
