# Commands
- Install (Linux, fresh clone or cloud session): `python -m pip install --require-hashes -r requirements/requirements-dev.txt && python -m pip install --no-deps --no-build-isolation -e .` The lock is built for Linux; on Windows add `--no-deps` to the first command.
- Fast checks, which define done: `bash scripts/check.sh` (about 20 s, no pytest).
- One test file: `python -m pytest tests/test_x.py --no-cov`. The full suite takes about 35 minutes, so run the files that cover your change and leave the rest to CI.

# Gotchas
- In a git worktree that shares another checkout's venv, run `export PYTHONPATH=src` first. Without it the `agentsec` command runs the other checkout's code, so `check.sh self` passes without testing your change.
- The fuzzer, `configscan/infra`, `workflowscan`, `inventory` and most of the LiteLLM modules ship as separate packages (`setup.py`, `scripts/build_*_dist.py`). Core code can't import them at module level: it works from a clone and breaks for people who install the main wheel.
- Files in `requirements/*.txt` are generated. Change `pyproject.toml` or the `.in` file, then run `python scripts/lock.py`.

# Conventions
- A guard that hits an error, a limit or an unknown input denies. People rely on it to block, so a silent allow is worse than a crash.
- A change to a guard or detector comes with tests for the bypasses it should stop (encodings, look-alikes, split input), because most past bugs here were a new input shape nobody normalized.
- Build fake credentials at runtime with the helpers in `tests/conftest.py`. A secret-shaped literal fails the Gitleaks check and stays in history.
- User-visible changes get a line in `CHANGELOG.md` under "Unreleased", and the docs that name the changed flag or default are updated in the same PR.
