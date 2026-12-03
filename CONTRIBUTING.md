# Contributing

Thanks for helping out. Small, focused pull requests beat big ones.

## Setup

```bash
uv sync   # creates .venv and installs everything (Python 3.12 via .python-version)
```

`uv.lock` is committed — CI runs `uv sync --frozen`, so what you test is
what CI tests.

## Checks (run all before pushing)

```bash
uv run ruff check .
uv run ruff format --check zapy tests scripts   # only these trees are format-gated
uv run mypy zapy scripts tests
uv run pytest -m "not integration"
```

Unit tests never touch the network — golden vectors in `tests/vectors/`
and the fake-server fixtures only. Live-server tests are marked
`integration` and need node plus a `zapo` checkout (`ZAPO_ORACLE`).

## Style

- Python 3.10+, `ruff` + `mypy --strict` clean.
- Meaningful comments explain *why*; no filler comments.
- New behavior needs a test; bug fixes need a regression test.
- TypeScript `throw new Error(msg)` maps to `ValueError(msg)`; see
  [AGENTS.md](AGENTS.md) for the full contributor guide.
