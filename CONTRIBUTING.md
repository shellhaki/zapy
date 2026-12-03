# Contributing

Thanks for helping out. Small, focused pull requests beat big ones.

## Setup

```bash
uv sync
uv run pytest
```

## Checks (run all before pushing)

```bash
ruff check .
ruff format --check zapy scripts tests   # only these trees are format-gated
mypy zapy scripts tests
pytest -m "not integration"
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
