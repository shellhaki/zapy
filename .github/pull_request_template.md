# What

Short description of the change.

# Why

Link the issue, or explain the motivation in a sentence.

# Checks

- [ ] `ruff check .` clean
- [ ] `mypy zapy scripts tests` clean
- [ ] `pytest -m "not integration"` green (+ touched integration tests)
- [ ] No credentials, session files, or real message content included
