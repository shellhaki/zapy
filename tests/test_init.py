"""Package smoke test: the library imports and versions itself."""

import zapy


def test_version_is_set() -> None:
    assert isinstance(zapy.__version__, str) and zapy.__version__
