"""Node builders used by auth pairing (subset of ``src/transport/node/builders/``).

Only the builders the pairing flows need live here for now: ``pairing.py``
is the full ``builders/pairing.ts``, ``shortcake.py`` the full
``builders/shortcake.ts``, and ``global_.py`` holds the ack/iq builders the
flows use. The rest lands with their consumer layers.
"""

__all__: list[str] = []
