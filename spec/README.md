# zapy specs

Author: shellhaki

This directory holds the human specs for `zapy`.
It does not replace the vendored protocol data described in `AGENTS.md` §2.4.

Vendored data (generated, not hand-written) will live here as it lands:

- `proto/WAProto.proto` — protobuf source, Python bindings generated from it
- `tokens/` — token tables generated from the reference binary codec
- `version/version.json`, `abprops/`, `appstate/`, `mex/` — converted with `scripts/gen_*.py`

Human specs (hand-written, this task):

- [purpose](purpose.md) — why this library exists, goals, non-goals, priorities
- [plan](plan.md) — what gets built, in what order, and how we know it is done

Source of truth for both: `../AGENTS.md` and the reference implementation (a sibling `zapo` checkout, or `ZAPO_ORACLE`).
Pinned reference: `702fefc7de5cab0eedd43a24fbeb359caf6160ef` (`zapo-js` v1.12.2).
