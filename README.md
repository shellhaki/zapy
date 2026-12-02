# zapy

WhatsApp Web client library for Python: a simple `asyncio` API for AI agents,
focused on ease and performance.

## Developing

`zapy` is ported from the TypeScript [`zapo`](https://github.com/vinikjkkj/zapo)
implementation, which is the protocol oracle. Check it out next to this repo at
the pinned commit (see `PORTING_STATUS.md`), or point `ZAPO_ORACLE` at it:

```sh
git clone https://github.com/vinikjkkj/zapo ../zapo
cd ../zapo && git checkout 702fefc7de5cab0eedd43a24fbeb359caf6160ef
cd ../zapo/packages/fake-server && npm install ws --no-save
```

Then, in this repo:

```sh
uv sync
uv run pytest
```

> Unofficial implementation of a Meta-owned protocol. Accounts used for testing
> can be banned; use a dedicated number. See `spec/purpose.md` for the safety rules.

Status: early port in progress. `PORTING_STATUS.md` tracks every module against
the pinned upstream commit. Protocol lineage is attributed in `NOTICE`.
