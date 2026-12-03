# Changelog

All notable changes to this project are recorded here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.1.0] - 2026-12-03

First public release.

- Public `Client` facade: QR + link-code pairing, SQLite/JSON/memory
  stores, decorator events, quoted replies.
- 1:1 and group messaging: text, media, reactions, polls, receipts,
  retry, sender-key groups.
- Media: encrypted upload/download, thumbnails, stickers.
- App-state sync, newsletters, presence, privacy, profile, groups.
- 1200+ unit tests on golden vectors, fake-server integration coverage,
  `ruff` + `mypy --strict` clean.
