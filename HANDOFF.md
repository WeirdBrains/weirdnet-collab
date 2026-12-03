# Handoff

Running log for [weirdnet-collab](https://github.com/WeirdBrains/weirdnet-collab), newest first. Shared rules: the collective `AGENTS.md` and this repo's [AGENTS.md](AGENTS.md).

## 2026-12-03 - Chat added, unreleased

**What changed:** a `chat` module: signed project messages with mentions, reactions, author or `chat.manage` deletion, all history, and `since(seq)` catch-up. Permissions are checked on every call, so a role change, override, mute (a member rule denying write) or ban applies to the next message. One new test file (`tests/chat.rs`; 25 tests in all).

**Why:** C4b needs project chat for the collab app. The next step is a songnotes protocol request that carries it and the collab app's Chat tab.

**Release:** none yet. It lands on `main` with CI green; the next release would be 0.2.0 (new public module), cut when songnotes needs it.

## 2026-12-02 - Released 0.1.1: random invite ids

**What changed:** invite ids are 128 bits from the OS random source (`i` and 32 hex digits) instead of the creator, the time and a counter, so a link cannot be guessed. Other record ids keep the old form. A new test checks the length, the alphabet and that 64 ids never repeat (24 tests in all).

**Release:** tag v0.1.1, published on crates.io after green CI on 5327079. A patch release: the API is unchanged; `create_invite` panics only if the OS random source fails.

## 2026-12-02 - Released 0.1.0

Tag v0.1.0, release commit e49413e, published on crates.io after green CI on 1063f24.

## 2026-12-02 - First version (C1 permission model)

**What changed:** the whole crate: ids, role table with gates, signed rules, consent grants and revocations, `Project::decide` with a reason chain, invites with host approval, and the audit log with host-only signed deletion and merge.

**Checks:** `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` (23 golden tests: evaluation order, widening and narrowing, deny-beats-allow, expiry, ban and closed session, consent scopes and revoke, forged records, invites, audit visibility, deletion and merge), `cargo run --example basic`.

**Not tested:** two real nodes exchanging records over a network (the crate does no I/O; the app does that through its own protocol or weirdnet-sync).

**What's left:** the removal tombstone for member lists merged across nodes; a wire format for sending records; recipient-side limits on log size.

**Next:** weirdnet-songnotes defines the SongNotes roles and permissions on top of this crate.
