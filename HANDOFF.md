# Handoff

Running log for [weirdnet-collab](https://github.com/WeirdBrains/weirdnet-collab), newest first. Shared rules: the collective `AGENTS.md` and this repo's [AGENTS.md](AGENTS.md).

## 2026-12-02 - Released 0.1.0

Tag v0.1.0, release commit e49413e, published on crates.io after green CI on 1063f24.

## 2026-12-02 - First version (C1 permission model)

**What changed:** the whole crate: ids, role table with gates, signed rules, consent grants and revocations, `Project::decide` with a reason chain, invites with host approval, and the audit log with host-only signed deletion and merge.

**Checks:** `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` (23 golden tests: evaluation order, widening and narrowing, deny-beats-allow, expiry, ban and closed session, consent scopes and revoke, forged records, invites, audit visibility, deletion and merge), `cargo run --example basic`.

**Not tested:** two real nodes exchanging records over a network (the crate does no I/O; the app does that through its own protocol or weirdnet-sync).

**What's left:** the removal tombstone for member lists merged across nodes; a wire format for sending records; recipient-side limits on log size.

**Next:** weirdnet-songnotes defines the SongNotes roles and permissions on top of this crate.
