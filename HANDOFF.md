# Handoff

Running log for [weirdnet-collab](https://github.com/WeirdBrains/weirdnet-collab), newest first. Shared rules: the collective `AGENTS.md` and this repo's [AGENTS.md](AGENTS.md).

## 2026-12-14 - v0.4.0 released

- What changed: released v0.4.0 with the release tool from [f060644](https://github.com/WeirdBrains/weirdnet-collab/commit/f060644de18fbab0374d23f9c6eb1902ed5bd447): release commit [075d5f3](https://github.com/WeirdBrains/weirdnet-collab/commit/075d5f3a64a2e3be6cf981c041285c0e6cda0eb8), tag [v0.4.0](https://github.com/WeirdBrains/weirdnet-collab/releases/tag/v0.4.0), on [crates.io](https://crates.io/crates/weirdnet-collab/0.4.0) and [docs.rs](https://docs.rs/weirdnet-collab/0.4.0).
- Checks run: the release tool checks before the commit; CI on the release commit passed (CI run 49373261150).
- Not tested: live networks and devices.
- What's left and next: nothing for this release; the Weirdnet site lists v0.4.0.

## 2026-12-14 - weirdnet-net 0.9 (release 0.4.0)

- What changed: weirdnet-net 0.8.2 → 0.9.0 and weirdnet-contacts 0.1 → 0.2.0; no code changes were needed. Commit: the one that adds this entry.
- Checks run: `cargo fmt --check`, `cargo clippy --locked --all-targets --all-features -- -D warnings`, `cargo test --locked --all-features` and `cargo test --locked`, against the published weirdnet-net 0.9 crates.
- Not tested: live networks and devices.
- What's left and next: release v0.4.0 with the release tool from this commit once CI is green, then update the version on the Weirdnet site.

## 2026-12-03 - Released 0.3.0: host handover

**What changed:** a `handover` module. The host signs a `Handover` of the host role to a member (`Project::hand_over`), as `Leave` or as a `Standby` given ahead of time for when the host can no longer be reached. The member applies it to its own copy (`Project::accept_handover`): roles swap, the record is kept in `Project::handovers`, and a `HostHandedOver` audit entry is logged under the new host's key. Forged, misdirected and stale handovers are refused. `AuditKind` gains a variant, which is why this is 0.3. One new test (27 in all).

**Why:** the drum machine's P6b: read-only members, and the host role moving to another member when the host leaves.

**Release:** tag v0.3.0, published on crates.io after green CI on 4bbb0dd.

## 2026-12-03 - Released 0.2.0: chat, and remote consent in the audit

**What changed:** a `chat` module (signed project messages with mentions, reactions, deletion by the author or `chat.manage`, all history, `since(seq)` catch-up; permissions checked on every call, so a mute, override or ban applies to the next message). `Project::accept_consent_logged` and `accept_revocation_logged` take in a grant or revocation together with an audit entry the owner signed on their node (`AuditEntry::for_grant`, `for_revocation`), so it shows in the audit as the owner's act; an entry that is not the owner's or describes another grant is refused. Two new test files (26 tests in all).

**Why:** C4 left a gap: consent signed on a guest's node was not in the audit. C4b needs project chat.

**Release:** tag v0.2.0, published on crates.io after green CI on a14d43e. A minor release: a new public module.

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
