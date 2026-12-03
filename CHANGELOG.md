# Changelog

## [Unreleased]

## [0.2.0] - 2026-12-03

### Added

- `Project::accept_consent_logged` and `accept_revocation_logged` take in a grant or revocation from the owner's node with the audit entry the owner signed for it (`AuditEntry::for_grant`, `for_revocation`), so remote consent shows in the audit as the owner's act. The plain `accept_consent` and `accept_revocation` still log nothing.
- `chat`: a project's text chat kept by the host. `ChatMessage` is signed by its author with a 128-bit random id and can mention members. `ChatLog` takes posts, reactions and deletions, checks `ChatPerms` (read, write, manage) against the project on every call, keeps all history (a deleted message keeps its place with its text removed) and answers `since(seq)` so a client catches up. Muting is a member rule that denies write.

## [0.1.1] - 2026-12-02

### Security

- Invite ids are now 128 bits from the OS random source (`i` and 32 hex digits). They were the creator, the time and a counter, which a link holder could guess. Other record ids are unchanged.

## [0.1.0] - 2026-12-02

First release: roles and permission catalog, signed rules, consent grants, decisions with a reason chain, invites with approval, and a signed, mergeable audit log.
