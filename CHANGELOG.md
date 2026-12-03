# Changelog

## [Unreleased]

## [0.1.1] - 2026-12-02

### Security

- Invite ids are now 128 bits from the OS random source (`i` and 32 hex digits). They were the creator, the time and a counter, which a link holder could guess. Other record ids are unchanged.

## [0.1.0] - 2026-12-02

First release: roles and permission catalog, signed rules, consent grants, decisions with a reason chain, invites with approval, and a signed, mergeable audit log.
