//! The audit log: who changed which role, rule, link or consent, and when. Entries are signed by
//! the person who acted. Each person sees the entries they are part of; the host sees all and is
//! the only one who can delete, by a signed deletion that merges to the other nodes.
use crate::enc::{Enc, signed_by};
use crate::ids::{Permission, RecordId, RoleId};
use crate::records::{Effect, SignError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use weirdnet_contacts::UserId;
use weirdnet_net::Keypair;

/// What happened.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditKind {
    /// A rule was set.
    RuleSet {
        /// The rule.
        rule: RecordId,
        /// The permission.
        permission: Permission,
        /// Allow or deny.
        effect: Effect,
        /// Who it is about (a member), if a member rule.
        member: Option<UserId>,
        /// The role, if a role rule.
        role: Option<RoleId>,
    },
    /// A rule was removed.
    RuleRemoved {
        /// The rule.
        rule: RecordId,
    },
    /// A member's role changed.
    RoleChanged {
        /// The member.
        user: UserId,
        /// The role before.
        from: RoleId,
        /// The role after.
        to: RoleId,
    },
    /// Someone joined.
    MemberJoined {
        /// The member.
        user: UserId,
        /// Their role.
        role: RoleId,
        /// The invite they used, if any.
        invite: Option<RecordId>,
    },
    /// Someone was removed.
    MemberKicked {
        /// The member.
        user: UserId,
    },
    /// Someone was banned from the project.
    MemberBanned {
        /// The identity.
        user: UserId,
    },
    /// A ban was lifted.
    MemberUnbanned {
        /// The identity.
        user: UserId,
    },
    /// An invite or link was made.
    InviteCreated {
        /// The invite.
        invite: RecordId,
        /// The role it grants.
        role: RoleId,
        /// The addressee of a direct invite.
        to: Option<UserId>,
    },
    /// An invite or link was revoked.
    InviteRevoked {
        /// The invite.
        invite: RecordId,
    },
    /// A person asked to join and waits for approval.
    JoinRequested {
        /// The identity.
        user: UserId,
        /// The invite.
        invite: RecordId,
    },
    /// A join request was denied.
    JoinDenied {
        /// The identity.
        user: UserId,
    },
    /// An owner gave consent.
    ConsentGranted {
        /// The grant.
        grant: RecordId,
        /// The audio's owner.
        owner: UserId,
        /// Who may.
        grantee: UserId,
        /// The gated permission.
        permission: Permission,
    },
    /// An owner revoked consent.
    ConsentRevoked {
        /// The grant.
        grant: RecordId,
    },
    /// The session was closed or reopened.
    SessionOpen {
        /// Whether it is open now.
        open: bool,
    },
    /// The host role moved. Logged by the new host; the old host's signed handover is kept in
    /// the project.
    HostHandedOver {
        /// The old host.
        from: UserId,
        /// The new host.
        to: UserId,
        /// Whether the old host left on purpose (false: a standby handover was used).
        left: bool,
    },
}

impl AuditKind {
    fn encode(&self, e: Enc) -> Enc {
        match self {
            AuditKind::RuleSet { rule, permission, effect, member, role } => e
                .u8(0)
                .s(rule.as_str())
                .s(permission.as_str())
                .u8(matches!(effect, Effect::Allow) as u8)
                .opt_s(member.as_ref().map(|u| u.as_str()))
                .opt_s(role.as_ref().map(|r| r.as_str())),
            AuditKind::RuleRemoved { rule } => e.u8(1).s(rule.as_str()),
            AuditKind::RoleChanged { user, from, to } => e.u8(2).s(user.as_str()).s(from.as_str()).s(to.as_str()),
            AuditKind::MemberJoined { user, role, invite } => e.u8(3).s(user.as_str()).s(role.as_str()).opt_s(invite.as_ref().map(|i| i.as_str())),
            AuditKind::MemberKicked { user } => e.u8(4).s(user.as_str()),
            AuditKind::MemberBanned { user } => e.u8(5).s(user.as_str()),
            AuditKind::MemberUnbanned { user } => e.u8(6).s(user.as_str()),
            AuditKind::InviteCreated { invite, role, to } => e.u8(7).s(invite.as_str()).s(role.as_str()).opt_s(to.as_ref().map(|u| u.as_str())),
            AuditKind::InviteRevoked { invite } => e.u8(8).s(invite.as_str()),
            AuditKind::JoinRequested { user, invite } => e.u8(9).s(user.as_str()).s(invite.as_str()),
            AuditKind::JoinDenied { user } => e.u8(10).s(user.as_str()),
            AuditKind::ConsentGranted { grant, owner, grantee, permission } => {
                e.u8(11).s(grant.as_str()).s(owner.as_str()).s(grantee.as_str()).s(permission.as_str())
            }
            AuditKind::ConsentRevoked { grant } => e.u8(12).s(grant.as_str()),
            AuditKind::SessionOpen { open } => e.u8(13).u8(*open as u8),
            AuditKind::HostHandedOver { from, to, left } => e.u8(14).s(from.as_str()).s(to.as_str()).u8(*left as u8),
        }
    }

    /// Whether `user` is a party to this event (so they see the entry).
    pub fn involves(&self, user: &UserId) -> bool {
        match self {
            AuditKind::RuleSet { member, .. } => member.as_ref() == Some(user),
            AuditKind::RoleChanged { user: u, .. }
            | AuditKind::MemberJoined { user: u, .. }
            | AuditKind::MemberKicked { user: u }
            | AuditKind::MemberBanned { user: u }
            | AuditKind::MemberUnbanned { user: u }
            | AuditKind::JoinRequested { user: u, .. }
            | AuditKind::JoinDenied { user: u } => u == user,
            AuditKind::InviteCreated { to, .. } => to.as_ref() == Some(user),
            AuditKind::HostHandedOver { from, to, .. } => from == user || to == user,
            AuditKind::ConsentGranted { owner, grantee, .. } => owner == user || grantee == user,
            AuditKind::RuleRemoved { .. } | AuditKind::InviteRevoked { .. } | AuditKind::ConsentRevoked { .. } | AuditKind::SessionOpen { .. } => {
                false
            }
        }
    }
}

/// One signed entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Unique id.
    pub id: RecordId,
    /// When, milliseconds since the epoch.
    pub at_ms: i64,
    /// Who acted.
    pub by: UserId,
    /// What happened.
    pub kind: AuditKind,
    /// The actor's public key.
    pub key: Vec<u8>,
    /// The actor's signature.
    pub sig: Vec<u8>,
}

impl AuditEntry {
    fn bytes(&self) -> Vec<u8> {
        self.kind.encode(Enc::new("audit").s(self.id.as_str()).i64(self.at_ms).s(self.by.as_str()).b(&self.key)).done()
    }

    /// Make and sign an entry as `actor`.
    pub fn sign(actor: &Keypair, id: &str, kind: AuditKind, now: i64) -> Result<AuditEntry, SignError> {
        let mut e = AuditEntry {
            id: RecordId::new(id),
            at_ms: now,
            by: UserId::of_keypair(actor),
            kind,
            key: actor.public().encode_protobuf(),
            sig: Vec::new(),
        };
        e.sig = actor.sign(&e.bytes()).map_err(|x| SignError(x.to_string()))?;
        Ok(e)
    }

    /// The entry an owner signs on their own node to record a grant they gave, for the host to
    /// take in with [`crate::Project::accept_consent_logged`].
    pub fn for_grant(owner: &Keypair, g: &crate::records::ConsentGrant) -> Result<AuditEntry, SignError> {
        let kind =
            AuditKind::ConsentGranted { grant: g.id.clone(), owner: g.owner.clone(), grantee: g.grantee.clone(), permission: g.permission.clone() };
        AuditEntry::sign(owner, &format!("{}-granted", g.id), kind, g.granted_ms)
    }

    /// The entry an owner signs to record a revocation, for
    /// [`crate::Project::accept_revocation_logged`].
    pub fn for_revocation(owner: &Keypair, r: &crate::records::Revocation) -> Result<AuditEntry, SignError> {
        AuditEntry::sign(owner, &format!("{}-revoked", r.grant), AuditKind::ConsentRevoked { grant: r.grant.clone() }, r.at_ms)
    }

    /// Whether the signature is the actor's.
    pub fn verify(&self) -> bool {
        signed_by(&self.by, &self.key, &self.bytes(), &self.sig)
    }
}

/// A host's signed deletion of entries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditDeletion {
    /// The entries deleted.
    pub ids: Vec<RecordId>,
    /// Who deleted them.
    pub by: UserId,
    /// When.
    pub at_ms: i64,
    /// The deleter's public key.
    pub key: Vec<u8>,
    /// The deleter's signature.
    pub sig: Vec<u8>,
}

impl AuditDeletion {
    fn bytes(&self) -> Vec<u8> {
        self.ids
            .iter()
            .fold(Enc::new("audit-delete").u32(self.ids.len() as u32), |e, i| e.s(i.as_str()))
            .s(self.by.as_str())
            .i64(self.at_ms)
            .b(&self.key)
            .done()
    }

    /// Delete `ids` as `actor`.
    pub fn sign(actor: &Keypair, ids: Vec<RecordId>, now: i64) -> Result<AuditDeletion, SignError> {
        let mut d = AuditDeletion { ids, by: UserId::of_keypair(actor), at_ms: now, key: actor.public().encode_protobuf(), sig: Vec::new() };
        d.sig = actor.sign(&d.bytes()).map_err(|x| SignError(x.to_string()))?;
        Ok(d)
    }

    /// Whether the signature is the deleter's.
    pub fn verify(&self) -> bool {
        signed_by(&self.by, &self.key, &self.bytes(), &self.sig)
    }
}

/// The log.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
    deletions: Vec<AuditDeletion>,
    /// Entries older than this are dropped by [`AuditLog::prune`]; set by the host.
    pub retention_ms: Option<i64>,
}

impl AuditLog {
    fn deleted(&self) -> BTreeSet<&RecordId> {
        self.deletions.iter().flat_map(|d| d.ids.iter()).collect()
    }

    pub(crate) fn push(&mut self, e: AuditEntry) {
        if !self.entries.iter().any(|x| x.id == e.id) {
            let at = self.entries.partition_point(|x| (x.at_ms, &x.id) < (e.at_ms, &e.id));
            self.entries.insert(at, e);
        }
    }

    pub(crate) fn delete(&mut self, d: AuditDeletion) {
        self.deletions.push(d);
    }

    /// Entries that are not deleted, oldest first.
    pub fn entries(&self) -> Vec<&AuditEntry> {
        let gone = self.deleted();
        self.entries.iter().filter(|e| !gone.contains(&e.id)).collect()
    }

    /// What `user` sees: everything for a host, otherwise the entries they made or are a party to.
    pub fn visible_to(&self, user: &UserId, host: bool) -> Vec<&AuditEntry> {
        self.entries().into_iter().filter(|e| host || &e.by == user || e.kind.involves(user)).collect()
    }

    /// Drop entries older than the retention setting.
    pub fn prune(&mut self, now: i64) -> usize {
        let Some(keep) = self.retention_ms else { return 0 };
        let before = self.entries.len();
        self.entries.retain(|e| now - e.at_ms <= keep);
        before - self.entries.len()
    }

    /// Fold in another node's copy. Entries and deletions are checked for signature; a deletion
    /// counts only if `is_host(deleter)` says the deleter is a host. Returns how many entries
    /// were new.
    pub fn merge(&mut self, other: &AuditLog, is_host: impl Fn(&UserId) -> bool) -> usize {
        let mut added = 0;
        for e in &other.entries {
            if e.verify() && !self.entries.iter().any(|x| x.id == e.id) {
                self.push(e.clone());
                added += 1;
            }
        }
        for d in &other.deletions {
            if d.verify() && is_host(&d.by) && !self.deletions.contains(d) {
                self.deletions.push(d.clone());
            }
        }
        added
    }
}
