//! Golden decision tests: the evaluation order, the reason chain, consent, invites and audit.
use weirdnet_collab::*;
use weirdnet_contacts::UserId;
use weirdnet_net::Keypair;

const T: i64 = 1_800_000_000_000;
const HOUR: i64 = 3_600_000;

fn table() -> RoleTable {
    RoleTable::new()
        .role("host", RoleSpec::everything().inviting(&["editor", "engineer", "viewer", "listener"]))
        .role(
            "editor",
            RoleSpec::with(&[
                "session.invite",
                "presence.read",
                "project.edit",
                "project.load",
                "project.save",
                "recording.listen",
                "recording.export",
                "stream.publish",
                "stream.subscribe",
                "stream.record",
                "mic.talk",
            ])
            .inviting(&["viewer"]),
        )
        .role(
            "engineer",
            RoleSpec::with(&[
                "presence.read",
                "recording.listen",
                "recording.export",
                "stream.subscribe",
                "stream.record",
                "route.connect",
                "mic.talk",
            ]),
        )
        .role("viewer", RoleSpec::with(&["presence.read", "recording.listen", "stream.subscribe", "chat.read", "chat.write"]))
        .role("listener", RoleSpec::with(&["recording.listen", "stream.subscribe", "chat.read"]))
        .with_host("host")
        .with_default_role("viewer")
        .gate("stream.record", Gate::OwnerConsent)
        .gate("mic.talk", Gate::Local("mic switch".into()))
}

struct World {
    host: Keypair,
    p: Project,
}

fn kp() -> Keypair {
    Keypair::generate_ed25519()
}

fn uid(k: &Keypair) -> UserId {
    UserId::of_keypair(k)
}

fn spec(role: &str) -> InviteSpec {
    InviteSpec { role: RoleId::new(role), to: None, expires_ms: T + 24 * HOUR, max_uses: None, approval: Approval::Auto }
}

fn world() -> World {
    let host = kp();
    let p = Project::new("summer-beat", &host, table(), T).unwrap();
    World { host, p }
}

impl World {
    /// A new member in `role`, joined through a host link.
    fn member(&mut self, role: &str) -> Keypair {
        let k = kp();
        let inv = self.p.create_invite(&self.host, spec(role), T).unwrap();
        self.p.redeem(&self.host, &inv.id, &uid(&k), T + 1).unwrap();
        k
    }

    fn ask(&self, who: &Keypair, perm: &str) -> Explained {
        self.p.decide(&uid(who), &Permission::new(perm), &Ctx::at(T + 10))
    }

    fn allowed(&self, who: &Keypair, perm: &str) -> bool {
        self.ask(who, perm).allowed()
    }
}

fn member_rule(w: &mut World, who: &Keypair, perm: &str, effect: Effect, expires: Option<i64>) -> RecordId {
    w.p.set_rule(&w.host, Subject::Member(uid(who)), perm, effect, expires, T + 2).unwrap()
}

// ---- evaluation order -----------------------------------------------------------------------

#[test]
fn role_default_decides_when_no_rule_does() {
    let mut w = world();
    let ana = w.member("editor");
    let cy = w.member("viewer");
    assert!(w.allowed(&ana, "project.edit"));
    assert!(!w.allowed(&cy, "project.edit"));
    let e = w.ask(&cy, "project.edit");
    assert_eq!(e.chain, [Step::RoleDefault { role: RoleId::new("viewer"), granted: false }, Step::DefaultDeny]);
    assert_eq!(w.ask(&ana, "project.edit").chain, [Step::RoleDefault { role: RoleId::new("editor"), granted: true }]);
}

#[test]
fn a_member_rule_beats_a_role_rule() {
    let mut w = world();
    let ana = w.member("editor");
    let deny = w.p.set_rule(&w.host, Subject::Role(RoleId::new("editor")), "project.edit", Effect::Deny, None, T + 2).unwrap();
    assert!(!w.allowed(&ana, "project.edit"), "the role deny applies");
    let allow = member_rule(&mut w, &ana, "project.edit", Effect::Allow, None);
    let e = w.ask(&ana, "project.edit");
    assert!(e.allowed());
    assert_eq!(e.chain.len(), 1, "the member rule decided; the role rule was never consulted");
    assert!(matches!(&e.chain[0], Step::MemberRule { rule, effect: Effect::Allow, .. } if *rule == allow));
    let _ = deny;
}

#[test]
fn a_project_allow_widens_a_role() {
    let mut w = world();
    let cy = w.member("viewer");
    let dee = w.member("viewer");
    assert!(!w.allowed(&cy, "recording.export"));
    member_rule(&mut w, &cy, "recording.export", Effect::Allow, None);
    assert!(w.allowed(&cy, "recording.export"));
    assert!(!w.allowed(&dee, "recording.export"), "only Cy is widened");
}

#[test]
fn a_project_deny_narrows_a_role() {
    let mut w = world();
    let ben = w.member("engineer");
    assert!(w.allowed(&ben, "recording.export"));
    let r = member_rule(&mut w, &ben, "recording.export", Effect::Deny, None);
    let e = w.ask(&ben, "recording.export");
    assert_eq!(e.decision, Decision::Denied);
    assert!(matches!(&e.chain[..], [Step::MemberRule { rule, effect: Effect::Deny, .. }] if *rule == r));
    assert!(w.allowed(&ben, "recording.listen"), "other rights are untouched");
}

#[test]
fn deny_beats_allow_at_one_level_whatever_the_order() {
    for deny_first in [true, false] {
        let mut w = world();
        let cy = w.member("viewer");
        let order = if deny_first { [Effect::Deny, Effect::Allow] } else { [Effect::Allow, Effect::Deny] };
        for e in order {
            member_rule(&mut w, &cy, "recording.export", e, None);
        }
        assert_eq!(w.ask(&cy, "recording.export").decision, Decision::Denied, "deny_first={deny_first}");
    }
    // the same at the role level
    let mut w = world();
    let cy = w.member("viewer");
    for e in [Effect::Allow, Effect::Deny] {
        w.p.set_rule(&w.host, Subject::Role(RoleId::new("viewer")), "chat.write", e, None, T + 2).unwrap();
    }
    assert!(!w.allowed(&cy, "chat.write"));
}

#[test]
fn expired_rules_are_ignored_and_shown() {
    let mut w = world();
    let cy = w.member("viewer");
    let r = member_rule(&mut w, &cy, "recording.export", Effect::Allow, Some(T + 100));
    assert!(w.p.can(&uid(&cy), "recording.export", &Ctx::at(T + 50)));
    let after = w.p.decide(&uid(&cy), &Permission::new("recording.export"), &Ctx::at(T + 100));
    assert_eq!(after.decision, Decision::Denied);
    assert_eq!(after.chain, [Step::ExpiredRule { rule: r }, Step::RoleDefault { role: RoleId::new("viewer"), granted: false }, Step::DefaultDeny]);
}

#[test]
fn bans_non_members_and_a_closed_session_come_first() {
    let mut w = world();
    let cy = w.member("editor");
    member_rule(&mut w, &cy, "project.edit", Effect::Allow, None);
    let stranger = kp();
    assert_eq!(w.ask(&stranger, "recording.listen").chain, [Step::NotMember]);
    w.p.ban(&w.host, &uid(&cy), T + 3).unwrap();
    assert_eq!(w.ask(&cy, "project.edit").chain, [Step::Banned], "an allow rule does not help a banned identity");
    assert!(w.p.member(&uid(&cy)).is_none());
    let ana = w.member("editor");
    w.p.set_open(&w.host, false, T + 4).unwrap();
    assert_eq!(w.ask(&ana, "project.edit").chain, [Step::SessionClosed]);
    assert!(w.allowed(&w.host, "session.manage"), "the host can still manage a closed session");
    w.p.set_open(&w.host, true, T + 5).unwrap();
    assert!(w.allowed(&ana, "project.edit"));
}

#[test]
fn the_same_inputs_give_the_same_chain() {
    let mut w = world();
    let cy = w.member("viewer");
    member_rule(&mut w, &cy, "recording.export", Effect::Deny, None);
    w.p.set_rule(&w.host, Subject::Role(RoleId::new("viewer")), "recording.export", Effect::Allow, None, T + 3).unwrap();
    let a = w.ask(&cy, "recording.export");
    let b = w.ask(&cy, "recording.export");
    assert_eq!(a, b);
    assert_eq!(serde_json::to_string(&a).unwrap(), serde_json::to_string(&b).unwrap());
    let copy: Project = serde_json::from_str(&serde_json::to_string(&w.p).unwrap()).unwrap();
    assert_eq!(copy.decide(&uid(&cy), &Permission::new("recording.export"), &Ctx::at(T + 10)), a, "a restored project decides the same");
}

#[test]
fn a_role_change_takes_effect_at_once() {
    let mut w = world();
    let cy = w.member("viewer");
    assert!(!w.allowed(&cy, "project.edit"));
    w.p.set_role(&w.host, &uid(&cy), &RoleId::new("editor"), T + 5).unwrap();
    assert!(w.allowed(&cy, "project.edit"));
    assert_eq!(w.p.set_role(&w.host, &uid(&cy), &RoleId::new("nope"), T + 6), Err(Error::UnknownRole));
}

#[test]
fn only_those_who_may_manage_can_change_anything() {
    let mut w = world();
    let ana = w.member("editor");
    let cy = w.member("viewer");
    let cyid = uid(&cy);
    assert!(matches!(w.p.set_role(&ana, &cyid, &RoleId::new("editor"), T + 5), Err(Error::NotAllowed(_))));
    assert!(matches!(w.p.set_rule(&ana, Subject::Member(cyid.clone()), "project.edit", Effect::Allow, None, T + 5), Err(Error::NotAllowed(_))));
    assert!(matches!(w.p.kick(&cy, &uid(&ana), T + 5), Err(Error::NotAllowed(_))));
    assert!(matches!(w.p.ban(&ana, &cyid, T + 5), Err(Error::NotAllowed(_))));
    // the owner cannot be removed, banned or demoted, even by themselves
    let h = w.p.host().clone();
    assert_eq!(w.p.kick(&w.host, &h, T + 5), Err(Error::IsHost));
    assert_eq!(w.p.ban(&w.host, &h, T + 5), Err(Error::IsHost));
    assert_eq!(w.p.set_role(&w.host, &h, &RoleId::new("viewer"), T + 5), Err(Error::IsHost));
}

// ---- consent --------------------------------------------------------------------------------

fn record_ctx(owner: &Keypair, stream: &str) -> Ctx {
    Ctx::at(T + 10).audio(&uid(owner), Some(stream))
}

fn can_record(w: &World, who: &Keypair, owner: &Keypair, stream: &str) -> Explained {
    w.p.decide(&uid(who), &Permission::new("stream.record"), &record_ctx(owner, stream))
}

#[test]
fn recording_someone_needs_their_consent_and_the_host_cannot_waive_it() {
    let mut w = world();
    let ana = w.member("editor");
    let ben = w.member("engineer");
    let e = can_record(&w, &ben, &ana, "ana-dry");
    assert_eq!(e.decision, Decision::NeedsConsent { owner: uid(&ana) });
    assert_eq!(e.chain.last(), Some(&Step::ConsentMissing { owner: uid(&ana) }));
    // the host has every permission by role and still needs Ana's consent
    let hostk = Keypair::from_protobuf_encoding(&w.host.to_protobuf_encoding().unwrap()).unwrap();
    assert_eq!(can_record(&w, &hostk, &ana, "ana-dry").decision, Decision::NeedsConsent { owner: uid(&ana) });
    // a host-signed grant names the host as the owner, so it does not cover Ana's audio
    w.p.grant_consent(&w.host, &uid(&ben), "stream.record", GrantStreams::All, Duration::Always, T + 3).unwrap();
    assert_eq!(can_record(&w, &ben, &ana, "ana-dry").decision, Decision::NeedsConsent { owner: uid(&ana) });
    // your own audio needs no consent
    assert_eq!(can_record(&w, &ana, &ana, "ana-dry").chain.last(), Some(&Step::OwnAudio));
    // a stream permission without a named owner is refused
    assert_eq!(w.p.decide(&uid(&ben), &Permission::new("stream.record"), &Ctx::at(T)).chain.last(), Some(&Step::NoOwnerNamed));
}

#[test]
fn consent_scopes_once_always_one_stream_and_revoke() {
    let mut w = world();
    let ana = w.member("editor");
    let ben = w.member("engineer");
    // once: covers one take
    let once = w.p.grant_consent(&ana, &uid(&ben), "stream.record", GrantStreams::All, Duration::Once, T + 3).unwrap();
    let e = can_record(&w, &ben, &ana, "ana-dry");
    assert!(e.allowed() && matches!(e.chain.last(), Some(Step::Consent { duration: Duration::Once, .. })));
    w.p.spend_consent(&once.id, T + 11).unwrap();
    assert!(!can_record(&w, &ben, &ana, "ana-dry").allowed(), "the take is spent");
    // always, one stream only
    let one =
        w.p.grant_consent(&ana, &uid(&ben), "stream.record", GrantStreams::Only(vec![StreamId::new("ana-dry")]), Duration::Always, T + 4).unwrap();
    assert!(can_record(&w, &ben, &ana, "ana-dry").allowed());
    assert!(!can_record(&w, &ben, &ana, "ana-mix").allowed(), "another stream is not covered");
    // always, all streams, then revoke: capture stops at the next decision
    let all = w.p.grant_consent(&ana, &uid(&ben), "stream.record", GrantStreams::All, Duration::Always, T + 5).unwrap();
    assert!(can_record(&w, &ben, &ana, "ana-mix").allowed());
    w.p.revoke_consent(&ana, &all.id, T + 6).unwrap();
    assert!(!can_record(&w, &ben, &ana, "ana-mix").allowed());
    assert!(can_record(&w, &ben, &ana, "ana-dry").allowed(), "the one-stream grant stands");
    w.p.revoke_consent(&ana, &one.id, T + 7).unwrap();
    assert!(!can_record(&w, &ben, &ana, "ana-dry").allowed());
    // someone else cannot revoke Ana's grant, and an ungated permission takes no consent
    assert_eq!(w.p.revoke_consent(&ben, &once.id, T + 8), Err(Error::NotOwner));
    assert_eq!(w.p.grant_consent(&ana, &uid(&ben), "project.edit", GrantStreams::All, Duration::Always, T + 9).unwrap_err(), Error::NotGated);
    // a grant only covers the person it names
    let cy = w.member("engineer");
    w.p.grant_consent(&ana, &uid(&ben), "stream.record", GrantStreams::All, Duration::Always, T + 9).unwrap();
    assert!(!can_record(&w, &cy, &ana, "ana-dry").allowed());
}

#[test]
fn consent_records_from_other_nodes_are_checked() {
    let mut w = world();
    let ana = w.member("editor");
    let ben = w.member("engineer");
    // Ana's node makes a grant; this node takes it in
    let mut elsewhere = w.p.clone();
    let g = elsewhere.grant_consent(&ana, &uid(&ben), "stream.record", GrantStreams::All, Duration::Always, T + 3).unwrap();
    let mut forged = g.clone();
    forged.grantee = uid(&kp());
    assert_eq!(w.p.accept_consent(forged), Err(Error::BadSignature));
    let mut widened = g.clone();
    widened.streams = GrantStreams::All;
    widened.owner = uid(&w.host);
    assert_eq!(w.p.accept_consent(widened), Err(Error::BadSignature), "a host cannot re-sign Ana's grant as hers");
    w.p.accept_consent(g.clone()).unwrap();
    assert_eq!(w.p.accept_consent(g.clone()), Err(Error::Duplicate));
    assert!(can_record(&w, &ben, &ana, "x").allowed());
    let rev = elsewhere.revoke_consent(&ana, &g.id, T + 4).unwrap();
    let mut bad_rev = rev.clone();
    bad_rev.owner = uid(&ben);
    assert_eq!(w.p.accept_revocation(bad_rev), Err(Error::BadSignature));
    w.p.accept_revocation(rev).unwrap();
    assert!(!can_record(&w, &ben, &ana, "x").allowed());
    // the local gate is allowed and says which switch to check
    assert_eq!(w.ask(&ben, "mic.talk").chain.last(), Some(&Step::LocalGate { name: "mic switch".into() }));
    assert!(w.allowed(&ben, "mic.talk"));
}

// ---- rules from other nodes -----------------------------------------------------------------

#[test]
fn rules_from_other_nodes_need_a_signature_and_the_right_to_set_them() {
    let mut w = world();
    let cy = w.member("viewer");
    let ana = w.member("editor");
    let pid = w.p.id().clone();
    let good = Rule::sign(&w.host, "r-1", Subject::Member(uid(&cy)), &pid, "recording.export", Effect::Allow, None, T + 5).unwrap();
    let mut tampered = good.clone();
    tampered.effect = Effect::Deny;
    assert_eq!(w.p.accept_rule(tampered), Err(Error::BadSignature));
    let by_editor = Rule::sign(&ana, "r-2", Subject::Member(uid(&cy)), &pid, "recording.export", Effect::Allow, None, T + 5).unwrap();
    assert!(matches!(w.p.accept_rule(by_editor), Err(Error::NotAllowed(_))), "an editor cannot manage rules");
    let other =
        Rule::sign(&w.host, "r-3", Subject::Member(uid(&cy)), &ProjectId::new("other"), "recording.export", Effect::Allow, None, T + 5).unwrap();
    assert_eq!(w.p.accept_rule(other), Err(Error::WrongProject));
    w.p.accept_rule(good.clone()).unwrap();
    assert_eq!(w.p.accept_rule(good), Err(Error::Duplicate));
    assert!(w.allowed(&cy, "recording.export"));
}

// ---- invites --------------------------------------------------------------------------------

#[test]
fn who_may_make_which_invite() {
    let mut w = world();
    let ana = w.member("editor");
    let cy = w.member("viewer");
    let ben = w.member("engineer");
    assert!(w.p.create_invite(&ana, spec("viewer"), T).is_ok(), "an editor can make a viewer link");
    assert!(matches!(w.p.create_invite(&ana, spec("editor"), T), Err(Error::NotAllowed(_))), "but not an editor link");
    assert!(matches!(w.p.create_invite(&cy, spec("viewer"), T), Err(Error::NotAllowed(_))), "a viewer cannot make links");
    assert!(matches!(w.p.create_invite(&ben, spec("viewer"), T), Err(Error::NotAllowed(_))), "nor an engineer");
    assert!(w.p.create_invite(&w.host, spec("engineer"), T).is_ok());
    assert_eq!(w.p.create_invite(&w.host, spec("wizard"), T).unwrap_err(), Error::UnknownRole);
}

#[test]
fn invite_expiry_uses_revocation_and_bans() {
    let mut w = world();
    let mut s = spec("viewer");
    s.max_uses = Some(2);
    s.expires_ms = T + 1000;
    let inv = w.p.create_invite(&w.host, s, T).unwrap();
    let (a, b, c) = (kp(), kp(), kp());
    assert_eq!(w.p.redeem(&w.host, &inv.id, &uid(&a), T + 1).unwrap(), Redeemed::Joined(RoleId::new("viewer")));
    assert_eq!(w.p.redeem(&w.host, &inv.id, &uid(&a), T + 2), Err(InviteError::AlreadyMember.into()));
    w.p.redeem(&w.host, &inv.id, &uid(&b), T + 3).unwrap();
    assert_eq!(w.p.redeem(&w.host, &inv.id, &uid(&c), T + 4), Err(InviteError::UsedUp.into()));
    // expiry
    let late = w.p.create_invite(&w.host, InviteSpec { expires_ms: T + 10, ..spec("viewer") }, T).unwrap();
    assert_eq!(w.p.redeem(&w.host, &late.id, &uid(&c), T + 10), Err(InviteError::Expired.into()));
    // revocation, ending the sessions that came through it
    let open = w.p.create_invite(&w.host, spec("viewer"), T).unwrap();
    let d = kp();
    w.p.redeem(&w.host, &open.id, &uid(&d), T + 5).unwrap();
    let left = w.p.revoke_invite(&w.host, &open.id, true, T + 6).unwrap();
    assert_eq!(left, [uid(&d)]);
    assert!(w.p.member(&uid(&d)).is_none());
    assert_eq!(w.p.redeem(&w.host, &open.id, &uid(&c), T + 7), Err(InviteError::Revoked.into()));
    assert!(w.p.member(&uid(&a)).is_some(), "members from other invites stay");
    // a banned identity is refused at the door
    w.p.ban(&w.host, &uid(&c), T + 8).unwrap();
    let again = w.p.create_invite(&w.host, spec("viewer"), T + 9).unwrap();
    assert_eq!(w.p.redeem(&w.host, &again.id, &uid(&c), T + 10), Err(InviteError::Banned.into()));
    w.p.unban(&w.host, &uid(&c), T + 11).unwrap();
    assert!(w.p.redeem(&w.host, &again.id, &uid(&c), T + 12).is_ok());
}

#[test]
fn a_direct_invite_is_only_for_its_addressee() {
    let mut w = world();
    let (ana, other) = (kp(), kp());
    let inv = w.p.create_invite(&w.host, InviteSpec { to: Some(uid(&ana)), ..spec("editor") }, T).unwrap();
    assert_eq!(w.p.redeem(&w.host, &inv.id, &uid(&other), T + 1), Err(InviteError::NotAddressee.into()));
    assert_eq!(w.p.redeem(&w.host, &inv.id, &uid(&ana), T + 2).unwrap(), Redeemed::Joined(RoleId::new("editor")));
}

#[test]
fn host_approval_joins_only_when_approved() {
    let mut w = world();
    let (ana, cy) = (kp(), kp());
    let inv = w.p.create_invite(&w.host, InviteSpec { approval: Approval::HostApproves, ..spec("editor") }, T).unwrap();
    assert_eq!(w.p.redeem(&w.host, &inv.id, &uid(&ana), T + 1).unwrap(), Redeemed::Pending);
    assert_eq!(w.p.redeem(&w.host, &inv.id, &uid(&ana), T + 2), Err(InviteError::AlreadyPending.into()));
    assert!(w.p.member(&uid(&ana)).is_none());
    assert!(!w.allowed(&ana, "recording.listen"), "pending is not membership");
    w.p.redeem(&w.host, &inv.id, &uid(&cy), T + 3).unwrap();
    assert_eq!(w.p.pending().len(), 2);
    w.p.approve(&w.host, &uid(&ana), T + 4).unwrap();
    w.p.deny(&w.host, &uid(&cy), T + 5).unwrap();
    assert!(w.allowed(&ana, "project.edit"));
    assert!(w.p.member(&uid(&cy)).is_none() && w.p.pending().is_empty());
}

#[test]
fn an_invite_dies_with_its_creators_right_to_invite() {
    let mut w = world();
    let ana = w.member("editor");
    let inv = w.p.create_invite(&ana, spec("viewer"), T + 1).unwrap();
    w.p.set_role(&w.host, &uid(&ana), &RoleId::new("viewer"), T + 2).unwrap();
    assert_eq!(w.p.redeem(&w.host, &inv.id, &uid(&kp()), T + 3), Err(InviteError::CreatorLost.into()));
}

// ---- audit ----------------------------------------------------------------------------------

#[test]
fn the_audit_log_records_signed_entries_and_each_person_sees_their_part() {
    let mut w = world();
    let ana = w.member("editor");
    let cy = w.member("viewer");
    w.p.set_role(&w.host, &uid(&cy), &RoleId::new("engineer"), T + 5).unwrap();
    member_rule(&mut w, &ana, "recording.export", Effect::Deny, None);
    assert!(w.p.audit().entries().iter().all(|e| e.verify()));
    let all = w.p.audit_for(&uid(&w.host)).len();
    assert_eq!(all, w.p.audit().entries().len(), "a host sees everything");
    let cy_sees = w.p.audit_for(&uid(&cy));
    assert!(cy_sees.iter().any(|e| matches!(&e.kind, AuditKind::RoleChanged { user, .. } if *user == uid(&cy))));
    assert!(cy_sees.iter().all(|e| e.kind.involves(&uid(&cy)) || e.by == uid(&cy)));
    assert!(
        !cy_sees.iter().any(|e| matches!(&e.kind, AuditKind::RuleSet { member: Some(m), .. } if *m == uid(&ana))),
        "Ana's rule is not Cy's business"
    );
    let ana_sees = w.p.audit_for(&uid(&ana));
    assert!(ana_sees.iter().any(|e| matches!(&e.kind, AuditKind::RuleSet { .. })));
}

#[test]
fn only_a_host_deletes_audit_entries_and_the_deletion_merges() {
    let mut w = world();
    let ana = w.member("editor");
    member_rule(&mut w, &ana, "recording.export", Effect::Deny, None);
    let mut other_node = w.p.clone();
    let victim = w.p.audit().entries().last().unwrap().id.clone();
    assert!(matches!(other_node.delete_audit(&ana, vec![victim.clone()], T + 20), Err(Error::NotAllowed(_))));
    let d = w.p.delete_audit(&w.host, vec![victim.clone()], T + 20).unwrap();
    assert!(!w.p.audit().entries().iter().any(|e| e.id == victim));
    // the other node merges the host's deletion and drops the entry too
    assert!(other_node.audit().entries().iter().any(|e| e.id == victim));
    other_node.merge_audit(w.p.audit());
    assert!(!other_node.audit().entries().iter().any(|e| e.id == victim));
    // a deletion signed by a non-host is ignored when merged
    let mut third = other_node.clone();
    let target = third.audit().entries()[0].id.clone();
    let fake = AuditDeletion::sign(&ana, vec![target.clone()], T + 30).unwrap();
    let mut carrier = serde_json::to_value(AuditLog::default()).unwrap();
    carrier["deletions"] = serde_json::json!([fake]);
    let hostile: AuditLog = serde_json::from_value(carrier).unwrap();
    third.merge_audit(&hostile);
    assert!(third.audit().entries().iter().any(|e| e.id == target), "Ana is not a host, so her deletion does nothing");
    let _ = d;
}

#[test]
fn retention_drops_old_entries() {
    let mut w = world();
    let _ana = w.member("editor");
    w.p.set_retention(&w.host, Some(HOUR), T + 1).unwrap();
    assert!(!w.p.audit().entries().is_empty());
    let mut log = w.p.audit().clone();
    let n = log.prune(T + 2 * HOUR);
    assert!(n > 0 && log.entries().is_empty());
}

#[test]
fn the_audit_logs_of_two_nodes_merge_without_repeats_and_reject_forgeries() {
    let mut w = world();
    let ana = w.member("editor");
    let mut other = w.p.clone();
    other.set_role(&w.host, &uid(&ana), &RoleId::new("engineer"), T + 9).unwrap();
    let before = w.p.audit().entries().len();
    assert_eq!(w.p.merge_audit(other.audit()), 1);
    assert_eq!(w.p.audit().entries().len(), before + 1);
    assert_eq!(w.p.merge_audit(other.audit()), 0, "merging twice adds nothing");
    let mut forged = other.audit().clone();
    let mut entries = serde_json::to_value(&forged).unwrap();
    entries["entries"][0]["at_ms"] = serde_json::json!(1);
    forged = serde_json::from_value(entries).unwrap();
    let mut fresh = Project::new("summer-beat", &w.host, table(), T).unwrap();
    assert_eq!(fresh.merge_audit(&forged), forged.entries().len() - 1, "the tampered entry is refused");
}

#[test]
fn invite_ids_are_128_random_bits() {
    let mut w = world();
    let mut seen = std::collections::HashSet::new();
    for _ in 0..64 {
        let inv = w.p.create_invite(&w.host, spec("viewer"), T).unwrap();
        let id = inv.id.as_str().to_string();
        assert_eq!(id.len(), 33, "i and 32 hex digits");
        assert!(id.starts_with('i') && id[1..].bytes().all(|c| c.is_ascii_hexdigit()));
        assert!(!id.contains(&T.to_string()), "no time in the id");
        assert!(seen.insert(id), "no repeats");
    }
}
