//! A grant signed on the owner's own node, and its revocation, show in the host's audit as the
//! owner's acts; an entry that does not match, or is not the owner's, is refused.
use weirdnet_collab::*;
use weirdnet_contacts::UserId;
use weirdnet_net::Keypair;

const T: i64 = 1_800_000_000_000;

#[test]
fn remote_grants_and_revocations_are_audited_as_the_owners() {
    let table = RoleTable::new()
        .role("host", RoleSpec::everything().inviting(&["member"]))
        .role("member", RoleSpec::with(&["stream.record"]))
        .with_host("host")
        .with_default_role("member")
        .gate("stream.record", Gate::OwnerConsent);
    let host = Keypair::generate_ed25519();
    let mut p = Project::new("jam", &host, table, T).unwrap();
    let (ana, eng) = (Keypair::generate_ed25519(), Keypair::generate_ed25519());
    let (a, e) = (UserId::of_keypair(&ana), UserId::of_keypair(&eng));
    for u in [&a, &e] {
        let inv = p
            .create_invite(
                &host,
                InviteSpec { role: RoleId::new("member"), to: None, expires_ms: T + 1000, max_uses: None, approval: Approval::Auto },
                T,
            )
            .unwrap();
        p.redeem(&host, &inv.id, u, T + 1).unwrap();
    }
    let pid = p.id().clone();
    let g = ConsentGrant::sign(&ana, "g1", &e, &pid, "stream.record", GrantStreams::All, Duration::Always, T + 5).unwrap();

    // an entry signed by someone else, or describing another grant, is refused
    assert!(p.accept_consent_logged(g.clone(), AuditEntry::for_grant(&eng, &g).unwrap()).is_err());
    let other = ConsentGrant::sign(&ana, "g2", &e, &pid, "stream.record", GrantStreams::All, Duration::Once, T + 5).unwrap();
    assert!(p.accept_consent_logged(g.clone(), AuditEntry::for_grant(&ana, &other).unwrap()).is_err());
    assert!(p.consents_of(&a).next().is_none(), "nothing taken in");

    p.accept_consent_logged(g.clone(), AuditEntry::for_grant(&ana, &g).unwrap()).unwrap();
    assert!(p.can(&e, "stream.record", &Ctx::at(T + 6).audio(&a, None)));
    let granted: Vec<&AuditEntry> = p.audit_for(&a).into_iter().filter(|x| matches!(x.kind, AuditKind::ConsentGranted { .. })).collect();
    assert_eq!(granted.len(), 1);
    assert!(granted[0].by == a && granted[0].verify(), "the owner's own signed act");
    assert!(p.audit_for(&e).iter().any(|x| matches!(x.kind, AuditKind::ConsentGranted { .. })), "the grantee sees it too");
    assert!(p.accept_consent_logged(g.clone(), AuditEntry::for_grant(&ana, &g).unwrap()).is_err(), "no duplicates");

    let r = Revocation::sign(&ana, &g.id, T + 7).unwrap();
    assert!(p.accept_revocation_logged(r.clone(), AuditEntry::for_revocation(&eng, &r).unwrap()).is_err());
    p.accept_revocation_logged(r.clone(), AuditEntry::for_revocation(&ana, &r).unwrap()).unwrap();
    assert!(!p.can(&e, "stream.record", &Ctx::at(T + 8).audio(&a, None)));
    assert!(p.audit_for(&a).iter().any(|x| x.by == a && matches!(x.kind, AuditKind::ConsentRevoked { .. })));
}
