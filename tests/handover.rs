//! Host handover: the host signs it to a member, the member applies it to its copy and becomes
//! host, roles swap, the change is audited, and forged or misdirected handovers are refused.
use weirdnet_collab::*;
use weirdnet_contacts::UserId;
use weirdnet_net::Keypair;

const T: i64 = 1_800_000_000_000;

#[test]
fn the_host_hands_over_to_a_member() {
    let table = RoleTable::new()
        .role("host", RoleSpec::everything().inviting(&["member"]))
        .role("member", RoleSpec::with(&["feed.read"]))
        .with_host("host")
        .with_default_role("member");
    let host = Keypair::generate_ed25519();
    let mut p = Project::new("jam", &host, table, T).unwrap();
    let (ana, bob, eve) = (Keypair::generate_ed25519(), Keypair::generate_ed25519(), Keypair::generate_ed25519());
    let (h, a, b) = (UserId::of_keypair(&host), UserId::of_keypair(&ana), UserId::of_keypair(&bob));
    for u in [&a, &b] {
        let spec = InviteSpec { role: RoleId::new("member"), to: None, expires_ms: T + 1000, max_uses: None, approval: Approval::Auto };
        let inv = p.create_invite(&host, spec, T).unwrap();
        p.redeem(&host, &inv.id, u, T + 1).unwrap();
    }

    // only the host signs one, and only to a member
    assert_eq!(p.hand_over(&ana, &b, HandoverKind::Leave, T + 2).unwrap_err(), Error::NotOwner);
    assert_eq!(p.hand_over(&host, &UserId::of_keypair(&eve), HandoverKind::Leave, T + 2).unwrap_err(), Error::NotMember);
    let ho = p.hand_over(&host, &a, HandoverKind::Standby, T + 2).unwrap();
    assert!(ho.verify());

    // Ana's copy (she got it with the standby kit); Bob cannot use a handover to Ana
    let mut copy = p.clone();
    assert_eq!(copy.clone().accept_handover(&bob, &ho, T + 3).unwrap_err(), Error::NotMember);
    let mut forged = ho.clone();
    forged.to = b.clone();
    assert_eq!(copy.clone().accept_handover(&bob, &forged, T + 3).unwrap_err(), Error::BadSignature);

    copy.accept_handover(&ana, &ho, T + 3).unwrap();
    assert_eq!(copy.host(), &a);
    assert_eq!(copy.member(&a).unwrap().role, RoleId::new("host"));
    assert_eq!(copy.member(&h).unwrap().role, RoleId::new("member"), "the old host keeps Ana's old role");
    assert!(copy.can(&a, "session.manage", &Ctx::at(T + 4)));
    assert!(!copy.can(&h, "session.manage", &Ctx::at(T + 4)));
    assert_eq!(copy.handovers(), std::slice::from_ref(&ho));
    let last = (*copy.audit().entries().last().unwrap()).clone();
    assert!(last.verify() && last.by == a);
    assert_eq!(last.kind, AuditKind::HostHandedOver { from: h.clone(), to: a.clone(), left: false });
    assert!(last.kind.involves(&h) && last.kind.involves(&a) && !last.kind.involves(&b));

    // the new host manages; an old handover from the old host no longer applies
    copy.kick(&ana, &b, T + 5).unwrap();
    assert_eq!(copy.clone().accept_handover(&ana, &ho, T + 6).unwrap_err(), Error::BadSignature);
    // and survives a save
    let back: Project = serde_json::from_str(&serde_json::to_string(&copy).unwrap()).unwrap();
    assert_eq!(back.host(), &a);
    assert_eq!(back.handovers().len(), 1);
}
