//! Project chat: signed messages, permissions checked at each call, reactions, mentions,
//! deletion, mute through a member rule, and catching up by sequence number.
use weirdnet_collab::chat::{MAX_TEXT, merge};
use weirdnet_collab::*;
use weirdnet_contacts::UserId;
use weirdnet_net::Keypair;

const T: i64 = 1_800_000_000_000;

fn kp() -> Keypair {
    Keypair::generate_ed25519()
}
fn uid(k: &Keypair) -> UserId {
    UserId::of_keypair(k)
}
fn perms() -> ChatPerms {
    ChatPerms { read: Permission::new("chat.read"), write: Permission::new("chat.write"), manage: Permission::new("chat.manage") }
}
fn world() -> (Keypair, Project) {
    let table = RoleTable::new()
        .role("host", RoleSpec::everything().inviting(&["member", "reader"]))
        .role("member", RoleSpec::with(&["chat.read", "chat.write"]))
        .role("reader", RoleSpec::with(&["chat.read"]))
        .with_host("host")
        .with_default_role("member");
    let host = kp();
    (host.clone(), Project::new("jam", &host, table, T).unwrap())
}
fn join(p: &mut Project, host: &Keypair, role: &str) -> Keypair {
    let k = kp();
    let inv = p
        .create_invite(host, InviteSpec { role: RoleId::new(role), to: None, expires_ms: T + 1_000_000, max_uses: None, approval: Approval::Auto }, T)
        .unwrap();
    p.redeem(host, &inv.id, &uid(&k), T + 1).unwrap();
    k
}

#[test]
fn chat_checks_permissions_each_time_and_keeps_history() {
    let (host, mut p) = world();
    let (ana, ben, rae) = (join(&mut p, &host, "member"), join(&mut p, &host, "member"), join(&mut p, &host, "reader"));
    let (a, b, r, h) = (uid(&ana), uid(&ben), uid(&rae), uid(&host));
    let mut log = ChatLog::default();
    let pid = p.id().clone();
    let pm = perms();

    // post: signed, own, allowed, mentions members only
    let m1 = ChatMessage::sign(&ana, &pid, "hello @ben", vec![b.clone()], T + 10).unwrap();
    assert!(m1.id.as_str().starts_with('m') && m1.id.as_str().len() == 33);
    assert_eq!(log.post(&p, &pm, &a, m1.clone(), T + 10), Ok(1));
    assert_eq!(log.post(&p, &pm, &a, m1.clone(), T + 11), Err(ChatError::Duplicate));
    assert_eq!(log.post(&p, &pm, &b, m1.clone(), T + 11), Err(ChatError::NotYours), "nobody posts as someone else");
    let mut forged = ChatMessage::sign(&ana, &pid, "pay me", vec![], T).unwrap();
    forged.text = "pay me more".into();
    assert_eq!(log.post(&p, &pm, &a, forged, T), Err(ChatError::BadSignature));
    let stranger = ChatMessage::sign(&ana, &pid, "hi", vec![uid(&kp())], T).unwrap();
    assert_eq!(log.post(&p, &pm, &a, stranger, T), Err(ChatError::UnknownMention));
    let other = ChatMessage::sign(&ana, &ProjectId::new("other"), "hi", vec![], T).unwrap();
    assert_eq!(log.post(&p, &pm, &a, other, T), Err(ChatError::WrongProject));
    assert_eq!(log.post(&p, &pm, &a, ChatMessage::sign(&ana, &pid, "  ", vec![], T).unwrap(), T), Err(ChatError::BadText));
    assert_eq!(log.post(&p, &pm, &a, ChatMessage::sign(&ana, &pid, &"x".repeat(MAX_TEXT + 1), vec![], T).unwrap(), T), Err(ChatError::BadText));
    // a reader reads but cannot write
    assert_eq!(log.post(&p, &pm, &r, ChatMessage::sign(&rae, &pid, "hi", vec![], T).unwrap(), T), Err(ChatError::NotAllowed));
    assert_eq!(log.since(&p, &pm, &r, 0, T).unwrap().len(), 1);
    assert!(log.since(&p, &pm, &uid(&kp()), 0, T).is_err(), "outsiders cannot read");
    assert!(log.items()[0].mentions(&b) && !log.items()[0].mentions(&a));

    // reactions: add, repeat, take back; readers cannot react
    let id = m1.id.clone();
    assert_eq!(log.react(&p, &pm, &b, &id, "👍", true, T + 20), Ok(2));
    assert_eq!(log.react(&p, &pm, &b, &id, "👍", true, T + 21), Ok(2), "the same reaction again changes nothing");
    assert_eq!(log.react(&p, &pm, &a, &id, "👍", true, T + 22), Ok(3));
    assert_eq!(log.items()[0].reactions["👍"].len(), 2);
    assert_eq!(log.react(&p, &pm, &r, &id, "👍", true, T + 23), Err(ChatError::NotAllowed));
    assert_eq!(log.react(&p, &pm, &b, &id, "bad one", true, T), Err(ChatError::BadText));
    assert_eq!(log.react(&p, &pm, &b, &id, "👍", false, T + 24), Ok(4));
    assert_eq!(log.items()[0].reactions["👍"].len(), 1);

    // a client catches up by sequence number and merges
    let mut mine = vec![];
    merge(&mut mine, log.since(&p, &pm, &a, 0, T).unwrap());
    let seen = log.seq();
    let m2 = ChatMessage::sign(&ben, &pid, "hi ana", vec![a.clone()], T + 30).unwrap();
    log.post(&p, &pm, &b, m2.clone(), T + 30).unwrap();
    log.react(&p, &pm, &a, &id, "🎵", true, T + 31).unwrap();
    let news = log.since(&p, &pm, &a, seen, T + 32).unwrap();
    assert_eq!(news.len(), 2, "the new message and the reacted-to one");
    merge(&mut mine, news);
    assert_eq!(mine, log.items(), "both copies agree");

    // delete: the author may, someone else may not, the host may; history keeps its place
    assert_eq!(log.delete(&p, &pm, &b, &id, T + 40), Err(ChatError::NotAllowed));
    assert!(log.delete(&p, &pm, &a, &id, T + 41).is_ok());
    let gone = &log.items()[0];
    assert!(gone.message.text.is_empty() && gone.deleted == Some((a.clone(), T + 41)) && gone.reactions.is_empty() && !gone.mentions(&b));
    assert_eq!(log.react(&p, &pm, &b, &id, "👍", true, T + 42), Err(ChatError::NoSuchMessage));
    assert!(log.delete(&p, &pm, &h, &m2.id, T + 43).is_ok(), "the host moderates");
    assert_eq!(log.items().len(), 2);

    // mute: a member rule denying write; the next post is refused, reading still works
    p.set_rule(&host, Subject::Member(b.clone()), "chat.write", Effect::Deny, None, T + 50).unwrap();
    assert_eq!(log.post(&p, &pm, &b, ChatMessage::sign(&ben, &pid, "still here", vec![], T + 51).unwrap(), T + 51), Err(ChatError::NotAllowed));
    assert!(log.since(&p, &pm, &b, 0, T + 52).is_ok());
    // a ban ends reading too
    p.ban(&host, &a, T + 60).unwrap();
    assert!(log.since(&p, &pm, &a, 0, T + 61).is_err());
    assert_eq!(log.post(&p, &pm, &a, ChatMessage::sign(&ana, &pid, "let me in", vec![], T + 62).unwrap(), T + 62), Err(ChatError::NotAllowed));

    // the log survives a save and load
    let back: ChatLog = serde_json::from_str(&serde_json::to_string(&log).unwrap()).unwrap();
    assert_eq!(back, log);
}
