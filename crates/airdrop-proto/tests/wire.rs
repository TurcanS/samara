//! Plist bodies: what we build parses back, and a hostile /Ask or /Discover reply is an
//! error or a sensible default, never a panic.

mod common;

use airdrop_proto::wire::*;
use common::Rng;
use plist::{Dictionary, Value};
use std::path::Path;

fn dict(items: Vec<(&str, Value)>) -> Dictionary {
    items.into_iter().map(|(k, v)| (k.to_string(), v)).collect()
}

#[test]
fn our_ask_parses_back() {
    let sender = Sender { name: "Laptop", model: "MacBookPro18,1", id: "abc" };
    let payload = AskPayload::Files(vec![AskItem { path: Path::new("/tmp/x/Photo.HEIC"), size: Some(12) }]);
    let info = AskInfo::parse(&ask_request(&sender, &payload, "TID")).unwrap();
    assert_eq!(info.sender_label(), "Laptop");
    assert_eq!(info.transfer_id.as_deref(), Some("TID"));
    assert_eq!(info.files.len(), 1);
    assert_eq!(info.files[0].name, "Photo.HEIC");
    assert_eq!(info.files[0].bom_path, "./Photo.HEIC");
    assert_eq!(info.files[0].uti, "public.heic");
    assert_eq!(info.files[0].size, Some(12));
    assert!(info.urls.is_empty());

    let link = AskInfo::parse(&ask_request(&sender, &AskPayload::Link("https://example.org"), "T")).unwrap();
    assert_eq!(link.urls, ["https://example.org"]);
}

#[test]
fn empty_and_wrongly_typed_asks_get_defaults() {
    let info = AskInfo::parse(b"").unwrap();
    assert_eq!(info.sender_label(), "Unknown device");
    assert!(info.files.is_empty());
    let body = dumps(dict(vec![
        ("SenderComputerName", Value::Integer(5.into())),
        ("Files", Value::Array(vec![Value::String("x".into()), Value::Dictionary(dict(vec![("FileSize", Value::Integer((-1).into()))]))])),
        ("TransferID", Value::String("not a dict".into())),
        ("FileIcon", Value::Data(vec![])),
        ("TransferType", Value::Dictionary(dict(vec![("files", Value::Boolean(true))]))),
        ("Items", Value::Array(vec![Value::String("https://not-a-link-here".into())])),
    ]));
    let info = AskInfo::parse(&body).unwrap();
    assert_eq!(info.sender_name, None);
    assert_eq!(info.files.len(), 1);
    assert_eq!(info.files[0].name, "?");
    assert_eq!(info.files[0].size, None);
    assert_eq!(info.transfer_id, None);
    assert_eq!(info.icon, None);
    assert!(info.urls.is_empty(), "Items are links only in a link transfer");
}

#[test]
fn non_dictionary_and_garbage_plists_are_errors() {
    let mut arr = Vec::new();
    Value::Array(vec![]).to_writer_binary(&mut arr).unwrap();
    assert!(AskInfo::parse(&arr).is_err());
    assert!(AskInfo::parse(b"bplist00garbage").is_err());
    assert!(AskInfo::parse(b"<?xml version=\"1.0\"?><plist><dict><key>a</key>").is_err());
    assert!(DiscoverReply::parse(b"\0\0\0").is_err());
}

#[test]
fn discover_reply_ignores_empty_and_non_string_names() {
    let body = dumps(dict(vec![("ReceiverComputerName", Value::String(String::new())), ("ReceiverModelName", Value::Boolean(true))]));
    let r = DiscoverReply::parse(&body).unwrap();
    assert!(r.name.is_none() && r.model.is_none());
    let r = DiscoverReply::parse(&discover_response("Box", "Linux", Some(ORIGINAL_MEDIA_CAPS))).unwrap();
    assert_eq!(r.name.as_deref(), Some("Box"));
}

#[test]
fn mutated_plists_never_panic() {
    let sender = Sender { name: "n", model: "m", id: "i" };
    let p = Path::new("/a.jpg");
    let seeds = [
        ask_request(&sender, &AskPayload::Files(vec![AskItem { path: p, size: Some(1) }]), "T"),
        ask_request(&sender, &AskPayload::Link("https://x"), "T"),
        discover_response("n", "m", Some(DEFAULT_MEDIA_CAPS)),
    ];
    let mut rng = Rng::new(7);
    for i in 0..20_000 {
        let body = rng.mutate(&seeds[i % seeds.len()]);
        let _ = AskInfo::parse(&body);
        let _ = DiscoverReply::parse(&body);
    }
}

#[test]
fn keys_are_sorted_like_plistlib() {
    let body = dumps(dict(vec![("b", Value::Integer(1.into())), ("a", Value::Dictionary(dict(vec![("z", true.into()), ("y", false.into())])))]));
    let d = loads(&body).unwrap();
    let keys: Vec<&String> = d.keys().collect();
    assert_eq!(keys, ["a", "b"]);
    let inner: Vec<&String> = d.get("a").unwrap().as_dictionary().unwrap().keys().collect();
    assert_eq!(inner, ["y", "z"]);
}

#[test]
fn utis() {
    assert_eq!(uti_for(Path::new("/x/IMG.HEIC")), "public.heic");
    assert_eq!(uti_for(Path::new("/x/noext")), "public.data");
    assert_eq!(uti_for(Path::new("/")), "public.folder");
}
