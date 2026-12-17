use super::*;

const HOST: &str = "0123456789ab.local";
const INSTANCE: &str = "0123456789ab._airdrop._tcp.local";

fn ours(shape: Shape) -> Ours {
    Ours::new("0123456789ab", 8771, "fe80::1".parse().unwrap(), 139, shape)
}

fn query(name: &str, kind: u16, class: u16) -> Message {
    let mut packet = Packet::new(0, 0, true);
    packet.question(name, kind, class);
    parse(&packet.finish([1, 0, 0, 0])).unwrap()
}

fn replies(shape: Shape, query: &Message, port: u16) -> Vec<(SocketAddr, Message)> {
    let from = SocketAddr::V6(SocketAddrV6::new("fe80::2".parse().unwrap(), port, 0, 7));
    let group = SocketAddr::V6(SocketAddrV6::new(GROUP, PORT, 0, 7));
    ours(shape).replies(query, from, group).into_iter().map(|(dest, p)| (dest, parse(&p).unwrap())).collect()
}

fn kinds(section: &[Record]) -> Vec<u16> {
    section.iter().map(|r| r.kind).collect()
}

#[test]
fn ptr_layouts_and_goodbyes() {
    for (shape, an, ar) in
        [(Shape::Standard, vec![12], vec![33, 16, 28, 47, 47]), (Shape::V1, vec![12], vec![33, 16, 28]), (Shape::Zeroconf, vec![12, 33, 16, 28, 47], vec![])]
    {
        let ours = ours(shape);
        let p = ours.announcement(false);
        assert_eq!(p.windows(2).any(|w| w == [0xc0, 12]), shape != Shape::V1);
        let m = parse(&p).unwrap();
        let mut responses = replies(shape, &query(SERVICE, T_PTR, CLASS_IN), PORT);
        assert_eq!(responses.len(), 1);
        let (dest, response) = responses.pop().unwrap();
        assert_eq!(dest.ip(), GROUP);
        for m in [m, response] {
            assert_eq!(kinds(&m.answers), an);
            assert_eq!(kinds(&m.additional), ar);
            assert!(m.response() && m.questions.is_empty() && m.authority.is_empty());
            let r: Vec<_> = m.records().collect();
            assert_eq!(r[0].name, SERVICE);
            assert_eq!(r[0].data, Data::Ptr(INSTANCE.into()));
            assert_eq!(r[1].name, INSTANCE);
            assert_eq!(r[1].data, Data::Srv { priority: 0, weight: 0, port: 8771, target: HOST.into() });
            assert_eq!(r[2].data, Data::Txt(b"\x09flags=139".to_vec()));
            assert_eq!(r[3].name, HOST);
            assert_eq!(r[3].data, Data::Aaaa("fe80::1".parse().unwrap()));
            assert_eq!(r[0].class, 1);
            assert!(r[1..].iter().all(|r| r.class == 0x8001));
            if shape != Shape::V1 {
                assert_eq!(r[4].name, HOST);
                assert_eq!(r[4].data, Data::Nsec(vec![0, 4, 0, 0, 0, 8]));
                // Compressed next name (two bytes) and six bitmap bytes.
                assert!(p.windows(10).any(|w| w[..3] == [0, 8, 0xc0] && w[4..] == [0, 4, 0, 0, 0, 8]));
            }
            if shape == Shape::Standard {
                assert_eq!(r[5].name, INSTANCE);
                assert_eq!(r[5].data, Data::Nsec(vec![0, 5, 0, 0, 128, 0, 64]));
            }
        }
        let bye = parse(&ours.announcement(true)).unwrap();
        assert_eq!(bye.answers.len(), an.len() + ar.len());
        assert!(bye.records().all(|r| r.ttl == 0));
    }
}

#[test]
fn direct_answers_and_negative_cache_are_scoped_to_the_owner() {
    for (name, kind, expected) in [
        (HOST, 1, vec![47]),
        (HOST, T_ANY, vec![28]),
        (INSTANCE, T_SRV, vec![33]),
        (INSTANCE, T_TXT, vec![16]),
        (INSTANCE, T_ANY, vec![33, 16]),
        (INSTANCE, 28, vec![47]),
    ] {
        let response = replies(Shape::Standard, &query(&name.to_uppercase(), kind, 1), PORT).pop().unwrap().1;
        assert_eq!(kinds(&response.answers), expected);
        assert!(response.answers.iter().all(|r| r.name == name));
    }
    assert!(replies(Shape::Standard, &query(SERVICE, 1, 1), PORT).is_empty());
    assert!(replies(Shape::Standard, &query(HOST, 1, 3), PORT).is_empty());
}

#[test]
fn qu_and_legacy_unicast_preserve_scope_and_port() {
    let mut q = query(INSTANCE, T_TXT, 0x8001);
    q.id = 123;
    q.questions.extend(query(HOST, T_AAAA, 1).questions);
    let responses = replies(Shape::Standard, &q, PORT);
    assert_eq!(responses.len(), 2);
    assert_eq!(responses[0].0.ip(), GROUP);
    assert_eq!(kinds(&responses[0].1.answers), [T_AAAA]);
    assert_eq!(responses[1].0, "[fe80::2%7]:5353".parse().unwrap());
    assert_eq!(kinds(&responses[1].1.answers), [T_TXT]);
    assert_eq!(responses[1].1.id, 0);
    let (dest, legacy) = replies(Shape::Standard, &q, 12345).pop().unwrap();
    assert_eq!(dest, "[fe80::2%7]:12345".parse().unwrap());
    assert_eq!((legacy.id, legacy.questions.len()), (123, 2));
    assert!(legacy.records().all(|r| r.class == CLASS_IN && r.ttl == 10));
}

#[test]
fn only_identical_fresh_answers_suppress_the_requested_record() {
    let mut q = query(SERVICE, T_PTR, 1);
    let mut known = parse(&ours(Shape::Standard).announcement(false)).unwrap();
    known.answers[0].ttl = 2250;
    q.authority = known.answers;
    assert_eq!(replies(Shape::Standard, &q, PORT).len(), 1);
    q.answers = std::mem::take(&mut q.authority);
    assert!(replies(Shape::Standard, &q, PORT).is_empty());
    q.answers[0].ttl -= 1;
    q.answers.extend(known.additional);
    let stale = replies(Shape::Standard, &q, PORT);
    assert_eq!(kinds(&stale[0].1.answers), [12]);
    assert!(stale[0].1.additional.is_empty());
    q.answers[0].ttl = 4500;
    q.answers[0].data = Data::Ptr("another._airdrop._tcp.local".into());
    assert_eq!(replies(Shape::Standard, &q, PORT).len(), 1);
    q.answers[0].data = Data::Ptr(INSTANCE.into());
    q.answers[0].class = 3;
    assert_eq!(replies(Shape::Standard, &q, PORT).len(), 1);
}

#[test]
fn compressed_queries_round_trip_and_bad_pointers_fail() {
    let mut p = Packet::new(0, 0, true);
    p.question(SERVICE, 12, 1);
    p.question(INSTANCE, 255, 1);
    let mut bytes = p.finish([2, 0, 0, 0]);
    assert_eq!(parse(&bytes).unwrap().questions[1].name, INSTANCE);
    let tail = bytes.len() - 6;
    assert_eq!(&bytes[tail..tail + 2], &[0xc0, 12]);
    for i in 0..bytes.len() {
        assert!(parse(&bytes[..i]).is_none());
    }
    bytes[tail + 1] = tail as u8;
    assert!(parse(&bytes).is_none());
}

#[test]
fn probes_claim_unique_names_and_break_ties_by_rdata() {
    let ours = ours(Shape::Standard);
    let probe = parse(&ours.probe(true)).unwrap();
    assert!(!probe.response() && probe.answers.is_empty() && probe.additional.is_empty());
    assert_eq!(probe.questions.iter().map(|q| q.name.as_str()).collect::<Vec<_>>(), [INSTANCE, HOST]);
    assert!(probe.questions.iter().all(|q| q.kind == T_ANY && q.class == 0x8001));
    assert_eq!(kinds(&probe.authority), [33, 16, 28]);
    assert!(probe.authority.iter().all(|r| r.class == 1));
    assert!(!ours.conflict(&probe));
    let other = Ours::new("0123456789ab", 8771, "fe80::2".parse().unwrap(), 139, Shape::Standard);
    assert!(ours.conflict(&parse(&other.probe(true)).unwrap()));
    assert!(!other.conflict(&probe));
    assert!(other.conflict(&parse(&ours.announcement(false)).unwrap()));
    assert!(!other.conflict(&parse(&ours.announcement(true)).unwrap()));
}

#[test]
fn announcement_intervals() {
    let ms = |c: Cadence| c.intervals().take(124).map(|d| d.as_millis()).collect::<Vec<_>>();
    assert_eq!(ms(Cadence::Rfc), [1000, 2000]);
    for (mode, count, delay) in [(Cadence::V1, 40, 300), (Cadence::Zeroconf, 120, 100)] {
        let intervals = ms(mode);
        assert_eq!(intervals[..count], vec![delay; count]);
        assert_eq!(intervals[count..count + 4], [3000, 225, 225, 3000]);
    }
}

#[test]
fn truncated_query_collects_only_its_own_continuations() {
    let mut ours = ours(Shape::Standard);
    let from = "[fe80::2%7]:5353".parse().unwrap();
    let group = "[ff02::fb%7]:5353".parse().unwrap();
    let mut q = query(SERVICE, T_PTR, 1);
    q.flags |= 0x0200;
    let mut pending = vec![];
    schedule(&ours, &mut pending, from, q);
    let continuation = || Message { answers: parse(&ours.announcement(false)).unwrap().answers, ..Default::default() };
    schedule(&ours, &mut pending, "[fe80::3%7]:5353".parse().unwrap(), continuation());
    assert!(pending[0].query.answers.is_empty());
    schedule(&ours, &mut pending, from, continuation());
    assert!(ours.replies(&pending[0].query, from, group).is_empty());
}

#[test]
fn quarter_ttl_refresh_and_immediate_probe_defense() {
    let mut ours = ours(Shape::Standard);
    let from = "[fe80::2%7]:5353".parse().unwrap();
    let group = "[ff02::fb%7]:5353".parse().unwrap();
    let q = query(HOST, T_AAAA, 0x8001);
    ours.announced(std::time::Instant::now());
    assert_eq!(ours.replies(&q, from, group)[0].0, from);
    assert!(ours.replies(&query(HOST, T_AAAA, 1), from, group).is_empty());
    ours.announced(std::time::Instant::now() - Duration::from_secs(31));
    let defense = parse(&ours.probe(true)).unwrap();
    assert_eq!(ours.replies(&defense, from, group)[0].0, from);
    assert_eq!(ours.replies(&q, from, group)[0].0, group);
    assert_eq!(ours.replies(&q, from, group)[0].0, from);
}
