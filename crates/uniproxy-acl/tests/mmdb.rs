//! Databases in the format of MaxMind, made here after the specification and not with our own code.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use proptest::prelude::*;
use uniproxy_acl::cond::AclSet;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_acl::mmdb::{Database, Value};
use uniproxy_acl::sample::Sample;

fn text(s: &str) -> Vec<u8> {
    assert!(s.len() < 29);
    [&[0x40 | s.len() as u8], s.as_bytes()].concat()
}

fn number(n: u32) -> Vec<u8> {
    [&[0xc4], &n.to_be_bytes()[..]].concat()
}

fn map(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut out = vec![0xe0 | entries.len() as u8];
    entries.iter().for_each(|(key, value)| out.extend([text(key), value.clone()].concat()));
    out
}

fn list(items: &[Vec<u8>]) -> Vec<u8> {
    [&[items.len() as u8, 4][..], &items.concat()].concat()
}

/// Writes a database with these networks. `v6`: with addresses of 128 bits; networks of IPv4 are `::a.b.c.d`
/// in it then.
fn database(networks: &[(&str, u32, Vec<u8>)], record: usize, v6: bool) -> Vec<u8> {
    // A node has two records: nothing, a node or the place of a value.
    #[derive(Clone, Copy)]
    enum To {
        Nothing,
        Node(usize),
        Data(usize),
    }
    let mut tree = vec![[To::Nothing; 2]];
    let mut data = Vec::new();
    for (ip, prefix, value) in networks {
        let (bits, len) = match (ip.parse::<IpAddr>().unwrap(), v6) {
            (IpAddr::V4(ip), false) => (u128::from(u32::from(ip)) << 96, *prefix),
            (IpAddr::V4(ip), true) => (u128::from(u32::from(ip)), 96 + prefix),
            (IpAddr::V6(ip), _) => (ip.into(), *prefix),
        };
        let mut node = 0;
        for i in 0..len {
            let bit = (bits >> (127 - i) & 1) as usize;
            if i + 1 == len {
                tree[node][bit] = To::Data(data.len());
            } else if let To::Node(next) = tree[node][bit] {
                node = next;
            } else {
                tree.push([To::Nothing; 2]);
                tree[node][bit] = To::Node(tree.len() - 1);
                node = tree.len() - 1;
            }
        }
        data.extend_from_slice(value);
    }
    let count = tree.len();
    let mut out = Vec::new();
    for node in &tree {
        let [left, right] = node.map(|to| match to {
            To::Nothing => count as u32,
            To::Node(n) => n as u32,
            To::Data(at) => (count + 16 + at) as u32,
        });
        let (l, r) = (left.to_be_bytes(), right.to_be_bytes());
        match record {
            24 => out.extend([&l[1..], &r[1..]].concat()),
            28 => out.extend([&l[1..], &[l[0] << 4 | r[0] & 15], &r[1..]].concat()),
            _ => out.extend([l, r].concat()),
        }
    }
    out.extend([0; 16]);
    out.extend(data);
    out.extend(b"\xab\xcd\xefMaxMind.com");
    out.extend(map(&[
        ("binary_format_major_version", vec![0xa1, 2]),
        ("build_epoch", vec![4, 2, 0x69, 0, 0, 0]),
        ("database_type", text("Test-Country")),
        ("ip_version", vec![0xa1, if v6 { 6 } else { 4 }]),
        ("node_count", number(count as u32)),
        ("record_size", vec![0xa1, record as u8]),
    ]));
    out
}

fn country(code: &str) -> Vec<u8> {
    map(&[
        ("country", map(&[("geoname_id", number(3_017_382)), ("iso_code", text(code)), ("names", map(&[("de", text("Land")), ("ru", text("Страна"))]))])),
        ("subdivisions", list(&[map(&[("iso_code", text("A"))]), map(&[("iso_code", text("B"))])])),
        ("traits", map(&[("is_anonymous", vec![1, 7]), ("is_satellite", vec![0, 7])])),
    ])
}

fn networks() -> Vec<(&'static str, u32, Vec<u8>)> {
    vec![("192.0.2.0", 24, country("FR")), ("198.51.100.128", 25, country("DE")), ("203.0.113.7", 32, country("NL"))]
}

#[test]
fn an_address_leads_to_the_values_of_its_network() {
    for record in [24, 28, 32] {
        for v6 in [false, true] {
            let mut all = networks();
            if v6 {
                all.push(("2001:db8::", 32, country("SE")));
            }
            let db = Database::new(database(&all, record, v6)).unwrap();
            assert_eq!((db.name.as_str(), db.made), ("Test-Country", 0x6900_0000));
            let code = |ip: &str| match db.get(ip.parse().unwrap(), &["country", "iso_code"]) {
                Some(Value::Text(code)) => String::from_utf8(code.to_vec()).unwrap(),
                None => "-".to_owned(),
                other => panic!("{other:?}"),
            };
            for (ip, want) in [("192.0.2.0", "FR"), ("192.0.2.255", "FR"), ("192.0.3.0", "-"), ("198.51.100.127", "-"), ("198.51.100.128", "DE"), ("203.0.113.7", "NL"), ("203.0.113.6", "-"), ("0.0.0.0", "-"), ("::ffff:192.0.2.1", "FR"), ("2001:db8:1::1", if v6 { "SE" } else { "-" }), ("2001:db9::", "-"), ("ffff::", "-")] {
                assert_eq!(code(ip), want, "{ip}, {record} bits, {v6}");
            }
            let of = |path: &[&str]| db.get("192.0.2.1".parse().unwrap(), path);
            assert_eq!(of(&["country", "geoname_id"]), Some(Value::Unsigned(3_017_382)));
            assert_eq!(of(&["country", "names", "ru"]), Some(Value::Text("Страна".as_bytes())));
            assert_eq!(of(&["subdivisions", "1", "iso_code"]), Some(Value::Text(b"B")));
            assert_eq!((of(&["traits", "is_anonymous"]), of(&["traits", "is_satellite"])), (Some(Value::Bool(true)), Some(Value::Bool(false))));
        }
    }
}

#[test]
fn the_converter_gives_texts_and_reads_a_file_once() {
    let dir = std::env::temp_dir().join(format!("uniproxy-mmdb-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("country.mmdb");
    std::fs::write(&file, database(&networks(), 28, true)).unwrap();
    std::fs::write(dir.join("bad.mmdb"), "a text").unwrap();
    let set = AclSet::new().with_base_dir(&dir);
    let ctx = |ip: &str| TestCtx { src: Some((ip.parse::<IpAddr>().unwrap(), 1).into()), ..TestCtx::default() };
    let run = |text: &str, ip: &str| match set.expr(text).unwrap_or_else(|e| panic!("{text}: {e:?}")).eval(&ctx(ip), &mut Scratch::default()) {
        Some(Sample::Str(value)) => String::from_utf8(value.into_owned()).unwrap(),
        None => "-".to_owned(),
        other => panic!("{other:?}"),
    };
    for (path, value) in [("country.iso_code", "FR"), ("country.geoname_id", "3017382"), ("traits.is_anonymous", "1"), ("traits.is_satellite", "0"), ("subdivisions.0.iso_code", "A"), ("country", "-"), ("city.names.en", "-"), ("country.iso_code.x", "-")] {
        assert_eq!(run(&format!("src,mmdb(country.mmdb,{path})"), "192.0.2.9"), value, "{path}");
    }
    assert_eq!((run("src,mmdb(country.mmdb,country.iso_code)", "10.0.0.1"), run("src,mmdb(country.mmdb,country.iso_code,XX)", "10.0.0.1")), ("-".into(), "XX".into()));
    let holds = |text: &str, ip: &str| set.condition(text).unwrap().eval(&ctx(ip), &mut Scratch::default());
    assert!(holds("if { src,mmdb(country.mmdb,country.iso_code) -m str FR DE }", "198.51.100.200"));
    assert!(!holds("if { src,mmdb(country.mmdb,country.iso_code) -m str FR DE }", "203.0.113.7"));
    assert!(holds("if { src,mmdb(country.mmdb,country.geoname_id) -m int gt 3000000 }", "203.0.113.7"));
    // The file may be replaced while the process runs: this one goes on with what it has read.
    std::fs::remove_file(&file).unwrap();
    assert_eq!(run("src,mmdb(country.mmdb,country.iso_code)", "192.0.2.9"), "FR");
    // A reload compiles everything anew, and reads what is there then.
    std::fs::write(&file, database(&[("192.0.2.0", 24, country("SE"))], 32, true)).unwrap();
    let next = AclSet::new().with_base_dir(&dir).expr("src,mmdb(country.mmdb,country.iso_code)").unwrap();
    assert_eq!(next.eval(&ctx("192.0.2.9"), &mut Scratch::default()), Some(Sample::Str(b"SE"[..].into())));
    assert_eq!(run("src,mmdb(country.mmdb,country.iso_code)", "192.0.2.9"), "FR");
    // What is compiled while it runs takes what has been read, and opens nothing.
    let runtime = set.clone().without_file_reads();
    assert!(runtime.expr("src,mmdb(country.mmdb,country.iso_code)").is_ok());
    assert!(format!("{:?}", runtime.expr("src,mmdb(bad.mmdb,a)").err()).contains("not allowed here"));
    for (text, why) in [("src,mmdb(none.mmdb,a)", "cannot read"), ("src,mmdb(bad.mmdb,a)", "'bad.mmdb' is no MaxMind database"), ("src,mmdb(country.mmdb,a..b)", "dots between"), ("src,mmdb(country.mmdb)", "argument")] {
        let error = format!("{:?}", set.expr(text).expect_err(text));
        assert!(error.contains(why), "{text}: {error}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_file_that_is_cut_or_lies_is_refused() {
    let good = database(&networks(), 24, true);
    let changed = |from: &[u8], to: &[u8]| {
        let at = good.windows(from.len()).rposition(|w| w == from).unwrap();
        [&good[..at], to, &good[at + from.len()..]].concat()
    };
    for (bytes, why) in [
        (Vec::new(), "no MaxMind database"),
        (good[..good.len() - 200].to_vec(), "no MaxMind database"),
        (good[600..].to_vec(), "shorter than it says"),
        (changed(b"_version\xa1\x02", b"_version\xa1\x03"), "version 3"),
        (changed(b"ip_version\xa1\x06", b"ip_version\xa1\x05"), "version 5"),
        (changed(b"record_size\xa1\x18", b"record_size\xa1\x17"), "23 bits"),
        (changed(b"node_count", b"node_c0unt"), "node_count"),
        (changed(b"node_count\xc4\x00", b"node_count\xc4\xff"), "shorter than it says"),
    ] {
        let error = Database::new(bytes).unwrap_err();
        assert!(error.contains(why), "{why}: {error}");
    }
}

/// A tree whose nodes lead back to its root, and data that point at each other, end like all others.
#[test]
fn a_lookup_has_an_end() {
    let mut round = database(&networks(), 24, true);
    let nodes = round.windows(16).position(|w| w == [0; 16]).unwrap() / 6;
    round[..nodes * 6].fill(0);
    let db = Database::new(round).unwrap();
    assert_eq!(db.get("192.0.2.1".parse().unwrap(), &["country"]), None);
    // A list of a million parts that are not there, and one with more parts than a lookup looks at.
    let long = map(&[("a", vec![0x1f, 4, 0xff, 0xff, 0xff]), ("b", text("x"))]);
    let wide = map(&[("a", [&[0x1e, 4, 0x80, 0][..], &vec![0xa0; 285 + 0x8000]].concat()), ("b", text("x"))]);
    for value in [long, wide] {
        let db = Database::new(database(&[("192.0.2.0", 24, value)], 24, false)).unwrap();
        let began = Instant::now();
        for _ in 0..100 {
            assert_eq!(db.get("192.0.2.1".parse().unwrap(), &["b"]), None);
        }
        assert!(began.elapsed() < Duration::from_secs(5), "{:?}", began.elapsed());
    }
}

proptest! {
    #[test]
    fn broken_files_never_panic(at in proptest::collection::vec((0usize..4096, any::<u8>()), 1..40), cut in 0usize..4096, ip: IpAddr, record in prop_oneof![Just(24), Just(28), Just(32)]) {
        let mut bytes = database(&networks(), record, true);
        let len = bytes.len();
        at.iter().for_each(|(at, to)| bytes[at % len] = *to);
        if cut % 3 == 0 {
            bytes.drain(..cut % len);
        }
        if let Ok(db) = Database::new(bytes) {
            for ip in [ip, "192.0.2.1".parse().unwrap(), "203.0.113.7".parse().unwrap()] {
                let _ = db.get(ip, &["country", "iso_code"]);
                let _ = db.get(ip, &["subdivisions", "1", "iso_code"]);
            }
        }
    }

    #[test]
    fn every_address_finds_the_network_that_it_is_in(ips in proptest::collection::vec(any::<u32>(), 1..20), prefix in 8u32..32, asked: u32) {
        let mask = |ip: u32| ip >> (32 - prefix) << (32 - prefix);
        let shown: Vec<String> = ips.iter().map(|ip| std::net::Ipv4Addr::from(mask(*ip)).to_string()).collect();
        let networks: Vec<_> = shown.iter().map(|ip| (ip.as_str(), prefix, map(&[("n", text(ip))]))).collect();
        let db = Database::new(database(&networks, 28, true)).unwrap();
        for ip in ips.iter().copied().chain([asked]) {
            let known = ips.iter().any(|i| mask(*i) == mask(ip)).then(|| std::net::Ipv4Addr::from(mask(ip)).to_string());
            let found = db.get(std::net::Ipv4Addr::from(ip).into(), &["n"]);
            prop_assert_eq!(found, known.as_ref().map(|n| Value::Text(n.as_bytes())));
        }
    }
}
