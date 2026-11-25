#![no_main]

use std::time::{Duration, Instant};

use libfuzzer_sys::fuzz_target;
use uniproxy_dns::{Config, Family, Nameserver, Resolvers, SplitMix64};

// Runs the whole response path: id and question checks, rcode and TC, CNAME chains
// and record filtering. The query id is fixed by the seed, so the fuzzer can reach
// the parsing code by having its input carry that id.
fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }
    let mut cfg = Config::default();
    cfg.nameservers.push(Nameserver { name: "ns0".into(), addr: "10.0.0.1:53".parse().unwrap() });
    let mut resolvers = Resolvers::new(cfg, SplitMix64::new(7)).unwrap();
    resolvers.add_name("example.com", Family::Ipv4, &[]).unwrap();
    let now = Instant::now();
    let sent = resolvers.poll(now);
    let id = u16::from_be_bytes([sent[0].1[0], sent[0].1[1]]);
    let mut datagram = data.to_vec();
    datagram[0..2].copy_from_slice(&id.to_be_bytes());
    let _ = resolvers.on_datagram(0, &datagram, now + Duration::from_secs(1));
    let _ = resolvers.results("example.com");
});
