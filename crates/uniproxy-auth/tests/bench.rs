//! Micro benchmark: verification cost per scheme at default cost, with and without the cache.
//!
//! Run with:
//! `cargo test -p uniproxy-auth --release --test all -- bench:: --ignored --nocapture`

use std::time::{Duration, Instant};

use uniproxy_auth::{Options, Userlist};

const SHA512: &str = "$6$bbe605c2cce4c642$BiBOywFAm9kdv6ZPpj2GaKVqeh/.c21pf1uFBaq.e59KEE2Ej74iJleXaLXURYV6uh5LF4K7dDc4vtRtPiiKB/";
const SHA256: &str = "$5$9aEeVXnCiCNHUjO/$FrVBcjyJukRaE6inMYazyQv1DBnwaKfom.71ebgQR/0";
const MD5: &str = "$1$saltsalt$Tr28OVxBsMASC43Zk2Dh9/";

fn basic(creds: &str) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = creds.as_bytes();
    let mut out = String::from("Basic ");
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn per_op(list: &Userlist, header: &str, iters: u32) -> Duration {
    let start = Instant::now();
    for _ in 0..iters {
        let got = list.check(Some(header.as_bytes()));
        std::hint::black_box(got);
    }
    start.elapsed() / iters
}

#[test]
#[ignore = "benchmark: prints timings, run with --ignored --nocapture"]
fn bench_verify_per_scheme() {
    let bcrypt_hash = bcrypt::hash("benchmark", 12).unwrap();
    let cases: Vec<(&str, String, &str)> = vec![
        ("sha512-crypt 5000 rounds", SHA512.to_string(), "foobar"),
        ("sha256-crypt 5000 rounds", SHA256.to_string(), "foobar"),
        ("bcrypt cost 12", bcrypt_hash, "benchmark"),
        ("md5-crypt (weak, flag)", MD5.to_string(), "foobar"),
    ];
    println!();
    println!(
        "{:<28} {:>16} {:>16} {:>16}",
        "scheme", "uncached", "cached hit", "unknown user"
    );
    for (name, hash, password) in cases {
        let line = format!("user tiger password {hash}");
        let weak = Options {
            allow_weak_hashes: true,
            cache_capacity: 0,
        };
        let uncached = Userlist::parse_with([line.as_str()], &weak).unwrap();
        let cached = Userlist::parse_with(
            [line.as_str()],
            &Options {
                allow_weak_hashes: true,
                ..Options::default()
            },
        )
        .unwrap();
        let header = basic(&format!("tiger:{password}"));
        let unknown = basic(&format!("nobody:{password}"));

        let t_uncached = per_op(&uncached, &header, 5);
        assert!(cached.check(Some(header.as_bytes())).is_some());
        let t_hit = per_op(&cached, &header, 200);
        let t_unknown = per_op(&uncached, &unknown, 5);
        println!("{name:<28} {t_uncached:>16.2?} {t_hit:>16.2?} {t_unknown:>16.2?}");
    }
    println!();
}
