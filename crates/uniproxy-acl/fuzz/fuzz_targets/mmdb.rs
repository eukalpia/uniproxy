#![no_main]

//! A database of MaxMind, whatever is in it: a lookup ends and reads nothing outside of it.

use libfuzzer_sys::fuzz_target;
use uniproxy_acl::mmdb::Database;

fuzz_target!(|data: &[u8]| {
    let Some((ip, rest)) = data.split_first_chunk::<16>() else { return };
    // Most inputs have no description: they get one that fits.
    let nodes = rest.first().map_or(0, |n| u32::from(*n));
    let described = [
        rest,
        b"\xab\xcd\xefMaxMind.com\xe4\x5bbinary_format_major_version\xa1\x02\x4aip_version\xa1\x06\x4anode_count\xc4",
        &nodes.to_be_bytes(),
        b"\x4brecord_size\xa1",
        &[[24, 28, 32][usize::from(ip[0]) % 3]],
    ]
    .concat();
    for bytes in [rest.to_vec(), described] {
        let Ok(db) = Database::new(bytes) else { continue };
        for ip in [std::net::Ipv6Addr::from(*ip).into(), std::net::Ipv4Addr::from([ip[0], ip[1], ip[2], ip[3]]).into()] {
            for path in [&[][..], &["country", "iso_code"], &["a"], &["0", "1", "2"]] {
                let _ = db.get(ip, path);
            }
        }
    }
});
