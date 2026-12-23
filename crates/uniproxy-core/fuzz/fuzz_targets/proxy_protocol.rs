#![no_main]

use libfuzzer_sys::fuzz_target;
use uniproxy_core::proxy_protocol::{ProxyInfo, encode_v1, encode_v2, fields_of, parse};

fuzz_target!(|data: &[u8]| {
    let Ok(Some((info, n))) = parse(data) else {
        return;
    };
    assert!(n > 0 && n <= data.len(), "consumed {n} of {} bytes", data.len());

    let fields = fields_of(&data[..n]);
    for kind in 0..=255 {
        assert!(fields.get(kind).is_none_or(|v| v.len() < n), "a field is longer than its header");
    }

    // The consumed bytes alone are a complete header with the same meaning.
    assert_eq!(
        parse(&data[..n]),
        Ok(Some((info, n))),
        "result changes when the input is cut to the consumed header"
    );

    // Every shorter prefix of an accepted header is partial. Partial input is never an error.
    if n <= 512 {
        for k in 0..n {
            assert_eq!(
                parse(&data[..k]),
                Ok(None),
                "prefix {k} of an accepted {n}-byte header is not partial"
            );
        }
    }

    // parse -> encode -> parse is stable for addresses. LOCAL has no endpoints to encode.
    if let ProxyInfo::Proxied(h) = info {
        let mut v1 = Vec::new();
        encode_v1(&h, &mut v1);
        assert_eq!(
            parse(&v1),
            Ok(Some((ProxyInfo::Proxied(h), v1.len()))),
            "v1 round trip of {h:?}"
        );
        let mut v2 = Vec::new();
        encode_v2(&h, &mut v2);
        assert_eq!(
            parse(&v2),
            Ok(Some((ProxyInfo::Proxied(h), v2.len()))),
            "v2 round trip of {h:?}"
        );
    }
});
