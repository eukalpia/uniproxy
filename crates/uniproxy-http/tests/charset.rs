//! `charset`: answers say in what letters they are.

use crate::support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

#[test]
fn what_says_nothing_of_its_letters_gets_it_said() {
    rt::block_on(async {
        let b = backend(|s| {
            let kind = s.header("x-type").map(|t| format!("content-type: {t}\r\n")).unwrap_or_default();
            format!("HTTP/1.1 200 OK\r\n{kind}cache-control: max-age=60\r\ncontent-length: 2\r\n\r\nhi").into_bytes()
        });
        let yaml = format!(
            "sites:\n  a.test:\n    charset: utf-8\n    cache: {{ size: 1m }}\n    routes:\n      - {{ path: /off/*, to: [\"{0}\"], charset: off }}\n      - {{ path: /old/*, to: [\"{0}\"], charset: {{ name: windows-1251, types: [text/*] }} }}\n      - {{ to: [\"{0}\"] }}\n",
            b.addr
        );
        let p = proxy(&yaml, HttpOptions::default());
        client(move || {
            for (n, (path, given, want)) in [
                ("/", "text/html", Some("text/html; charset=utf-8")),
                ("/", "Text/CSS", Some("Text/CSS; charset=utf-8")),
                ("/", "text/html; charset=koi8-r", Some("text/html; charset=koi8-r")),
                ("/", "text/html;charset=koi8-r", Some("text/html;charset=koi8-r")),
                ("/", "application/json", Some("application/json")),
                ("/", "image/png", Some("image/png")),
                ("/", "text/htmlx", Some("text/htmlx")),
                ("/", "", None),
                ("/off/", "text/html", Some("text/html")),
                ("/old/", "text/html", Some("text/html; charset=windows-1251")),
                ("/old/", "text/vcard", Some("text/vcard; charset=windows-1251")),
            ]
            .into_iter()
            .enumerate()
            {
                let field = if given.is_empty() { String::new() } else { format!("x-type: {given}\r\n") };
                // The second one comes from the cache.
                for _ in 0..2 {
                    let r = one(p, format!("GET {path}{n} HTTP/1.1\r\nhost: a.test\r\n{field}\r\n").as_bytes()).unwrap();
                    assert_eq!((r.header("content-type").as_deref(), r.body.as_slice()), (want, &b"hi"[..]), "{path} {given}");
                }
            }
        })
        .await;
        assert_eq!(b.seen.borrow().len(), 11);
    });
}
