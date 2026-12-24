#![no_main]

use libfuzzer_sys::fuzz_target;
use uniproxy_import::{Around, OWN_BUG, server_line};

// The words of `add server` come from the network, if from someone with the token. None of them
// may end the line and begin another one: there is one server, of that name.
fuzz_target!(|data: &[u8]| {
    let Some((flags, text)) = data.split_first() else { return };
    let text = String::from_utf8_lossy(text);
    let words: Vec<String> = text.split('\0').map(str::to_owned).collect();
    let around = Around {
        http: flags & 1 != 0,
        cookies: flags & 2 != 0,
        http_checks: flags & 4 != 0,
        fastcgi: flags & 8 != 0,
        fullconn: (flags & 16 != 0).then_some(100),
    };
    match server_line(around, "s1", &words, None) {
        Ok(server) => assert_eq!(server.backend.name.as_deref(), Some("s1")),
        Err(why) => assert!(!why.starts_with(OWN_BUG), "{why}"),
    }
});
