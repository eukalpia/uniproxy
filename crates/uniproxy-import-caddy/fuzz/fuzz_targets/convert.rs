#![no_main]

use libfuzzer_sys::fuzz_target;

// Any Caddyfile gives a configuration that UniProxy takes, or an error that names a line. The importer
// has its own output read again and says so where that fails: such a message is a bug of the importer, not
// of the file. It is known by its beginning: messages also quote the file.
fuzz_target!(|data: &[u8]| {
    let src = String::from_utf8_lossy(data);
    let out = uniproxy_import_caddy::convert(&src, "Caddyfile", &uniproxy_import_caddy::Nowhere);
    if let Some(bug) = out.diagnostics.iter().find(|d| d.message.starts_with(uniproxy_import_caddy::OWN_BUG)) {
        panic!("{}", bug.message);
    }
});
