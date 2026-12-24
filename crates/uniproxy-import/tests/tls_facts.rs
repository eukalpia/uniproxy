//! haproxy.cfg with the TLS sample fetches of 7.3.4 (ClientHello, client chain, backend
//! certificate, SNI to the backend, certificate name) in sample expressions: headers and log
//! formats. The importer keeps them as text, so the configuration converts with no error. (An ACL
//! on a fetch that is not one of its own criteria is refused, for every fetch, as before.)

use uniproxy_import::{Severity, convert};

const CFG: &str = "\
global
    log stdout format raw local0
frontend web
    mode http
    log global
    bind :443 ssl crt /etc/ssl/site.pem
    http-request set-header X-Hello %[ssl_fc_cipherlist_hex]
    http-request set-header X-Cert %[ssl_fc_crtname]
    http-response set-header X-Bc-Sni %[ssl_bc_sni]
    http-response set-header X-Chain-Hash %[ssl_c_chain_der,sha1]
    log-format \"%ci %[ssl_fc_cipherlist_str,1] %[ssl_fc_protocol_hello_id] %[ssl_s_serial]\"
    use_backend app
backend app
    mode http
    server s1 10.0.0.1:8080
";

#[test]
fn the_tls_sample_fetches_convert_with_no_error() {
    let c = convert(CFG, "haproxy.cfg", None);
    let errors: Vec<_> = c.diagnostics.iter().filter(|d| d.severity == Severity::Error).collect();
    assert!(errors.is_empty(), "{:?}", errors.iter().map(|d| d.message.clone()).collect::<Vec<_>>());
    let yaml = c.yaml.expect("converted");
    for fetch in ["ssl_fc_cipherlist_hex", "ssl_fc_crtname", "ssl_bc_sni", "ssl_c_chain_der", "ssl_fc_cipherlist_str", "ssl_fc_protocol_hello_id", "ssl_s_serial"] {
        assert!(yaml.contains(fetch), "{fetch} is kept as written: {yaml}");
    }
}
