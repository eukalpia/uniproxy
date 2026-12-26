//! The JSON schema for editors must accept every key the decoder accepts. Each probe is a block
//! with one unknown key: the decoder lists the keys it allows there, and each of them must be a
//! property of the schema at the same place.

use serde_json::Value;

const UNKNOWN: &str = "zzzzzzzz";

/// `(config, place)`: the place is a path through the schema, from the root. A token is `p:NAME`
/// (a property), `d:NAME` (a definition), `*` (the values of a map) or `[]` (the items of a list).
/// `$ref`s are followed.
const PROBES: &[(&str, &str)] = &[
    ("KEY: 1\n", ""),
    ("listen:\n  KEY: 1\n", "p:listen"),
    ("listen:\n  http:\n    address: :1\n    KEY: 1\n", "p:listen/p:http"),
    ("listen:\n  command_sockets:\n    - address: unix:/a\n      KEY: 1\n", "p:listen/p:command_sockets/[]"),
    ("listen:\n  more:\n    a:\n      address: :1\n      KEY: 1\n", "p:listen/p:more/*"),
    ("limits:\n  KEY: 1\n", "p:limits"),
    ("limits:\n  http2:\n    KEY: 1\n", "p:limits/p:http2"),
    ("limits:\n  http3:\n    KEY: 1\n", "p:limits/p:http3"),
    ("limits:\n  vars:\n    KEY: 1\n", "p:limits/p:vars"),
    ("tls:\n  KEY: 1\n", "p:tls"),
    ("tls:\n  ocsp:\n    KEY: 1\n", "p:tls/p:ocsp"),
    ("acme:\n  a:\n    KEY: 1\n", "p:acme/*"),
    ("log:\n  KEY: 1\n", "p:log"),
    ("run:\n  KEY: 1\n", "p:run"),
    ("api:\n  KEY: 1\n", "p:api"),
    ("dns:\n  KEY: 1\n", "p:dns"),
    ("resolvers:\n  r:\n    KEY: 1\n", "p:resolvers/*"),
    ("stick_tables:\n  t:\n    KEY: 1\n", "p:stick_tables/*"),
    ("bandwidth:\n  b:\n    KEY: 1\n", "p:bandwidth/*"),
    ("fastcgi_apps:\n  f:\n    KEY: 1\n", "p:fastcgi_apps/*"),
    ("mailers:\n  m:\n    KEY: 1\n", "p:mailers/*"),
    ("log_forwards:\n  f:\n    KEY: 1\n", "p:log_forwards/*"),
    ("log_profiles:\n  p:\n    KEY: 1\n", "p:log_profiles/*"),
    ("server_state:\n  KEY: 1\n", "p:server_state"),
    ("peers:\n  p:\n    KEY: 1\n", "p:peers/*"),
    ("peers:\n  p:\n    tls:\n      KEY: 1\n", "p:peers/*/p:tls"),
    ("rings:\n  r:\n    KEY: 1\n", "p:rings/*"),
    ("vrrp:\n  v:\n    KEY: 1\n", "p:vrrp/*"),
    ("spoe:\n  e:\n    KEY: 1\n", "p:spoe/*"),
    ("spoe:\n  e:\n    timeouts:\n      KEY: 1\n", "p:spoe/*/p:timeouts"),
    ("spoe:\n  e:\n    messages:\n      m:\n        KEY: 1\n", "p:spoe/*/p:messages/*"),
    ("spoe:\n  e:\n    health:\n      KEY: 1\n", "p:spoe/*/p:health"),
    ("spoe:\n  e:\n    log:\n      KEY: 1\n", "p:spoe/*/p:log"),
    ("listen:\n  admin:\n    address: 127.0.0.1:1\n    KEY: 1\n", "p:listen/p:admin"),
    ("peers:\n  p:\n    members:\n      m:\n        address: :1\n        KEY: 1\n", "p:peers/*/p:members/*"),
    ("tcp:\n  - listen: 127.0.0.1:1\n    KEY: 1\n", "p:tcp/[]"),
    ("tcp:\n  - listen: 127.0.0.1:1\n    tls:\n      KEY: 1\n", "p:tcp/[]/p:tls"),
    ("tcp:\n  - listen: 127.0.0.1:1\n    routes:\n      - KEY: 1\n", "p:tcp/[]/p:routes/[]"),
    ("udp:\n  - listen: 127.0.0.1:1\n    KEY: 1\n", "p:udp/[]"),
    ("udp:\n  - listen: 127.0.0.1:1\n    to: 127.0.0.1:2\n    health:\n      udp:\n        KEY: 1\n", "d:health/p:udp"),
    ("sites:\n  a.com:\n    KEY: 1\n", "p:sites/*"),
    ("sites:\n  a.com:\n    to: 1.2.3.4:80\n    client_auth:\n      KEY: 1\n", "d:clientAuth"),
    ("sites:\n  a.com:\n    to: 1.2.3.4:80\n    cache:\n      KEY: 1\n", "p:sites/*/p:cache"),
    ("sites:\n  a.com:\n    to: 1.2.3.4:80\n    cache:\n      size: 1m\n      disk:\n        KEY: 1\n", "p:sites/*/p:cache/p:disk"),
    ("sites:\n  a.com:\n    to: 1.2.3.4:80\n    cache:\n      size: 1m\n      stale:\n        KEY: 1\n", "p:sites/*/p:cache/p:stale"),
    ("sites:\n  a.com:\n    to: 1.2.3.4:80\n    cache:\n      size: 1m\n      coalesce:\n        KEY: 1\n", "p:sites/*/p:cache/p:coalesce"),
    ("sites:\n  a.com:\n    to: 1.2.3.4:80\n    compress:\n      KEY: 1\n", "p:sites/*/p:compress"),
    ("sites:\n  a.com:\n    to: 1.2.3.4:80\n    decompress:\n      KEY: 1\n", "p:sites/*/p:decompress"),
    ("sites:\n  a.com:\n    to: 1.2.3.4:80\n    files:\n      KEY: 1\n", "d:files"),
    ("sites:\n  a.com:\n    to: 1.2.3.4:80\n    cookie:\n      KEY: 1\n", "d:cookie"),
    ("sites:\n  a.com:\n    to: 1.2.3.4:80\n    hash:\n      KEY: 1\n", "d:hash"),
    ("sites:\n  a.com:\n    to: 1.2.3.4:80\n    backend_tls:\n      KEY: 1\n", "d:backendTls"),
    ("sites:\n  a.com:\n    to: 1.2.3.4:80\n    server_socket:\n      KEY: 1\n", "d:serverSocket"),
    ("sites:\n  a.com:\n    to: 1.2.3.4:80\n    timeouts:\n      KEY: 1\n", "d:httpTimeouts"),
    ("sites:\n  a.com:\n    to: 1.2.3.4:80\n    options:\n      KEY: 1\n", "p:sites/*/p:options"),
    ("sites:\n  a.com:\n    to: 1.2.3.4:80\n    log:\n      KEY: 1\n", "p:sites/*/p:log"),
    ("sites:\n  a.com:\n    to: 1.2.3.4:80\n    alerts:\n      KEY: 1\n", "d:alerts"),
    ("sites:\n  a.com:\n    to: 1.2.3.4:80\n    forward_auth:\n      KEY: 1\n", "d:forwardAuth"),
    ("sites:\n  a.com:\n    to: 1.2.3.4:80\n    mirror:\n      KEY: 1\n", "d:mirror"),
    ("sites:\n  a.com:\n    to: 1.2.3.4:80\n    replace:\n      KEY: 1\n", "d:replace"),
    ("sites:\n  a.com:\n    to: 1.2.3.4:80\n    replace:\n      strings:\n        - KEY: 1\n", "d:replace/p:strings/[]"),
    ("sites:\n  a.com:\n    to: \"uwsgi://1.2.3.4:80\"\n    uwsgi:\n      KEY: 1\n", "d:uwsgi"),
    ("sites:\n  a.com:\n    to: \"scgi://1.2.3.4:80\"\n    scgi:\n      KEY: 1\n", "d:scgi"),
    ("sites:\n  a.com:\n    to: 1.2.3.4:80\n    visitor_id:\n      KEY: 1\n", "d:visitorId"),
    ("sites:\n  a.com:\n    to: 1.2.3.4:80\n    charset:\n      KEY: 1\n", "d:charset"),
    ("sites:\n  a.com:\n    to: 1.2.3.4:80\n    ssi:\n      KEY: 1\n", "d:ssi"),
    ("sites:\n  a.com:\n    to: 1.2.3.4:80\n    signed:\n      KEY: 1\n", "d:signed"),
    ("sites:\n  a.com:\n    routes:\n      - KEY: 1\n", "p:sites/*/p:routes/[]"),
    ("sites:\n  a.com:\n    routes:\n      - stats:\n          KEY: 1\n", "d:statsPage"),
    (
        "sites:\n  a.com:\n    routes:\n      - path: /\n        to: 1.2.3.4:80\n        health:\n          KEY: 1\n",
        "p:sites/*/p:routes/[]/p:health",
    ),
    ("sites:\n  a.com:\n    to:\n      - addr: 1.2.3.4:80\n        KEY: 1\n", "d:backendItem"),
    ("sites:\n  a.com:\n    to:\n      - addr: 1.2.3.4:80\n        check:\n          KEY: 1\n", "d:backendItem/p:check"),
];

/// Keys that the decoder lists at a place and then refuses there with its own message about the
/// role (`decode_listen_options`: the web-only socket keys on `listen.admin`). The schema leaves
/// them out, which is right.
const REFUSED_FOR_THIS_PLACE: &[(&str, &str)] = &[
    ("p:listen/p:admin", "proxy_protocol"),
    ("p:listen/p:admin", "max_connections"),
    ("p:listen/p:admin", "max_connections_per_second"),
    ("p:listen/p:admin", "idle_ping"),
    ("p:listen/p:admin", "alpn"),
    ("p:listen/p:admin", "early_data"),
];

/// The keys the decoder allows at the place of `config`, from its own message about the key.
fn decoder_keys(config: &str) -> Vec<String> {
    let src = config.replace("KEY", UNKNOWN);
    let errors = match uniproxy_config::from_yaml(&src, "config.yaml") {
        Ok(_) => panic!("the unknown key was accepted:\n{src}"),
        Err(list) => list.iter().map(|e| e.to_string()).collect::<Vec<_>>(),
    };
    let text = errors
        .iter()
        .find(|e| e.contains(UNKNOWN))
        .unwrap_or_else(|| panic!("no error about the key:\n{src}\n{errors:?}"));
    let list = text
        .split("допустимые ключи: ")
        .nth(1)
        .unwrap_or_else(|| panic!("the decoder does not list its keys here:\n{src}\n{text}"));
    list.split(", ").map(|k| k.trim().to_string()).collect()
}

/// Follows `$ref`s until the node has none.
fn resolve<'a>(root: &'a Value, node: &'a Value) -> &'a Value {
    match node.get("$ref").and_then(Value::as_str) {
        Some(r) => {
            let name = r.strip_prefix("#/$defs/").unwrap_or_else(|| panic!("unknown reference {r}"));
            resolve(root, &root["$defs"][name])
        }
        None => node,
    }
}

/// The node at `place`, or `None` when the schema does not describe it.
fn node_at<'a>(root: &'a Value, place: &str) -> Option<&'a Value> {
    let mut node = resolve(root, root);
    for token in place.split('/').filter(|t| !t.is_empty()) {
        node = if let Some(name) = token.strip_prefix("p:") {
            find_property(root, node, name)?
        } else if token == "*" {
            resolve(root, node.get("additionalProperties")?)
        } else if let Some(name) = token.strip_prefix("d:") {
            resolve(root, root.get("$defs")?.get(name)?)
        } else if token == "[]" {
            resolve(root, node.get("items")?)
        } else {
            panic!("bad token {token}")
        };
    }
    Some(node)
}

/// The schema of property `name` of a node, looking into the alternatives it is one of.
fn find_property<'a>(root: &'a Value, node: &'a Value, name: &str) -> Option<&'a Value> {
    if let Some(found) = node.get("properties").and_then(|p| p.get(name)) {
        return Some(resolve(root, found));
    }
    for alternatives in ["anyOf", "oneOf"] {
        for alt in node.get(alternatives).and_then(Value::as_array).into_iter().flatten() {
            if let Some(found) = find_property(root, resolve(root, alt), name) {
                return Some(found);
            }
        }
    }
    None
}

/// The properties of a node, and of the alternatives it is one of (`anyOf`, `oneOf`).
fn property_names(root: &Value, node: &Value, out: &mut Vec<String>) {
    if let Some(props) = node.get("properties").and_then(Value::as_object) {
        out.extend(props.keys().cloned());
    }
    for alternatives in ["anyOf", "oneOf"] {
        for alt in node.get(alternatives).and_then(Value::as_array).into_iter().flatten() {
            property_names(root, resolve(root, alt), out);
        }
    }
}

#[test]
fn every_key_the_decoder_accepts_is_in_the_schema() {
    let schema: Value = serde_json::from_str(&uniproxy_config::json_schema()).expect("schema is JSON");
    let mut missing = Vec::new();
    for (config, place) in PROBES {
        let keys = decoder_keys(config);
        let node = node_at(&schema, place).unwrap_or_else(|| panic!("the schema has no place {place}"));
        let mut props = Vec::new();
        property_names(&schema, node, &mut props);
        for key in keys {
            if REFUSED_FOR_THIS_PLACE.contains(&(place, key.as_str())) {
                continue;
            }
            if !props.contains(&key) {
                missing.push(format!("{place}: {key}"));
            }
        }
    }
    assert!(missing.is_empty(), "decoded but not in the schema:\n{}", missing.join("\n"));
}

#[test]
fn the_tcp_balance_pattern_takes_what_the_decoder_takes() {
    // Every balance mode accepted for tcp listeners must match the schema pattern.
    let schema: Value = serde_json::from_str(&uniproxy_config::json_schema()).expect("schema is JSON");
    let pattern = schema["$defs"]["tcpBalance"]["pattern"].as_str().expect("tcpBalance has a pattern");
    for token in ["static-rr", "random( draws [0-9]+)?", "hash .+", "rdp-cookie"] {
        assert!(pattern.contains(token), "tcpBalance pattern missing {token}: {pattern}");
    }
    for bal in ["round-robin", "least-conn", "static-rr", "random draws 2", "source", "first", "hash src", "rdp-cookie", "rdp-cookie(msts)"] {
        let src = format!("tcp:\n  - listen: 127.0.0.1:1\n    to: 127.0.0.1:2\n    balance: {bal}\n");
        assert!(uniproxy_config::from_yaml(&src, "config.yaml").is_ok(), "the decoder refuses {bal}");
    }
}
