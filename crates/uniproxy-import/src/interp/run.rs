//! `node` and `description` of the global section (configuration.txt 3.x): the name and the text
//! of this node, shown by `show info` and the statistics. They become `run.node` and
//! `run.description`. `worker-id` becomes `run.worker_id`.

use super::logging::GlobalOpts;
use super::Ctx;
use crate::lexer::Word;
use crate::time;

/// The names of a list as OpenSSL writes them (`ALL:!ECDH-ES`), and those that are not `known`.
fn allowed<'a>(list: &'a str, known: &[&'a str]) -> (Vec<&'a str>, Vec<&'a str>) {
    let (mut names, mut unknown): (Vec<&str>, Vec<&str>) = (Vec::new(), Vec::new());
    for word in list.split(':').filter(|w| !w.is_empty()) {
        match word.strip_prefix('!') {
            Some(not) => names.retain(|n| *n != not),
            None if word == "ALL" => names = known.to_vec(),
            None if known.contains(&word) => names.push(word),
            None => unknown.push(word),
        }
    }
    (names, unknown)
}

/// The last line of a keyword counts.
fn set(g: &mut GlobalOpts, key: &'static str, value: String) {
    g.run_lines.retain(|(k, _)| *k != key);
    g.run_lines.push((key, value));
}

pub fn global(g: &mut GlobalOpts, kw: &str, args: &[Word], line: usize, cx: &mut Ctx<'_>) -> bool {
    match kw {
        "node" => match args {
            [n] => match uniproxy_config::value::parse_node_name(&n.text) {
                Ok(name) => g.node = Some((name, line)),
                Err(e) => cx.diags.error(line, format!("node: {}", e.message)),
            },
            _ => cx.diags.error(line, "node принимает ровно одно имя"),
        },
        "description" => {
            if args.is_empty() {
                cx.diags.error(line, "description: нужен текст");
            } else {
                let text = args.iter().map(|w| w.text.as_str()).collect::<Vec<_>>().join(" ");
                match uniproxy_config::value::parse_description(&text) {
                    Ok(t) => g.description = Some((t, line)),
                    Err(e) => cx.diags.error(line, format!("description: {}", e.message)),
                }
            }
        }
        "worker-id" => match args {
            [id] => match uniproxy_config::value::parse_worker_id(&id.text) {
                Ok(v) => g.worker_id = Some((v, line)),
                Err(e) => cx.diags.error(line, format!("worker-id: {}", e.message)),
            },
            _ => cx.diags.error(line, "worker-id принимает ровно один идентификатор"),
        },
        "anonkey" => match args {
            [key] if key.text.parse::<u32>().is_ok() => g.anon_key = key.text.parse().ok(),
            _ => cx.diags.error(line, "anonkey: нужно число от 0 до 4294967295"),
        },
        "dns-accept-family" => match args.first().map(|w| uniproxy_config::value::parse_accept_family(&w.text)) {
            Some(Ok(family)) if args.len() == 1 => g.accept_family = family,
            _ => cx.diags.error(line, "dns-accept-family: нужно ipv4, ipv6, ipv4,ipv6 или auto"),
        },
        "on-unreliable-rules" => match args {
            [how] if uniproxy_config::value::parse_unreliable_rules(&how.text).is_ok() => set(g, "unreliable_rules", how.text.clone()),
            _ => cx.diags.error(line, "on-unreliable-rules: нужно notice, warn или ignore"),
        },
        "cluster-secret" => match args {
            [secret] if secret.text.len() >= 16 => set(g, "cluster_secret", crate::emit::quote(&secret.text)),
            [_] => cx.diags.error(line, "cluster-secret: UniProxy принимает секрет не короче 16 символов"),
            _ => cx.diags.error(line, "cluster-secret: нужен один секрет"),
        },
        "h1-accept-payload-with-any-method" => g.tune.http10_payload = Some(true),
        "pp2-never-send-local" => set(g, "proxy_v2_never_local", "true".into()),
        "jwt.decrypt_alg_list" | "jwt.decrypt_enc_list" => {
            let (key, known) = match kw.ends_with("alg_list") {
                true => ("jwt_decrypt_alg", &uniproxy_acl::conv::JWE_ALGORITHMS[..]),
                false => ("jwt_decrypt_enc", &uniproxy_acl::conv::JWE_ENCRYPTIONS[..]),
            };
            match args {
                [list] => {
                    let (names, unknown) = allowed(&list.text, known);
                    for name in unknown {
                        cx.diags.warn(line, format!("{kw}: {name} не переносится: UniProxy не расшифровывает токены с ним"));
                    }
                    if names.is_empty() {
                        cx.diags.error(line, format!("{kw}: ни одного алгоритма из списка UniProxy не знает"));
                    }
                    set(g, key, format!("[{}]", names.join(", ")));
                }
                _ => cx.diags.error(line, format!("{kw}: нужен список через двоеточие")),
            }
        }
        "tune.cli.max-payload-size" => match args.first().map(|w| super::tune::number(&w.text, true)) {
            Some(Some(bytes)) => g.max_payload = Some(bytes.clamp(1 << 10, 64 << 20)),
            _ => cx.diags.error(line, "tune.cli.max-payload-size: нужен размер"),
        },
        "quiet" | "zero-warning" => match args {
            [] => set(g, if kw == "quiet" { "quiet" } else { "zero_warning" }, "true".into()),
            _ => cx.diags.error(line, format!("{kw}: без аргументов")),
        },
        "external-check" => match args {
            [] => g.external_check = Some(false),
            [keep] if keep.is("preserve-env") => g.external_check = Some(true),
            _ => cx.diags.error(line, "external-check: без аргументов или с preserve-env"),
        },
        // Programs are started for health checks only, and for them external-check is the word.
        "insecure-fork-wanted" => {}
        "insecure-setuid-wanted" => g.setuid = true,
        "warn-blocked-traffic-after" => match args {
            [t] => match time::parse_ms(&t.text) {
                Ok(ms @ 1..=1000) => set(g, "warn_blocked_after", format!("{ms}ms")),
                _ => cx.diags.error(line, "warn-blocked-traffic-after: нужно время от 1 до 1000 мс"),
            },
            _ => cx.diags.error(line, "warn-blocked-traffic-after: нужно время от 1 до 1000 мс"),
        },
        "tune.renice.runtime" | "tune.renice.startup" => match args {
            [n] if n.text.parse().is_ok_and(|n: i32| (-20..=19).contains(&n)) => {
                set(g, if kw.ends_with("runtime") { "nice" } else { "nice_at_start" }, n.text.clone());
            }
            _ => cx.diags.error(line, format!("{kw}: нужно число от -20 до 19")),
        },
        "harden.reject-privileged-ports.tcp" | "harden.reject-privileged-ports.quic" => match args {
            [v] if v.is("on") || v.is("off") => {
                let slot = if kw.ends_with(".tcp") { &mut g.reject_privileged_tcp } else { &mut g.reject_privileged_quic };
                *slot = Some(v.is("on"));
            }
            _ => cx.diags.error(line, format!("{kw}: нужно on или off")),
        },
        _ => return false,
    }
    true
}
