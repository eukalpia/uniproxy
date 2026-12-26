//! `node` and `description` of the global section (configuration.txt 3.x): the name and the text
//! of this node, shown by `show info` and the statistics. They become `run.node` and
//! `run.description`. `worker-id` becomes `run.worker_id`.

use super::logging::GlobalOpts;
use super::Ctx;
use crate::lexer::Word;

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
