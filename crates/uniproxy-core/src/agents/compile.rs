//! Compiles `Config.spoe` engines into [`SpoeRegistry`] and scans configuration strings for
//! referenced SPOE variables (matching HAProxy's automatic registration of referenced variables).

use std::collections::HashSet;
use std::sync::Arc;

use uniproxy_acl::cond::AclSet;
use uniproxy_config::Config;
use uniproxy_rules::SpoeEdits;
use uniproxy_rules::spoe::{
    CompiledSpoeEngine, CompiledSpoeGroup, CompiledSpoeMessage, SpoeRegistry, scan_var_refs,
};

/// Per-stream/transaction SPOE state persisted across rule evaluations in HTTP (`Txn`) and
/// TCP (`Visit`). Boxed/optional so streams without SPOE allocate nothing.
#[derive(Debug, Clone, Default)]
pub struct SpoeStreamState {
    pub disabled: Vec<String>,
    pub total_ms: Vec<(String, u64)>,
}

impl SpoeStreamState {
    pub fn is_disabled(&self, engine: &str) -> bool {
        self.disabled.iter().any(|e| e == engine)
    }

    pub fn total_ms(&self, engine: &str) -> u64 {
        self.total_ms
            .iter()
            .find(|(e, _)| e == engine)
            .map_or(0, |(_, ms)| *ms)
    }

    pub fn merge(&mut self, edits: &SpoeEdits) {
        for eng in &edits.disabled {
            if !self.disabled.iter().any(|e| e == eng) {
                self.disabled.push(eng.clone());
            }
        }
        for (eng, ms) in &edits.total_ms {
            match self.total_ms.iter_mut().find(|(e, _)| e == eng) {
                Some((_, cur)) => *cur = *ms,
                None => self.total_ms.push((eng.clone(), *ms)),
            }
        }
    }
}

/// Compiles all top-level `spoe:` engines into a [`SpoeRegistry`], validating message ACLs,
/// conditions, and argument expressions with file/line positions.
pub fn compile_registry(config: &Config, base_acls: &AclSet) -> Result<SpoeRegistry, String> {
    if config.spoe.is_empty() {
        return Ok(SpoeRegistry::new());
    }
    let mut reg = SpoeRegistry::new();
    let mut errors = Vec::new();
    for eng in &config.spoe {
        let known_vars = collect_known_vars(config, &eng.var_prefix);
        let mut messages = Vec::with_capacity(eng.messages.len());
        for msg in &eng.messages {
            let mut msg_acls = base_acls.clone();
            for acl in &msg.acls {
                if let Err(e) = msg_acls.add_line(&format!("acl {} {}", acl.name, acl.body.text)) {
                    errors.push(format!(
                        "{}:{}: spoe.{}.messages.{}.acl {}: {}",
                        acl.body.file, acl.body.line, eng.name, msg.name, acl.name, e.message
                    ));
                }
            }
            let cond = msg.cond.as_ref().and_then(|c| match msg_acls.condition(&c.text) {
                Ok(compiled) => Some(compiled),
                Err(e) => {
                    errors.push(format!(
                        "{}:{}: spoe.{}.messages.{}: {}",
                        c.file, c.line, eng.name, msg.name, e.message
                    ));
                    None
                }
            });
            let mut args = Vec::with_capacity(msg.args.len());
            for arg in &msg.args {
                match msg_acls.expr(&arg.expr.text) {
                    Ok(expr) => args.push((arg.name.clone(), expr)),
                    Err(e) => {
                        errors.push(format!(
                            "{}:{}: spoe.{}.messages.{}.args: {}",
                            arg.expr.file, arg.expr.line, eng.name, msg.name, e.message
                        ));
                    }
                }
            }
            messages.push(CompiledSpoeMessage {
                name: msg.name.clone(),
                event: msg.event.map(|ev| ev.as_str().to_owned()),
                cond,
                args,
            });
        }
        let mut groups = Vec::with_capacity(eng.groups.len());
        for grp in &eng.groups {
            let mut indices = Vec::with_capacity(grp.messages.len());
            for mname in &grp.messages {
                if let Some(idx) = messages.iter().position(|m| m.name == *mname) {
                    indices.push(idx);
                } else {
                    errors.push(format!(
                        "{}:{}: spoe.{}.groups.{}: unknown message '{mname}'",
                        eng.file, grp.line, eng.name, grp.name
                    ));
                }
            }
            groups.push(CompiledSpoeGroup {
                name: grp.name.clone(),
                messages: indices,
            });
        }
        reg.insert(Arc::new(CompiledSpoeEngine {
            name: eng.name.clone(),
            var_prefix: eng.var_prefix.clone(),
            max_frame_size: eng.max_frame_size,
            continue_on_error: eng.continue_on_error,
            force_set_var: eng.force_set_var,
            set_on_error: eng.set_on_error.clone(),
            set_process_time: eng.set_process_time.clone(),
            set_total_time: eng.set_total_time.clone(),
            register_var_names: eng.register_var_names.iter().cloned().collect(),
            known_vars,
            messages,
            groups,
        }));
    }
    if errors.is_empty() {
        Ok(reg)
    } else {
        Err(errors.join("\n"))
    }
}

/// The variables `<scope>.<var_prefix>.<name>` that the configuration names, wherever that is: an agent may
/// set these. All its texts are looked through, so that no field can be forgotten here.
pub fn collect_known_vars(config: &Config, var_prefix: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    scan_var_refs(&format!("{config:?}"), var_prefix, &mut out);
    out
}
