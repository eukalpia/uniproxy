//! The state of the shared addresses (`vrrp`), as `show vrrp` and the metrics show it. The master process
//! has it, and leaves it as a text for its workers: a line for each section, with the fields that this
//! version knows. A worker may be of a newer version than its master: what one of them does not know is
//! left out, and does no harm.

use std::fmt::Write;

/// The sections of the configuration, in its order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VrrpState {
    pub sections: Vec<VrrpSection>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VrrpSection {
    pub name: String,
    pub interface: String,
    pub id: u8,
    pub priority: u8,
    /// With their lengths: `10.0.0.100/24`.
    pub addresses: Vec<String>,
    /// One of [`PHASES`].
    pub phase: String,
    /// Why it is that, and since when, in seconds of the Unix time.
    pub why: String,
    pub since: u64,
    /// The machine that has the addresses, if it is another one, and its priority.
    pub master: Option<(String, u8)>,
    /// How often the addresses have come here.
    pub taken: u64,
    /// Packets of the protocol.
    pub sent: u64,
    pub received: u64,
    /// Those that broke a rule.
    pub refused: u64,
}

/// What a section can be: the one with the addresses, one that waits, one that takes no part.
pub const PHASES: [&str; 3] = ["master", "backup", "initialize"];

impl VrrpState {
    /// The text for the workers.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        for s in &self.sections {
            let (master, its) = s.master.clone().unwrap_or_default();
            let fields: [(&str, &dyn std::fmt::Display); 14] = [
                ("name", &s.name),
                ("interface", &s.interface),
                ("id", &s.id),
                ("priority", &s.priority),
                ("addresses", &s.addresses.join(",")),
                ("phase", &s.phase),
                ("why", &s.why),
                ("since", &s.since),
                ("master", &master),
                ("master_priority", &its),
                ("taken", &s.taken),
                ("sent", &s.sent),
                ("received", &s.received),
                ("refused", &s.refused),
            ];
            for (name, value) in fields {
                // (A tab or a new line would be the end of the field.)
                let _ = write!(out, "{name}={}\t", value.to_string().replace(['\t', '\n', '\r'], " "));
            }
            out.push('\n');
        }
        out
    }

    pub fn from_text(text: &str) -> VrrpState {
        let section = |line: &str| {
            let mut s = VrrpSection::default();
            let mut its = 0;
            for (name, value) in line.split('\t').filter_map(|field| field.split_once('=')) {
                let number = || value.parse::<u64>().unwrap_or(0);
                let byte = || value.parse::<u8>().unwrap_or(0);
                match name {
                    "name" => s.name = value.into(),
                    "interface" => s.interface = value.into(),
                    "id" => s.id = byte(),
                    "priority" => s.priority = byte(),
                    "addresses" => s.addresses = value.split(',').map(str::to_owned).collect(),
                    "phase" => s.phase = value.into(),
                    "why" => s.why = value.into(),
                    "since" => s.since = number(),
                    "master" => s.master = (!value.is_empty()).then(|| (value.into(), 0)),
                    "master_priority" => its = byte(),
                    "taken" => s.taken = number(),
                    "sent" => s.sent = number(),
                    "received" => s.received = number(),
                    "refused" => s.refused = number(),
                    _ => {}
                }
            }
            if let Some((_, priority)) = &mut s.master {
                *priority = its;
            }
            s
        };
        VrrpState { sections: text.lines().map(section).filter(|s| !s.name.is_empty()).collect() }
    }
}

/// The text of `show vrrp`. `only` names one section, `now` is the Unix time. `None`: there is no such
/// section.
pub fn show(state: &VrrpState, only: Option<&str>, now: u64) -> Option<String> {
    let mut out = String::new();
    let mut found = only.is_none();
    for s in state.sections.iter().filter(|s| only.is_none_or(|name| name == s.name)) {
        found = true;
        let _ = writeln!(
            out,
            "{}: state={} priority={} interface={} id={} since={}s taken={} sent={} received={} refused={}",
            s.name,
            s.phase,
            s.priority,
            s.interface,
            s.id,
            now.saturating_sub(s.since),
            s.taken,
            s.sent,
            s.received,
            s.refused
        );
        let _ = writeln!(out, "  addresses: {}", s.addresses.join(", "));
        if let Some((from, priority)) = &s.master {
            let _ = writeln!(out, "  master: {from} priority={priority}");
        }
        let _ = writeln!(out, "  reason: {}", s.why);
    }
    found.then_some(out)
}

/// The state as Prometheus text; nothing without sections. (The names of sections and interfaces have no
/// letters that would have to be escaped.)
pub fn prometheus(state: &VrrpState, out: &mut String) {
    if state.sections.is_empty() {
        return;
    }
    let mut family = |name: &str, kind: &str, help: &str, rows: &dyn Fn(&VrrpSection, &str, &mut String)| {
        let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
        for s in &state.sections {
            rows(s, &format!("section=\"{}\",interface=\"{}\",id=\"{}\"", s.name, s.interface, s.id), out);
        }
    };
    family("uniproxy_vrrp_state", "gauge", "What this machine is for the shared addresses: 1 for the current state.", &|s, labels, out| {
        for phase in PHASES {
            let _ = writeln!(out, "uniproxy_vrrp_state{{{labels},state=\"{phase}\"}} {}", u8::from(phase == s.phase));
        }
    });
    type Count = (&'static str, &'static str, fn(&VrrpSection) -> u64);
    let counts: [Count; 4] = [
        ("uniproxy_vrrp_takeovers_total", "How often the shared addresses have come to this machine.", |s| s.taken),
        ("uniproxy_vrrp_adverts_sent_total", "Advertisements sent.", |s| s.sent),
        ("uniproxy_vrrp_adverts_received_total", "Advertisements of other machines received.", |s| s.received),
        ("uniproxy_vrrp_packets_refused_total", "Packets for the section that broke a rule of the protocol.", |s| s.refused),
    ];
    for (name, help, count) in counts {
        family(name, "counter", help, &|s, labels, out| {
            let _ = writeln!(out, "{name}{{{labels}}} {}", count(s));
        });
    }
}
