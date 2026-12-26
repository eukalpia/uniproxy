//! Reading the server state file: the format `show servers state` writes (version 1, HAProxy's
//! `server_state.c`). Each line is checked as `srv_state_parse_line()` and
//! `srv_state_srv_update()` check it; a line that does not pass is counted and skipped, never a
//! reason to stop.

use std::collections::{HashMap, HashSet};

use crate::model::ServerState;

/// Most bytes of a whole file. Bigger ones are refused.
pub const MAX_FILE: usize = 4 << 20;
/// Most bytes of a line, the newline included (`SRV_STATE_LINE_MAXLEN`).
pub const MAX_LINE: usize = 2000;

/// `SRV_STATE_FILE_MIN_FIELDS_VERSION_1` and `..._MAX_...`.
const MIN_FIELDS: usize = 20;
const MAX_FIELDS: usize = 25;
/// `SRV_UWGHT_MAX`.
const MAX_WEIGHT: u32 = 256;
/// `HCHK_STATUS_SIZE`.
const HCHK_STATUS_SIZE: u32 = 21;
/// `CHK_ST_*` bits of `srv_check_state` and `srv_agent_state`.
const CHK_ST_MASK: u32 = 0x1f;

/// The result of reading a file: the lines that pass, and how many did not.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StateFile {
    pub rows: Vec<ServerState>,
    /// Lines that are not valid, or that name a server a second time.
    pub broken: usize,
    /// `# moved <backend> <server> <configured address>` lines of this process's own file: the
    /// server's address was set at run time, when the configuration had the address given here.
    pub moved: HashMap<(String, String), String>,
    /// `# agent-down <backend> <server>` lines, also of its own file: the agent of the server has said
    /// that it is down. The columns do not tell this from a failed check.
    pub agent_down: HashSet<(String, String)>,
}

/// The start of a comment line that records a run-time address, see [`StateFile::moved`].
pub const MOVED: &str = "# moved ";

/// The start of a comment line that records what an agent has said, see [`StateFile::agent_down`].
pub const AGENT_DOWN: &str = "# agent-down ";

/// Why a whole file is refused. A file that is refused changes nothing.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    TooBig,
    /// The first line is not a version this process knows.
    Version,
    /// Empty file.
    Empty,
}

/// Reads a whole state file. `text` is the bytes of the file as they were read.
pub fn read(text: &[u8]) -> Result<StateFile, Refused> {
    if text.len() > MAX_FILE {
        return Err(Refused::TooBig);
    }
    let mut lines = text.split_inclusive(|b| *b == b'\n');
    let first = lines.next().ok_or(Refused::Empty)?;
    if !first.ends_with(b"\n") || std::str::from_utf8(first).ok().and_then(|s| s.trim_end().parse::<u32>().ok()) != Some(1) {
        return Err(Refused::Version);
    }
    let mut out = StateFile::default();
    let mut seen = HashSet::new();
    for line in lines {
        if let Some(text) = line.strip_prefix(MOVED.as_bytes()) {
            match words_of(text) {
                Some([be, srv, host]) => {
                    out.moved.insert((be, srv), host);
                }
                None => out.broken += 1,
            }
            continue;
        }
        if let Some(text) = line.strip_prefix(AGENT_DOWN.as_bytes()) {
            match words_of(text) {
                Some([be, srv]) => {
                    out.agent_down.insert((be, srv));
                }
                None => out.broken += 1,
            }
            continue;
        }
        match line_of(line) {
            Ok(None) => {}
            Ok(Some(row)) => {
                if seen.insert((row.be_name.clone(), row.srv_name.clone())) {
                    out.rows.push(row);
                } else {
                    out.broken += 1; // a second line for the same server: the first one counts
                }
            }
            Err(()) => out.broken += 1,
        }
    }
    Ok(out)
}

/// The words of a comment line of ours, if it has so many.
fn words_of<const N: usize>(text: &[u8]) -> Option<[String; N]> {
    if text.len() > MAX_LINE || !text.ends_with(b"\n") {
        return None;
    }
    let words: Vec<String> = std::str::from_utf8(text).ok()?.split_whitespace().map(str::to_owned).collect();
    words.try_into().ok()
}

fn dash(s: &str) -> Option<&str> {
    if s == "-" { None } else { Some(s) }
}

/// One line: `Ok(None)` for a blank or a comment, `Err` for one that is not valid.
fn line_of(line: &[u8]) -> Result<Option<ServerState>, ()> {
    if line.len() > MAX_LINE || !line.ends_with(b"\n") {
        return Err(());
    }
    let text = std::str::from_utf8(line).map_err(|_| ())?;
    let text = text.trim_start_matches([' ', '\t']);
    if text.is_empty() || text.starts_with('\n') || text.starts_with('#') {
        return Ok(None);
    }
    let f: Vec<&str> = text.split([' ', '\t', '\n']).filter(|s| !s.is_empty()).collect();
    if !(MIN_FIELDS..=MAX_FIELDS).contains(&f.len()) {
        return Err(());
    }
    let num = |s: &str| s.parse::<u64>().ok();
    let small = |s: &str, max: u32| num(s).filter(|v| *v <= u64::from(max)).map(|v| v as u32);
    let (be_id, srv_id) = (num(f[0]).ok_or(())? as u32, num(f[2]).ok_or(())? as u32);
    let (be_name, srv_name) = (f[1], f[3]);
    if be_name.is_empty() || srv_name.is_empty() {
        return Err(());
    }
    let srv_addr = match dash(f[4]) {
        None => String::new(),
        Some(a) => a.parse::<std::net::IpAddr>().map_err(|_| ())?.to_string(),
    };
    let op = small(f[5], 3).ok_or(())?;
    let admin = small(f[6], 0xff).ok_or(())?;
    // The bits the process recomputes (inherited maintenance and drain, RMAINT, FQDN) are dropped
    // first, as HAProxy does; what is left must be one of the combinations it writes.
    let core = admin & !(0x02 | 0x10 | 0x20 | 0x40);
    if !matches!(core, 0 | 1 | 4 | 5 | 8 | 12) {
        return Err(());
    }
    let uweight = small(f[7], MAX_WEIGHT).ok_or(())?;
    let iweight = small(f[8], MAX_WEIGHT).ok_or(())?;
    let since = num(f[9]).ok_or(())?;
    let check_status = small(f[10], HCHK_STATUS_SIZE - 1).ok_or(())?;
    let check_result = small(f[11], 4).ok_or(())?;
    let check_health = small(f[12], u32::MAX).ok_or(())?;
    let check_state = small(f[13], u32::MAX).filter(|v| v & !CHK_ST_MASK == 0).ok_or(())?;
    let agent_state = small(f[14], u32::MAX).filter(|v| v & !CHK_ST_MASK == 0).ok_or(())?;
    let bk_forced = small(f[15], 1).ok_or(())?;
    let srv_forced = small(f[16], 1).ok_or(())?;
    let fqdn = dash(f[17]).map(str::to_owned);
    if let Some(name) = &fqdn
        && (name.len() > 253 || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_'))
    {
        return Err(());
    }
    let port = small(f[18], 65535).ok_or(())?;
    let record = dash(f[19]).map(str::to_owned);
    if let Some(r) = &record
        && !r.starts_with('_')
    {
        return Err(());
    }
    let use_ssl = f.get(20).map_or(Some(0), |s| small(s, 1)).ok_or(())?;
    let check_port = f.get(21).map_or(Some(0), |s| small(s, 65535)).ok_or(())?;
    let check_addr = match f.get(22).copied().and_then(dash) {
        None => String::new(),
        Some(a) => a.parse::<std::net::IpAddr>().map_err(|_| ())?.to_string(),
    };
    let agent_addr = match f.get(23).copied().and_then(dash) {
        None => String::new(),
        Some(a) => a.parse::<std::net::IpAddr>().map_err(|_| ())?.to_string(),
    };
    let agent_port = f.get(24).map_or(Some(0), |s| small(s, 65535)).ok_or(())?;
    Ok(Some(ServerState {
        be_id,
        be_name: be_name.to_owned(),
        srv_id,
        srv_name: srv_name.to_owned(),
        srv_addr,
        srv_op_state: op,
        srv_admin_state: admin,
        srv_uweight: uweight,
        srv_iweight: iweight,
        srv_last_change_secs: since,
        srv_check_status: check_status,
        srv_check_result: check_result,
        srv_check_health: check_health,
        srv_check_state: check_state,
        srv_agent_state: agent_state,
        bk_f_forced_id: bk_forced,
        srv_f_forced_id: srv_forced,
        srv_fqdn: fqdn.unwrap_or_default(),
        srv_port: port as u16,
        srv_record: record.unwrap_or_default(),
        srv_use_ssl: use_ssl,
        srv_check_port: check_port as u16,
        srv_check_addr: check_addr,
        srv_agent_addr: agent_addr,
        srv_agent_port: agent_port as u16,
    }))
}
