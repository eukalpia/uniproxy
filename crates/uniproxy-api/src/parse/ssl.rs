//! `show ssl crt-list` and the certificate store commands of `show|new|set|commit|abort|del ssl
//! cert` (management.txt 9.3). `dump ssl cert` is not parsed here: it would print a private key,
//! so it stays `Unsupported`.

use super::invalid;
use crate::command::{Command, Secret};

pub(super) fn parse_crt_list(rest: &[&str]) -> Command {
    let (names_only, rest) = match rest.first() {
        Some(&"-n") => (true, &rest[1..]),
        _ => (false, rest),
    };
    match rest {
        [] => Command::ShowSslCrtList {
            file: None,
            names_only,
        },
        [file] => Command::ShowSslCrtList {
            file: Some((*file).to_string()),
            names_only,
        },
        _ => invalid("'show ssl crt-list' expects [-n] [<filename>]."),
    }
}

/// `add ssl crt-list <file> <certificate>`, or `<file>` with the line as the payload.
pub(super) fn parse_crt_list_add(rest: &[&str], payload: Option<&str>) -> Command {
    match (rest, payload) {
        ([file, cert], None) => Command::AddSslCrtList { file: (*file).into(), line: (*cert).into() },
        ([file], Some(line)) => Command::AddSslCrtList { file: (*file).into(), line: line.trim().into() },
        _ => invalid("'add ssl crt-list' expects <crtlist> <certificate>, or <crtlist> and one line as the payload.\n"),
    }
}

/// `del ssl crt-list <file> <certfile[:line]>`.
pub(super) fn parse_crt_list_del(rest: &[&str]) -> Command {
    match rest {
        [file, spec] => Command::DelSslCrtList { file: (*file).into(), spec: (*spec).into() },
        _ => invalid("'del ssl crt-list' expects <crtlist> <certfile[:line]>.\n"),
    }
}

/// `verb` is `show`, `new`, `set`, `commit`, `abort` or `del`; `rest` is what follows `cert`.
pub(super) fn parse_cert(verb: &str, rest: &[&str], payload: Option<&str>) -> Command {
    match (verb, rest) {
        ("show", []) => Command::ShowSslCert { file: None },
        ("show", [file]) => Command::ShowSslCert {
            file: Some((*file).into()),
        },
        ("show", _) => invalid("'show ssl cert' expects [<filename>]."),
        ("new", [file]) => Command::NewSslCert { file: (*file).into() },
        ("new", _) => invalid("'new ssl cert' expects a filename\n"),
        ("set", [file]) => match payload {
            Some(p) => Command::SetSslCert {
                file: (*file).into(),
                payload: Secret(p.to_string()),
            },
            None => invalid("'set ssl cert' expects a filename and a certificate as a payload\n"),
        },
        ("set", _) => invalid("'set ssl cert' expects a filename and a certificate as a payload\n"),
        ("commit", [file]) => Command::CommitSslCert { file: (*file).into() },
        ("commit", _) => invalid("'commit ssl cert' expects a filename\n"),
        ("abort", [file]) => Command::AbortSslCert { file: (*file).into() },
        ("abort", _) => invalid("'abort ssl cert' expects a filename\n"),
        ("del", [file]) => Command::DelSslCert { file: (*file).into() },
        ("del", _) => invalid("'del ssl cert' expects a certificate name\n"),
        _ => invalid(format!("'{verb} ssl cert': unexpected arguments.")),
    }
}

/// `[-f <frontend>] [-A] [-t <offset>]`, as `cli_parse_show_sni` reads them. (`-t` counts with `-A` only.)
pub(super) fn parse_sni(words: &[&str]) -> Command {
    let (mut frontend, mut is_expired, mut offset) = (None, false, std::time::Duration::ZERO);
    let mut rest = words.iter();
    while let Some(word) = rest.next() {
        match *word {
            "-A" => is_expired = true,
            "-f" => match rest.next() {
                Some(name) => frontend = Some((*name).to_string()),
                None => return invalid("'-f' requires a frontend name!"),
            },
            "-t" => match rest.next().map(|time| super::duration(time, 1_000_000)) {
                Some(Some(time)) if !time.is_zero() => offset = time,
                Some(_) => return invalid("'-t' expects a positive value"),
                None => return invalid("'-t' requires an offset argument!"),
            },
            _ => return invalid("Invalid parameters, 'show ssl sni' only supports '-f', '-A' or '-t' options!"),
        }
    }
    Command::ShowSslSni { frontend, expired: is_expired.then_some(offset) }
}
