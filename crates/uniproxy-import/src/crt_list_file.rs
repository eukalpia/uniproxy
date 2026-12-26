//! The crt-list files that a `crt-list` names, read at import: every bad line is reported with its
//! line number here, and names that HAProxy would take from `crt-base` are refused, because UniProxy
//! takes them from the configuration's directory. A file that is not there yet is no error here: the
//! process reads it at start.

use std::path::Path;

use uniproxy_config::model::parse_crt_list;

use crate::bases::Bases;
use crate::interp::Ctx;

/// The lines of `file` (relative to `base`) that do not parse, each with its line number, and any
/// notes from the parser (dropped cipher names or other caveats).
pub(crate) fn report_bad_lines(file: &str, bind_line: usize, base: Option<&Path>, cx: &mut Ctx<'_>) {
    let Some(text) = read(file, base, bind_line, false, cx) else { return };
    match parse_crt_list(&text) {
        Ok(parsed) => {
            for (n, note) in parsed.notes {
                cx.diags.warn(bind_line, format!("crt-list \"{file}\", строка {n}: {note}"));
            }
            for line in &parsed.lines {
                if line.tls.ca_file.as_deref() == Some("@system-ca") {
                    cx.diags.warn(
                        bind_line,
                        format!(
                            "crt-list \"{file}\", строка {}: ca-file @system-ca принимает любой клиентский сертификат, подписанный CA системы; так делает и HAProxy",
                            line.number
                        ),
                    );
                }
            }
        }
        Err(errors) => {
            for (n, message) in errors {
                cx.diags.error(bind_line, format!("crt-list \"{file}\", строка {n}: {message}"));
            }
        }
    }
}

/// With `crt-base`, `ca-base`, `key-base` or `default-path origin` set, a relative file name in a
/// crt-list would resolve differently in HAProxy than in UniProxy.
pub(crate) fn refuse_relative_names(file: &str, bind_line: usize, base: Option<&Path>, bases: &Bases, cx: &mut Ctx<'_>) {
    if bases.crt.is_none() && bases.ca.is_none() && bases.key.is_none() {
        return;
    }
    let Some(text) = read(file, base, bind_line, true, cx) else { return };
    let Ok(parsed) = parse_crt_list(&text) else { return };
    for line in parsed.lines {
        if bases.crt.is_some() && !line.file.starts_with('/') && !line.file.starts_with('@') {
            cx.diags.error(
                bind_line,
                format!(
                    "crt-list \"{file}\", строка {}: имя {} относительное, а crt-base задан: UniProxy берёт его от каталога конфига, HAProxy — от crt-base; запишите полный путь",
                    line.number, line.file
                ),
            );
        }
        if bases.key.is_some()
            && let Some(key) = &line.own.key
            && !key.starts_with('/')
        {
            cx.diags.error(
                bind_line,
                format!(
                    "crt-list \"{file}\", строка {}: ключ {key} относительный, а key-base задан: UniProxy берёт его от каталога конфига, HAProxy — от key-base; запишите полный путь",
                    line.number
                ),
            );
        }
        for (word, name) in [("ocsp", &line.own.ocsp), ("issuer", &line.own.issuer)] {
            if bases.crt.is_some()
                && let Some(name) = name
                && !name.starts_with('/')
            {
                cx.diags.error(
                    bind_line,
                    format!(
                        "crt-list \"{file}\", строка {}: {word} {name} относительный, а crt-base задан: UniProxy берёт его от каталога конфига, HAProxy — от crt-base; запишите полный путь",
                        line.number
                    ),
                );
            }
        }
        for (word, name) in [("ca-file", &line.tls.ca_file), ("ca-verify-file", &line.tls.ca_verify)] {
            if bases.ca.is_none() {
                continue;
            }
            let Some(ca) = name.as_ref().filter(|ca| !ca.starts_with('/') && !ca.starts_with('@')) else { continue };
            cx.diags.error(
                bind_line,
                format!(
                    "crt-list \"{file}\", строка {}: {word} {ca} относительный, а ca-base задан: UniProxy берёт его от каталога конфига, HAProxy — от ca-base; запишите полный путь",
                    line.number
                ),
            );
        }
        if bases.ca.is_some()
            && let Some(crl) = &line.tls.crl_file
            && !crl.starts_with('/')
        {
            cx.diags.error(
                bind_line,
                format!(
                    "crt-list \"{file}\", строка {}: crl-file {crl} относительный, а ca-base задан: UniProxy берёт его от каталога конфига, HAProxy — от ca-base; запишите полный путь",
                    line.number
                ),
            );
        }
    }
}

/// The file, read with its size limit. Without the directory of the configuration it is not read at
/// all: a relative name would mean the working directory of whoever runs the import.
fn read(file: &str, base: Option<&Path>, bind_line: usize, warn_missing: bool, cx: &mut Ctx<'_>) -> Option<String> {
    let Some(base) = base else {
        cx.diags.warn(bind_line, format!("crt-list \"{file}\" не проверен: каталог конфига не задан"));
        return None;
    };
    match crate::read_file::text(&base.join(file)) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if warn_missing {
                cx.diags.warn(
                    bind_line,
                    format!("crt-list \"{file}\" не найден при импорте: относительные пути внутри него не проверены против crt-base/ca-base/key-base"),
                );
            }
            None
        }
        Err(e) => {
            cx.diags.warn(bind_line, format!("crt-list \"{file}\" не проверен: {e}"));
            None
        }
    }
}
