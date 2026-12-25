//! The crt-list files that a `crt-list` names, read at import: every bad line is reported with its
//! line number here, and names that HAProxy would take from `crt-base` are refused, because UniProxy
//! takes them from the configuration's directory. A file that is not there yet is no error here: the
//! process reads it at start.

use std::path::Path;

use uniproxy_config::model::parse_crt_list;

use crate::interp::Ctx;

/// The lines of `file` (relative to `base`) that do not parse, each with its line number.
pub(crate) fn report_bad_lines(file: &str, bind_line: usize, base: Option<&Path>, cx: &mut Ctx<'_>) {
    let Some(text) = read(file, base, bind_line, cx) else { return };
    if let Err(errors) = parse_crt_list(&text) {
        for (n, message) in errors {
            cx.diags.error(bind_line, format!("crt-list \"{file}\", строка {n}: {message}"));
        }
    }
}

/// With `crt-base` set, a relative certificate name of the list would mean another file in HAProxy.
pub(crate) fn refuse_relative_names(file: &str, bind_line: usize, base: Option<&Path>, cx: &mut Ctx<'_>) {
    let Some(text) = read(file, base, bind_line, cx) else { return };
    let Ok(parsed) = parse_crt_list(&text) else { return };
    for line in parsed.lines {
        if !line.file.starts_with('/') {
            cx.diags.error(
                bind_line,
                format!(
                    "crt-list \"{file}\", строка {}: имя {} относительное, а crt-base задан: UniProxy берёт его от каталога конфига, HAProxy — от crt-base; запишите полный путь",
                    line.number, line.file
                ),
            );
        }
    }
}

/// The file, read with its size limit. Without the directory of the configuration it is not read at
/// all: a relative name would mean the working directory of whoever runs the import.
fn read(file: &str, base: Option<&Path>, bind_line: usize, cx: &mut Ctx<'_>) -> Option<String> {
    let Some(base) = base else {
        cx.diags.warn(bind_line, format!("crt-list \"{file}\" не проверен: каталог конфига не задан"));
        return None;
    };
    match crate::read_file::text(&base.join(file)) {
        Ok(text) => Some(text),
        // A file that is not there yet is read at start, as before.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            cx.diags.warn(bind_line, format!("crt-list \"{file}\" не проверен: {e}"));
            None
        }
    }
}
