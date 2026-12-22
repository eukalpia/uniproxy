//! Error pages of a frontend: errorfile, errorloc, errorloc302 and errorloc303.
use super::{Ctx, Proxy};
use crate::lexer::Word;
use uniproxy_config::model::{ErrorAction, ErrorEntry, ERROR_CODES};

pub(super) fn errorfile(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let [code, file] = args else {
        cx.diags.error(line, "errorfile: нужны код статуса и файл");
        return;
    };
    if let Some(code) = status_code(code, line, "errorfile", cx) {
        let action = ErrorAction::File(file.text.clone().into());
        p.errors.push((ErrorEntry { code, action }, line));
    }
}

pub(super) fn errorloc(p: &mut Proxy, kw: &str, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let [code, url] = args else {
        cx.diags.error(line, format!("{kw}: нужны код статуса и адрес"));
        return;
    };
    let Some(code) = status_code(code, line, kw, cx) else {
        return;
    };
    let redirect = if kw == "errorloc303" { 303 } else { 302 };
    if !url.text.starts_with("http://") && !url.text.starts_with("https://") && !url.text.starts_with('/') {
        cx.diags.error(line, format!("{kw}: адрес \"{}\" не переносится: нужен абсолютный путь или http(s)://", url.text));
        return;
    }
    let action = ErrorAction::Loc { url: url.text.clone(), code: redirect };
    p.errors.push((ErrorEntry { code, action }, line));
}

fn status_code(w: &Word, line: usize, kw: &str, cx: &mut Ctx<'_>) -> Option<u16> {
    match w.text.parse::<u16>() {
        Ok(c) if ERROR_CODES.contains(&c) => Some(c),
        _ => {
            cx.diags.error(line, format!("{kw}: код \"{}\" не поддерживается UniProxy", w.text));
            None
        }
    }
}
