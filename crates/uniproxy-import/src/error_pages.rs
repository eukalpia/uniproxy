//! `http-errors NAME` sections: error pages that a site imports through `errorfiles NAME`.
//! Only errorfile and errorloc lines are allowed in such a section.
use crate::extras::SRC_FILE;
use crate::interp::{self, Ctx};
use crate::sections::{Kind, Section};
use uniproxy_config::model::HttpErrors;

pub(crate) fn error_pages(sections: &[Section], cx: &mut Ctx<'_>) -> Vec<HttpErrors> {
    let mut out = Vec::new();
    for s in sections.iter().filter(|s| s.kind == Kind::Errors) {
        let Some(name) = s.name.clone() else {
            cx.diags.error(s.line, "секция http-errors без имени");
            continue;
        };
        let mut own = Vec::new();
        for d in &s.body {
            let kw = d.words[0].text.as_str();
            if matches!(kw, "errorfile" | "errorloc" | "errorloc302" | "errorloc303") {
                own.push(d);
            } else {
                cx.diags.error(d.line, format!("директива \"{kw}\" не допускается в секции http-errors"));
            }
        }
        let p = interp::interpret(Kind::Errors, Some(name.clone()), s.line, &own, 0, cx);
        let entries = p.errors.into_iter().map(|(e, _)| e).collect();
        out.push(HttpErrors { name, entries, file: SRC_FILE.to_string(), line: s.line });
    }
    out
}
