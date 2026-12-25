//! `show ssl ocsp-response`, `set ssl ocsp-response` and `update ssl ocsp-response` (management.txt 9.3).

use super::invalid;
use crate::command::Command;
use crate::ocsp::OcspFormat;

/// `show ssl ocsp-response [text|base64] [<id|path>]`.
pub(super) fn parse_show(rest: &[&str]) -> Command {
    let (format, rest) = match rest.first() {
        Some(&"text") => (OcspFormat::Text, &rest[1..]),
        Some(&"base64") => (OcspFormat::Base64, &rest[1..]),
        _ => (OcspFormat::Default, rest),
    };
    match rest {
        [] if format == OcspFormat::Default => Command::ShowSslOcspResponse { format, target: None },
        [] => invalid("'show ssl ocsp-response [text|base64]' expects a valid certid.\n"),
        [target] => Command::ShowSslOcspResponse { format, target: Some((*target).to_string()) },
        _ => invalid("'show ssl ocsp-response' expects [text|base64] [<certid|path>].\n"),
    }
}

/// `set ssl ocsp-response <base64>`, or the base64 as the payload.
pub(super) fn parse_set(rest: &[&str], payload: Option<&str>) -> Command {
    match (rest, payload) {
        ([response], None) => Command::SetSslOcspResponse { response: (*response).to_string() },
        ([], Some(response)) => Command::SetSslOcspResponse { response: response.to_string() },
        _ => invalid("'set ssl ocsp-response' expects response in base64 encoding.\n"),
    }
}

/// `update ssl ocsp-response <certfile>`.
pub(super) fn parse_update(rest: &[&str]) -> Command {
    match rest {
        [file] => Command::UpdateSslOcspResponse { file: (*file).to_string() },
        _ => invalid("'update ssl ocsp-response' expects a filename\n"),
    }
}

#[cfg(test)]
mod tests {
    use crate::command::Command;
    use crate::ocsp::OcspFormat;
    use crate::parse::parse_text;

    #[test]
    fn show_takes_an_optional_format_and_an_id_or_path() {
        assert!(matches!(parse_text("show ssl ocsp-response\n").unwrap()[0], Command::ShowSslOcspResponse { format: OcspFormat::Default, target: None }));
        assert!(matches!(
            &parse_text("show ssl ocsp-response base64 /c/a.pem\n").unwrap()[0],
            Command::ShowSslOcspResponse { format: OcspFormat::Base64, target: Some(t) } if t == "/c/a.pem"
        ));
        assert!(matches!(&parse_text("show ssl ocsp-response 3030\n").unwrap()[0], Command::ShowSslOcspResponse { format: OcspFormat::Default, target: Some(t) } if t == "3030"));
        assert!(parse_text("show ssl ocsp-response text\n").is_err() || matches!(parse_text("show ssl ocsp-response text\n").unwrap()[0], Command::Invalid { .. }));
    }

    #[test]
    fn set_takes_the_base64_as_a_word_or_as_a_payload() {
        assert!(matches!(&parse_text("set ssl ocsp-response MAMK\n").unwrap()[0], Command::SetSslOcspResponse { response } if response == "MAMK"));
        let cmds = parse_text("set ssl ocsp-response <<\nMAMK\n\n").unwrap();
        assert!(matches!(&cmds[0], Command::SetSslOcspResponse { response } if response.trim() == "MAMK"), "{cmds:?}");
    }

    #[test]
    fn update_and_updates_parse() {
        assert!(matches!(&parse_text("update ssl ocsp-response a.pem\n").unwrap()[0], Command::UpdateSslOcspResponse { file } if file == "a.pem"));
        assert!(matches!(parse_text("show ssl ocsp-updates\n").unwrap()[0], Command::ShowSslOcspUpdates));
    }
}
