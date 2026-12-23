//! A whole request body: command lines, one per `\n`. A line that ends with a payload marker
//! takes the lines after it as its payload, up to an empty line (`<<`) or up to the pattern given
//! after `<<`. The end line is not part of the payload (management.txt 9.3, "payload").

use super::{Limits, ParseError, parse_with_limits, payload_pattern};
use crate::command::Command;

/// Parses a body with the default [`Limits`].
pub fn parse_text(text: &str) -> Result<Vec<Command>, ParseError> {
    parse_text_with_limits(text, &Limits::default())
}

/// Parses a body of command lines, each with its payload if it has one.
pub(super) fn parse_text_with_limits(text: &str, limits: &Limits) -> Result<Vec<Command>, ParseError> {
    let mut out = Vec::new();
    let mut lines = text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l));
    while let Some(line) = lines.next() {
        if line.trim_matches([' ', '\t']).is_empty() {
            continue;
        }
        let payload = match payload_pattern(line) {
            Some(pattern) => Some(read_payload(&mut lines, pattern, limits)?),
            None => None,
        };
        out.extend(parse_with_limits(line, payload.as_deref(), limits)?);
        if out.len() > limits.max_commands {
            return Err(ParseError::TooManyCommands {
                max: limits.max_commands,
            });
        }
    }
    Ok(out)
}

/// Collects the payload lines after a marker. Each line is kept with its `\n`.
fn read_payload<'a>(
    lines: &mut impl Iterator<Item = &'a str>,
    pattern: &str,
    limits: &Limits,
) -> Result<String, ParseError> {
    let mut payload = String::new();
    for line in lines {
        if line == pattern {
            return Ok(payload);
        }
        // The empty line ends a payload that has no pattern only.
        if pattern.is_empty() && line.is_empty() {
            return Ok(payload);
        }
        if payload.len() + line.len() + 1 > limits.max_payload_len {
            return Err(ParseError::PayloadTooLong {
                max: limits.max_payload_len,
            });
        }
        payload.push_str(line);
        payload.push('\n');
    }
    Err(ParseError::PayloadNotEnded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::Secret;

    #[test]
    fn payload_runs_to_the_empty_line() {
        let cmds = parse_text("set ssl cert a.pem <<\nline1\n\nshow info").unwrap();
        assert_eq!(cmds.len(), 2);
        match &cmds[0] {
            Command::SetSslCert { file, payload } => {
                assert_eq!(file, "a.pem");
                assert_eq!(payload, &Secret("line1\n".into()));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_pattern_ends_the_payload_and_may_hold_blank_lines() {
        let cmds = parse_text("set ssl cert a.pem <<%EOF%\n\nx\n%EOF%\n").unwrap();
        assert_eq!(cmds.len(), 1);
        assert!(matches!(&cmds[0], Command::SetSslCert { payload, .. } if payload.0 == "\nx\n"));
    }

    #[test]
    fn an_unended_payload_is_an_error() {
        assert_eq!(parse_text("set ssl cert a.pem <<\nx"), Err(ParseError::PayloadNotEnded));
    }

    #[test]
    fn the_payload_size_is_bounded() {
        let limits = Limits {
            max_payload_len: 8,
            ..Limits::default()
        };
        let body = "set ssl cert a.pem <<\n0123456789\n\n";
        assert_eq!(parse_text_with_limits(body, &limits), Err(ParseError::PayloadTooLong { max: 8 }));
    }

    #[test]
    fn crlf_lines_are_read_as_lf() {
        let cmds = parse_text("set ssl cert a.pem <<\r\nx\r\n\r\n").unwrap();
        assert!(matches!(&cmds[0], Command::SetSslCert { payload, .. } if payload.0 == "x\n"));
    }
}
