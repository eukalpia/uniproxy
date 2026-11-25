//! Item flags of 8.2.6: `{+Q,-X}` and the global `%o`.
//!
//! The bit values follow HAProxy's `LOG_OPT_*` so that the rules of log.c for combining them
//! read the same here.

pub(crate) const QUOTE: u16 = 1 << 0;
pub(crate) const HEXA: u16 = 1 << 1;
pub(crate) const ESC: u16 = 1 << 2;
pub(crate) const MANDATORY: u16 = 1 << 3;
pub(crate) const BIN: u16 = 1 << 4;
pub(crate) const UTF8: u16 = 1 << 5;
pub(crate) const JSON: u16 = 1 << 6;
pub(crate) const CBOR: u16 = 1 << 7;
/// Both encodings. At most one of them is set on an item.
pub(crate) const ENCODE: u16 = JSON | CBOR;

/// Applies the inside of a `%{...}` argument list to `flags`: `+name` sets, `-name` clears,
/// comma separated. An unsigned name is accepted and does nothing, as in HAProxy.
pub(crate) fn apply(flags: u16, list: &str) -> Result<u16, String> {
    let mut out = flags;
    for token in list.split(',').map(str::trim).filter(|t| !t.is_empty()) {
        let (sign, name) = match token.as_bytes()[0] {
            b'+' => (Some(true), &token[1..]),
            b'-' => (Some(false), &token[1..]),
            _ => (None, token),
        };
        let mask = mask_of(name).ok_or_else(|| format!("unsupported log-format flag '{name}'"))?;
        match sign {
            Some(true) => {
                // An item has one encoding: the first one given wins.
                if mask & ENCODE != 0 && out & ENCODE != 0 {
                    continue;
                }
                out |= mask;
            }
            Some(false) => out &= !mask,
            None => {}
        }
    }
    Ok(out)
}

fn mask_of(name: &str) -> Option<u16> {
    Some(match name {
        "M" => MANDATORY,
        "Q" => QUOTE,
        "X" => HEXA,
        "E" => ESC,
        "bin" => BIN,
        "utf8" => UTF8,
        "json" => JSON,
        "cbor" => CBOR,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signs_set_and_clear_and_encodings_do_not_mix() {
        assert_eq!(apply(0, "+Q,+X").unwrap(), QUOTE | HEXA);
        assert_eq!(apply(QUOTE | HEXA, "-Q").unwrap(), HEXA);
        assert_eq!(apply(0, "+json,+cbor").unwrap(), JSON);
        assert_eq!(apply(0, "Q").unwrap(), 0);
        assert!(apply(0, "+Z").is_err());
    }
}
