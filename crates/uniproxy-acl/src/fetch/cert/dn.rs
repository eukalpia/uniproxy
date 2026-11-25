//! Distinguished names for `ssl_c_s_dn` and `ssl_c_i_dn` (HAProxy `ssl_utils.c`:
//! `ssl_sock_get_dn_oneline`, `ssl_sock_get_dn_entry`, `ssl_sock_get_dn_formatted`), and the
//! ONELINE form that OpenSSL prints for a DirName inside subjectAltName.
//!
//! Attribute names are OpenSSL short names (`OBJ_nid2sn`), for example `CN` or `emailAddress`.
//! An attribute whose OID has no short name in the table below is named by its dotted OID. The
//! RFC 2253 form then prints its value as `#` and the hex of its DER, as OpenSSL does. The table
//! holds the attributes HAProxy users meet; the others take the dotted form too.

use x509_parser::asn1_rs::{Any, Class, Tag};
use x509_parser::x509::{AttributeTypeAndValue, X509Name};

use crate::sample::Arg;

/// OpenSSL short names for the attribute types that have one.
const SHORT_NAMES: &[(&str, &str)] = &[
    ("0.9.2342.19200300.100.1.1", "UID"),
    ("0.9.2342.19200300.100.1.25", "DC"),
    ("1.2.840.113549.1.9.1", "emailAddress"),
    ("1.3.6.1.4.1.311.60.2.1.1", "jurisdictionL"),
    ("1.3.6.1.4.1.311.60.2.1.2", "jurisdictionST"),
    ("1.3.6.1.4.1.311.60.2.1.3", "jurisdictionC"),
    ("2.5.4.3", "CN"),
    ("2.5.4.4", "SN"),
    ("2.5.4.5", "serialNumber"),
    ("2.5.4.6", "C"),
    ("2.5.4.7", "L"),
    ("2.5.4.8", "ST"),
    ("2.5.4.9", "street"),
    ("2.5.4.10", "O"),
    ("2.5.4.11", "OU"),
    ("2.5.4.12", "title"),
    ("2.5.4.13", "description"),
    ("2.5.4.15", "businessCategory"),
    ("2.5.4.17", "postalCode"),
    ("2.5.4.18", "postOfficeBox"),
    ("2.5.4.20", "telephoneNumber"),
    ("2.5.4.42", "GN"),
    ("2.5.4.43", "initials"),
    ("2.5.4.44", "generationQualifier"),
    ("2.5.4.46", "dnQualifier"),
    ("2.5.4.65", "pseudonym"),
    ("2.5.4.97", "organizationIdentifier"),
];

/// The argument triple `(entry, occurrence, format)` with HAProxy's defaults: no entry,
/// the first occurrence, no format. `None` when an argument has the wrong type.
pub(super) fn args(args: &[Arg]) -> Option<(&str, i64, &str)> {
    let entry = match args.first() {
        None => "",
        Some(Arg::Str(s)) => s.as_str(),
        Some(_) => return None,
    };
    let occurrence = match args.get(1) {
        None => 1,
        Some(Arg::Int(v)) => *v,
        Some(_) => return None,
    };
    let format = match args.get(2) {
        None => "",
        Some(Arg::Str(s)) => s.as_str(),
        Some(_) => return None,
    };
    Some((entry, occurrence, format))
}

/// The OpenSSL short name of an attribute type, when it has one.
fn short_name(attr: &AttributeTypeAndValue<'_>) -> Option<&'static str> {
    let id = attr.attr_type().to_id_string();
    SHORT_NAMES
        .iter()
        .find(|(oid, _)| *oid == id)
        .map(|(_, short)| *short)
}

/// The name HAProxy and OpenSSL's FN_SN printing use for an attribute: the short name, or the
/// dotted OID.
fn name_of(attr: &AttributeTypeAndValue<'_>) -> String {
    match short_name(attr) {
        Some(short) => short.to_string(),
        None => attr.attr_type().to_id_string(),
    }
}

/// The value as HAProxy reads it from the certificate: the stored bytes, up to the first NUL.
/// Bytes after an embedded NUL that are not all NUL make the whole value malformed (`None`),
/// as HAProxy refuses them. The NUL itself is kept.
fn stored_value(data: &[u8]) -> Option<&[u8]> {
    match data.iter().position(|&b| b == 0) {
        None => Some(data),
        Some(nul) => data[nul..].iter().all(|&b| b == 0).then(|| &data[..=nul]),
    }
}

/// `/name=value` for every attribute in DER order, with the stored bytes unchanged
/// (`ssl_sock_get_dn_oneline`). `None` when the name is empty or a value is malformed.
pub(super) fn oneline(name: &X509Name<'_>) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for attr in name.iter_attributes() {
        out.push(b'/');
        out.extend_from_slice(name_of(attr).as_bytes());
        out.push(b'=');
        out.extend_from_slice(stored_value(attr.attr_value().data)?);
    }
    (!out.is_empty()).then_some(out)
}

/// The value of the `occurrence`-th attribute named `wanted`, counted from the start (positive)
/// or from the end (negative). Occurrence 0 matches nothing (`ssl_sock_get_dn_entry`).
pub(super) fn entry(name: &X509Name<'_>, wanted: &str, occurrence: i64) -> Option<Vec<u8>> {
    let matching: Vec<&AttributeTypeAndValue<'_>> = name
        .iter_attributes()
        .filter(|attr| name_of(attr).eq_ignore_ascii_case(wanted))
        .collect();
    let index = if occurrence > 0 {
        usize::try_from(occurrence - 1).ok()?
    } else if occurrence < 0 {
        matching
            .len()
            .checked_sub(occurrence.unsigned_abs().try_into().ok()?)?
    } else {
        return None;
    };
    let attr = matching.get(index)?;
    stored_value(attr.attr_value().data).map(<[u8]>::to_vec)
}

/// The RFC 2253 form (OpenSSL `X509_NAME_print_ex` with `XN_FLAG_RFC2253`): RDNs last-first,
/// the attributes of a multi-valued RDN also last-first and joined by `+`, values escaped.
/// `None` for an empty name or a value this module cannot decode.
pub(super) fn rfc2253(name: &X509Name<'_>) -> Option<Vec<u8>> {
    let rdns: Vec<Vec<&AttributeTypeAndValue<'_>>> =
        name.iter().map(|rdn| rdn.iter().collect()).collect();
    if rdns.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    for (i, rdn) in rdns.iter().rev().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        for (j, attr) in rdn.iter().rev().enumerate() {
            if j > 0 {
                out.push(b'+');
            }
            out.extend_from_slice(name_of(attr).as_bytes());
            out.push(b'=');
            if short_name(attr).is_some() {
                out.extend(escape_rfc2253(text(attr)?.as_bytes()));
            } else {
                // OpenSSL dumps the value of an attribute it cannot name as hex DER.
                out.push(b'#');
                out.extend(hex_upper(&der_bytes(attr.attr_value())).into_bytes());
            }
        }
    }
    Some(out)
}

/// The ONELINE form of OpenSSL (`XN_FLAG_ONELINE`): `CN = x, O = y`, the attributes of an
/// RDN joined by ` + `, in DER order. Used for a DirName in subjectAltName.
pub(super) fn oneline_flagged(name: &X509Name<'_>) -> Option<String> {
    let mut rdns = Vec::new();
    for rdn in name.iter() {
        let attrs = rdn
            .iter()
            .map(|attr| {
                Some(format!(
                    "{} = {}",
                    name_of(attr),
                    quote_oneline(&text(attr)?)
                ))
            })
            .collect::<Option<Vec<_>>>()?;
        rdns.push(attrs.join(" + "));
    }
    Some(rdns.join(", "))
}

/// The DER encoding of an attribute value: tag, definite length and content.
fn der_bytes(value: &Any<'_>) -> Vec<u8> {
    let mut out = match value.header.raw_tag() {
        Some(raw) => raw.to_vec(),
        None => {
            let class = match value.header.class() {
                Class::Universal => 0x00,
                Class::Application => 0x40,
                Class::ContextSpecific => 0x80,
                Class::Private => 0xc0,
            };
            let constructed = if value.header.is_constructed() {
                0x20
            } else {
                0x00
            };
            vec![class | constructed | (value.header.tag().0 as u8 & 0x1f)]
        }
    };
    let len = value.data.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(value.data);
    out
}

/// Uppercase hexadecimal of `bytes`.
fn hex_upper(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

/// Decodes a string attribute to UTF-8. Character strings are converted, as OpenSSL does for
/// these printers. `None` for an invalid encoding or a type this module does not decode.
fn text(attr: &AttributeTypeAndValue<'_>) -> Option<String> {
    let value = attr.attr_value();
    let data = value.data;
    match value.tag() {
        Tag::Utf8String => String::from_utf8(data.to_vec()).ok(),
        // Single-byte encodings: each byte is one character (Latin-1 for the non-ASCII bytes).
        Tag::PrintableString
        | Tag::Ia5String
        | Tag::VisibleString
        | Tag::NumericString
        | Tag::T61String => Some(data.iter().map(|&b| char::from(b)).collect()),
        Tag::BmpString => {
            if data.len() % 2 != 0 {
                return None;
            }
            let units = data
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes(*c));
            char::decode_utf16(units)
                .collect::<Result<String, _>>()
                .ok()
        }
        Tag::UniversalString => {
            if data.len() % 4 != 0 {
                return None;
            }
            data.as_chunks::<4>()
                .0
                .iter()
                .map(|c| char::from_u32(u32::from_be_bytes(*c)))
                .collect()
        }
        _ => None,
    }
}

/// RFC 2253 escaping of the UTF-8 bytes of a value, as OpenSSL does it:
/// `, + " \ < > ;` get a backslash; control bytes and non-ASCII bytes become `\XX` (two
/// uppercase hex digits, one per byte). A leading `#` (when more bytes follow) and a leading or
/// trailing space are escaped too. `=` and `/` are not escaped.
fn escape_rfc2253(text: &[u8]) -> Vec<u8> {
    let last = text.len().saturating_sub(1);
    let mut out = Vec::with_capacity(text.len());
    for (i, &b) in text.iter().enumerate() {
        match b {
            0..=0x1f | 0x7f..=0xff => out.extend_from_slice(format!("\\{b:02X}").as_bytes()),
            b',' | b'+' | b'"' | b'\\' | b'<' | b'>' | b';' => out.extend_from_slice(&[b'\\', b]),
            b'#' if i == 0 && text.len() > 1 => out.extend_from_slice(b"\\#"),
            b' ' if i == 0 || i == last => out.extend_from_slice(b"\\ "),
            _ => out.push(b),
        }
    }
    out
}

/// The ONELINE value (`XN_FLAG_ONELINE`). A value with `, + ; < >`, a leading `#` (when longer
/// than one byte) or a leading or trailing space is wrapped in double quotes. Inside the
/// value, `"` and `\` are backslash-escaped, and control and non-ASCII bytes become `\XX`.
fn quote_oneline(text: &str) -> String {
    let bytes = text.as_bytes();
    let quote = bytes
        .iter()
        .any(|b| matches!(b, b',' | b'+' | b';' | b'<' | b'>'))
        || bytes.first() == Some(&b' ')
        || bytes.last() == Some(&b' ')
        || (bytes.first() == Some(&b'#') && bytes.len() > 1);
    let mut out = String::with_capacity(bytes.len() + 2);
    if quote {
        out.push('"');
    }
    for &b in bytes {
        match b {
            0..=0x1f | 0x7f..=0xff => out.push_str(&format!("\\{b:02X}")),
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            _ => out.push(char::from(b)),
        }
    }
    if quote {
        out.push('"');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc2253_escapes_the_listed_bytes_and_nothing_else() {
        let cases: &[(&str, &str)] = &[
            ("a,b", r"a\,b"),
            ("a+b", r"a\+b"),
            ("a\"b", r#"a\"b"#),
            ("a\\b", r"a\\b"),
            ("a<b>c", r"a\<b\>c"),
            ("a;b", r"a\;b"),
            ("a=b/c", "a=b/c"),
            ("#a", r"\#a"),
            ("#", "#"),
            (" a", r"\ a"),
            ("a ", r"a\ "),
            (" ", r"\ "),
            ("a  b", "a  b"),
            ("x\ty", r"x\09y"),
            ("x\u{1}y", r"x\01y"),
            ("a\u{7f}b", r"a\7Fb"),
            ("é中", r"\C3\A9\E4\B8\AD"),
        ];
        for (input, expected) in cases {
            let got = escape_rfc2253(input.as_bytes());
            assert_eq!(
                String::from_utf8(got).unwrap(),
                *expected,
                "input {input:?}"
            );
        }
    }

    #[test]
    fn oneline_quotes_only_for_the_listed_triggers() {
        let cases: &[(&str, &str)] = &[
            ("a=b", "a=b"),
            ("a/b", "a/b"),
            ("a\"b", r#"a\"b"#),
            ("a\\b", r"a\\b"),
            ("a,b", r#""a,b""#),
            ("a+b", r#""a+b""#),
            ("a;b", r#""a;b""#),
            ("a<b>", r#""a<b>""#),
            ("#a", r##""#a""##),
            ("#", "#"),
            (" a", r#"" a""#),
            ("a ", r#""a ""#),
            (" ", r#"" ""#),
            ("a+\"b", r#""a+\"b""#),
            ("a\\+b", r#""a\\+b""#),
            ("x\ty", r"x\09y"),
            ("é", r"\C3\A9"),
        ];
        for (input, expected) in cases {
            assert_eq!(quote_oneline(input), *expected, "input {input:?}");
        }
    }

    #[test]
    fn stored_value_cuts_at_a_trailing_nul_and_refuses_data_after_one() {
        assert_eq!(stored_value(b"abc"), Some(&b"abc"[..]));
        assert_eq!(stored_value(b"abc\0"), Some(&b"abc\0"[..]));
        assert_eq!(stored_value(b"abc\0\0"), Some(&b"abc\0"[..]));
        assert_eq!(stored_value(b"ab\0c"), None);
        assert_eq!(stored_value(b""), Some(&b""[..]));
    }

    #[test]
    fn args_default_to_no_entry_first_occurrence_and_no_format() {
        assert_eq!(args(&[]), Some(("", 1, "")));
        assert_eq!(
            args(&[
                Arg::Str("CN".into()),
                Arg::Int(-2),
                Arg::Str("rfc2253".into())
            ]),
            Some(("CN", -2, "rfc2253"))
        );
        assert_eq!(args(&[Arg::Int(3)]), None);
        assert_eq!(args(&[Arg::Str("CN".into()), Arg::Str("x".into())]), None);
    }
}
