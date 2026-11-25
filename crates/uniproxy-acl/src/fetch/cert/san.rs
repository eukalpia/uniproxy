//! `ssl_c_san`: the subjectAltName entries as OpenSSL's `GENERAL_NAME_print` writes them,
//! joined by `, ` (`smp_fetch_ssl_x_san` in HAProxy `ssl_sample.c`).

use x509_parser::extensions::GeneralName;
use x509_parser::oid_registry::Oid;

use super::{dn, tlv};

/// All entries as one string, or `None` when one entry cannot be printed.
pub(super) fn join(names: &[GeneralName<'_>]) -> Option<String> {
    let parts = names.iter().map(general_name).collect::<Option<Vec<_>>>()?;
    (!parts.is_empty()).then(|| parts.join(", "))
}

fn general_name(name: &GeneralName<'_>) -> Option<String> {
    Some(match name {
        GeneralName::OtherName(oid, value) => format!("othername:{}", other_name(oid, value)),
        GeneralName::RFC822Name(mail) => format!("email:{mail}"),
        GeneralName::DNSName(host) => format!("DNS:{host}"),
        GeneralName::X400Address(_) => "X400Name:<unsupported>".to_string(),
        GeneralName::DirectoryName(name) => format!("DirName:{}", dn::oneline_flagged(name)?),
        GeneralName::EDIPartyName(_) => "EdiPartyName:<unsupported>".to_string(),
        GeneralName::URI(uri) => format!("URI:{uri}"),
        GeneralName::IPAddress(ip) => format!("IP Address:{}", ip_text(ip)?),
        GeneralName::RegisteredID(oid) => format!("Registered ID:{}", oid.to_id_string()),
        // A name the parser could not read (for example a DNS name that is not UTF-8).
        GeneralName::Invalid(..) => return None,
    })
}

/// The Microsoft UPN otherName prints its UTF-8 text after `UPN:`. Other otherNames are not
/// printed. The value is the `[0] EXPLICIT` wrapper that follows the OID.
fn other_name(oid: &Oid<'_>, value: &[u8]) -> String {
    const UPN: &str = "1.3.6.1.4.1.311.20.2.3";
    if oid.to_id_string() == UPN
        && let Some(text) = upn_text(value)
    {
        return format!("UPN:{text}");
    }
    "<unsupported>".to_string()
}

fn upn_text(value: &[u8]) -> Option<String> {
    const EXPLICIT_0: u8 = 0xa0;
    const UTF8_STRING: u8 = 0x0c;
    let (tag, wrapped, _) = tlv(value)?;
    if tag != EXPLICIT_0 {
        return None;
    }
    let (tag, text, _) = tlv(wrapped)?;
    if tag != UTF8_STRING {
        return None;
    }
    String::from_utf8(text.to_vec()).ok()
}

/// Dotted quad for 4 bytes; eight uppercase hex groups without `::` compression for 16 bytes
/// (`IP Address:2001:DB8:0:0:0:0:0:1`). Other lengths are not printed.
fn ip_text(ip: &[u8]) -> Option<String> {
    match ip.len() {
        4 => Some(format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])),
        16 => Some(
            ip.as_chunks::<2>()
                .0
                .iter()
                .map(|g| format!("{:X}", u16::from_be_bytes(*g)))
                .collect::<Vec<_>>()
                .join(":"),
        ),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upn_prints_its_utf8_text_and_other_othernames_do_not() {
        // [0] EXPLICIT { UTF8String "a@b.c" }
        let upn = [0xa0, 0x07, 0x0c, 0x05, b'a', b'@', b'b', b'.', b'c'];
        assert_eq!(upn_text(&upn).as_deref(), Some("a@b.c"));
        assert_eq!(
            upn_text(&[0xa0, 0x03, 0x13, 0x01, b'x']),
            None,
            "not a UTF8String"
        );
        let upn_oid = Oid::from(&[1, 3, 6, 1, 4, 1, 311, 20, 2, 3]).unwrap();
        let other = Oid::from(&[1, 2, 3, 4]).unwrap();
        assert_eq!(other_name(&upn_oid, &upn), "UPN:a@b.c");
        assert_eq!(other_name(&other, &upn), "<unsupported>");
    }

    #[test]
    fn ipv4_is_dotted_and_ipv6_is_uppercase_uncompressed() {
        assert_eq!(ip_text(&[10, 1, 2, 3]).as_deref(), Some("10.1.2.3"));
        let v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        assert_eq!(ip_text(&v6).as_deref(), Some("2001:DB8:0:0:0:0:0:1"));
        assert_eq!(ip_text(&[1, 2, 3]), None);
    }
}
