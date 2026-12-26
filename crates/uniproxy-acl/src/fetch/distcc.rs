//! `distcc_param` and `distcc_body` (7.3.5): messages of the distcc protocol. Each is a row of
//! tokens: four letters, a number of eight hexadecimal digits, and for most tokens as many bytes as
//! that number says.

use crate::ctx::Ctx;
use crate::sample::{Arg, Sample};

/// The size of a token with its number.
const HEAD: usize = 12;

/// These have a number that is no length: nothing follows them.
const BARE: [&[u8]; 5] = [b"ARGC", b"DIST", b"NFIL", b"STAT", b"DONE"];

/// The number of the asked token, and the bytes from its body on that are here.
fn find<'b>(mut buf: &'b [u8], args: &[Arg]) -> Option<(u32, &'b [u8])> {
    let Some(Arg::Str(wanted)) = args.first() else { return None };
    // 0, or nothing: the first one.
    let mut before = match args.get(1) {
        None => 0,
        Some(Arg::Int(n)) => usize::try_from(*n).ok()?.saturating_sub(1),
        Some(_) => return None,
    };
    loop {
        let (head, rest) = buf.split_at_checked(HEAD)?;
        let (token, digits) = head.split_at(4);
        // (`from_str_radix` would take a sign.)
        let digits = std::str::from_utf8(digits).ok().filter(|d| d.bytes().all(|b| b.is_ascii_hexdigit()))?;
        let param = u32::from_str_radix(digits, 16).ok()?;
        let body = if BARE.contains(&token) { 0 } else { param as usize };
        if token == wanted.as_bytes() {
            if before == 0 {
                return Some((param, &rest[..body.min(rest.len())]));
            }
            before -= 1;
        }
        buf = rest.get(body..)?;
    }
}

fn buffer(ctx: &dyn Ctx) -> Option<&[u8]> {
    if ctx.in_response() { ctx.res_payload() } else { ctx.req_payload() }
}

/// `distcc_param(<token>[,<occ>])`
pub(super) fn param<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    find(buffer(ctx)?, args).map(|(param, _)| Sample::Int(param.into()))
}

/// `distcc_body(<token>[,<occ>])`: as much of it as is here.
pub(super) fn body<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    find(buffer(ctx)?, args).map(|(_, body)| Sample::Bin(body.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MESSAGE: &[u8] = b"DIST00000003ARGC00000002ARGV00000002ccARGV00000002-cDOTI00000005int a";

    fn ask(token: &str, occ: Option<i64>, buf: &[u8]) -> Option<(u32, Vec<u8>)> {
        let args: Vec<Arg> = [Arg::Str(token.into())].into_iter().chain(occ.map(Arg::Int)).collect();
        find(buf, &args).map(|(n, b)| (n, b.to_vec()))
    }

    #[test]
    fn tokens_are_found_by_name_and_occurrence() {
        assert_eq!(ask("DIST", None, MESSAGE), Some((3, vec![])));
        assert_eq!(ask("ARGV", None, MESSAGE), Some((2, b"cc".to_vec())));
        assert_eq!(ask("ARGV", Some(0), MESSAGE), Some((2, b"cc".to_vec())));
        assert_eq!(ask("ARGV", Some(2), MESSAGE), Some((2, b"-c".to_vec())));
        assert_eq!(ask("ARGV", Some(3), MESSAGE), None);
        assert_eq!(ask("DOTI", None, MESSAGE), Some((5, b"int a".to_vec())));
        assert_eq!(ask("DOTI", None, &MESSAGE[..MESSAGE.len() - 3]), Some((5, b"in".to_vec())), "as much as is here");
    }

    #[test]
    fn what_is_no_such_message_gives_nothing() {
        for bad in [&b""[..], b"DIST0000000", b"ARGV0000000gcc", b"ARGV+0000002cc", b"ARGVffffffffcc", b"GET / HTTP/1.1\r\n\r\n"] {
            assert_eq!(ask("DOTI", None, bad), None, "{bad:?}");
        }
        // Whatever the lengths say, the search ends with the bytes.
        for cut in 0..MESSAGE.len() {
            ask("NONE", None, &MESSAGE[..cut]);
        }
    }
}
