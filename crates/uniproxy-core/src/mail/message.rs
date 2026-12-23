//! The text of an alert mail: headers and body, with CRLF line ends.

use std::time::{SystemTime, UNIX_EPOCH};

/// Longest text of an alert. A reason is short; a longer one is cut, so that no header line grows
/// past the 998 bytes that RFC 5322 allows.
const MAX_TEXT: usize = 512;

const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// One mail as it waits in a queue: what it says, and when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outgoing {
    pub from: String,
    pub to: Vec<String>,
    /// The name in `EHLO` and in `Message-ID`.
    pub hostname: String,
    /// Seconds since the epoch, when the alert was made.
    pub when: i64,
    /// Numbers the messages of this process: a `Message-ID` is unique per process.
    pub seq: u64,
    pub text: String,
}

/// The message: `From`, `To`, `Date`, `Subject`, `Message-ID`, an empty line, and the text.
pub fn build(a: &Outgoing) -> Vec<u8> {
    let text = clean(&a.text);
    let mut out = String::with_capacity(text.len() + 256);
    out.push_str(&format!("From: {}\r\n", a.from));
    out.push_str(&format!("To: {}\r\n", a.to.join(", ")));
    out.push_str(&format!("Date: {}\r\n", rfc2822(a.when)));
    out.push_str(&format!("Subject: {}\r\n", header_text(&format!("[UniProxy Alert] {text}"))));
    out.push_str(&format!("Message-ID: <{}.{}@{}>\r\n", a.when, a.seq, a.hostname));
    out.push_str("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n");
    out.push_str("\r\n");
    out.push_str(&text);
    out.push_str("\r\n");
    out.into_bytes()
}

/// Longest encoded word of a header (RFC 2047, section 2).
const MAX_WORD: usize = 75;

/// The text of a header: as it is when it is ASCII, else as encoded words (RFC 2047, the `Q`
/// encoding), one on each line. A character is never split between two words.
fn header_text(s: &str) -> String {
    if s.is_ascii() {
        return s.to_string();
    }
    const START: &str = "=?utf-8?Q?";
    let mut out = String::from(START);
    let mut length = START.len();
    let mut bytes = [0; 4];
    for c in s.chars() {
        let mut coded = String::new();
        match c {
            ' ' => coded.push('_'),
            _ if c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '/' | ',') => coded.push(c),
            _ => c.encode_utf8(&mut bytes).bytes().for_each(|b| coded.push_str(&format!("={b:02X}"))),
        }
        if length + coded.len() + "?=".len() > MAX_WORD {
            out.push_str("?=\r\n ");
            out.push_str(START);
            length = START.len();
        }
        length += coded.len();
        out.push_str(&coded);
    }
    out + "?="
}

/// Turns control characters into spaces and cuts the text to `MAX_TEXT` bytes, on a character.
pub fn clean(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(MAX_TEXT));
    for c in s.chars() {
        if out.len() + c.len_utf8() > MAX_TEXT {
            break;
        }
        out.push(if c.is_control() { ' ' } else { c });
    }
    out
}

/// The time as RFC 2822 writes it, in UTC: `Wed, 23 Dec 2026 10:00:00 +0000`.
pub fn rfc2822(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil(days);
    let weekday = DAYS[days.rem_euclid(7) as usize];
    format!(
        "{weekday}, {d:02} {} {y} {:02}:{:02}:{:02} +0000",
        MONTHS[(m - 1) as usize],
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Year, month (1-12) and day of a day count since 1970-01-01 (Howard Hinnant's algorithm).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// Seconds since the epoch, now.
pub fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}
