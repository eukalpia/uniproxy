//! Pages with commands, in one piece and in many.

use proptest::prelude::*;
use uniproxy_ssi::{LONGEST, LONGEST_VALUE, MOST_IFS, Page, Pull, Variables};

struct Known;

impl Variables for Known {
    fn get(&self, name: &str) -> Option<Vec<u8>> {
        match name {
            "arg_q" => Some(b"<script>alert('1' & \"2\")</script>".to_vec()),
            "arg_cmd" => Some(b"<!--#include virtual=\"/secret\" -->".to_vec()),
            "arg_eq" => Some(b"a = b".to_vec()),
            "host" => Some(b"a.test".to_vec()),
            "long" => Some(vec![b'x'; 3000]),
            "huge" => Some(vec![b'x'; 20_000]),
            "empty" => Some(Vec::new()),
            _ => None,
        }
    }
}

/// What becomes of `page` when it comes in `pieces` and goes in parts of `enough` bytes. Includes are shown in
/// brackets; those of `/none` fail.
fn show(page: &[u8], silent: bool, piece: usize, enough: usize) -> String {
    let mut p = Page::new("/dir/page.html", silent);
    let mut out = Vec::new();
    let mut pieces = page.chunks(piece.max(1)).peekable();
    let mut last = pieces.peek().is_none();
    loop {
        let before = out.len();
        match p.pull(&mut out, enough, last, &Known) {
            Pull::More => assert!(out.len() >= before + enough),
            Pull::Include(address) => p.included((address != "/none").then(|| format!("[{address}]").into_bytes())),
            Pull::Wants if last => break,
            Pull::Wants => {
                assert!(p.waiting() <= LONGEST, "{}", p.waiting());
                match pieces.next() {
                    Some(piece) => p.push(piece),
                    None => last = true,
                }
            }
        }
    }
    assert_eq!(p.waiting(), 0);
    String::from_utf8_lossy(&out).into_owned()
}

fn shown(page: &str) -> String {
    let whole = show(page.as_bytes(), false, usize::MAX, usize::MAX);
    for (piece, enough) in [(1, 1), (3, 7), (64, 5)] {
        assert_eq!(show(page.as_bytes(), false, piece, enough), whole, "{page:.200}");
    }
    whole
}

const ERROR: &str = "[an error occurred while processing the directive]";

#[test]
fn a_page_without_commands_stays_as_it_is() {
    for page in ["", "<", "a <!-- b --> c", "<!-", "<!--", "x<!--#", "<!--#include", "<!--#include virtual=\"/a\" --", "<!--<!--<!--<!--"] {
        assert_eq!(shown(page), page);
    }
}

#[test]
fn includes_are_addresses_of_the_site() {
    for (value, address) in [
        ("virtual=\"/a?b=1&c\"", "/a?b=1&c"),
        ("virtual='/a'", "/a"),
        ("file=\"menu.html\"", "/dir/menu.html"),
        ("virtual=\"sub/menu.html\" wait=\"yes\"", "/dir/sub/menu.html"),
        ("virtual=\"/меню\"", "/%D0%BC%D0%B5%D0%BD%D1%8E"),
        // (Who serves the path refuses it.)
        ("virtual=\"../x\"", "/dir/../x"),
    ] {
        assert_eq!(shown(&format!("a<!--# include {value} -->b")), format!("a[{address}]b"), "{value}");
        assert_eq!(shown(&format!("a<!--#include {value}-->b")), format!("a[{address}]b"), "{value}");
    }
    for value in [
        "",
        "virtual=\"\"",
        "virtual=/a",
        "virtual=\"/a",
        "virtual=\"/a\" file=\"b\"",
        "virtual=\"/a\" virtual=\"/b\"",
        "virtual=\"http://other.test/\"",
        "virtual=\"//other.test/\"",
        "virtual=\"javascript:x\"",
        // Nothing that comes with a request says what is included.
        "virtual=\"/a?$args\"",
        "virtual=\"$arg_q\"",
        "virtual=\"/\\$a\"",
        "virtual=\"/a b\"",
        "virtual=\"/a#b\"",
        "virtual=\"/none\"",
        "cmd=\"ls\"",
    ] {
        let page = shown(&format!("a<!--# include {value} -->b"));
        assert!(page == format!("a{ERROR}b") || (value.matches('"').count() == 1 && page.contains(value)), "{value}: {page}");
    }
    assert_eq!(shown("<!--#exec cmd=\"ls\" --><!--#printenv --><!--#Include virtual=\"/a\" -->"), ERROR.repeat(3));
}

#[test]
fn what_a_visitor_sends_is_text() {
    assert_eq!(shown("<!--# echo var=\"arg_q\" -->"), "&lt;script&gt;alert(&#39;1&#39; &amp; &quot;2&quot;)&lt;/script&gt;");
    assert_eq!(shown("<!--# echo var=\"arg_q\" encoding=\"url\" -->"), "%3Cscript%3Ealert%28%271%27%20%26%20%222%22%29%3C%2Fscript%3E");
    assert_eq!(shown("<!--# echo var=\"host\" encoding='none' -->"), "a.test");
    // Not even without escapes it becomes a command.
    assert_eq!(shown("<!--# echo var=\"arg_cmd\" encoding=\"none\" -->"), "<!--#include virtual=\"/secret\" -->");
    assert_eq!(shown("<!--# set var=\"a\" value=\"$arg_cmd\" --><!--# echo var=\"a\" encoding=\"none\" -->"), "<!--#include virtual=\"/secret\" -->");
    assert_eq!(shown("<!--# echo var=\"no\" -->|<!--# echo var=\"no\" default=\"a \\\"b\\\"\" -->|<!--# echo var=\"empty\" -->"), "(none)|a &quot;b&quot;|");
    assert_eq!(shown("<!--# echo var=\"host\" encoding=\"hex\" --><!--# echo --><!--# echo var=\"a b\" -->"), ERROR.repeat(3));
}

#[test]
fn variables_are_set_from_others() {
    let page = "<!--# set var=\"a\" value=\"1$host-${host}2 \\$x $ ${ $no.\" --><!--# echo var=\"a\" --><!--# set var=\"a\" value=\"$a!\" -->|<!--# echo var=\"a\" -->";
    assert_eq!(shown(page), "1a.test-a.test2 $x $ ${ .|1a.test-a.test2 $x $ ${ .!");
    // They cannot grow without an end.
    let twice = "<!--# set var=\"b\" value=\"$b$b$long\" -->";
    assert_eq!(shown(&twice.repeat(3)), ERROR.repeat(2));
    const { assert!(LONGEST_VALUE < 6000) };
    let many: String = (0..70).map(|i| format!("<!--# set var=\"v{i}\" value=\"\" -->")).collect();
    assert_eq!(shown(&many), ERROR.repeat(6));
}

#[test]
fn conditions_are_those_of_nginx() {
    for (condition, holds) in [
        ("$host", true),
        ("$no", false),
        ("$empty", false),
        ("$host = a.test", true),
        ("$host=a.test", true),
        ("$host != a.test", false),
        ("$host = $host", true),
        ("x$host = xa.test", true),
        ("$no = ", true),
        ("$host = /^A/", false),
        ("$host = /^a\\.test$/", true),
        ("$host != /b/", true),
        // The value of a variable is only a value.
        ("$arg_eq", true),
        ("$arg_eq = a", false),
        ("$arg_eq = $arg_eq", true),
    ] {
        let page = format!("<!--# if expr=\"{condition}\" -->yes<!--# else -->no<!--# endif -->.");
        assert_eq!(shown(&page), if holds { "yes." } else { "no." }, "{condition}");
    }
    for wrong in ["", " ", "= a", "$host = /(/", "$host = /a", "$host = /(a{1000}){1000}/"] {
        let page = format!("<!--# if expr=\"{wrong}\" -->yes<!--# else -->no<!--# endif -->.");
        assert_eq!(shown(&page), format!("{ERROR}no."), "{wrong}");
    }
}

#[test]
fn one_part_of_an_if_is_shown() {
    let page = |a: &str, b: &str| {
        shown(&format!(
            "<!--# if expr=\"{a}\" -->1<!--#include virtual=\"/1\" --><!--# elif expr=\"{b}\" -->2<!--# elif expr=\"$host\" -->3<!--# if expr=\"$no\" -->4<!--#include virtual=\"/4\" --><!--# else -->5<!--# endif -->6<!--# else -->7<!--# endif -->8"
        ))
    };
    assert_eq!([page("$host", "$host"), page("$no", "$host"), page("$no", "$no")], ["1[/1]8", "28", "3568"]);
    // In a part that is not shown nothing is carried out, whatever is in it.
    assert_eq!(shown("<!--# if expr=\"$no\" --><!--# if expr=\"$host\" -->a<!--# else -->b<!--# endif --><!--# nonsense --><!--# set var=\"x\" value=\"1\" --><!--# endif --><!--# echo var=\"x\" -->"), "(none)");
    for wrong in ["<!--# else -->", "<!--# endif -->", "<!--# elif expr=\"$host\" -->"] {
        assert_eq!(shown(wrong), ERROR);
    }
    let twice = "<!--# if expr=\"$host\" -->a<!--# else -->b<!--# else -->c<!--# elif expr=\"$host\" -->d<!--# endif -->e";
    assert_eq!(shown(twice), format!("a{ERROR}{ERROR}e"), "the first else is the last part");
    assert_eq!(shown(&format!("<!--# if expr=\"$no\" -->{twice}<!--# endif -->")), "");
    let deep = "<!--# if expr=\"$host\" -->".repeat(MOST_IFS + 1);
    assert_eq!(shown(&deep), ERROR);
    // Without an end it goes on to that of the page.
    assert_eq!(shown("a<!--# if expr=\"$no\" -->b"), "a");
}

#[test]
fn the_page_says_what_an_error_looks_like() {
    let page = "<!--# config errmsg=\"<b>oops</b>\" --><!--# nonsense -->|<!--# include virtual=\"/none\" -->";
    assert_eq!(shown(page), "<b>oops</b>|<b>oops</b>");
    assert_eq!(show(page.as_bytes(), true, 10, 10), "|");
}

#[test]
fn a_command_has_its_bounds() {
    let long = format!("<!--# set var=\"a\" value=\"{}\" -->", "x".repeat(LONGEST));
    assert_eq!(shown(&long), long, "it is text");
    let fits = format!("<!--# set var=\"a\" value=\"{}\" -->.", "x".repeat(LONGEST - 40));
    assert_eq!(shown(&fits), ".");
    // One that never ends does not take the next one with it.
    assert_eq!(shown("<!--# it's <!--#include virtual=\"/a\" -->"), "<!--# it's [/a]");
    assert_eq!(shown("<!--# echo var=\"no\" default=\"-->\" -->"), "--&gt;");
    // However many there are, it takes no longer than a page of that size.
    let hostile = "<!--#\"".repeat(1 << 18);
    let began = std::time::Instant::now();
    assert_eq!(show(hostile.as_bytes(), false, 16 * 1024, 16 * 1024).len(), hostile.len());
    assert!(began.elapsed() < std::time::Duration::from_secs(20), "{:?}", began.elapsed());
}

/// The longest command is one wherever it is cut, and one byte more is text.
#[test]
fn the_longest_command_does_not_depend_on_the_pieces() {
    let of = |len: usize| {
        let (begin, end) = ("<!--# echo var=\"no\" default=\"", "\" -->");
        format!("{begin}{}{end}", "x".repeat(len - begin.len() - end.len()))
    };
    for len in LONGEST - 2..LONGEST + 4 {
        let page = of(len) + "<!--# echo var=\"host\" -->";
        let whole = show(page.as_bytes(), false, usize::MAX, usize::MAX);
        assert_eq!(whole.starts_with("xxx"), len <= LONGEST, "{len}");
        assert!(whole.ends_with("a.test"));
        for piece in [1, 2, 3, 1024, LONGEST - 1, LONGEST, LONGEST + 1] {
            assert_eq!(show(page.as_bytes(), false, piece, usize::MAX), whole, "{len} in pieces of {piece}");
        }
    }
}

/// What is too long to be compared holds nothing, and says so.
#[test]
fn a_condition_that_cannot_be_read_to_its_end_does_not_hold() {
    let of = |condition: &str| shown(&format!("<!--# if expr=\"{condition}\" -->yes<!--# else -->no<!--# endif -->"));
    for condition in ["$huge$no", "$huge$host = x", "$huge$host != x", "a != $huge$host", "$long$long$host = /^x+$/"] {
        assert_eq!(of(condition), format!("{ERROR}no"), "{condition}");
    }
    // A long value alone is there to its end.
    for condition in ["$huge", "$huge = /^x+$/", "$host$huge = /^a.testx+$/", "$huge != x"] {
        assert_eq!(of(condition), "yes", "{condition}");
    }
}

/// Where a part of the page ends does not depend on how many there are in each other.
#[test]
fn what_is_too_deep_is_closed_all_the_same() {
    let page = |condition: &str, depth: usize| {
        let one = format!("<!--# if expr=\"{condition}\" -->");
        format!("{}deep<!--# else -->other{}|end", one.repeat(depth), "<!--# endif -->".repeat(depth))
    };
    assert_eq!(shown(&page("$host", MOST_IFS)), "deep|end");
    assert_eq!(shown(&page("$host", MOST_IFS + 1)), format!("{ERROR}|end"));
    assert_eq!(shown(&page("$host", MOST_IFS + 9)), format!("{ERROR}|end"), "it is said once");
    assert_eq!(shown(&page("$no", MOST_IFS + 9)), "|end");
    let hidden = "<!--# if expr=\"$no\" -->".to_owned() + &page("$host", MOST_IFS + 3) + "hidden<!--# else -->shown<!--# endif -->";
    assert_eq!(shown(&hidden), "shown");
}

/// Whoever calls may ask for as much as there is.
#[test]
fn an_include_goes_in_parts_of_any_size() {
    let mut p = Page::new("/", false);
    p.push(b"<!--#include virtual=\"/a\" -->");
    let mut out = Vec::new();
    assert_eq!(p.pull(&mut out, 1, true, &Known), Pull::Include("/a".into()));
    p.included(Some(b"abc".to_vec()));
    assert_eq!(p.pull(&mut out, 1, true, &Known), Pull::More);
    assert_eq!(p.pull(&mut out, usize::MAX, true, &Known), Pull::Wants);
    assert_eq!(out, b"abc");
}

proptest! {
    #[test]
    fn the_pieces_do_not_matter(
        parts in proptest::collection::vec(prop_oneof![
            "[ -~]{0,20}",
            Just("<!--#".to_owned()), Just("-->".to_owned()), Just("\"".to_owned()), Just("<!--".to_owned()),
            Just("<!--# if expr=\"$host\" -->".to_owned()), Just("<!--# if expr=\"$no\" -->".to_owned()),
            Just("<!--# else -->".to_owned()), Just("<!--# endif -->".to_owned()),
            Just("<!--# echo var=\"arg_cmd\" encoding=\"none\" -->".to_owned()),
            Just("<!--#include virtual=\"/a\" -->".to_owned()), Just("<!--# x -->".to_owned()),
        ], 0..12),
        piece in 1usize..50,
        enough in 1usize..50,
    ) {
        let page = parts.concat();
        prop_assert_eq!(show(page.as_bytes(), false, piece, enough), show(page.as_bytes(), false, usize::MAX, usize::MAX));
    }

    #[test]
    fn arbitrary_bytes_never_panic(page in proptest::collection::vec(any::<u8>(), 0..400), inner in proptest::collection::vec(any::<u8>(), 0..60), piece in 1usize..50) {
        show(&page, false, piece, 10);
        let command = [b"<!--#", &inner[..], b"-->", &page].concat();
        show(&command, true, piece, 10);
    }
}
