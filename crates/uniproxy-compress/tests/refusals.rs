//! Every case in which HAProxy's `flt_http_comp.c` leaves a response uncompressed, plus the
//! framing and media-type rules this crate adds on top. Each refusal is paired with a control
//! that changes only that one field, so a failure points at the rule, not at the fixture.

use crate::common;

use common::Exchange;
use uniproxy_compress::{Algo, Policy};

fn compresses(ex: &Exchange) -> bool {
    ex.run(&Policy::default()).is_some()
}

fn baseline() -> Exchange {
    let ex = Exchange::ok();
    assert!(compresses(&ex), "baseline must compress");
    ex
}

// ---- request side (flt_http_comp.c: select_compression_request_header, HTTP/1.1 rule) ----

#[test]
fn head_request_is_not_compressed() {
    let mut ex = baseline();
    ex.head = true;
    assert!(!compresses(&ex));
}

#[test]
fn http10_request_is_not_compressed() {
    let mut ex = baseline();
    ex.req_http11 = false;
    assert!(!compresses(&ex));
}

#[test]
fn request_without_accept_encoding_is_not_compressed() {
    let ex = Exchange::ok().no_accept_encoding();
    assert!(!compresses(&ex));
}

#[test]
fn legacy_mozilla4_user_agent_is_not_compressed() {
    for ua in [
        "Mozilla/4.0",
        "Mozilla/4.0 (compatible; Netscape 4.79)",
        "Mozilla/4.0 (compatible; MSIE 5.5; Windows 98)",
        "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.0)",
        "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)",
    ] {
        let ex = Exchange::ok().user_agent(ua);
        assert!(!compresses(&ex), "UA must not be compressed: {ua}");
    }
}

#[test]
fn known_good_legacy_user_agents_are_compressed() {
    for ua in [
        "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1; SV1)",
        "Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.0)",
        "Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)",
    ] {
        let ex = Exchange::ok().user_agent(ua);
        assert!(compresses(&ex), "UA must be compressed: {ua}");
    }
}

#[test]
fn modern_user_agents_are_compressed() {
    let ex = Exchange::ok().user_agent("Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0");
    assert!(compresses(&ex));
}

// ---- status (flt_http_comp.c: status is 200, 201, 202 or 203 only) ----

#[test]
fn only_200_to_203_are_compressed() {
    for status in [200u16, 201, 202, 203] {
        let mut ex = baseline();
        ex.status = status;
        assert!(compresses(&ex), "status {status} must compress");
    }
    for status in [100u16, 101, 204, 206, 301, 302, 304, 400, 404, 500, 503] {
        let mut ex = baseline();
        ex.status = status;
        assert!(!compresses(&ex), "status {status} must not compress");
    }
}

#[test]
fn http10_response_is_not_compressed() {
    let mut ex = baseline();
    ex.resp_http11 = false;
    assert!(!compresses(&ex));
}

// ---- Content-Encoding already present ----

#[test]
fn response_with_content_encoding_is_not_compressed() {
    for value in ["gzip", "br", "deflate", "identity", "GZIP"] {
        let ex = baseline().add_resp("Content-Encoding", value);
        assert!(!compresses(&ex), "Content-Encoding: {value}");
    }
}

#[test]
fn content_encoding_in_a_second_line_is_not_compressed() {
    let ex = baseline()
        .add_resp("Content-Encoding", "gzip")
        .add_resp("Content-Encoding", "gzip");
    assert!(!compresses(&ex));
}

// ---- Cache-Control: no-transform ----

#[test]
fn no_transform_is_not_compressed() {
    for value in [
        "no-transform",
        "public, no-transform",
        "no-transform, max-age=60",
        "max-age=60,no-transform",
        "NO-TRANSFORM",
        "  No-Transform  ",
        "private=\"x, no-transform\"",
    ] {
        let ex = baseline().add_resp("Cache-Control", value);
        assert!(!compresses(&ex), "Cache-Control: {value}");
    }
}

#[test]
fn no_transform_in_a_second_cache_control_line_is_not_compressed() {
    let ex = baseline()
        .add_resp("Cache-Control", "max-age=60")
        .add_resp("Cache-Control", "no-transform");
    assert!(!compresses(&ex));
}

#[test]
fn cache_control_without_no_transform_is_compressed() {
    let ex = baseline()
        .add_resp("Cache-Control", "max-age=60")
        .add_resp("Cache-Control", "public, must-revalidate");
    assert!(compresses(&ex));
}

// ---- ETag (strong becomes weak; malformed or multiple ETags are refused) ----

#[test]
fn strong_and_weak_etags_are_compressed() {
    for value in [
        "\"abc\"",
        "W/\"abc\"",
        "\"\"",
        "\"a-b_c.d!#$%&'()*+,/:;<=>?@[]^`{|}~\"",
    ] {
        let ex = baseline().add_resp("ETag", value);
        assert!(compresses(&ex), "ETag: {value}");
    }
}

#[test]
fn malformed_etags_are_not_compressed() {
    for value in [
        "abc",
        "W/abc",
        "W\"abc\"",
        "\"unterminated",
        "\"a\"b\"",
        "\"a b\"",
        "\"a\tb\"",
        "w/\"abc\"",
        "\"\u{1}\"",
        "",
    ] {
        let ex = baseline().add_resp("ETag", value);
        assert!(!compresses(&ex), "malformed ETag: {value:?}");
    }
}

#[test]
fn multiple_etags_are_not_compressed() {
    let ex = baseline()
        .add_resp("ETag", "\"a\"")
        .add_resp("ETag", "\"a\"");
    assert!(!compresses(&ex));
}

// ---- framing: Content-Length or a final chunked Transfer-Encoding is required ----

#[test]
fn response_without_length_or_chunked_is_not_compressed() {
    let ex = baseline().without_resp("Content-Length");
    assert!(!compresses(&ex));
}

#[test]
fn chunked_response_is_compressed_regardless_of_min_size() {
    let ex = baseline()
        .without_resp("Content-Length")
        .add_resp("Transfer-Encoding", "chunked");
    assert_eq!(ex.run(&Policy::default()), Some(Algo::Brotli));
}

#[test]
fn chunked_must_be_the_last_transfer_coding() {
    let ex = baseline()
        .without_resp("Content-Length")
        .add_resp("Transfer-Encoding", "chunked, gzip");
    assert!(!compresses(&ex));

    let ex = baseline()
        .without_resp("Content-Length")
        .add_resp("Transfer-Encoding", "gzip");
    assert!(!compresses(&ex));
}

#[test]
fn gzip_then_chunked_is_compressed() {
    let ex = baseline()
        .without_resp("Content-Length")
        .add_resp("Transfer-Encoding", "gzip, chunked");
    assert!(compresses(&ex));
}

#[test]
fn content_length_with_transfer_encoding_is_ambiguous_and_refused() {
    let ex = baseline().add_resp("Transfer-Encoding", "chunked");
    assert!(!compresses(&ex));
}

#[test]
fn content_length_must_be_plain_digits() {
    for value in [
        "abc",
        "-1",
        "",
        "+5",
        "4096 ",
        "0x10",
        "1e3",
        "99999999999999999999999",
    ] {
        let ex = baseline().replace_resp("Content-Length", value);
        assert!(!compresses(&ex), "Content-Length: {value:?}");
    }
}

#[test]
fn duplicate_content_length_must_agree() {
    let ex = baseline().add_resp("Content-Length", "4097");
    assert!(!compresses(&ex));

    let ex = baseline().add_resp("Content-Length", "4096");
    assert!(compresses(&ex));
}

// ---- minimum size (flt_http_comp.c: minsize-res, default here 1024) ----

#[test]
fn body_below_min_size_is_not_compressed() {
    let ex = baseline().replace_resp("Content-Length", "1023");
    assert!(!compresses(&ex));
    let ex = baseline().replace_resp("Content-Length", "0");
    assert!(!compresses(&ex));
}

#[test]
fn body_at_min_size_is_compressed() {
    let ex = baseline().replace_resp("Content-Length", "1024");
    assert!(compresses(&ex));
}

#[test]
fn min_size_is_configurable() {
    let ex = baseline().replace_resp("Content-Length", "100");
    let policy = Policy {
        min_size: 0,
        ..Policy::default()
    };
    assert_eq!(ex.run(&policy), Some(Algo::Brotli));
}

#[test]
fn empty_body_is_never_compressed_even_at_min_size_zero() {
    let policy = Policy {
        min_size: 0,
        requests: Some(Algo::Gzip),
        ..Policy::default()
    };
    let ex = baseline().replace_resp("Content-Length", "0");
    assert_eq!(ex.run(&policy), None);
    let headers = [uniproxy_compress::Header::new(b"content-type", b"text/plain")];
    assert_eq!(policy.for_request(&headers, Some(0)), None);
    assert_eq!(policy.for_request(&headers, Some(1)), Some(Algo::Gzip));
}

// ---- media types (flt_http_comp.c: no multipart; only listed types; no Content-Type = no) ----

#[test]
fn multipart_is_not_compressed() {
    for value in [
        "multipart/byteranges; boundary=x",
        "multipart/form-data",
        "MULTIPART/mixed",
    ] {
        let ex = baseline().replace_resp("Content-Type", value);
        assert!(!compresses(&ex), "Content-Type: {value}");
    }
}

#[test]
fn missing_content_type_is_not_compressed() {
    let ex = baseline().without_resp("Content-Type");
    assert!(!compresses(&ex));
}

#[test]
fn duplicate_content_type_is_not_compressed() {
    let ex = baseline().add_resp("Content-Type", "text/html");
    assert!(!compresses(&ex));
}

#[test]
fn default_media_types_are_compressed_with_parameters_and_case() {
    for value in [
        "text/html",
        "text/html; charset=utf-8",
        "TEXT/HTML;charset=UTF-8",
        "text/plain",
        "text/css",
        "text/javascript",
        "application/json",
        "application/json; charset=utf-8",
        "application/javascript",
        "application/x-javascript",
        "application/xml",
        "application/wasm",
        "image/svg+xml",
        "image/svg+xml; charset=utf-8",
    ] {
        let ex = baseline().replace_resp("Content-Type", value);
        assert!(compresses(&ex), "Content-Type: {value}");
    }
}

#[test]
fn images_video_audio_and_archives_are_never_compressed() {
    for value in [
        "image/png",
        "image/jpeg",
        "image/gif",
        "image/webp",
        "image/avif",
        "image/svg+xml-compressed",
        "video/mp4",
        "audio/mpeg",
        "application/zip",
        "application/gzip",
        "application/x-gzip",
        "application/x-bzip2",
        "application/x-xz",
        "application/zstd",
        "application/x-7z-compressed",
        "application/x-rar-compressed",
        "font/woff2",
        "font/woff",
        "application/pdf",
        "application/octet-stream",
    ] {
        let ex = baseline().replace_resp("Content-Type", value);
        assert!(!compresses(&ex), "Content-Type: {value}");
    }
}

#[test]
fn hard_deny_wins_over_policy_list() {
    let policy = Policy {
        content_types: vec!["image/png".into(), "*/*".into()],
        ..Policy::default()
    };
    let ex = baseline().replace_resp("Content-Type", "image/png");
    assert_eq!(ex.run(&policy), None);
    let ex = baseline().replace_resp("Content-Type", "video/mp4");
    assert_eq!(ex.run(&policy), None);
}

#[test]
fn text_event_stream_is_never_compressed_by_default() {
    let ex = baseline().replace_resp("Content-Type", "text/event-stream");
    assert!(!compresses(&ex));
    let ex = baseline().replace_resp("Content-Type", "Text/Event-Stream; charset=utf-8");
    assert!(!compresses(&ex));
}

#[test]
fn text_event_stream_can_be_enabled_explicitly() {
    let policy = Policy {
        compress_event_stream: true,
        ..Policy::default()
    };
    let ex = baseline().replace_resp("Content-Type", "text/event-stream");
    assert_eq!(ex.run(&policy), Some(Algo::Brotli));
}

#[test]
fn custom_content_type_list_replaces_the_default_list() {
    let policy = Policy {
        content_types: vec!["application/pdf".into(), "application/x-custom".into()],
        ..Policy::default()
    };
    let ex = baseline().replace_resp("Content-Type", "application/pdf");
    assert_eq!(ex.run(&policy), Some(Algo::Brotli));
    let ex = baseline().replace_resp("Content-Type", "application/x-custom");
    assert_eq!(ex.run(&policy), Some(Algo::Brotli));
    let ex = baseline().replace_resp("Content-Type", "text/html");
    assert_eq!(ex.run(&policy), None);
    // Two slashes is not a media type at all.
    let ex = baseline().replace_resp("Content-Type", "application/x-custom/thing");
    assert_eq!(ex.run(&policy), None);
}

#[test]
fn wildcard_type_list_matches_subtypes() {
    let policy = Policy {
        content_types: vec!["text/*".into()],
        ..Policy::default()
    };
    let ex = baseline().replace_resp("Content-Type", "text/csv");
    assert_eq!(ex.run(&policy), Some(Algo::Brotli));
    let ex = baseline().replace_resp("Content-Type", "application/json");
    assert_eq!(ex.run(&policy), None);
}

#[test]
fn unlisted_type_is_not_compressed_under_custom_list() {
    let policy = Policy {
        content_types: vec!["application/pdf".into()],
        ..Policy::default()
    };
    let ex = baseline();
    assert_eq!(ex.run(&policy), None);
}
