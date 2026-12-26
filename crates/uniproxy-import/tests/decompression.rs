//! `decompression`, the rest of `compression`, and the filters that only name them, as haproxy.cfg
//! gives them, and what the importer writes for them.

use crate::common::*;
use uniproxy_config::model::{ByteSize, CompressAlgo, Decompress, Opening};

/// A frontend with `front` lines, and one backend `app` with `back` lines, both used by `a.example.com`.
/// The frontend's own lines start at line 4, the backend's at line 8 + the frontend's count.
fn site_src(front: &str, back: &str) -> String {
    format!(
        "frontend web\n    bind :8080\n    mode http\n{front}    acl h hdr(host) -i a.example.com\n    use_backend app if h\nbackend app\n    mode http\n{back}    server s1 10.0.0.1:8080\n"
    )
}

fn decompress_of(front: &str, back: &str) -> Option<Decompress> {
    let (cfg, _) = ok(&site_src(front, back));
    site(&cfg, "a.example.com").decompress.clone()
}

fn dec(request: Opening, response: Opening, algorithms: &[CompressAlgo]) -> Decompress {
    Decompress { request, response, algorithms: algorithms.to_vec(), max_ratio: Some(100) }
}

// decompression -------------------------------------------------------------------------------

#[test]
fn request_and_response_directions_map_to_the_site() {
    let d = decompress_of(
        "    decompression mode-req auto\n    decompression algo-req gzip deflate\n",
        "    decompression mode-res always\n    decompression algo-res gzip deflate\n",
    );
    assert_eq!(d, Some(dec(Opening::Auto, Opening::Always, &[CompressAlgo::Gzip, CompressAlgo::Deflate])));
}

#[test]
fn raw_deflate_is_deflate_and_the_warning_says_the_max_ratio() {
    let src = site_src("    decompression mode-req auto\n    decompression algo-req raw-deflate\n", "");
    let (cfg, diags) = ok(&src);
    assert_eq!(site(&cfg, "a.example.com").decompress, Some(dec(Opening::Auto, Opening::Off, &[CompressAlgo::Deflate])));
    assert!(has_warning(&diags, 4, "max_ratio: 100"), "{diags:#?}");
}

#[test]
fn only_the_direction_that_is_on_says_the_algorithms() {
    // The response side is off: its list does not matter, and the request side's list is the site's.
    let d = decompress_of("    decompression mode-req auto\n    decompression algo-req gzip\n", "    decompression mode-res none\n    decompression algo-res deflate\n");
    assert_eq!(d, Some(dec(Opening::Auto, Opening::Off, &[CompressAlgo::Gzip])));
}

#[test]
fn both_directions_on_with_different_lists_is_an_error_at_the_backend() {
    let diags = fail(&site_src(
        "    decompression mode-req auto\n    decompression algo-req gzip\n",
        "    decompression mode-res auto\n    decompression algo-res deflate\n",
    ));
    assert!(has_error(&diags, 10, "algo-req и algo-res разные"), "{diags:#?}");
}

#[test]
fn a_mode_without_algorithms_opens_nothing_as_in_haproxy() {
    let (cfg, diags) = ok(&site_src("    decompression mode-req auto\n", ""));
    assert_eq!(site(&cfg, "a.example.com").decompress, None);
    assert!(has_warning(&diags, 4, "ничего не распаковывает"), "{diags:#?}");
}

#[test]
fn no_mode_means_nothing_even_with_algorithms() {
    let (cfg, _) = ok(&site_src("    decompression algo-req gzip\n", ""));
    assert_eq!(site(&cfg, "a.example.com").decompress, None);
}

#[test]
fn uslz_auto_and_unknown_algorithms_are_errors_with_their_line() {
    let d = fail(&site_src("    decompression algo-req uslz-auto\n", ""));
    assert!(has_error(&d, 4, "uslz-auto не переносится"), "{d:#?}");
    let d = fail(&site_src("    decompression algo-req br\n", ""));
    assert!(has_error(&d, 4, "\"br\" не переносится"), "{d:#?}");
}

#[test]
fn the_modes_are_none_auto_and_always_only() {
    let d = fail(&site_src("    decompression mode-req sometimes\n", ""));
    assert!(has_error(&d, 4, "sometimes"), "{d:#?}");
}

#[test]
fn algo_req_in_a_backend_and_algo_res_in_a_frontend_are_errors() {
    let d = fail(&site_src("", "    decompression algo-req gzip\n"));
    assert!(has_error(&d, 8, "не допускается в секции backend"), "{d:#?}");
    let d = fail(&site_src("    decompression mode-res auto\n", ""));
    assert!(has_error(&d, 4, "не допускается в секции frontend"), "{d:#?}");
}

#[test]
fn defaults_reach_the_frontend_and_are_skipped_in_the_backend() {
    let src = format!(
        "defaults\n    mode http\n    decompression mode-req auto\n    decompression mode-res auto\n    decompression algo-req gzip\n    decompression algo-res gzip\n{}",
        site_src("", "")
    );
    let (cfg, _) = ok(&src);
    assert_eq!(site(&cfg, "a.example.com").decompress, Some(dec(Opening::Auto, Opening::Auto, &[CompressAlgo::Gzip])));
}

#[test]
fn a_frontend_mode_none_switches_off_what_the_defaults_say() {
    let src = format!(
        "defaults\n    mode http\n    decompression mode-req auto\n    decompression algo-req gzip\n{}",
        site_src("    decompression mode-req none\n", "")
    );
    let (cfg, _) = ok(&src);
    assert_eq!(site(&cfg, "a.example.com").decompress, None);
}

#[test]
fn two_backends_with_different_response_decompression_is_an_error() {
    let src = "frontend web\n    bind :8080\n    mode http\n    acl h hdr(host) -i a.example.com\n    use_backend app if h\n    use_backend other if h\nbackend app\n    mode http\n    decompression mode-res auto\n    decompression algo-res gzip\n    server s1 10.0.0.1:8080\nbackend other\n    mode http\n    decompression mode-res always\n    decompression algo-res gzip\n    server s2 10.0.0.2:8080\n";
    let d = fail(src);
    assert!(has_error(&d, 14, "задана по-разному"), "{d:#?}");
}

#[test]
fn decompression_in_a_tcp_frontend_is_an_error() {
    let src = "frontend raw\n    bind :9000\n    mode tcp\n    decompression mode-req auto\n    decompression algo-req gzip\n    default_backend tapp\nbackend tapp\n    mode tcp\n    server s 10.0.0.2:9000\n";
    let d = fail(src);
    assert!(has_error(&d, 4, "mode tcp"), "{d:#?}");
}

// compression ---------------------------------------------------------------------------------

fn fe(extra: &str) -> String {
    site_src(extra, "")
}

#[test]
fn minsize_res_becomes_min_size_and_none_is_one_byte() {
    let (cfg, _) = ok(&fe("    compression algo gzip\n    compression minsize-res 2k\n"));
    assert_eq!(site(&cfg, "a.example.com").compress.as_ref().unwrap().min_size, ByteSize(2048));
    let (cfg, _) = ok(&fe("    compression algo gzip\n"));
    assert_eq!(site(&cfg, "a.example.com").compress.as_ref().unwrap().min_size, ByteSize(1), "HAProxy's default 0 is 1b here");
}

#[test]
fn algo_req_takes_its_first_name_and_says_the_rest_is_ignored() {
    let (cfg, diags) = ok(&fe("    compression algo gzip\n    compression algo-req br gzip\n"));
    let c = site(&cfg, "a.example.com").compress.clone().unwrap();
    assert_eq!(c.requests, Some(CompressAlgo::Brotli));
    assert_eq!(c.algorithms, [CompressAlgo::Gzip]);
    assert!(has_warning(&diags, 5, "берёт один алгоритм"), "{diags:#?}");
}

#[test]
fn type_req_and_type_must_agree_when_both_directions_compress() {
    let (cfg, _) = ok(&fe("    compression algo gzip\n    compression algo-req gzip\n    compression type text/html\n    compression type-req text/html\n"));
    assert_eq!(site(&cfg, "a.example.com").compress.clone().unwrap().types, ["text/html"]);
    let d = fail(&fe("    compression algo gzip\n    compression algo-req gzip\n    compression type text/html\n    compression type-req text/plain\n"));
    assert!(has_error(&d, 4, "type-req и type-res разные"), "{d:#?}");
}

#[test]
fn minsize_req_and_minsize_res_must_agree_when_both_compress() {
    let d = fail(&fe("    compression algo gzip\n    compression algo-req gzip\n    compression minsize-req 1k\n    compression minsize-res 2k\n"));
    assert!(has_error(&d, 4, "minsize-req и minsize-res разные"), "{d:#?}");
    // Only responses compress: the request's size says nothing and is not compared.
    let (cfg, _) = ok(&fe("    compression algo gzip\n    compression minsize-req 1k\n    compression minsize-res 2k\n"));
    assert_eq!(site(&cfg, "a.example.com").compress.clone().unwrap().min_size, ByteSize(2048));
}

#[test]
fn direction_request_compresses_only_requests_and_the_emitter_says_algorithms_off() {
    let (cfg, _) = ok(&fe("    compression algo gzip\n    compression algo-req br\n    compression direction request\n"));
    let c = site(&cfg, "a.example.com").compress.clone().unwrap();
    assert!(c.algorithms.is_empty());
    assert_eq!(c.requests, Some(CompressAlgo::Brotli));
}

#[test]
fn direction_response_drops_the_request_side() {
    let (cfg, _) = ok(&fe("    compression algo gzip\n    compression algo-req br\n    compression direction response\n"));
    let c = site(&cfg, "a.example.com").compress.clone().unwrap();
    assert_eq!((c.algorithms.as_slice(), c.requests), ([CompressAlgo::Gzip].as_slice(), None));
}

#[test]
fn a_direction_without_an_algorithm_compresses_nothing_and_says_so() {
    let (cfg, diags) = ok(&fe("    compression algo gzip\n    compression direction request\n"));
    assert_eq!(site(&cfg, "a.example.com").compress, None);
    assert!(has_warning(&diags, 4, "ничего не сжимает"), "{diags:#?}");
}

#[test]
fn a_type_without_an_algorithm_compresses_nothing_as_in_haproxy() {
    let (cfg, diags) = ok(&fe("    compression type text/html\n"));
    assert_eq!(site(&cfg, "a.example.com").compress, None);
    assert!(has_warning(&diags, 4, "ничего не сжимает"), "{diags:#?}");
}

#[test]
fn the_wrong_forms_of_compression_are_errors() {
    let d = fail(&fe("    compression algo-req\n"));
    assert!(has_error(&d, 4, "нужен алгоритм"), "{d:#?}");
    let d = fail(&fe("    compression algo-req zstd\n"));
    assert!(has_error(&d, 4, "zstd"), "{d:#?}");
    let d = fail(&fe("    compression direction both-ways\n"));
    assert!(has_error(&d, 4, "both-ways"), "{d:#?}");
    let d = fail(&fe("    compression minsize-res 2x\n"));
    assert!(has_error(&d, 4, "неверный размер"), "{d:#?}");
}

#[test]
fn offload_is_kept() {
    for (more, offload) in [("    compression offload\n", true), ("", false)] {
        let (config, _) = ok(&fe(&format!("    compression algo gzip\n{more}")));
        assert_eq!(config.sites[0].compress.as_ref().unwrap().offload, offload);
    }
}

// filters that only name what the directives do ---------------------------------------------

#[test]
fn filters_that_only_name_compression_and_decompression_change_nothing() {
    let base = "    compression algo gzip\n    decompression mode-req auto\n    decompression algo-req gzip\n";
    let without = ok(&fe(base));
    for line in [
        "    filter comp-req\n",
        "    filter comp-res\n",
        "    filter decomp-req\n",
        "    filter decomp-res\n",
        "    filter compression\n",
    ] {
        let (cfg, diags) = ok(&fe(&format!("{base}{line}")));
        assert_eq!(cfg.sites, without.0.sites, "{line}");
        assert!(!diags.iter().any(|d| d.severity == uniproxy_import::Severity::Error), "{line}: {diags:#?}");
    }
    // (Requests are not compressed here, so the filter for them may as well be off.)
    for line in ["    filter-config http-comp-req\n", "    filter-config http-comp-res enabled\n", "    filter-config decomp-req enabled\n"] {
        let (cfg, _) = ok(&fe(&format!("{base}{line}")));
        assert_eq!(cfg.sites, without.0.sites, "{line}");
    }
}

/// In the new syntax a filter that is declared is off until it is enabled.
#[test]
fn a_filter_that_is_declared_and_not_enabled_does_nothing() {
    let base = "    compression algo gzip\n    decompression mode-req auto\n    decompression algo-req gzip\n";
    let of = |line: &str| {
        let site = ok(&fe(&format!("{base}{line}"))).0.sites.remove(0);
        (site.compress.is_some(), site.decompress.is_some())
    };
    assert_eq!(of(""), (true, true));
    assert_eq!(of("    filter-config decomp-req\n"), (true, false));
    assert_eq!(of("    filter-config http-comp-res\n"), (false, true));
}

#[test]
fn filter_sequence_is_said_not_done() {
    let (_, diags) = ok(&fe("    compression algo gzip\n    filter-sequence response trace/AFTER:after(http-comp-res)\n"));
    assert!(has_warning(&diags, 5, "filter-sequence"), "{diags:#?}");
}

// what the emitter writes ----------------------------------------------------------------------

#[test]
fn the_emitter_writes_decompress_and_the_new_compress_keys() {
    let c = conv(&site_src(
        "    compression algo-req br\n    compression direction request\n    compression type-req text/html\n    compression minsize-req 4k\n    decompression mode-req auto\n    decompression algo-req gzip\n",
        "",
    ));
    let yaml = c.yaml.expect("yaml");
    assert!(yaml.contains("compress: {algorithms: off, types: [\"text/html\"], min_size: 4k, requests: br}"), "{yaml}");
    assert!(yaml.contains("decompress: {request: auto, response: off, algorithms: [gzip], max_ratio: 100}"), "{yaml}");
    // And what it writes loads.
    ok(&site_src(
        "    compression algo-req br\n    compression direction request\n    compression type-req text/html\n    compression minsize-req 4k\n    decompression mode-req auto\n    decompression algo-req gzip\n",
        "",
    ));
}
