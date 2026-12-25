//! `compress` and `decompress` of a site: what the decoder takes and what it says when it refuses.

use uniproxy_config::from_yaml;
use uniproxy_config::model::{ByteSize, Compress, CompressAlgo, Config, Decompress, Opening};

fn errs(src: &str) -> Vec<String> {
    match from_yaml(src, "config.yaml") {
        Ok(_) => Vec::new(),
        Err(list) => list.iter().map(|e| e.to_string()).collect(),
    }
}

fn valid(src: &str) -> Config {
    from_yaml(src, "config.yaml").unwrap_or_else(|e| panic!("{e:#?}\n{src}"))
}

/// A site with one route and `block` as its own lines (already indented by four spaces).
fn site(block: &str) -> String {
    format!("sites:\n  example.com:\n{block}    routes:\n      - to: 127.0.0.1:3000\n")
}

fn decompress_of(value: &str) -> Option<Decompress> {
    valid(&site(&format!("    decompress: {value}\n"))).sites[0].decompress.clone()
}

fn compress_of(value: &str) -> Option<Compress> {
    valid(&site(&format!("    compress: {value}\n"))).sites[0].compress.clone()
}

fn one(src: &str, expected: &str) {
    assert_eq!(errs(src), [expected], "source:\n{src}");
}

// decompress ---------------------------------------------------------------------------------

#[test]
fn decompress_off_and_absent_are_the_same() {
    assert_eq!(decompress_of("off"), None);
    assert_eq!(valid(&site("")).sites[0].decompress, None);
}

#[test]
fn decompress_block_takes_its_defaults() {
    let d = decompress_of("{request: auto}").expect("decompress");
    assert_eq!(d.request, Opening::Auto);
    assert_eq!(d.response, Opening::Off);
    assert_eq!(d.algorithms, [CompressAlgo::Gzip, CompressAlgo::Deflate]);
    assert_eq!(d.max_ratio, Some(100));
}

#[test]
fn decompress_each_direction_and_mode() {
    let d = decompress_of("{request: always, response: auto}").unwrap();
    assert_eq!((d.request, d.response), (Opening::Always, Opening::Auto));
    let d = decompress_of("{response: always}").unwrap();
    assert_eq!((d.request, d.response), (Opening::Off, Opening::Always));
    // `off` in one direction is a direction that is not opened, not a refusal.
    let d = decompress_of("{request: off, response: auto}").unwrap();
    assert_eq!((d.request, d.response), (Opening::Off, Opening::Auto));
}

#[test]
fn decompress_algorithms_one_or_both_and_no_others() {
    assert_eq!(decompress_of("{request: auto, algorithms: [gzip]}").unwrap().algorithms, [CompressAlgo::Gzip]);
    assert_eq!(decompress_of("{request: auto, algorithms: [deflate, gzip]}").unwrap().algorithms, [CompressAlgo::Deflate, CompressAlgo::Gzip]);
}

#[test]
fn decompress_max_ratio_numbers_and_off() {
    assert_eq!(decompress_of("{request: auto, max_ratio: 7}").unwrap().max_ratio, Some(7));
    assert_eq!(decompress_of("{request: auto, max_ratio: 10000}").unwrap().max_ratio, Some(10_000));
    assert_eq!(decompress_of("{request: auto, max_ratio: off}").unwrap().max_ratio, None);
}

#[test]
fn decompress_refusals_with_their_places() {
    let src = |v: &str| site(&format!("    decompress: {v}\n"));
    one(&src("on"), "config.yaml:3:17: ожидалось off или блок — например decompress: { request: auto }");
    one(&src("[auto]"), "config.yaml:3:17: ожидалось off или блок — например decompress: { request: auto }");
    one(&src("{}"), "config.yaml:3:17: decompress ничего не распаковывает — нужно request или response: auto либо always");
    one(&src("{request: off, response: off}"), "config.yaml:3:17: decompress ничего не распаковывает — нужно request или response: auto либо always");
    one(&src("{request: gzip}"), "config.yaml:3:27: неизвестное значение request \"gzip\" — допустимо: off, auto, always");
    one(&src("{response: yes}"), "config.yaml:3:28: неизвестное значение response \"yes\" — допустимо: off, auto, always");
    one(&src("{request: auto, algorithms: [br]}"), "config.yaml:3:46: неизвестный алгоритм \"br\" — допустимо: gzip, deflate");
    one(&src("{request: auto, algorithms: [gzip, gzip]}"), "config.yaml:3:52: алгоритм \"gzip\" указан дважды");
    one(&src("{request: auto, algorithms: []}"), "config.yaml:3:45: список algorithms пуст");
    one(&src("{request: auto, algorithms: gzip}"), "config.yaml:3:45: ожидался список");
    one(&src("{request: auto, max_ratio: 0}"), "config.yaml:3:44: max_ratio должен быть от 1 до 10000 — или off — без предела");
    one(&src("{request: auto, max_ratio: 10001}"), "config.yaml:3:44: max_ratio должен быть от 1 до 10000 — или off — без предела");
    one(&src("{request: auto, max_ratio: many}"), "config.yaml:3:44: ожидалось целое число");
    one(&src("{request: auto, max_ratio: \"100\"}"), "config.yaml:3:44: значение должно быть без кавычек");
    one(&src("{request: auto, requst: auto}"), "config.yaml:3:33: неизвестный ключ \"requst\" — может быть, \"request\"?");
}


// compress: requests and algorithms ------------------------------------------------------------

#[test]
fn compress_on_and_off_and_the_block_defaults() {
    assert_eq!(compress_of("on"), Some(Compress {
        algorithms: vec![CompressAlgo::Brotli, CompressAlgo::Gzip],
        types: Vec::new(),
        min_size: ByteSize(1024),
        level: None,
        offload: false,
        requests: None,
    }));
    assert_eq!(compress_of("off"), None);
    assert_eq!(compress_of("{}").map(|c| c.requests), Some(None));
}

#[test]
fn requests_take_one_algorithm_or_off() {
    assert_eq!(compress_of("{requests: gzip}").unwrap().requests, Some(CompressAlgo::Gzip));
    assert_eq!(compress_of("{requests: deflate}").unwrap().requests, Some(CompressAlgo::Deflate));
    assert_eq!(compress_of("{requests: br}").unwrap().requests, Some(CompressAlgo::Brotli));
    assert_eq!(compress_of("{requests: off}").unwrap().requests, None);
}

#[test]
fn algorithms_off_with_requests_compresses_only_requests() {
    let c = compress_of("{algorithms: off, requests: br}").expect("compress");
    assert!(c.algorithms.is_empty());
    assert_eq!(c.requests, Some(CompressAlgo::Brotli));
    let c = compress_of("{algorithms: off, requests: gzip, types: [text/html], min_size: 2k, level: 5}").unwrap();
    assert!(c.algorithms.is_empty());
    assert_eq!((c.types.as_slice(), c.min_size, c.level), (["text/html".to_string()].as_slice(), ByteSize(2048), Some(5)));
}

#[test]
fn algorithms_and_requests_are_independent() {
    let c = compress_of("{algorithms: [gzip], requests: deflate}").unwrap();
    assert_eq!(c.algorithms, [CompressAlgo::Gzip]);
    assert_eq!(c.requests, Some(CompressAlgo::Deflate));
}

#[test]
fn algorithms_off_without_requests_is_refused() {
    for block in ["{algorithms: off}", "{algorithms: off, requests: off}"] {
        let e = errs(&site(&format!("    compress: {block}\n")));
        assert_eq!(e.len(), 1, "{block}: {e:?}");
        assert!(e[0].starts_with("config.yaml:3:28: "), "{block}: {e:?}");
    }
}

#[test]
fn requests_and_algorithms_refusals_with_their_places() {
    let src = |v: &str| site(&format!("    compress: {v}\n"));
    one(&src("{requests: zstd}"), "config.yaml:3:26: неизвестный алгоритм \"zstd\" — допустимо: off, gzip, deflate, br");
    one(&src("{requests: [gzip]}"), "config.yaml:3:26: ожидалась строка");
    one(&src("{algorithms: [br, br]}"), "config.yaml:3:33: алгоритм \"br\" указан дважды");
    one(&src("{algorithms: []}"), "config.yaml:3:28: список algorithms пуст");
    one(&src("{algorithms: [zstd]}"), "config.yaml:3:29: неизвестный алгоритм \"zstd\" — допустимо: br, gzip, deflate");
    one(&src("{min_size: 0}"), "config.yaml:3:26: неверный размер \"0\" — укажите единицу: b, k, m или g, например 16k");
    one(&src("{level: 12}"), "config.yaml:3:23: level должен быть от 1 до 11 — gzip/deflate: 1–9, br: 1–11; больше — ограничивается");
    one(&src("{types: [text]}"), "config.yaml:3:24: неверный тип содержимого \"text\" — вида text/html, text/* или application/json");
}
