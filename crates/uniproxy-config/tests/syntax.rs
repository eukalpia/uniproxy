//! Правила на уровне YAML-синтаксиса: якоря, псевдонимы, теги, слияния, документы,
//! дубликаты ключей, директивы, пустой файл, лимиты размера, глубины и числа узлов.
//!
//! Большинство кейсов строятся вокруг валидного базового конфига, поэтому ожидается
//! ровно одна ошибка с точной позицией и текстом.

use uniproxy_config::from_yaml;

fn errs(src: &str) -> Vec<String> {
    match from_yaml(src, "config.yaml") {
        Ok(_) => Vec::new(),
        Err(list) => list.iter().map(|e| e.to_string()).collect(),
    }
}

const BASE: &str = "sites:\n  example.com:\n    to: 10.0.0.1:8080\n";

#[test]
fn anchor_on_value_is_rejected_with_position() {
    let src = "sites:\n  example.com:\n    to: &t 10.0.0.1:8080\n";
    assert_eq!(
        errs(src),
        vec![
            "config.yaml:3:9: якоря не поддерживаются — уберите якорь (&...); повторяющиеся значения пишите явно"
        ]
    );
}

#[test]
fn alias_is_rejected_and_does_not_cascade() {
    let src = "sites:\n  example.com:\n    to: &t 10.0.0.1:8080\n  other.com:\n    to: *t\n";
    assert_eq!(
        errs(src),
        vec![
            "config.yaml:3:9: якоря не поддерживаются — уберите якорь (&...); повторяющиеся значения пишите явно",
            "config.yaml:5:9: псевдонимы не поддерживаются — уберите псевдоним (*...); повторяющиеся значения пишите явно",
        ]
    );
}

#[test]
fn unquoted_wildcard_host_gets_quoting_hint() {
    let src = "sites:\n  *.example.com:\n    to: 10.0.0.1:8080\n";
    assert_eq!(
        errs(src),
        vec![
            "config.yaml:2:3: псевдонимы не поддерживаются — шаблон хоста берите в кавычки: \"*.example.com\""
        ]
    );
}

#[test]
fn tag_is_rejected_with_name() {
    let src = "sites:\n  example.com:\n    to: !!str 10.0.0.1:8080\n";
    assert_eq!(
        errs(src),
        vec![
            "config.yaml:3:9: теги не поддерживаются: \"!!str\" — уберите тег: типы определяются по значению"
        ]
    );
}

#[test]
fn merge_key_is_rejected_and_its_value_ignored() {
    let src = "sites:\n  example.com:\n    to: 10.0.0.1:8080\n    <<: {x: 1}\n";
    assert_eq!(
        errs(src),
        vec!["config.yaml:4:5: слияния (<<) не поддерживаются — перечислите ключи явно"]
    );
}

#[test]
fn second_document_is_rejected() {
    let src = format!("{BASE}---\nsites: {{}}\n");
    assert_eq!(
        errs(&src),
        vec!["config.yaml:4:1: в файле должен быть один документ"]
    );
}

#[test]
fn duplicate_key_reports_both_positions() {
    let src = "sites:\n  example.com:\n    to: 10.0.0.1:8080\n    to: 10.0.0.2:8080\n";
    assert_eq!(
        errs(src),
        vec!["config.yaml:4:5: дублирующийся ключ \"to\" — первое объявление: 3:5"]
    );
}

#[test]
fn yaml_1_2_directive_is_accepted() {
    let src = format!("%YAML 1.2\n---\n{BASE}");
    assert_eq!(errs(&src), Vec::<String>::new());
}

#[test]
fn other_directives_are_rejected() {
    let yaml_11 = format!("%YAML 1.1\n---\n{BASE}");
    assert_eq!(
        errs(&yaml_11),
        vec!["config.yaml:1:1: директивы не поддерживаются, кроме %YAML 1.2"]
    );
    let tag = format!("%TAG !e! tag:example.com,2000:\n---\n{BASE}");
    assert_eq!(
        errs(&tag),
        vec!["config.yaml:1:1: директивы не поддерживаются, кроме %YAML 1.2"]
    );
}

#[test]
fn empty_file_is_rejected() {
    assert_eq!(errs(""), vec!["config.yaml:1:1: конфиг пуст"]);
    assert_eq!(
        errs("# только комментарий\n"),
        vec!["config.yaml:1:1: конфиг пуст"]
    );
}

#[test]
fn root_must_be_a_mapping() {
    assert_eq!(
        errs("- a\n- b\n"),
        vec!["config.yaml:1:1: корень конфига должен быть блоком вида ключ: значение"]
    );
}

#[test]
fn empty_value_is_rejected_at_key() {
    let src = "sites:\n  example.com:\n    to:\n";
    assert_eq!(
        errs(src),
        vec!["config.yaml:3:5: значение не может быть пустым — удалите ключ или укажите значение"]
    );
}

#[test]
fn non_scalar_key_is_rejected() {
    // Позиция — начало ключа (`[` на строке 2, колонка 5), а не индикатор `?`.
    let src = "sites:\n  ? [a]\n  : {to: 10.0.0.1:8080}\n";
    assert_eq!(errs(src), vec!["config.yaml:2:5: ключ должен быть строкой"]);
}

#[test]
fn syntax_error_is_reported_with_position() {
    let src = "sites:\n  example.com: [\n";
    let got = errs(src);
    assert_eq!(got.len(), 1, "got {got:?}");
    assert!(
        got[0].starts_with("config.yaml:") && got[0].contains("синтаксическая ошибка YAML"),
        "got {got:?}"
    );
}

#[test]
fn tab_indentation_is_a_syntax_error() {
    let src = "sites:\n\texample.com:\n    to: 10.0.0.1:8080\n";
    let got = errs(src);
    assert_eq!(got.len(), 1, "got {got:?}");
    assert!(got[0].contains("синтаксическая ошибка YAML"), "got {got:?}");
}

fn nested_flow(depth_of_sequences: usize) -> String {
    format!(
        "x: {}{}\n",
        "[".repeat(depth_of_sequences),
        "]".repeat(depth_of_sequences)
    )
}

#[test]
fn nesting_depth_64_is_allowed() {
    // Корневой блок — уровень 1, 63 вложенных списка дают 64 уровня.
    let got = errs(&nested_flow(63));
    assert!(
        !got.iter().any(|m| m.contains("вложенность")),
        "unexpected depth error: {got:?}"
    );
}

#[test]
fn nesting_depth_65_is_rejected_at_the_offending_bracket() {
    // 64 списка плюс корень дают 65 уровней. 65-й уровень начинается с 64-й `[`,
    // которая стоит в колонке 3 + 63 (0-based), то есть 67 (1-based).
    assert_eq!(
        errs(&nested_flow(64)),
        vec!["config.yaml:1:67: слишком глубокая вложенность (больше 64 уровней)"]
    );
}

fn flow_list(elements: usize) -> String {
    let mut s = String::with_capacity(elements * 2 + 8);
    s.push_str("x: [");
    for i in 0..elements {
        if i > 0 {
            s.push(',');
        }
        s.push('0');
    }
    s.push_str("]\n");
    s
}

#[test]
fn node_count_just_under_limit_is_not_a_node_error() {
    // Корень, ключ `x`, список и 999 990 элементов = 999 993 узла.
    let got = errs(&flow_list(999_990));
    assert!(
        !got.iter().any(|m| m.contains("слишком много элементов")),
        "unexpected node error"
    );
}

#[test]
fn node_count_over_one_million_is_rejected() {
    let got = errs(&flow_list(1_000_000));
    assert_eq!(got.len(), 1, "got {got:?}");
    assert!(
        got[0].starts_with("config.yaml:1:")
            && got[0].ends_with("слишком много элементов (больше 1000000)"),
        "got {got:?}"
    );
}

#[test]
fn input_of_exactly_ten_mebibytes_is_allowed() {
    let limit = 10 * 1024 * 1024;
    let mut src = String::from("# ");
    src.extend(std::iter::repeat_n('a', limit - src.len()));
    assert_eq!(src.len(), limit);
    let got = errs(&src);
    assert!(
        !got.iter().any(|m| m.contains("файл больше 10 МБ")),
        "unexpected size error"
    );
}

#[test]
fn input_over_ten_mebibytes_is_rejected_before_parsing() {
    let limit = 10 * 1024 * 1024;
    let mut src = String::from("# ");
    src.extend(std::iter::repeat_n('a', limit + 1 - src.len()));
    assert_eq!(errs(&src), vec!["config.yaml:1:1: файл больше 10 МБ"]);
}

#[test]
fn crlf_line_endings_are_accepted() {
    let src = "sites:\r\n  example.com:\r\n    to: 10.0.0.1:8080\r\n";
    assert_eq!(errs(src), Vec::<String>::new());
}
