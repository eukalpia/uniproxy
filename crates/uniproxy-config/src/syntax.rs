//! Разбор YAML в дерево узлов с позициями.
//!
//! Используется событийный парсер `saphyr-parser` (YAML 1.2). Здесь же обеспечиваются
//! правила строгого формата, которые нельзя проверить после построения дерева:
//! запрет якорей, псевдонимов, тегов, слияний и директив (кроме `%YAML 1.2`), один
//! документ, дубликаты ключей, лимиты размера, глубины и числа узлов.
//!
//! Дерево не зависит от типов: скаляры остаются строками, а тип определяет схема.

use std::collections::HashMap;

use saphyr_parser::{Event, Marker, Parser, ScalarStyle, ScanError, Tag};

use crate::error::{Diags, Pos, first_at};

/// Максимальный размер файла: 10 МиБ.
pub(crate) const MAX_BYTES: usize = 10 * 1024 * 1024;
/// Максимальная глубина вложенности блоков и списков (корень считается уровнем 1).
pub(crate) const MAX_DEPTH: usize = 64;
/// Максимальное число узлов: скаляры, ключи и коллекции.
pub(crate) const MAX_NODES: usize = 1_000_000;

/// Узел дерева с позицией начала.
#[derive(Debug)]
pub(crate) struct Node {
    pub pos: Pos,
    pub kind: Kind,
    /// В блоке были пары с ошибочным ключом. Они отброшены, а ошибка уже сообщена.
    pub had_invalid_keys: bool,
}

impl Node {
    fn new(pos: Pos, kind: Kind) -> Self {
        Node {
            pos,
            kind,
            had_invalid_keys: false,
        }
    }
}

#[derive(Debug)]
pub(crate) enum Kind {
    /// Пустое значение (`key:`, `~`, `null`). Позиция пустого значения — позиция ключа.
    Null,
    /// Узел, ошибка по которому уже сообщена (например, псевдоним). Дальше молчим.
    Invalid,
    /// Скаляр. `quoted` — записан в кавычках (`"..."` или `'...'`).
    Scalar {
        text: String,
        quoted: bool,
    },
    Seq(Vec<Node>),
    /// Пары в порядке объявления. Дубликаты и ключи с ошибками сюда не попадают.
    Map(Vec<Entry>),
}

#[derive(Debug)]
pub(crate) struct Entry {
    pub key: String,
    pub key_pos: Pos,
    pub value: Node,
}

/// Разбирает документ. Возвращает корневой блок, если его удалось получить.
///
/// Ошибки пишутся в `diags`. Если корень вернулся `None`, ошибки уже записаны.
pub(crate) fn parse(src: &str, diags: &mut Diags) -> Option<Node> {
    if src.len() > MAX_BYTES {
        diags.err(Pos { line: 1, col: 1 }, "файл больше 10 МБ", None);
        return None;
    }
    let mut builder = Builder {
        src,
        diags,
        stack: Vec::new(),
        root: None,
        nodes: 0,
        docs: 0,
        stopped: false,
    };
    builder.run()
}

fn is_null(text: &str) -> bool {
    matches!(text, "" | "~" | "null" | "Null" | "NULL")
}

fn pos_of(m: &Marker) -> Pos {
    Pos {
        line: m.line(),
        col: m.col() + 1,
    }
}

fn tag_name(tag: &Tag) -> String {
    if tag.handle == "tag:yaml.org,2002:" {
        format!("!!{}", tag.suffix)
    } else {
        format!("{}{}", tag.handle, tag.suffix)
    }
}

const ANCHOR_HINT: &str = "уберите якорь (&...); повторяющиеся значения пишите явно";
const ALIAS_HINT: &str = "уберите псевдоним (*...); повторяющиеся значения пишите явно";
const TAG_HINT: &str = "уберите тег: типы определяются по значению";

/// Открытый блок в процессе построения.
enum Frame {
    Seq {
        pos: Pos,
        items: Vec<Node>,
    },
    Map {
        pos: Pos,
        entries: Vec<Entry>,
        seen: HashMap<String, Pos>,
        /// Ключ, для которого ещё ждём значение. `None` в `key` — ключ отброшен,
        /// его значение тоже отбрасывается без сообщения.
        pending: Option<PendingKey>,
        /// Был отброшен хотя бы один ключ.
        dropped: bool,
    },
}

struct PendingKey {
    key: Option<String>,
    pos: Pos,
}

struct Builder<'a, 'd> {
    src: &'a str,
    diags: &'d mut Diags,
    stack: Vec<Frame>,
    root: Option<Node>,
    nodes: usize,
    docs: usize,
    /// Дальнейший разбор бессмыслен: ошибка без восстановления, лимит или конец по ошибке.
    stopped: bool,
}

impl Builder<'_, '_> {
    fn run(&mut self) -> Option<Node> {
        let mut parser = Parser::new_from_str(self.src);
        while !self.stopped && !self.diags.is_full() {
            match parser.next_event() {
                None => break,
                Some(Err(e)) => {
                    self.on_scan_error(&e);
                    break;
                }
                Some(Ok((event, span))) => {
                    let pos = pos_of(&span.start);
                    match event {
                        Event::StreamEnd => break,
                        Event::DocumentStart(_) => self.on_document(pos),
                        Event::Scalar(text, style, anchor, tag) => {
                            self.check_props(pos, anchor != 0, tag.as_deref());
                            let quoted = style != ScalarStyle::Plain;
                            let kind = if !quoted && is_null(&text) {
                                Kind::Null
                            } else {
                                Kind::Scalar {
                                    text: text.into_owned(),
                                    quoted,
                                }
                            };
                            self.add(Node::new(pos, kind));
                        }
                        Event::Alias(_) => {
                            self.diags.err(
                                pos,
                                "псевдонимы не поддерживаются",
                                Some(ALIAS_HINT.into()),
                            );
                            self.add(Node::new(pos, Kind::Invalid));
                        }
                        Event::SequenceStart(anchor, tag) => {
                            self.check_props(pos, anchor != 0, tag.as_deref());
                            self.open(
                                Frame::Seq {
                                    pos,
                                    items: Vec::new(),
                                },
                                pos,
                            );
                        }
                        Event::MappingStart(anchor, tag) => {
                            self.check_props(pos, anchor != 0, tag.as_deref());
                            self.open(
                                Frame::Map {
                                    pos,
                                    entries: Vec::new(),
                                    seen: HashMap::new(),
                                    pending: None,
                                    dropped: false,
                                },
                                pos,
                            );
                        }
                        Event::SequenceEnd | Event::MappingEnd => self.close(),
                        Event::StreamStart | Event::DocumentEnd | Event::Nothing => {}
                    }
                }
            }
        }
        self.finish()
    }

    fn check_props(&mut self, pos: Pos, has_anchor: bool, tag: Option<&Tag>) {
        if has_anchor {
            self.diags
                .err(pos, "якоря не поддерживаются", Some(ANCHOR_HINT.into()));
        }
        if let Some(tag) = tag {
            self.diags.err(
                pos,
                format!("теги не поддерживаются: \"{}\"", tag_name(tag)),
                Some(TAG_HINT.into()),
            );
        }
    }

    fn on_document(&mut self, pos: Pos) {
        self.docs += 1;
        if self.docs == 1 {
            self.check_directives(pos.line);
        } else {
            self.diags
                .err(pos, "в файле должен быть один документ", None);
            self.stopped = true;
        }
    }

    /// Директивы живут строками до `---`. Допустима только `%YAML 1.2`.
    fn check_directives(&mut self, doc_line: usize) {
        for (idx, line) in self
            .src
            .lines()
            .take(doc_line.saturating_sub(1))
            .enumerate()
        {
            if !line.starts_with('%') {
                continue;
            }
            let directive = line.split('#').next().unwrap_or("").trim_end();
            if directive != "%YAML 1.2" {
                self.diags.err(
                    Pos {
                        line: idx + 1,
                        col: 1,
                    },
                    "директивы не поддерживаются, кроме %YAML 1.2",
                    None,
                );
            }
        }
    }

    /// Учитывает узел в лимите. Превышение лимита останавливает разбор.
    fn count(&mut self, pos: Pos) -> bool {
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            self.diags.err(
                pos,
                format!("слишком много элементов (больше {MAX_NODES})"),
                None,
            );
            self.stopped = true;
            return false;
        }
        true
    }

    fn open(&mut self, frame: Frame, pos: Pos) {
        if self.stopped {
            return;
        }
        if self.stack.len() + 1 > MAX_DEPTH {
            self.diags.err(
                pos,
                format!("слишком глубокая вложенность (больше {MAX_DEPTH} уровней)"),
                None,
            );
            self.stopped = true;
            return;
        }
        if !self.count(pos) {
            return;
        }
        self.stack.push(frame);
    }

    fn close(&mut self) {
        if self.stopped {
            return;
        }
        let Some(frame) = self.stack.pop() else {
            return;
        };
        let node = match frame {
            Frame::Seq { pos, items } => Node::new(pos, Kind::Seq(items)),
            Frame::Map {
                pos,
                entries,
                dropped,
                ..
            } => Node {
                pos,
                kind: Kind::Map(entries),
                had_invalid_keys: dropped,
            },
        };
        self.add(node);
    }

    /// Помещает готовый узел в родителя или в корень.
    fn add(&mut self, node: Node) {
        if self.stopped {
            return;
        }
        if matches!(node.kind, Kind::Scalar { .. } | Kind::Null) && !self.count(node.pos) {
            return;
        }
        match self.stack.last_mut() {
            None => {
                if self.root.is_none() {
                    self.root = Some(node);
                }
            }
            Some(Frame::Seq { items, .. }) => items.push(node),
            Some(Frame::Map {
                entries,
                seen,
                pending,
                dropped,
                ..
            }) => match pending.take() {
                None => {
                    let key = match node.kind {
                        Kind::Scalar { text, quoted } => {
                            if !quoted && text == "<<" {
                                self.diags.err(
                                    node.pos,
                                    "слияния (<<) не поддерживаются",
                                    Some("перечислите ключи явно".into()),
                                );
                                None
                            } else {
                                Some(text)
                            }
                        }
                        Kind::Null => {
                            self.diags.err(node.pos, "ключ не может быть пустым", None);
                            None
                        }
                        Kind::Invalid => None,
                        Kind::Seq(_) | Kind::Map(_) => {
                            self.diags.err(node.pos, "ключ должен быть строкой", None);
                            None
                        }
                    };
                    if key.is_none() {
                        *dropped = true;
                    }
                    *pending = Some(PendingKey { key, pos: node.pos });
                }
                Some(PendingKey { key: None, .. }) => {}
                Some(PendingKey {
                    key: Some(key),
                    pos: key_pos,
                }) => {
                    if let Some(first) = seen.get(&key) {
                        self.diags.err(
                            key_pos,
                            format!("дублирующийся ключ \"{key}\""),
                            Some(first_at(*first)),
                        );
                        return;
                    }
                    seen.insert(key.clone(), key_pos);
                    let mut value = node;
                    if matches!(value.kind, Kind::Null) {
                        value.pos = key_pos;
                    }
                    entries.push(Entry {
                        key,
                        key_pos,
                        value,
                    });
                }
            },
        }
    }

    fn on_scan_error(&mut self, e: &ScanError) {
        let mark = e.marker();
        let pos = pos_of(mark);
        let starts_alias = self.src.chars().nth(mark.index()) == Some('*');
        if starts_alias {
            let token: String = self
                .src
                .chars()
                .skip(mark.index())
                .take_while(|c| !c.is_whitespace() && *c != ':')
                .collect();
            let hint = if token.starts_with("*.") {
                format!("шаблон хоста берите в кавычки: \"{token}\"")
            } else {
                ALIAS_HINT.to_string()
            };
            self.diags
                .err(pos, "псевдонимы не поддерживаются", Some(hint));
        } else {
            self.diags.err(
                pos,
                format!("синтаксическая ошибка YAML: {}", e.info()),
                None,
            );
        }
        self.stopped = true;
    }

    fn finish(&mut self) -> Option<Node> {
        if self.stopped {
            return None;
        }
        if self.docs == 0 {
            self.diags.err(Pos { line: 1, col: 1 }, "конфиг пуст", None);
            return None;
        }
        let root = self.root.take()?;
        match root.kind {
            Kind::Map(_) => Some(root),
            Kind::Invalid => None,
            Kind::Null => {
                self.diags.err(Pos { line: 1, col: 1 }, "конфиг пуст", None);
                None
            }
            _ => {
                self.diags.err(
                    root.pos,
                    "корень конфига должен быть блоком вида ключ: значение",
                    None,
                );
                None
            }
        }
    }
}
