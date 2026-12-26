//! A reader of `ExportTraceServiceRequest` for the tests: strict about what it knows, so that a
//! wrong byte shows.

#![allow(dead_code)]

/// A span as a collector sees it.
#[derive(Clone, Debug, Default)]
pub struct Got {
    pub trace_id: Vec<u8>,
    pub span_id: Vec<u8>,
    pub trace_state: String,
    pub parent: Vec<u8>,
    pub name: String,
    pub kind: u64,
    pub start: u64,
    pub end: u64,
    pub attributes: Vec<(String, String)>,
    pub status: u64,
    pub flags: u32,
    pub resource: Vec<(String, String)>,
    pub scope: String,
}

impl Got {
    pub fn get(&self, key: &str) -> Option<&str> {
        self.attributes.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }
}

enum Field<'a> {
    Int(u64),
    Bytes(&'a [u8]),
}

fn varint(b: &[u8], at: &mut usize) -> u64 {
    let mut n = 0;
    for shift in (0..64).step_by(7) {
        let byte = b[*at];
        *at += 1;
        n |= u64::from(byte & 0x7f) << shift;
        if byte < 0x80 {
            return n;
        }
    }
    panic!("a varint that does not end");
}

fn fields(b: &[u8]) -> Vec<(u64, Field<'_>)> {
    let (mut at, mut out) = (0, Vec::new());
    while at < b.len() {
        let tag = varint(b, &mut at);
        let value = match tag & 7 {
            0 => Field::Int(varint(b, &mut at)),
            1 => {
                at += 8;
                Field::Int(u64::from_le_bytes(b[at - 8..at].try_into().unwrap()))
            }
            2 => {
                let len = varint(b, &mut at) as usize;
                at += len;
                Field::Bytes(&b[at - len..at])
            }
            5 => {
                at += 4;
                Field::Int(u64::from(u32::from_le_bytes(b[at - 4..at].try_into().unwrap())))
            }
            other => panic!("wire type {other}"),
        };
        out.push((tag >> 3, value));
    }
    out
}

fn bytes<'a>(f: &Field<'a>) -> &'a [u8] {
    match f {
        Field::Bytes(b) => b,
        Field::Int(_) => panic!("a number where bytes belong"),
    }
}

fn int(f: &Field<'_>) -> u64 {
    match f {
        Field::Int(n) => *n,
        Field::Bytes(_) => panic!("bytes where a number belongs"),
    }
}

fn text(f: &Field<'_>) -> String {
    String::from_utf8(bytes(f).to_vec()).expect("a string is UTF-8")
}

fn attribute(b: &[u8]) -> (String, String) {
    let (mut key, mut value) = (String::new(), None);
    for (n, f) in fields(b) {
        match n {
            1 => key = text(&f),
            2 => {
                let any = fields(bytes(&f));
                value = Some(match &any[..] {
                    [(1, s)] => text(s),
                    [(3, i)] => (int(i) as i64).to_string(),
                    _ => panic!("an AnyValue that is neither a string nor an int"),
                });
            }
            other => panic!("KeyValue field {other}"),
        }
    }
    (key, value.expect("a value"))
}

fn span(b: &[u8]) -> Got {
    let mut got = Got::default();
    for (n, f) in fields(b) {
        match n {
            1 => got.trace_id = bytes(&f).to_vec(),
            2 => got.span_id = bytes(&f).to_vec(),
            3 => got.trace_state = text(&f),
            4 => got.parent = bytes(&f).to_vec(),
            5 => got.name = text(&f),
            6 => got.kind = int(&f),
            7 => got.start = int(&f),
            8 => got.end = int(&f),
            9 => got.attributes.push(attribute(bytes(&f))),
            15 => {
                for (n, f) in fields(bytes(&f)) {
                    assert_eq!(n, 3, "Status field");
                    got.status = int(&f);
                }
            }
            16 => got.flags = int(&f) as u32,
            other => panic!("Span field {other}"),
        }
    }
    assert_eq!((got.trace_id.len(), got.span_id.len()), (16, 8));
    got
}

/// The spans of one request.
pub fn decode(body: &[u8]) -> Vec<Got> {
    let mut out = Vec::new();
    for (n, resource_spans) in fields(body) {
        assert_eq!(n, 1, "ExportTraceServiceRequest field");
        let (mut resource, mut scope, mut spans) = (Vec::new(), String::new(), Vec::new());
        for (n, f) in fields(bytes(&resource_spans)) {
            match n {
                1 => resource.extend(fields(bytes(&f)).iter().map(|(n, f)| {
                    assert_eq!(*n, 1, "Resource field");
                    attribute(bytes(f))
                })),
                2 => {
                    for (n, f) in fields(bytes(&f)) {
                        match n {
                            1 => scope = text(&fields(bytes(&f))[0].1),
                            2 => spans.push(span(bytes(&f))),
                            other => panic!("ScopeSpans field {other}"),
                        }
                    }
                }
                other => panic!("ResourceSpans field {other}"),
            }
        }
        out.extend(spans.into_iter().map(|s| Got { resource: resource.clone(), scope: scope.clone(), ..s }));
    }
    out
}
