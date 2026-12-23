//! `show schema json`: the JSON Schema of `show info json`, as the renderer writes it.

/// The schema. Keep it in step with `render_info` for `Format::Json`: one array of objects, each
/// with the field's position and name, the process number, the tags and the typed value.
pub const INFO_SCHEMA: &str = concat!(
    r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","title":"show info json","type":"array","items":"#,
    r#"{"type":"object","required":["field","processNum","tags","value"],"additionalProperties":false,"properties":{"#,
    r#""field":{"type":"object","required":["pos","name"],"properties":{"pos":{"type":"integer","minimum":0},"name":{"type":"string"}}},"#,
    r#""processNum":{"type":"integer","minimum":1},"#,
    r#""tags":{"type":"object","required":["origin","nature","scope"],"properties":{"origin":{"type":"string"},"nature":{"type":"string"},"scope":{"type":"string"}}},"#,
    r#""value":{"type":"object","required":["type","value"],"properties":{"type":{"enum":["str","u32"]},"value":{"anyOf":[{"type":"string"},{"type":"integer","minimum":0}]}}}}}}"#,
    "\n"
);
