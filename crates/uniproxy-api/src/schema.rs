//! `show schema json`: the JSON Schema of `show info json` and `show stat json`, as the renderer
//! writes them.

/// The schema. Keep it in step with `render_info` and `render_stat` for `Format::Json`. `show info`
/// is one array of fields: each with its position and name, the process number, the tags and the
/// typed value. `show stat` is an array of such arrays, one for each object, and each of its fields
/// says which object it is of.
pub const SCHEMA: &str = concat!(
    r##"{"$schema":"https://json-schema.org/draft/2020-12/schema","title":"show info json, show stat json","oneOf":["##,
    r##"{"title":"Info","type":"array","items":{"$ref":"#/$defs/info"}},"##,
    r##"{"title":"Stat","type":"array","minItems":1,"items":{"type":"array","items":{"$ref":"#/$defs/stat"}}}],"##,
    r##""$defs":{"##,
    r##""field":{"type":"object","required":["pos","name"],"properties":{"pos":{"type":"integer","minimum":0},"name":{"type":"string"}}},"##,
    r##""tags":{"type":"object","required":["origin","nature","scope"],"properties":{"origin":{"type":"string"},"nature":{"type":"string"},"scope":{"type":"string"}}},"##,
    r##""value":{"type":"object","required":["type","value"],"properties":{"type":{"enum":["str","u32"]},"value":{"anyOf":[{"type":"string"},{"type":"integer","minimum":0}]}}},"##,
    r##""info":{"type":"object","required":["field","processNum","tags","value"],"additionalProperties":false,"properties":{"##,
    r##""field":{"$ref":"#/$defs/field"},"processNum":{"type":"integer","minimum":1},"tags":{"$ref":"#/$defs/tags"},"value":{"$ref":"#/$defs/value"}}},"##,
    r##""stat":{"type":"object","required":["objType","proxyId","id","field","processNum","tags","value"],"additionalProperties":false,"properties":{"##,
    r##""objType":{"enum":["Frontend","Backend","Server","Listener"]},"proxyId":{"type":"integer","minimum":0},"id":{"type":"integer","minimum":0},"##,
    r##""field":{"$ref":"#/$defs/field"},"processNum":{"type":"integer","minimum":1},"tags":{"$ref":"#/$defs/tags"},"value":{"$ref":"#/$defs/value"}}}}}"##,
    "\n"
);
