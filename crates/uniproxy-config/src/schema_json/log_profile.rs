//! `log_profiles`.

use serde_json::{Value, json};

use super::object;

/// `log_profiles`: named sets of lines for `do-log profile <name>`.
pub(super) fn log_profiles_schema() -> Value {
    let line = json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "drop": { "type": "boolean", "default": false, "description": "Не писать строку." },
            "format": { "type": "string", "description": "Строка журнала HAProxy с %-псевдонимами, или httplog, clf, httpslog, tcplog. Без неё — строка сайта." }
        }
    });
    let steps = object(
        json!({
            "quic_init": line.clone(),
            "tcp_req_conn": line.clone(),
            "tcp_req_sess": line.clone(),
            "tcp_req_cont": line.clone(),
            "tcp_res_cont": line.clone(),
            "http_request": line.clone(),
            "http_response": line.clone(),
            "http_after_response": line.clone(),
            "accept": line.clone(),
            "request": line.clone(),
            "connect": line.clone(),
            "response": line.clone(),
            "close": line.clone(),
            "error": line.clone(),
            "any": line.clone(),
        }),
        &[],
    );
    let profile = object(
        json!({
            "tag": { "type": "string", "pattern": "^[A-Za-z0-9_.-]{1,32}$", "description": "Syslog-тег строк этого профиля." },
            "http_request": line.clone(),
            "http_response": line.clone(),
            "http_after_response": line,
            "steps": steps,
        }),
        &[],
    );
    json!({
        "type": "object",
        "additionalProperties": profile,
        "description": "Именованные наборы строк журнала для do-log profile <name>: в правилах запроса и ответа, и по шагам (steps)."
    })
}
