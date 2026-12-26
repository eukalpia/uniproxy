//! `show env`: the environment of the process, with the values of secrets hidden.

use std::collections::BTreeSet;
use std::sync::RwLock;

use crate::exec::Response;

/// Name parts that mark a variable whose value is a secret. Matched case-insensitively.
const SECRET_PARTS: &[&str] = &["PASS", "SECRET", "TOKEN", "KEY", "CREDENTIAL", "AUTH", "PRIVATE", "COOKIE", "SESSION"];

/// Printed in place of the value of a secret.
const HIDDEN: &str = "<hidden>";

/// Variables that the configuration takes a secret from, whatever they are called.
static TAKEN: RwLock<BTreeSet<String>> = RwLock::new(BTreeSet::new());

/// From now on the value of the variable `name` is not shown: the configuration takes a secret from it.
pub fn hide_variable(name: &str) {
    TAKEN.write().unwrap_or_else(|p| p.into_inner()).insert(name.to_owned());
}

/// Whether the value is hidden: its name says that it is a secret, the configuration does, or it has a password in
/// it, as in `postgres://user:password@host/`.
fn is_secret(name: &str, value: &str) -> bool {
    if TAKEN.read().unwrap_or_else(|p| p.into_inner()).contains(name) {
        return true;
    }
    let name = name.to_ascii_uppercase();
    SECRET_PARTS.iter().any(|p| name.contains(p))
        || name.ends_with("_PWD")
        || value.rsplit_once('@').is_some_and(|(login, _)| login.contains(':'))
}

/// `show env [<name>]`: `<name>=<value>` for each variable, sorted by name, or for the one named.
pub(crate) fn show(name: Option<&str>, vars: &[(String, String)]) -> Response {
    let line = |(k, v): &(String, String)| {
        let value = if is_secret(k, v) { HIDDEN } else { v.as_str() };
        format!("{k}={value}\n")
    };
    match name {
        Some(name) => match vars.iter().find(|(k, _)| k == name) {
            Some(var) => Response::ok(line(var)),
            None => Response::err("Variable not found\n"),
        },
        None => {
            let mut sorted: Vec<&(String, String)> = vars.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            Response::ok(sorted.into_iter().map(line).collect::<String>())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_looks_like_a_secret_is_hidden() {
        for name in ["DB_PASSWORD", "api_token", "SSH_AUTH_SOCK", "MYSQL_PWD"] {
            assert!(is_secret(name, "x"), "{name}");
        }
        assert!(is_secret("DATABASE_URL", "postgres://app:hunter2@db:5432/app"));
        assert!(is_secret("DSN", "app:hunter2@tcp(db:3306)/app"));
        assert!(!is_secret("CF_DNS_EDIT", "x"));
        hide_variable("CF_DNS_EDIT");
        assert!(is_secret("CF_DNS_EDIT", "x") && !is_secret("CF_DNS", "x"));
        assert!(!is_secret("HOME", "/root"));
        assert!(!is_secret("PWD", "/srv"));
        assert!(!is_secret("UPSTREAM", "http://10.0.0.1:80/"));
        assert!(!is_secret("ADMIN", "root@example.org"));
    }
}
