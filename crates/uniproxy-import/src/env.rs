//! Переменные окружения при чтении `haproxy.cfg` (configuration.txt 2.3 и 3.x: `setenv`,
//! `presetenv`, `unsetenv`, `resetenv`).
//!
//! HAProxy подставляет `${VAR}` в процессе разбора файла, поэтому и импортёр делает то же:
//! набор переменных начинается с окружения процесса импортёра и меняется строками global
//! в порядке файла. Сам UniProxy переменных не меняет: его конфиг уже с подставленными
//! значениями, а секреты читаются через `env:ИМЯ`.

use std::collections::BTreeMap;

/// The longest value that `setenv` sets, and the most that all values together may be. A value can
/// be made of others (`setenv A ${B}${B}`), so without these bounds a few dozen lines make gigabytes.
pub const MAX_VALUE: usize = 64 * 1024;
pub const MAX_TOTAL: usize = 1024 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Env {
    vars: BTreeMap<String, String>,
}

impl Env {
    /// Переменные окружения процесса. Имена и значения, которые не UTF-8, заменяются.
    pub fn from_process() -> Env {
        let vars = std::env::vars_os()
            .map(|(k, v)| (k.to_string_lossy().into_owned(), v.to_string_lossy().into_owned()))
            .collect();
        Env { vars }
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.vars.get(name).map(String::as_str)
    }

    /// `setenv`: задаёт или перезаписывает. Больше границ — ошибка.
    pub fn set(&mut self, name: &str, value: &str) -> Result<(), String> {
        self.check(name, value)?;
        self.vars.insert(name.to_string(), value.to_string());
        Ok(())
    }

    /// `presetenv`: задаёт, только если переменной нет.
    pub fn preset(&mut self, name: &str, value: &str) -> Result<(), String> {
        if self.vars.contains_key(name) {
            return Ok(());
        }
        self.set(name, value)
    }

    fn check(&self, name: &str, value: &str) -> Result<(), String> {
        if value.len() > MAX_VALUE {
            return Err(format!("значение длиннее {MAX_VALUE} байт"));
        }
        let others: usize = self.vars.iter().filter(|(k, _)| k.as_str() != name).map(|(_, v)| v.len()).sum();
        if others + value.len() > MAX_TOTAL {
            return Err(format!("все значения вместе длиннее {MAX_TOTAL} байт"));
        }
        Ok(())
    }

    /// `unsetenv`: отсутствующие имена не ошибка.
    pub fn unset(&mut self, name: &str) {
        self.vars.remove(name);
    }

    /// `resetenv [name ...]`: оставляет только перечисленные переменные.
    pub fn reset(&mut self, keep: &[&str]) {
        self.vars.retain(|k, _| keep.contains(&k.as_str()));
    }
}

/// Имя переменной: буквы, цифры и `_`, не с цифры (как в configuration.txt 2.3).
pub fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preset_keeps_an_existing_value_and_set_overwrites_it() {
        let mut env = Env::default();
        env.set("A", "1").unwrap();
        env.preset("A", "2").unwrap();
        assert_eq!(env.get("A"), Some("1"));
        env.set("A", "3").unwrap();
        assert_eq!(env.get("A"), Some("3"));
    }

    #[test]
    fn reset_keeps_only_the_named_variables() {
        let mut env = Env::default();
        env.set("KEEP", "k").unwrap();
        env.set("DROP", "d").unwrap();
        env.reset(&["KEEP"]);
        assert_eq!(env.get("KEEP"), Some("k"));
        assert_eq!(env.get("DROP"), None);
    }

    #[test]
    fn values_are_bounded_one_by_one_and_in_all() {
        let mut env = Env::default();
        let big = "x".repeat(MAX_VALUE);
        assert!(env.set("D", &"x".repeat(MAX_VALUE + 1)).is_err());
        for i in 0..MAX_TOTAL / MAX_VALUE {
            env.set(&format!("V{i}"), &big).unwrap();
        }
        assert!(env.set("LAST", "y").is_err());
        // Replacing a value does not count it twice.
        assert!(env.set("V0", &big).is_ok());
    }

    #[test]
    fn names_follow_the_manual() {
        assert!(valid_name("_x1"));
        assert!(!valid_name("1x"));
        assert!(!valid_name("a-b"));
        assert!(!valid_name(""));
    }
}
