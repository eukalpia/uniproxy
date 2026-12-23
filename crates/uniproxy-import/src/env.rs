//! Переменные окружения при чтении `haproxy.cfg` (configuration.txt 2.3 и 3.x: `setenv`,
//! `presetenv`, `unsetenv`, `resetenv`).
//!
//! HAProxy подставляет `${VAR}` в процессе разбора файла, поэтому и импортёр делает то же:
//! набор переменных начинается с окружения процесса импортёра и меняется строками global
//! в порядке файла. Сам UniProxy переменных не меняет: его конфиг уже с подставленными
//! значениями, а секреты читаются через `env:ИМЯ`.

use std::collections::BTreeMap;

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

    /// `setenv`: задаёт или перезаписывает.
    pub fn set(&mut self, name: &str, value: &str) {
        self.vars.insert(name.to_string(), value.to_string());
    }

    /// `presetenv`: задаёт, только если переменной нет.
    pub fn preset(&mut self, name: &str, value: &str) {
        self.vars.entry(name.to_string()).or_insert_with(|| value.to_string());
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
        env.set("A", "1");
        env.preset("A", "2");
        assert_eq!(env.get("A"), Some("1"));
        env.set("A", "3");
        assert_eq!(env.get("A"), Some("3"));
    }

    #[test]
    fn reset_keeps_only_the_named_variables() {
        let mut env = Env::default();
        env.set("KEEP", "k");
        env.set("DROP", "d");
        env.reset(&["KEEP"]);
        assert_eq!(env.get("KEEP"), Some("k"));
        assert_eq!(env.get("DROP"), None);
    }

    #[test]
    fn names_follow_the_manual() {
        assert!(valid_name("_x1"));
        assert!(!valid_name("1x"));
        assert!(!valid_name("a-b"));
        assert!(!valid_name(""));
    }
}
