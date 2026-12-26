//! Липкие сессии: `cookie` бэкенда.

use std::time::Duration;

/// Режим `cookie:` (HAProxy `insert`, `rewrite`, `prefix`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CookieMode {
    /// UniProxy вставляет свою cookie `Set-Cookie` с id сервера.
    Insert,
    /// Значение cookie, которое ставит сам сервер, заменяется на id сервера.
    Rewrite,
    /// Перед значением cookie сервера ставится `<id>~`; префикс снимается из запросов.
    Prefix,
}

/// `cookie:` маршрута: сервер, выбранный один раз, запоминается клиентом в cookie.
#[derive(Clone, PartialEq, Eq)]
pub struct CookiePersist {
    /// Имя cookie. Буквы, цифры, `_`, `-`, `.`; до 64 символов.
    pub name: String,
    /// Режим: `insert` (по умолчанию), `rewrite` или `prefix`.
    pub mode: CookieMode,
    /// `preserve` (только `insert`): если сервер сам ставит эту cookie, UniProxy её не трогает.
    pub preserve: bool,
    /// Не отдавать cookie клиенту, у которого она уже есть для обслужившего сервера, и
    /// убирать её из запроса к серверу (HAProxy `indirect`).
    pub indirect: bool,
    /// Добавлять `Cache-Control: private` к ответу с `Set-Cookie` (HAProxy `nocache`).
    pub nocache: bool,
    /// Атрибут `HttpOnly` (HAProxy `httponly`).
    pub httponly: bool,
    /// Атрибут `Secure` (HAProxy `secure`).
    pub secure: bool,
    /// Атрибуты `Domain`, по одному на каждый `domain` (HAProxy `domain`, можно повторять).
    pub domains: Vec<String>,
    /// Произвольные атрибуты `Set-Cookie` (HAProxy `attr`): без управляющих символов и `;`.
    pub attrs: Vec<String>,
    /// Ставить cookie только в ответах на POST (HAProxy `postonly`).
    pub postonly: bool,
    /// Сколько cookie живёт без визитов (HAProxy `maxidle`).
    pub maxidle: Option<Duration>,
    /// Сколько cookie живёт с первого визита (HAProxy `maxlife`).
    pub maxlife: Option<Duration>,
    /// Ключ для id серверов, считаемых по адресу (HAProxy `dynamic` + `dynamic_cookie_key`).
    pub dynamic_cookie_key: Option<String>,
}

impl std::fmt::Debug for CookiePersist {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The dynamic cookie key is a secret: a debug print of the config must not expose it.
        f.debug_struct("CookiePersist")
            .field("name", &self.name)
            .field("mode", &self.mode)
            .field("preserve", &self.preserve)
            .field("indirect", &self.indirect)
            .field("nocache", &self.nocache)
            .field("httponly", &self.httponly)
            .field("secure", &self.secure)
            .field("domains", &self.domains)
            .field("attrs", &self.attrs)
            .field("postonly", &self.postonly)
            .field("maxidle", &self.maxidle)
            .field("maxlife", &self.maxlife)
            .field("dynamic_cookie_key", &self.dynamic_cookie_key.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}
