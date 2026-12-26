//! Опции сайта: `unique_id`, `captures`, `options`.

/// `unique_id: { format, header }`: `unique-id-format` и `unique-id-header` HAProxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UniqueId {
    /// Строка log-format (`%[...]`, `%ID` и т.д.), из которой строится id.
    pub format: String,
    /// Имя заголовка, в который уходит id на бэкенд. `None`: только `%ID` в журнале.
    pub header: Option<String>,
}

/// Один слот захвата: `capture request|response header <имя> len <n>` (заголовок) или
/// `declare capture request|response len <n>` (без заголовка: слот заполняет правило
/// `capture <выражение> id <номер>`). Номер слота — его позиция в списке.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureSpec {
    /// Имя заголовка в нижнем регистре; `None` для объявленного слота.
    pub header: Option<String>,
    /// `capture cookie <name>`: the value of this cookie (`Cookie` of the request, `Set-Cookie` of
    /// the response). Instead of `header`.
    pub cookie: Option<String>,
    /// Наибольшая длина сохраняемого значения (байт).
    pub len: usize,
}

/// `captures: { request: [...], response: [...] }`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Captures {
    pub request: Vec<CaptureSpec>,
    pub response: Vec<CaptureSpec>,
}

/// Режим соединения (`option httpclose`, `http-server-close`, `http-keep-alive`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ConnMode {
    /// `option http-keep-alive`: соединения живут (по умолчанию).
    #[default]
    KeepAlive,
    /// `option httpclose`: `Connection: close` клиенту и серверу.
    Close,
    /// `option http-server-close`: клиентское соединение живёт, серверное закрывается после ответа.
    ServerClose,
}

/// `http-restrict-req-hdr-names`: что делать с именами заголовков запроса вне допустимого набора.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RestrictHdrNames {
    /// Не трогать (по умолчанию).
    #[default]
    Preserve,
    /// Удалять такие заголовки.
    Delete,
    /// Отвечать 400.
    Reject,
}

/// Параметр заголовка `Forwarded` (RFC 7239, HAProxy `option forwarded`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardedParam {
    Proto,
    Host,
    By,
    ByPort,
    For,
    ForPort,
}

/// Опции HTTP-сайта (`options: { ... }`), подмножество `option ...` HAProxy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SiteOptions {
    pub connection: ConnMode,
    /// `option dontlog-normal`: не писать в журнал успешные (статус < 400) ответы.
    pub dontlog_normal: bool,
    /// `option originalto`: заголовок `X-Original-To` с адресом, на который пришло соединение.
    pub originalto: bool,
    /// `option http-use-proxy-header`: a request with an address as its target is one to a proxy, and
    /// has its credentials in `Proxy-Authorization` and its wish to close in `Proxy-Connection`.
    pub proxy_headers: bool,
    /// `http-send-name-header <имя>`: заголовок с адресом выбранного сервера.
    pub send_name_header: Option<String>,
    /// `h1_case_client`, `h1_case_server`: header names as they are written to an HTTP/1 client
    /// and to the servers (HAProxy `h1-case-adjust`). Empty: as they came.
    pub h1_case_client: Vec<String>,
    pub h1_case_server: Vec<String>,
    /// `None`: `delete` for a route to FastCGI, `preserve` for the others, as in HAProxy.
    pub restrict_req_hdr_names: Option<RestrictHdrNames>,
    /// Какие параметры класть в `Forwarded` для сервера; пусто — заголовка нет.
    pub forwarded: Vec<ForwardedParam>,
}
