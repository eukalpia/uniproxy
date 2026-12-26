//! Маршруты: условия, действия, перенаправления, правила заголовков и частоты.

use super::forward_auth::AuthUse;
use super::global::ByteSize;
use super::mirror::Mirror;
use super::proxy::Proxy;
use super::replace::ReplaceUse;
use super::signed::SignedUse;
use super::stats_page::StatsPage;

/// Строка правила в синтаксисе HAProxy и её место в файле (для сообщений об ошибках).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleText {
    pub text: String,
    pub file: String,
    pub line: usize,
    pub col: usize,
}

/// Имя маршрута с позицией объявления (для ошибок).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteName {
    pub name: String,
    pub line: usize,
    pub col: usize,
}

/// Именованная строка (`acls`): имя и текст тела в синтаксисе HAProxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedText {
    pub name: String,
    pub body: RuleText,
}

/// `max_body` of a site or a route: the largest body of a request, in the place of `limits.max_body`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaxBody {
    /// `off`: however large.
    Off,
    Of(ByteSize),
}

/// Обработка обычного HTTP для сайта с HTTPS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HttpMode {
    /// `308` на `https://` с тем же путём (как в Caddy). Проверки ACME HTTP-01 не затрагиваются.
    #[default]
    Redirect,
    /// Обслуживать и по HTTP тоже.
    Serve,
}

/// Маршрут: условия совпадения, действие и правила заголовков.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    /// Имя маршрута (`name`): по нему другой сервер ставит `track`. Уникально во всём конфиге.
    pub name: Option<RouteName>,
    pub by_name: ByName,
    pub matcher: Matcher,
    pub action: Action,
    /// Правила для запроса к бэкенду.
    pub headers: HeaderRules,
    /// Правила для ответа клиенту (после правил сайта).
    pub response_headers: HeaderRules,
    /// Правила `http-request` маршрута, после правил сайта.
    pub http_request: Vec<RuleText>,
    /// Правила `http-response` маршрута, до правил сайта.
    pub http_response: Vec<RuleText>,
    /// Правила `http-after-response` маршрута: после `http-response`, на каждом ответе.
    pub http_after_response: Vec<RuleText>,
    /// SPOE engines attached to this route (`spoe: [engine]`, HAProxy `filter spoe`).
    pub spoe: Vec<RuleText>,
    /// `forward_auth`: who is asked before the rules of the route run.
    pub forward_auth: AuthUse,
    /// `tracing`: `None` — как у сайта.
    pub tracing: Option<super::tracing::TraceUse>,
    /// `max_body`: `None` — как у сайта.
    pub max_body: Option<MaxBody>,
    /// `mirror`: who gets copies of the requests that go to the servers of this route.
    pub mirror: Option<Mirror>,
    /// `replace`: `None` — как у сайта.
    pub replace: Option<ReplaceUse>,
    /// `signed`: `None` — как у сайта.
    pub signed: Option<SignedUse>,
    /// `ssi`: `None` — как у сайта.
    pub ssi: Option<super::ssi::SsiUse>,
    /// The route stands for the servers of a `mirror`, and not in the file. Only copies come to it.
    pub for_copies: bool,
}

impl Route {
    /// A route for every request, with nothing but what it does.
    pub fn of(action: Action) -> Route {
        Route {
            name: None,
            by_name: ByName::No,
            matcher: Matcher::default(),
            action,
            headers: HeaderRules::default(),
            response_headers: HeaderRules::default(),
            http_request: Vec::new(),
            http_response: Vec::new(),
            http_after_response: Vec::new(),
            spoe: Vec::new(),
            forward_auth: AuthUse::Unset,
            tracing: None,
            max_body: None,
            mirror: None,
            replace: None,
            signed: None,
            ssi: None,
            for_copies: false,
        }
    }
}

/// `by_name`: может ли формат `use_route` другого маршрута назвать этот.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ByName {
    /// Имя, которое пришло с запросом, сюда не ведёт.
    #[default]
    No,
    Yes,
    /// `only`: сам по себе маршрут не выбирается никогда.
    Only,
}

/// Условия совпадения. Пустой список значит «любой».
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Matcher {
    pub path: PathMatch,
    /// Заглавные имена методов, например `GET`.
    pub methods: Vec<String>,
    /// Пары (имя заголовка в нижнем регистре, условие).
    pub headers: Vec<(String, ValueMatch)>,
    /// Пары (имя параметра, условие).
    pub query: Vec<(String, ValueMatch)>,
    /// `if` или `unless`: условие HAProxy (с этим словом), после всех остальных. Проверяется после
    /// правил сайта и видит то, что они сделали.
    pub cond: Option<RuleText>,
}

impl Matcher {
    /// Whether there is no condition at all.
    pub fn takes_all(&self) -> bool {
        matches!(&self.path, PathMatch::Prefix(p) if p.is_empty()) && self.methods.is_empty() && self.headers.is_empty() && self.query.is_empty() && self.cond.is_none()
    }
}

impl Default for PathMatch {
    /// Any path.
    fn default() -> PathMatch {
        PathMatch::Prefix(String::new())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathMatch {
    /// Точное совпадение пути.
    Exact(String),
    /// Префикс по границе сегмента: `/v1/*` даёт `Prefix("/v1")`, `/*` даёт `Prefix("")`.
    Prefix(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueMatch {
    /// Значение `*`: параметр или заголовок должен присутствовать.
    Present,
    /// Точное значение.
    Exact(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // модель конфига строится один раз; размер не важен
pub enum Action {
    /// Проксирование на бэкенды.
    Proxy(Proxy),
    /// Ответ редиректом.
    Redirect(Redirect),
    /// `use_route`: запрос берёт другой маршрут, по имени. Имя — текст или формат журнала (`%[...]`), и
    /// тогда годятся только маршруты с `by_name`.
    Use(RuleText),
    /// `stats`: страница статистики, которую отдаёт сам прокси.
    Stats(StatsPage),
}

impl Action {
    /// The servers and what belongs to them, for a route that has any.
    pub fn proxy(&self) -> Option<&Proxy> {
        match self {
            Action::Proxy(p) => Some(p),
            Action::Redirect(_) | Action::Use(_) | Action::Stats(_) => None,
        }
    }

    pub fn proxy_mut(&mut self) -> Option<&mut Proxy> {
        match self {
            Action::Proxy(p) => Some(p),
            Action::Redirect(_) | Action::Use(_) | Action::Stats(_) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redirect {
    /// Абсолютный адрес `http://` или `https://`.
    pub to: String,
    /// Код ответа: 301, 302, 303, 307 или 308. По умолчанию 302.
    pub code: u16,
}

/// Правила заголовков маршрута.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HeaderRules {
    /// Пары (имя в нижнем регистре, значение), которые выставляются.
    pub set: Vec<(String, String)>,
    /// Имена заголовков, которые удаляются.
    pub remove: Vec<String>,
}

/// Ограничение частоты: `N/период per ключ`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimit {
    pub count: u32,
    pub period: Period,
    pub key: RateKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Period {
    Second,
    Minute,
    Hour,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RateKey {
    Ip,
    /// `header:<имя>`, имя в нижнем регистре.
    Header(String),
}
