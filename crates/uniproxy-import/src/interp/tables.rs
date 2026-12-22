//! Таблицы директив: игнорируемые без последствий и ломающие поведение при молчаливом пропуске.

/// Директивы, которые не переносятся, но не меняют, какие запросы получают ответ.
pub(super) const IGNORED_PROXY: &[&str] = &[
    "log",
    "log-format",
    "log-tag",
    "log-format-sd",
    "errorfile",
    "errorfiles",
    "stats",
    "hash-type",
    "capture",
    "declare",
    "description",
    "id",
    "unique-id-format",
    "unique-id-header",
    "http-reuse",
    "load-server-state-from-file",
    "bind-process",
    "email-alert",
    "max-keep-alive-queue",
    "clitcpka-cnt",
    "clitcpka-idle",
    "clitcpka-intvl",
    "srvtcpka-cnt",
    "srvtcpka-idle",
    "srvtcpka-intvl",
    "enabled",
    "fullconn",
];

/// Директивы, которые ломают поведение, если их молча убрать: это ошибки, а не предупреждения.
pub(super) const REFUSED_PROXY: &[(&str, &str)] = &[
    ("tcp-response", "правила tcp-response не переносятся"),
    (
        "use-server",
        "use-server не переносится: выбор сервера задан явно",
    ),
    (
        "cookie",
        "cookie-персистентность не переносится: UniProxy не ставит и не читает cookie",
    ),
    (
        "stick",
        "stick-правила не переносятся: привязка клиента к серверу",
    ),
    (
        "persist",
        "persist не переносится: привязка клиента к серверу",
    ),
    (
        "dispatch",
        "dispatch не переносится: выбор сервера по правилам",
    ),
    ("source", "source не переносится: исходящий адрес бэкенда"),
    (
        "monitor-uri",
        "monitor-uri не переносится: ответ на проверку задаётся в HAProxy",
    ),
    ("monitor", "monitor не переносится"),
    (
        "redirect",
        "устаревшая форма redirect не переносится: используйте http-request redirect",
    ),
    ("filter", "фильтры (filter) не переносятся"),
    ("errorloc", "errorloc не переносится: подмена ответов"),
    ("errorloc302", "errorloc302 не переносится: подмена ответов"),
    ("errorloc303", "errorloc303 не переносится: подмена ответов"),
    ("http-after-response", "http-after-response не переносится"),
    ("http-error", "http-error не переносится: подмена ответов"),
    (
        "block",
        "устаревшее block не переносится: блокировка запросов",
    ),
    (
        "reqdeny",
        "устаревшее reqdeny не переносится: блокировка запросов",
    ),
    (
        "reqallow",
        "устаревшее reqallow не переносится: решение о доступе",
    ),
    ("reqpass", "устаревшее reqpass не переносится"),
    (
        "reqrep",
        "устаревшее reqrep не переносится: переписывание запросов",
    ),
    (
        "reqirep",
        "устаревшее reqirep не переносится: переписывание запросов",
    ),
    (
        "rspadd",
        "устаревшее rspadd не переносится: заголовки ответа",
    ),
    (
        "rspdel",
        "устаревшее rspdel не переносится: заголовки ответа",
    ),
    (
        "rsprep",
        "устаревшее rsprep не переносится: заголовки ответа",
    ),
    (
        "contimeout",
        "устаревшее contimeout: используйте timeout connect",
    ),
    (
        "clitimeout",
        "устаревшее clitimeout: используйте timeout client",
    ),
    (
        "srvtimeout",
        "устаревшее srvtimeout: используйте timeout server",
    ),
    ("appsession", "appsession не переносится: привязка сессий"),
    (
        "server-template",
        "server-template не переносится: динамические серверы",
    ),
    (
        "http-send-name-header",
        "http-send-name-header не переносится",
    ),
];
