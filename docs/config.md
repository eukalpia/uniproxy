# Конфиг UniProxy, схема v1

Конфиг — один YAML-файл в строгом формате YAML 1.2. Файл разбирается только в типизированную
схему. Всё неизвестное, неоднозначное или дублирующееся — ошибка с позицией. Предупреждений
нет: конфиг либо принимается целиком, либо отвергается с полным списком ошибок.

JSON Schema для редакторов (подсказки и автодополнение в VS Code и других редакторах с
`yaml-language-server`): [`config.schema.json`](config.schema.json). Schema не заменяет проверку
`from_yaml`: она не видит конфликтов портов, дубликатов и шаблонов хостов.

## Минимальный пример

```yaml
sites:
  example.com:
    to: 10.0.0.1:8080
```

Этого достаточно: HTTPS включается автоматически, бэкенд проверяется каждые 5 секунд.

## Полный пример

```yaml
listen: { http: ":80", https: ":443" }
tls: { acme_email: ops@example.com }
log: { access: stdout, format: default }
limits: { max_header: 16k, max_body: 10m }
sites:
  example.com:
    to: [10.0.0.1:8080, 10.0.0.2:8080]
  "*.example.com":
    to: 10.0.0.3:8080
  api.example.com:
    tls: auto
    rate_limit: 100/s per ip
    routes:
      - path: /v1/*
        methods: [GET, POST]
        header: {x-tenant: "*"}
        to: [api1:8080, { addr: api2:8080, weight: 3 }]
        balance: least-conn
        health: { path: /health, every: 5s, timeout: 2s, rise: 2, fall: 3 }
        timeouts: { connect: 5s, request: 30s, idle: 60s }
        headers: { set: { x-a: b }, remove: [server] }
      - path: /old/*
        redirect: { to: "https://example.com/new", code: 301 }
  legacy.example.com:
    tls: { cert: /etc/ssl/legacy.pem, key: /etc/ssl/legacy.key }
    rate_limit: 1000/m per header:x-api-key
    to: { addr: legacy:8080, backup: true }
tcp:
  - listen: ":5432"
    balance: first
    to: [db1:5432, db2:5432]
```

Другие примеры лежат в `crates/uniproxy-config/examples/`. Все они должны загружаться тестом.

## Верхний уровень

| Ключ | Тип | Что задаёт |
|---|---|---|
| `listen` | блок | адреса HTTP и HTTPS listener-ов |
| `tls` | блок | глобальные настройки TLS (почта ACME) |
| `log` | блок | журнал доступа |
| `limits` | блок | ограничения размеров |
| `trusted_proxies` | список | прокси перед UniProxy, чьим `X-Forwarded-*` можно верить |
| `sites` | блок | сайты по имени хоста |
| `tcp` | список | TCP-listener-ы |

Нужен хотя бы один из `sites` и `tcp`. Неизвестный ключ верхнего уровня — ошибка.

### `listen`

- `http` — адрес HTTP. По умолчанию `:80`.
- `https` — адрес HTTPS. По умолчанию `:443`.
- `:80` без адреса — все адреса машины, IPv4 и IPv6. `0.0.0.0:80` — только IPv4, `[::]:80` —
  только IPv6.
- `admin` — адрес админ-эндпоинта: `/metrics` (Prometheus), `/stats.json`, `/stats.csv`.
  И runtime API HAProxy: `POST /api` с командами stats-сокета в теле (через `;`):
  `curl -d 'show stat' http://127.0.0.1:9000/api`, `show info`, `show servers state`,
  `disable server a.test#0/10.0.0.1:80`, `set server ... state drain`, `set weight ... 50%`,
  `set maxconn server ...`, `disable health ...`. Имена — как в статистике: бэкенд
  `<хост>#<номер маршрута>`, сервер `<адрес>#<номер>` или просто `<адрес>`. Без `api.token`
  доступны только команды чтения; с токеном — все, при заголовке
  `Authorization: Bearer <токен>`:

  ```yaml
  listen: { admin: "127.0.0.1:9000" }
  api: { token: env:UNIPROXY_API_TOKEN }   # не короче 24 символов; openssl rand -hex 24
  ```

  Токен идёт по обычному HTTP: держите админ-эндпоинт на loopback или во внутренней сети.
  По умолчанию выключен. Ставьте `127.0.0.1:порт` или адрес внутренней сети: эндпоинт не
  требует пароля.

Адрес можно задать объектом с параметрами сокета. Строковая форма `http: ":8080"` работает как раньше:

```yaml
listen:
  http:
    address: ":8080"
    backlog: 4096                 # очередь listen(2), 1–65535, по умолчанию 1024
    defer_accept: true            # Linux: принимать, когда пришли данные
    tfo: true                     # TCP Fast Open на слушающем сокете
    mss: 1400                     # Linux: TCP_MAXSEG слушающего сокета
    interface: eth0               # Linux: SO_BINDTODEVICE, нужны права
    v4v6: true                    # IPv4 и IPv6 на одном сокете, для адреса [::] (v6only: true — только IPv6)
    transparent: true             # Linux: IP_TRANSPARENT, нужен CAP_NET_ADMIN
    tcp_user_timeout: 30s         # Linux: TCP_USER_TIMEOUT принятых соединений
    keepalive: {idle: 2m, interval: 30s, count: 5}   # или true: SO_KEEPALIVE с настройками ОС
    nolinger: true                # закрытие сбросом, см. раздел «Сокеты»
    proxy_protocol: accept        # только http и https: заголовок PROXY от клиента
```

Опции `backlog`, `defer_accept`, `tfo`, `mss`, `interface`, `v4v6`/`v6only`, `transparent`
задаёт мастер, когда открывает сокет. Их нельзя поменять на SIGHUP: перезагрузка с другими
значениями отклоняется, и нужен перезапуск. `keepalive`, `nolinger` и `tcp_user_timeout`
применяются к каждому принятому соединению и обновляются при перезагрузке.

Адрес в виде `:порт` означает все адреса. Имя хоста здесь не допускается, только IP или `:порт`.
Порты всех listener-ов (`http`, `https`, `tcp`) не должны конфликтовать. Два listener-а
конфликтуют, если порты совпадают и адреса пересекаются: один из них подстановочный (`:порт`,
`0.0.0.0`, `::`) или адреса равны.

### `tls`

- `acme_email` — почта для ACME (автоматические сертификаты). Не обязательна.
- `acme_ca` — адрес каталога ACME. По умолчанию Let's Encrypt
  (`https://acme-v02.api.letsencrypt.org/directory`). Для проверок —
  `https://acme-staging-v02.api.letsencrypt.org/directory`.
- `storage` — каталог для ключа аккаунта и сертификатов. По умолчанию
  `$HOME/.local/share/uniproxy` (или `/var/lib/uniproxy`, если `HOME` не задан).
- `min_version` — наименьшая версия TLS, которую принимает сервер: `"1.2"` (по умолчанию) или
  `"1.3"`. Действует на TLS-листенер и на сайты с `client_auth`; клиент, который умеет только
  TLS 1.2, при `"1.3"` не подключится. Соединения с бэкендами не затрагивает. Аналог
  `ssl-default-bind-options ssl-min-ver` в HAProxy (шифры HAProxy-синтаксисом не настраиваются).

Сайт в режиме `tls: auto` (по умолчанию) получает сертификат автоматически через HTTP-01:
HTTP-listener должен быть доступен из интернета на порту 80. Используя `tls: auto`, вы
принимаете условия использования выбранного удостоверяющего центра.

### `log`

- `access` — `stdout` (по умолчанию), `stderr`, `off` или путь к файлу.
- `format` — `default` (по умолчанию), `json`, `httplog` (формат `option httplog` HAProxy,
  байт в байт), `clf` (`option httplog clf`) или своя строка в синтаксисе `log-format` HAProxy:
  `format: "%ci [%tr] %HM %HU %ST %B %Ta %[req.hdr(user-agent)]"`. Все `%`-псевдонимы раздела
  8.2.6 и `%[выборка,конвертеры]`. Значения из запроса экранируются (`#XX`), строку журнала
  нельзя разорвать переводом строки из запроса. Ошибка в формате — ошибка конфига.
- `tag` — syslog-тег строк, отправляемых в `targets`. По умолчанию `uniproxy`. Буквы, цифры,
  `_`, `.`, `-`; до 32 знаков.
- `targets` — цели syslog. Каждая строка — директива `log` HAProxy без слова `log`:

  ```yaml
  log:
    access: off
    targets:
      - "udp@10.0.0.5:514 local0 info"
      - "tcp@logs:601 format rfc5424 local1"
      - "unix:/dev/log local0"
  ```

  Каждая строка журнала доступа уходит во все цели. При `access: off` строки идут только в
  цели. Цели: `udp@`, `udp4@`, `udp6@` или голый адрес (порт 514 по умолчанию), `tcp@`
  (кадры RFC 6587 с подсчётом октетов; при обрыве соединение повторяется с паузой от 1 до 30 с),
  `unix:/путь` или абсолютный путь к датаграммному сокету, `stdout`, `stderr`. Цель `ring@`
  недопустима. В директиве работают `len`, `format` (`local`, `rfc3164` по умолчанию,
  `rfc5424`, `priority`, `short`, `timed`, `iso`, `raw`), `sample`, facility (обязательна)
  и уровни. Строки доступа имеют уровень `info`, поэтому цель с уровнем `notice` их не получит.
  Заголовок содержит имя хоста машины, pid процесса и время в UTC.

  Отправка не блокирует прокси: строки передаёт фоновый поток журнала. Цель, которая не
  принимает строку (переполнена очередь TCP, нет сокета), считает потерю отдельно; счётчики
  отправлено, потеряно и ошибок есть у каждой цели в `uniproxy-log` (`Logger::syslog_stats`),
  но в `/stats.json` пока не выводятся. Строки в очереди TCP при выходе процесса могут не уйти.

### `limits`

- `max_connections` — одновременных клиентских HTTP/HTTPS-соединений на процесс, по умолчанию
  100 000. Сверх лимита соединение принимается и сразу закрывается.

- `max_header` — максимальный размер заголовков запроса. По умолчанию `16k`.
- `max_body` — максимальный размер тела запроса. Если не задан, ограничения нет.

Значения размеров описаны в разделе «Значения».

## За другим прокси: `trusted_proxies`

```yaml
trusted_proxies: [10.0.0.0/8, 192.0.2.7]
```

Без этого ключа клиент — тот, кто подключился, а присланные им `X-Forwarded-*` и `Forwarded`
отбрасываются: их может написать кто угодно. Если перед UniProxy стоит CDN или балансировщик,
перечислите его адреса. Для запросов от них:

- клиент — первый с конца адрес из `X-Forwarded-For`, который не входит в список. Его видят
  правила (`src`), лимиты, `balance: source` и журнал;
- бэкенд получает `X-Forwarded-For`, который начинается с этого клиента: то, что клиент приписал
  себе сам, вырезано;
- `X-Forwarded-Proto` и `X-Forwarded-Host` передаются дальше. Если протокол — `https`, UniProxy не
  перенаправляет на HTTPS второй раз.

Указывайте только адреса самих прокси: любой из списка может назвать любой адрес клиента.

## Сайты: `sites`

Ключ блока — имя хоста. Регистр не важен: имя приводится к нижнему регистру. Шаблон
`*.example.com` обязательно берётся в кавычки, потому что `*` в YAML без кавычек — это
псевдоним (alias), и он запрещён.

Два сайта с одинаковым именем после приведения к нижнему регистру — ошибка.

Поля сайта:

| Ключ | По умолчанию | Описание |
|---|---|---|
| `to` | — | короткая форма: один маршрут `path: /*` |
| `balance`, `health`, `timeouts` | как у маршрута | только вместе с `to`: настройки этого единственного маршрута |
| `routes` | — | список маршрутов |
| `tls` | `auto` | `auto`, `off` или блок `{cert, key}` |
| `rate_limit` | нет | ограничение частоты, см. раздел «Значения» |
| `http` | нет | `redirect` (по умолчанию) или `serve`: что делать с обычным HTTP, когда у сайта есть HTTPS |
| `response_headers` | нет | блок `{set, remove}` для ответов всех маршрутов сайта (HSTS и т.п.) |
| `acls` | нет | именованные ACL в синтаксисе HAProxy: `имя: "criterion [flags] [patterns]"` |
| `http_request` | нет | список правил `http-request` в синтаксисе HAProxy (выполняются до правил маршрута) |
| `http_response` | нет | список правил `http-response` (выполняются после правил маршрута) |
| `compress` | выключено | `on`, `off` или блок `{algorithms, types, min_size, level}`, см. ниже |
| `cache` | выключен | блок `{size, max_object, max_age, vary}`, см. ниже |
| `client_auth` | выключено | mTLS: блок `{ca, verify}`, см. ниже |
| `http_after_response` | нет | правила `http-after-response`: выполняются после `http-response` на каждом ответе, в том числе на ответы, которые сам прокси дал (`deny`, `return`) |
| `errorfiles` | нет | имя секции `http_errors`, страницы которой сайт импортирует (HAProxy `errorfiles`), см. «Страницы ошибок» |
| `errors` | нет | блок `{код: файл \| {loc, code}}`: страницы этого сайта (HAProxy `errorfile`, `errorloc`, `errorloc303`); перекрывают импортированную секцию |
| `unique_id` | нет | блок `{format, header}`: HAProxy `unique-id-format` и `unique-id-header`, см. «Идентификатор запроса» |
| `captures` | нет | блок `{request: [...], response: [...]}`: HAProxy `capture request|response header`, см. «Идентификатор запроса» |
| `options` | по умолчанию | блок с опциями HAProxy `option`, см. «Опции сайта» |

Сайт должен содержать ровно одно из `to` и `routes`. Пустой `routes` — ошибка.

```yaml
sites:
  example.com:
    to: 10.0.0.1:8080          # короткая форма
  api.example.com:
    tls: { cert: /etc/ssl/api.pem, key: /etc/ssl/api.key }
    rate_limit: 100/s per ip
    routes:
      - path: /v1/*
        to: api1:8080
```

## Маршруты: `routes`

Каждый маршрут содержит условия совпадения и ровно одно действие: `to` (проксирование)
или `redirect` (ответ редиректом).

### Условия совпадения

| Ключ | Пример | Смысл |
|---|---|---|
| `path` | `/v1/*`, `/old` | `/v1/*` — префикс по границе сегмента (`/v1`, `/v1/x`), без `*` — точный путь. По умолчанию `/*` |
| `methods` | `[GET, POST]` | методы запроса заглавными буквами. Без ключа — любые |
| `header` | `{x-api-key: "*"}` | заголовок запроса; `*` — заголовок должен быть, иначе точное значение |
| `query` | `{beta: "*"}` | параметр строки запроса; правила те же |

`*` в значении условия означает «должно присутствовать». Имена заголовков в нижнем регистре.

`*` в `path` допустим только последним сегментом: `/a/*`, но не `/a*b`.

### Действие: `to`

`to` — список бэкендов (см. раздел «Бэкенды»). Дополнительные ключи проксирования:

| Ключ | По умолчанию | Значения |
|---|---|---|
| `balance` | `round-robin` | `round-robin`, `least-conn`, `random` (или `random draws N`), `source`, `uri` (с `len N`, `depth N`, `whole`, `path-only`), `url_param:<имя>`, `header:<имя>` или `hdr(<имя>) use_domain_only`, `first` |
| `use_server` | нет | список `имя [if\|unless <условие>]`: направить запрос на бэкенд с этим `name:`; см. «Выбор сервера» |
| `force_persist` | нет | список `if\|unless <условие>`: слать на сервер cookie, даже если он недоступен |
| `ignore_persist` | нет | список `if\|unless <условие>`: cookie в этом запросе игнорируется |
| `allbackups` | `false` | все резервные серверы участвуют, а не только первый доступный |
| `prefer_last_server` | `false` | клиент, чьё соединение уже было на сервере, идёт на него снова, если тот может |
| `fullconn` | нет | число соединений бэкенда; вместе с `minconn` серверов задаёт плавный лимит |
| `pool_max_conn` | без лимита | сколько простаивающих соединений держать на сервер; `0` — ни одного; `-1` — без лимита |
| `pool_purge_delay` | по умолчанию | сколько простаивающее соединение ждёт повторного использования |
| `health` | включено | `off` или блок с полями проверки (см. раздел «Проверки здоровья») |
| `timeouts` | см. ниже | блок `{connect, request, idle, queue, tarpit, tunnel}` |
| `headers` | нет | блок `{set, remove}` |
| `response_headers` | нет | блок `{set, remove}` для ответа клиенту, после правил сайта |
| `cookie` | выключено | постоянство по cookie, блок `{name, ...}`; см. «Постоянство по cookie» |
| `retries` | `3` | сколько раз пробовать другой бэкенд при отказе (см. «Повторы»), от 0 до 10 |
| `retry_on` | `conn-failure` | какие отказы повторять (HAProxy `retry-on`), см. «Повторы» |
| `redispatch` | `false` | уйти при повторе с сервера, который называет cookie (HAProxy `option redispatch`), см. «Повторы» |
| `persist` | `false` | слать запрос с cookie на её сервер, даже если тот недоступен (HAProxy `option persist`) |

Балансировка: `round-robin` — взвешенный по кругу; `least-conn` — меньше всего активных
соединений на единицу веса; `random` — взвешенный случайный; `source` — по IP клиента;
`uri` — по пути без запроса (кеши за прокси: один объект — один сервер); `header:<имя>` — по
значению заголовка (без заголовка — по кругу); `first` — первый свободный по порядку. `source`,
`uri` и `header:` — согласованное (rendezvous) хеширование с учётом весов: когда сервер падает
или добавляется, переезжают только его ключи, остальные остаются на месте. Хеш детерминирован,
поэтому несколько экземпляров UniProxy отправляют один ключ на один сервер.

Значения по умолчанию для `health`: `path: /`, `every: 5s`, `timeout: 2s`, `rise: 2`, `fall: 3`.
Значения `rise` и `fall` не меньше 1. Выключенные проверки тоже получают эти значения.

Таймауты по умолчанию: `connect: 5s`, `request: 30s`, `idle: 60s`, `queue: 5s`, `tarpit: 5s`.
Можно переопределить отдельные поля.

- `idle` — самое долгое молчание любой стороны, пока идёт тело запроса или ответа. Клиент, который
  перестал читать, и бэкенд, который перестал принимать, теряют соединение по его истечении.
- `queue` — сколько запрос ждёт свободного бэкенда, когда все заняты до своего
  `max_connections`; потом 503 (в журнале `sQ`).
- `tunnel` — допустимое молчание после смены протокола (WebSocket). По умолчанию как `idle`.
- `tarpit` — сколько держится соединение, которое задержало правило `tarpit`. Для правил самого
  сайта с `routes` он задаётся блоком `timeouts: { tarpit: ... }` сайта.

`headers` (решение v1): `set` задаёт заголовки, `remove` удаляет их. Правила применяются к
запросу, который уходит на бэкенд. Для `redirect` блок `headers` запрещён.

`response_headers` — то же для ответа клиенту: сначала правила сайта, затем маршрута. `set`
заменяет все одноимённые заголовки ответа бэкенда.

**Правила (`acls`, `http_request`, `http_response`).** Строки в синтаксисе HAProxy, как в
`haproxy.cfg` после ключевого слова: `"deny status 403 if { path_beg /admin } !internal"`,
`"set-header X-Real-IP %[src]"`, `"redirect scheme https code 301 if !{ ssl_fc }"`. Порядок:
правила сайта, затем маршрута для запроса; маршрута, затем сайта для ответа. Ошибка в правиле
сообщается с файлом и строкой. Поддерживаемые действия и выборки — `docs/parity.md`.

**Сжатие (`compress`).** `compress: on` сжимает ответы brotli или gzip — что клиент принимает
(`Accept-Encoding` с q-значениями), в порядке `algorithms` (по умолчанию `[br, gzip]`). Сжимаются
только текстовые типы (`text/*`, JSON, JavaScript, XML, SVG, wasm; `types` задаёт свой список),
тела от `min_size` (1k), ответы 200–203 без `Content-Encoding` и без `Cache-Control: no-transform`.
Ответ уходит chunked, добавляется `Vary: Accept-Encoding`, сильный `ETag` становится слабым.
`level` — 1–11 (gzip до 9), по умолчанию 4 для обоих: дальше выигрыш 3–4% за двойной CPU.
Одновременно сжимается не больше `limits.max_compressions` ответов (256; у каждого ~300 КиБ
состояния) — сверх лимита ответ идёт без сжатия. Не включайте сжатие для ответов, где секрет
отражается рядом с данными злоумышленника (BREACH).

```yaml
sites:
  example.com:
    to: app:8080
    compress: on
  api.example.com:
    to: api:8080
    compress: { algorithms: [gzip], types: [application/json], min_size: 4k }
```

**Клиентские сертификаты (`client_auth`).** `client_auth: { ca: ./clients-ca.pem }` — сайт
принимает только клиентов с сертификатом, подписанным этими CA (mutual TLS, HAProxy
`verify required` + `ca-file`). `verify: optional` — сертификат можно не предъявлять, но
неверный не пройдёт. Настройка своя у каждого сайта: TLS выбирается по SNI после ClientHello,
поэтому соседние сайты на том же порту сертификат не спрашивают. Соединение без сертификата
(например, без SNI) к такому сайту получает 421. В правилах: `ssl_c_used`, `ssl_c_verify`,
`ssl_c_der`.

**Кеш (`cache`).** Кеширует ответы на GET/HEAD по RFC 9111, как секция `cache` HAProxy:
`size` — объём на поток (обязателен), `max_object` — наибольший ответ (по умолчанию `size/256`,
не больше `size/2`), `max_age` — предел свежести (60s), `vary` — учитывать `Vary` по
`Accept-Encoding`, `Referer`, `Origin` (по умолчанию `true`; иначе ответы с `Vary` не кешируются).
Не кешируются: ответы с `Set-Cookie`, `no-store`, `private`, запросы с `Authorization` (если ответ
не `public`/`s-maxage`), запросы с телом. Ключ — схема, хост маршрута, путь и запрос. Отвечает
`304` на `If-None-Match`/`If-Modified-Since`. Успешный POST/PUT/DELETE/PATCH удаляет URL из кеша.
Сжатые варианты хранятся отдельно (по `Accept-Encoding`).

```yaml
sites:
  static.example.com:
    to: files:8080
    cache: { size: 256m, max_object: 4m, max_age: 10m }
    compress: on
```

`http: redirect` (по умолчанию): если у сайта есть HTTPS (сертификат из файла или ACME), запросы
по обычному HTTP получают `308` на `https://` с тем же путём и запросом, как в Caddy. Проверки
ACME HTTP-01 обслуживаются всё равно. `http: serve` отключает редирект.

### Действие: `redirect`

```yaml
sites:
  example.com:
    routes:
      - path: /old/*
        redirect: { to: "https://example.com/new", code: 301 }
```

- `to` — абсолютный адрес, начинающийся с `http://` или `https://`.
- `code` — `301`, `302` (по умолчанию), `303`, `307` или `308`. Код пишется без кавычек.

Для `redirect` нельзя использовать `to` (проксирование), `balance`, `health`, `timeouts`
и `headers`.

### Порядок и дубликаты

Маршруты сохраняют порядок объявления. Два идентичных маршрута в одном сайте — ошибка.
Маршруты с одинаковым условием, но разным действием не ошибка: порядок решает, какой из
них сработает первым. (Семантика выбора маршрута задаётся на этапе исполнения, здесь описан
только формат.)

## Повторы: `retries`, `retry_on`, `redispatch`

`retries` — сколько раз пробовать другой бэкенд (всего попыток `retries + 1`). `retry_on` задаёт,
какие отказы повторяются, как HAProxy `retry-on`:

| Слово | Повтор при |
|---|---|
| `conn-failure` (по умолчанию) | подключение или TLS-рукопожатие не удалось, запрос не ушёл |
| `empty-response` | сервер закрыл соединение после отправки запроса и ничего не ответил |
| `response-timeout` | сервер не ответил за `timeouts.request` |
| `503`, `502`, ... | ответ с этим кодом (из списка 401, 403, 404, 408, 425, 429, 500, 501, 502, 503, 504) |
| `all-retryable-errors` | все ошибочные слова выше |
| `none` | никогда не повторять |

`junk-response` и `0rtt-rejected` принимаются, но пока не повторяются.

Повтор после отправки запроса возможен только если весь запрос есть в буфере UniProxy: без тела
или с телом, которое ушло вместе с заголовками (до 16 КБ). Тело, которое уже потоком ушло
бэкенду, не повторяется. Метод не проверяется, как в HAProxy: `POST` с маленьким телом повторяется.
Повтор идёт на другой бэкенд; исключение — повторы к серверу cookie без `redispatch` (см. ниже).

`redispatch` (HAProxy `option redispatch`, по умолчанию выключено) решает, может ли повтор уйти с
сервера, который называет cookie клиента, после ошибки подключения к нему. Без него все повторы
идут на тот же сервер. С ним на повторе номер `k` (считая от 1) запрос уходит на другой сервер:
при `redispatch: N > 0` — когда `k % N == 0` (1: на каждом повторе); при `N < 0` — когда
`k % (retries + 1 + N) == 0`, т.е. -1 — на последнем повторе. `redispatch: true` равно -1, `false`
и `0` выключают. Сервер, на котором уже отказало, при переназначении не выбирается.

## Выбор сервера: `use_server`, `force_persist`, `ignore_persist`

`use_server` проверяется по порядку: первое правило, чьё условие выполнено и чей сервер сейчас
доступен (не DOWN и не в maintenance), направляет запрос на свой бэкенд. Если ни одно не подошло,
работает балансировщик. Условия — ACL из `acls:`, как у правил `http_request`.

```yaml
sites:
  a.example.com:
    to:
      - addr: 10.0.0.1:8080
        name: main
      - addr: 10.0.0.2:8080
        name: admin
    use_server: ["admin if is_admin"]
    acls:
      is_admin: "hdr(x-admin) -m found"
```

`force_persist` и `ignore_persist` действуют на cookie-персистентность (см. ниже): при выполнении
условия cookie-сервер берётся даже при DOWN (`force_persist`), либо cookie не читается и не ставится
(`ignore_persist`). Имя сервера в статистике пока не используется.

## Постоянство по cookie

`cookie` на сайте (или маршруте с `to`) привязывает клиента к бэкенду: первый ответ несёт
`Set-Cookie`, следующие запросы с этой cookie идут на тот же сервер. Поддерживается только
режимы HAProxy: `insert` (по умолчанию), `rewrite` и `prefix`.

```yaml
sites:
  shop.example.com:
    to:
      - addr: 10.0.0.1:8080
        cookie: s1
      - addr: 10.0.0.2:8080
        cookie: s2
    cookie: { name: SRV, indirect: true, nocache: true, maxidle: 30m, maxlife: 8h }
```

| Ключ | По умолчанию | Смысл |
|---|---|---|
| `name` | — | имя cookie (обязательно) |
| `mode` | `insert` | `insert`: UniProxy ставит свою cookie; `rewrite`: значение cookie сервера заменяется его id (`SRV=s1`); `prefix`: перед значением cookie сервера ставится `s1~` и префикс снимается из запросов |
| `preserve` | `false` | только `insert`: если сервер сам ставит эту cookie, UniProxy её не трогает и своей не добавляет |
| `indirect` | `false` | убрать persistence-cookie из запроса к серверу; клиенту не отдавать её повторно, если у него уже есть верная |
| `nocache` | `false` | к ответу с `Set-Cookie` добавить `Cache-Control: private` (HAProxy `nocache`) |
| `httponly` | `false` | атрибут `HttpOnly` |
| `secure` | `false` | атрибут `Secure` |
| `domain` | нет | атрибут `Domain=` |
| `maxidle` | нет | cookie, не использованная дольше этого, считается просроченной (HAProxy `maxidle`) |
| `maxlife` | нет | cookie старше этого с первого визита считается просроченной (HAProxy `maxlife`) |
| `dynamic` | `false` | `true` требует `dynamic_cookie_key`: id серверов без `cookie:` считаются от этого ключа |
| `dynamic_cookie_key` | нет | ключ для `dynamic` |

Формат значения — как в HAProxy: `SRV=<сервер>; path=/`. С `maxidle` или `maxlife` значение
несёт даты: `SRV=s1|<последний визит>|<первый визит>`, пять символов base64 на дату (секунды
с эпохи, деленные на 4, с округлением как в HAProxy). Атрибуты идут в порядке `path`, `domain`,
`HttpOnly`, `Secure`.

Сервер без `cookie:` получает id, выведенный из его адреса (стабилен между запусками). Отличие
от HAProxy: там такой сервер cookie не получает совсем.

Выбор сервера, как в HAProxy (`stream.c`): сервер, который называет cookie клиента, используется, если
он не в состоянии DOWN и не в maintenance, есть вес больше нуля и свободное место под
`max_connections`. Сервер в `drain` по-прежнему принимает своих клиентов: `drain` лишь прекращает
новые соединения от балансировщика. Недоступный сервер cookie игнорируется, и запрос идёт по
обычному балансировщику. Исключение — `persist: true` (HAProxy `option persist`): тогда запрос
уходит на сервер cookie, даже если тот DOWN или maintenance, и при неудаче повторы остаются на нём.
Просроченная cookie считается отсутствующей.

## Бэкенды

`to` принимает один адрес, один блок или список:

```yaml
sites:
  a.example.com:
    to: 10.0.0.1:8080                       # один адрес
  b.example.com:
    to: [10.0.0.1:8080, 10.0.0.2:8080]      # список адресов
  c.example.com:
    to: { addr: a:8080, weight: 3 }         # один блок
  d.example.com:
    to:                                     # список блоков и адресов вперемешку
      - addr: a:8080
        weight: 3
        backup: true
      - b:8080
```

Поля блока:

| Ключ | По умолчанию | Смысл |
|---|---|---|
| `addr` | — | адрес бэкенда (обязательно) |
| `weight` | `1` | вес от 1 до 256 |
| `backup` | `false` | резервный: берётся, только если основные недоступны |
| `tls` | `false` | говорить с бэкендом по TLS; то же, что `https://` в адресе |
| `slowstart` | нет | после возврата в строй (health check, `enable server`) вес растёт от нуля до полного за это время, как `slowstart` HAProxy: холодный бэкенд не получает сразу полную нагрузку |
| `name` | нет | имя бэкенда для `use_server`; уникально в маршруте |
| `minconn` | нет | нижний предел лимита соединений при `fullconn`; не больше `max_connections`, и только с ним |
| `max_connections` | без лимита | сколько запросов одновременно отдаётся бэкенду (HAProxy `maxconn`), от 1 до 10000000. Сверх — запрос ждёт в очереди маршрута (общей для всех потоков, по порядку прихода) до `timeouts.queue`. Занятые основные бэкенды не переключают трафик на `backup`: он только для недоступных |
| `cookie` | нет | значение persistence-cookie этого сервера (HAProxy `cookie <значение>` в `server`). Только буквы, цифры, `_`, `-`, `.`, до 64 символов. Без него значение выводится из адреса (см. «Постоянство по cookie») |

Адрес бэкенда — `host:port`, `[v6]:port` или `unix:/путь`. Можно писать `https://api.internal`
(TLS, порт 443 по умолчанию) или `http://app` (порт 80).

**TLS к бэкендам** включается `https://` или `tls: true`. Сертификат бэкенда проверяется всегда —
по корням Mozilla и по имени хоста из адреса (для IP — по IP в сертификате). Частная PKI —
`backend_tls: { ca: /etc/uniproxy/ca.pem }`, другое имя для SNI и проверки — `sni: api.internal`.
`verify: false` отключает проверку (только тестовые стенды: с ней проходит любой «человек
посередине»). `backend_tls` задаётся на маршрут, на сайт с `to` или на `tcp`-listener.
Health checks идут по тому же TLS.

```yaml
sites:
  example.com:
    to: https://app.internal          # TLS, проверка по корням Mozilla, SNI app.internal
  billing.example.com:
    to: [https://10.0.0.5, https://10.0.0.6]
    backend_tls: { ca: ./internal-ca.pem, sni: billing.internal }
```

 `:port` для бэкенда запрещён:
нужен хост. Два одинаковых адреса в одном списке — ошибка.

## Проверки здоровья: `health`

Блок `health` есть у маршрута (`routes`, `sites.<сайт>.to`) и у `tcp`-listener. `off` выключает
проверки, блок задаёт параметры. Проверка идёт по TLS, если у бэкенда включён TLS.

| Ключ | По умолчанию | Смысл (HAProxy) |
|---|---|---|
| `every` | `5s` | интервал, пока состояние устойчиво (`inter`) |
| `fastinter` | `every` | интервал, пока переход состояния ещё не случился (`fastinter`) |
| `downinter` | `every` | интервал, пока сервер DOWN и счётчик на нуле (`downinter`) |
| `timeout` | `2s` | таймаут соединения и всей проверки (`timeout check`) |
| `rise` / `fall` | `2` / `3` | успехов для UP / неудач для DOWN (`rise`, `fall`) |
| `init_state` | `fully-up` | `up`, `down`, `fully-up`, `fully-down`: состояние до первой проверки |
| `log_checks` | `false` | писать сбои и восстановления в лог (`option log-health-checks`) |
| `type` | `http` у маршрута, `tcp` у listener | `tcp`, `http` (только маршрут), `redis`, `smtp` |
| `path` | `/` | путь HTTP-проверки |
| `method` | `GET` | метод HTTP-проверки (`http-check send meth`) |
| `host` | адрес или TLS-имя | заголовок `Host` (`http-check send hdr host`) |
| `headers` | нет | дополнительные заголовки: `{имя: значение}` |
| `expect` | статус 2xx/3xx | правила ответа (см. ниже) |
| `disable_on_404` | `false` | 404 переводит сервер в drain, а не в DOWN (`http-check disable-on-404`) |
| `tcp` | нет | шаги `tcp-check` (см. ниже); задают вид `tcp` с последовательностью |
| `sni` | нет | имя SNI для проверки по TLS (`check_sni`) |
| `agent` | нет | проверка агентом: `{port, inter, send}` |
| `observe` | нет | пассивная проверка по трафику: `layer4` или `layer7` (только маршрут) |
| `error_limit` | `10` | ошибок подряд до действия `on_error` |
| `on_error` | `fail-check` | `fastinter`, `fail-check`, `sudden-death`, `mark-down` |

Правила `expect` (каждое — блок с одним ключом; все правила должны выполниться):

```yaml
expect:
  - status: "200-299, 301"        # код или диапазоны через запятую
  - rstatus: "^2[0-9]{2}$"        # регулярное выражение по коду
  - string: "ready"               # подстрока в теле (первые 16 KiB)
  - rstring: "^ok"                # регулярное выражение по телу
  - header: {name: x-up, value: "yes"}   # value можно опустить: заголовок должен быть
  - "!string": "maintenance"      # префикс ! инвертирует правило
```

Шаги `tcp` (`send` со спецсимволами `\r\n`, `send_binary` в hex, `expect` со `string`, `rstring` или `binary`):

```yaml
tcp:
  - send: "PING\\r\\n"
  - expect: {string: "+PONG"}
```

Виды `redis` (PING, ждём `+PONG`) и `smtp` (баннер 3-значного кода, `HELO localhost`, ответ 2xx)
собраны из тех же шагов. Каждое чтение ответа ограничено 16 KiB и таймаутом проверки.

`agent` опрашивает порт агента (`agent-inter` по умолчанию 2s). Ответ агента, одна строка:
`NN%` (вес в процентах от настроенного), `maxconn:N`, `ready`, `drain`, `maint`; слова через
пробел или запятую, `#` начинает комментарий. Состояния `up`, `down`, `fail`, `stopped` читаются,
но пока не применяются (см. docs/parity-status.yaml).

`observe` считает ошибки живого трафика: `layer4` — неудачные соединения, `layer7` — ответы 5xx.
После `error_limit` ошибок подряд выполняется `on_error`: `fail-check` засчитывает неудачную
проверку, `sudden-death` делает следующий сбой фатальным, `mark-down` сразу переводит в DOWN.
`fastinter` ставит следующую проверку раньше обычного.

Строки журнала (`log_checks: true`):

```
Health check for server 10.0.0.5:8080 failed, reason: Layer4 connection problem, check duration: 3ms, status: 1/2 DOWN
Server 10.0.0.5:8080 is DOWN, reason: ...
Server 10.0.0.5:8080 is UP
```

Переходы состояния пишутся в лог всегда; строки о каждой неудаче — только с `log_checks`.

**Не сделано**: `connect` в `tcp` (порт и TLS берутся у сервера); виды `mysql`, `pgsql`, `ldap`,
`ssl_hello` (в конфиге это ошибка с пояснением); `check_alpn`, `check_proto`, `check-ssl` для
бэкенда без TLS; `check-send-proxy`; `track`; `on-marked-down` и `on-marked-up`. Все они
перечислены в docs/parity-status.yaml.

## Stick-таблицы: `stick_tables`

```yaml
stick_tables:
  per_ip:
    type: ip                     # ip, ipv6, integer, string, binary
    size: 100k                   # записей; при переполнении вытесняется самая старая
    expire: 1m                   # запись живёт столько без обращений
    store: ["http_req_rate(10s)", "http_err_cnt", "conn_cur", "gpc0"]
sites:
  api.example.com:
    to: api:8080
    http_request:
      - "track-sc0 src table per_ip"
      - "deny status 429 if { sc0_http_req_rate gt 100 }"
      - "sc-inc-gpc0(0) if { path_beg /login } { status 401 }"
```

Это `stick-table` HAProxy: таблица общая для всех потоков и сайтов. `track-sc0/1/2 <ключ>
[table <имя>]` в `http_request` берёт запись сразу, поэтому следующие правила видят её
счётчики: `sc0_http_req_rate`, `sc0_conn_cur`, `sc0_get_gpc0`, `sc_http_err_cnt(0)` и другие.
Запрос считается в `http_req_*` при отслеживании, ответ 4xx — в `http_err_*`, 5xx — в
`http_fail_*`, `conn_cur` держится до конца запроса. Без `table` берётся единственная таблица,
если она одна. Типы данных — все из раздела 11.1 HAProxy; ошибка в `store` — ошибка конфига.

## Права процесса: `run`

```yaml
run: { user: uniproxy, group: uniproxy, chroot: /var/empty }
```

UniProxy запускается от root, открывает порты (80/443), читает сертификаты — и сразу после
этого становится `user` (и `group`, по умолчанию основная группа пользователя), как `user`/
`group`/`chroot` в HAProxy. Вернуть root после этого нельзя: UniProxy проверяет это и не
запускается, если сброс не удался. `chroot` — каталог, в который процесс запирается (файлы
журнала и хранилище ACME тогда должны быть доступны изнутри или открыты заранее; журнал в
файл открывается до сброса). Без `run` и под root UniProxy предупреждает при запуске.

Ещё три ключа `run`:

- `pidfile` — абсолютный путь к файлу. Мастер записывает в него свой pid при старте и удаляет
  файл при выходе. Демонизации нет (как и в HAProxy `daemon`): процесс остаётся на переднем
  плане, а уходит в фон systemd или контейнер.
- `hard_stop_after` — сколько ждать завершения соединений после SIGTERM/SIGINT, по умолчанию
  `30s`. Затем оставшиеся соединения обрываются и процесс выходит с кодом 0. Второй сигнал
  выходит сразу.
- `cpu_map` — `off` (по умолчанию) или `auto`. При `auto` поток runtime с индексом i
  привязывается к i-му CPU из разрешённых процессу (`sched_setaffinity`, только Linux; в других
  ОС ключ игнорируется, и об этом одна строка в журнале при старте). Карт вида HAProxy
  `cpu-map <группа> <CPU>` нет.

```yaml
run: { pidfile: /run/uniproxy.pid, hard_stop_after: 10s, cpu_map: auto }
```

## TCP: `tcp`

```yaml
tcp:
  - listen: ":5432"
    to: [db1:5432, db2:5432]
    balance: first
    health: { every: 2s, timeout: 500ms, rise: 1, fall: 2 }
    timeouts: { connect: 3s, idle: 10m }
```

Поля:

| Ключ | По умолчанию | Смысл |
|---|---|---|
| `listen` | — | `:порт`, `IP:порт`, `[v6]:порт` или `unix:/путь` (обязательно) |
| `to` | — | бэкенды (обязательно) |
| `balance` | `round-robin` | `round-robin`, `least-conn`, `random`, `source`, `first` |
| `health` | включено | `off` или блок с полями проверки (см. раздел «Проверки здоровья»); `path` здесь не нужен |
| `timeouts` | `connect: 5s`, `idle: 60s`, `queue: 5s` | блок `{connect, idle, queue}` |
| `accept_proxy` | `false` | читать заголовок PROXY protocol (v1 или v2) от клиента до проксирования |
| `send_proxy` | `off` | `off`, `v1` или `v2`: отправить бэкенду заголовок PROXY protocol с адресом клиента |
| `max_connections` | `100000` | максимум одновременных соединений на listener, от 1 до 10000000 |
| `retries` | `3` | повторы подключения к другим бэкендам при ошибке, от 0 до 10 |
| `listen` | — | также объектом с параметрами сокета (см. `listen`, кроме `proxy_protocol`: для TCP — `accept_proxy`) |
| `server_keepalive` | выключено | keep-alive соединений к бэкендам: `true` или `{idle, interval, count}` |
| `server_nolinger` | `false` | соединения к бэкендам закрываются сбросом |
| `source` | — | IP-адрес (с портом или без), с которого подключаться к бэкендам |
| `server_tfo` | `false` | TCP Fast Open при подключении к бэкендам (Linux) |

**Правила `tcp_request`** — строки `tcp-request` HAProxy без этого слова: `connection ...` (сразу
при подключении, до чтения данных и заголовка PROXY), `session ...` (после заголовка PROXY, с
настоящим адресом клиента), `content ...` (по первым байтам, до подключения к бэкенду) и
`inspect-delay 5s` — сколько ждать байтов, нужных правилам `content` (без него правила решают по
тому, что уже пришло). Прочитанные байты уходят бэкенду без изменений. Действия: `accept`,
`reject`, `silent-drop`, `set-var`, `track-sc*` и др.; выборки уровня 5–6: `req.len`,
`req.payload`, `req.ssl_sni`, `req.ssl_ver`, `req.ssl_hello_type`, `req.rdp_cookie`.

```yaml
tcp:
  - listen: ":443"
    to: [10.0.0.5:443]
    acls:
      internal: "src 10.0.0.0/8"
    tcp_request:
      - "connection reject if !internal { src_conn_rate gt 100 }"
      - "inspect-delay 5s"
      - "content accept if { req.ssl_hello_type 1 }"
      - "content reject"
```

Для TCP не допускаются `uri` и `header:<имя>`: в TCP нет HTTP-признаков. Имя хоста в `listen`
запрещено, только IP или `:порт`.

## Сокеты: параметры слушателей и соединений

Опции проверяются при загрузке. Ядро применяет каждую к пробному сокету, и если оно отказывает,
конфиг не загружается с именем опции (например, `listen.http: interface: ... is not supported
on this system`). Так недоступная опция не теряется молча.

| Опция | Linux | macOS |
|---|---|---|
| `backlog`, `v4v6`, `v6only` | да | да |
| `keepalive` (`idle`, `interval`, `count`) | да | да (idle — `TCP_KEEPALIVE`) |
| `nolinger` | да | да |
| `tfo` на слушающем сокете | да (длина очереди 128) | да (включение) |
| `server_tfo` (клиентская сторона) | да (`TCP_FASTOPEN_CONNECT`) | нет |
| `defer_accept` | да | нет |
| `mss` (слушающий сокет) | да | нет (`TCP_MAXSEG` на macOS только у соединённого сокета) |
| `interface` | да, нужны права | нет |
| `transparent` | да, нужен `CAP_NET_ADMIN` | нет |
| `tcp_user_timeout` | да | нет |
| `source`, `server_keepalive`, `server_nolinger` | да | да |

`nolinger` закрывает соединение сбросом (`SO_LINGER` с нулём): неотправленные данные теряются, и
клиент может не получить ответ. Это то же, что `option nolinger` в HAProxy; включайте осознанно.

`proxy_protocol: accept` на `http` или `https`: клиент обязан прислать заголовок PROXY v1 или v2
первым. Заголовок читается не дольше таймаута заголовков запроса; без заголовка или с мусором
соединение закрывается. Адрес из заголовка видят правила и журнал.

**Не сделано** (остаются todo, с причинами):

- `bind namespace` — нужен вход в сетевое пространство имён на каждом потоке и открытие сокетов
  внутри него; в целевых сценариях пока не нужно.
- `tcp-md5sig` — нужен ключ на каждого TCP-пира (`struct tcp_md5sig`); в конфиге пока нет раздела
  для секретов пиров.
- `option tcp-smart-accept`, `option tcp-smart-connect` — тонкая настройка задержки: `TCP_QUICKACK`
  переключается по состоянию каждого соединения. Главный эффект smart-accept на Linux даёт
  `defer_accept`.
- Серверные опции (`server_keepalive`, `server_nolinger`, `source`, `server_tfo`) применяются
  только к `tcp`-листенерам. HTTP-бэкенды (`conn.rs`, `h2.rs`) пока их не получают.
- Отдельный лимит соединений для HTTP-листенера (`maxconn` на `bind`): есть только общий
  `limits.max_connections`. Лимит `tcp` работает.

## TLS на сайте

- `tls: auto` — сертификат выпускается автоматически (ACME). Значение по умолчанию.
- `tls: off` — только HTTP для этого сайта.
- `tls: { cert: путь, key: путь }` — сертификат и ключ из файлов. Оба поля обязательны.

## Страницы ошибок: `http_errors`

Прокси сам отвечает на ошибки: 400, 403, 404, 408, 413, 421, 429, 500, 502, 503, 504 и другие. По
умолчанию это встроенные страницы HAProxy, байт в байт (`http_err_msgs`, `Cache-Control: no-cache`,
текст вида `<html><body><h1>404 Not Found</h1>...`). Их можно заменить на уровне сайта.

```yaml
http_errors:
  generic:
    403: /etc/uniproxy/errors/403.http            # errorfile: полный HTTP-ответ из файла
    503: { loc: /maintenance, code: 303 }          # errorloc303; code по умолчанию 302
sites:
  example.com:
    to: backend:8080
    errorfiles: generic                            # импорт секции
    errors:                                        # перекрывает секцию для этих кодов
      404: /etc/uniproxy/errors/404-site.http
```

- Коды: `200, 400, 401, 403, 404, 405, 407, 408, 410, 411, 413, 414, 421, 422, 425, 429, 431, 500,
  501, 502, 503, 504`. Другой код — ошибка конфига.
- Файл `errorfile` — полный HTTP/1.x-ответ: строка статуса, заголовки и тело. Обязателен
  `Content-Length`, равный длине тела; `Transfer-Encoding` недопустим. Размер до 16 KiB. Файл
  проверяется при старте: ошибка в нём или отсутствие файла останавливают запуск, файл не
  обрезается (HAProxy обрезает с предупреждением).
- Статус, которого у HAProxy нет (например 418 или 505 для собственного ответа), отвечается
  страницей 500, как в HAProxy.
- `errorloc` и `errorloc303` (302 и 303): редирект на `loc` с `Content-length: 0`.
- Правило `deny status 429 errorfile /путь` или `errorfiles <имя>` берёт страницу из файла или
  секции; `deny` без файла берёт страницу сайта.
- Ответы, которые прокси делает до выбора сайта (неверный запрос, неизвестный хост), берут
  встроенные страницы: у сайта их ещё нет. Страницы подставляются и для 503/504 при отказе
  бэкенда, и для ответов, которые прокси формирует при лимитах (429).

## Опции сайта: `options`

| Ключ | По умолчанию | Описание (HAProxy) |
|---|---|---|
| `connection` | `keep-alive` | `keep-alive` (`option http-keep-alive`); `close` (`option httpclose`): `Connection: close` клиенту и бэкенду, соединения закрываются после ответа; `server-close` (`option http-server-close`): клиентское соединение живёт, серверное не используется повторно |
| `dontlog_normal` | `false` | `option dontlog-normal`: не писать в журнал ответы со статусом меньше 400 |
| `originalto` | `false` | `option originalto`: заголовок `X-Original-To` с адресом, на который пришло соединение |
| `forwarded` | `false` | `option forwarded`: заголовок `Forwarded` (RFC 7239) для бэкенда. `true` — протокол и адрес клиента; или список из `proto`, `host`, `by`, `by_port`, `for`, `for_port` |
| `send_name_header` | нет | `http-send-name-header <имя>`: заголовок с адресом выбранного сервера |
| `restrict_req_hdr_names` | `preserve` | `option http-restrict-req-hdr-names`: `preserve` (без проверки), `delete` (убрать заголовки, чьи имена не из `[A-Za-z0-9-]`), `reject` (ответить 403) |

Проверка имён идёт после правил `http-request`, как в HAProxy.

## Идентификатор запроса и захваты

```yaml
sites:
  example.com:
    to: backend:8080
    unique_id:
      format: "id-%[src]"         # строка log-format (выборки %[...] и псевдонимы)
      header: X-Request-Id        # заголовок на бэкенд; без него id только в журнале (%ID)
    captures:
      request:
        - { header: user-agent, len: 64 }
      response:
        - { header: x-cache, len: 16 }
```

- `unique_id.format` строится один раз на запрос, по запросу как он пришёл. Значение уходит на
  бэкенд в `header`, а в журнале доступна как `%ID`.
- `captures`: `len` от 1 до 4096 байт, не больше 16 захватов на направление. Значение берётся
  из первого заголовка с этим именем и обрезается по `len`. В журнале: `%hr` и `%hs`
  (`{значение}`, список через `|`), `%hrl` и `%hsl`.

## Значения

YAML-значения здесь строгие. Ниже правила для каждого типа.

**Логические значения.** Только `true` и `false` без кавычек. `yes`, `no`, `on`, `off` — это
строки в YAML 1.2. Там, где ожидается логическое значение, они дают ошибку с подсказкой.
Там, где ожидается строка, остаются строками: `headers: {set: {x-flag: no}}` даёт значение `no`.

**Целые числа.** Без кавычек и без ведущих нулей: `08` — ошибка, пишите `8`. Порты — от 1 до
65535, веса — от 1 до 256, `rise` и `fall` — от 1.

**Длительности.** `100ms`, `5s`, `1m`, `1h`. Голое число (`5`) — ошибка. Длительность 0 — ошибка.

**Размеры.** `512b`, `16k`, `1m`, `2g`. Единицы двоичные: `16k` = 16 · 1024 байт. Заглавные
буквы не допускаются. Голое число — ошибка.

**Скорость (rate_limit).** `N/период per ключ`:
- период: `s` (секунда), `m` (минута), `h` (час);
- ключ: `ip` или `header:<имя>`.

Примеры: `100/s per ip`, `1000/m per header:x-api-key`. `N` не меньше 1.

**Адреса.** `host:port`, `[v6]:port`, `:port` (только для listen), `unix:/абсолютный/путь`.
Адрес без порта — ошибка.

**Имена хостов.** Буквы, цифры и дефис, метки через точку. Шаблон — только первая метка: `*.example.com`.

**Имена заголовков.** Буквы, цифры, `-`, `_`, `.`. В файле пишутся как угодно, в модели
приводятся к нижнему регистру.

**Пустые значения.** `ключ:` без значения — ошибка. Удалите ключ или напишите значение.

## Что запрещено в YAML

Эти конструкции дают ошибку. Причины — в тексте ошибки и в
[`learn/04-config.md`](learn/04-config.md).

| Конструкция | Пример | Почему |
|---|---|---|
| Якоря и псевдонимы | `&x`, `*x` | повторы пишутся явно; `*` в начале — ещё и ловушка для шаблонов хостов |
| Слияния | `<<: ...` | скрытое наследование |
| Теги | `!!str`, `!custom` | типы определяются схемой, а не тегом |
| Несколько документов | `---` дважды | один конфиг — один документ |
| Директивы | `%TAG ...` | допустима только `%YAML 1.2` |
| Дубликаты ключей | два `to:` в одном блоке | ошибка указывает обе позиции |
| Неизвестные ключи | `helth:` | подсказка: `может быть, "health"?` |

## Ошибки

Формат каждой ошибки:

```
файл:строка:колонка: сообщение — подсказка
```

Пример:

```
config.yaml:12:5: неизвестный ключ "helth" — может быть, "health"?
```

Строка и колонка считаются с единицы, колонка в символах. Все ошибки выводятся сразу, по
возрастанию позиции. Больше 1000 ошибок не выводится.

Лимиты, при которых разбор останавливается:

| Лимит | Значение | Ошибка |
|---|---|---|
| размер файла | 10 МиБ | `файл больше 10 МБ` |
| глубина вложенности | 64 уровня | `слишком глубокая вложенность` |
| число узлов | 1 000 000 | `слишком много элементов` |

## Значения по умолчанию

| Ключ | Значение по умолчанию |
|---|---|
| `listen.http` | `:80` |
| `listen.https` | `:443` |
| `log.access` | `stdout` |
| `log.format` | `default` |
| `log.tag` | `uniproxy` |
| `tls.min_version` | `"1.2"` |
| `run.pidfile` | нет (файл не пишется) |
| `run.hard_stop_after` | `30s` |
| `run.cpu_map` | `off` |
| `log.targets` | нет (пустой список) |
| `limits.max_header` | `16k` |
| `limits.max_body` | нет ограничения |
| `limits.max_compressions` | `256` |
| `site.compress` | выключено |
| `site.cache` | выключен |
| `site.tls` | `auto` |
| `site.rate_limit` | нет |
| `route.path` | `/*` |
| `route.balance` | `round-robin` |
| `route.health` | включено: `path /`, `every 5s`, `timeout 2s`, `rise 2`, `fall 3` |
| `route.timeouts` | `connect 5s`, `request 30s`, `idle 60s`, `queue 5s`, `tarpit 5s` |
| `backend.weight` | `1` |
| `backend.backup` | `false` |
| `backend.max_connections` | без лимита |
| `backend.tls` | `false` |
| `backend_tls.verify` | `true` |
| `redirect.code` | `302` |
| `tcp.balance` | `round-robin` |
| `tcp.health` | включено: `every 5s`, `timeout 2s`, `rise 2`, `fall 3` |
| `tcp.timeouts` | `connect 5s`, `idle 60s`, `queue 5s` |
| `tcp.accept_proxy` | `false` |
| `tcp.send_proxy` | `off` |
| `tcp.max_connections` | `100000` |
| `tcp.retries` | `3` |

Значения по умолчанию подставляются при разборе. Модель `from_yaml` возвращает их явно, так что
видно, что будет применено.

## Семантические проверки

Помимо синтаксиса и типов, `from_yaml` проверяет:

- сайт содержит ровно одно из `to` и `routes`;
- маршрут содержит ровно одно из `to` и `redirect`;
- `to` и `redirect` в маршруте, `to` и `routes` в сайте не встречаются вместе;
- сайты с одинаковым именем после приведения к нижнему регистру — ошибка;
- идентичные маршруты в одном сайте — ошибка;
- одинаковые адреса бэкендов в одном списке — ошибка;
- вес от 1 до 256; `rise` и `fall` не меньше 1; код редиректа из набора;
- `max_connections` от 1 до 10000000, `retries` от 0 до 10;
- порты listener-ов (`http`, `https`, `tcp`) не конфликтуют;
- `to` не пустой; `routes` и `tcp` не пустые, если указаны.

## Открытые решения

Эти решения приняты в v1, но их стоит подтвердить:

- короткая форма `to: одно значение` вместо списка;
- `header` (условие) и `headers` (правила) — два разных ключа, потому что в спецификации
  оба назывались `headers`;
- `headers` применяются к запросу на бэкенд, а не к ответу клиенту;
- `limits` добавлен, потому что тип размера нужен конфигу;
- `log.access` по умолчанию `stdout`;
- `tls` без `acme_email` работает (ACME без почты, без уведомлений).
