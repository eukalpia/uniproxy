# Дорожная карта UniProxy

Цель: весь функционал HAProxy (`docs/parity.md`, 2035 пунктов), быстрее HAProxy на стенде
(`bench/`), без уязвимостей; плюс удобства Caddy/Traefik и веб-интерфейс. Порядок:
1) весь функционал, 2) жёсткая охота на уязвимости, 3) независимый аудит агентом на Opus.

Правила для каждой функции: код + тесты + статус в `docs/parity-status.yaml`; если функция
на горячем пути — прогон «голова к голове» с HAProxy (`bench/`); функция ничего не стоит,
пока не включена в конфиге.

Объём: у HAProxy ~450 тыс. строк C. Ожидание для UniProxy — 150–250 тыс. строк кода и
примерно столько же тестов.

## Очередь (сверху — следующее)

| # | Блок | Пункты parity | Статус |
|---|---|---|---|
| 1 | Движок ACL: методы сопоставления, условия, конвертеры, sample fetches | 7.1–7.4 (~750) | в работе (2 агента) |
| 2 | HTTP/2 к клиентам: подключить `uniproxy-h2srv` к HTTP-слою, h2 по ALPN и h2c | proxy/bind h2 | в работе (я) |
| 3 | Правила `http-request` / `http-response` / `http-after-response` / `tcp-request` на ACL: deny, allow, return, redirect (location/prefix/scheme), set/add/del/replace-header, set-path/query/uri, set-var, track-sc, capture, set-log-level | 4.3/4.4 (82) | |
| 4 | Опции server: maxconn, maxqueue + очередь, slowstart, on-marked-down/up, disabled/maintenance, init-addr, resolvers, ssl/verify/sni/alpn к бэкендам, check-ssl, agent-check, observe, error-limit, track, redir, cookie | 5.2 (129) | |
| 5 | Балансировка: uri, hdr, url_param, rdp-cookie, consistent hash (hash-type), hash-balance-factor, persistence (stick on, cookie) | proxy | |
| 6 | Runtime API (socket + HTTP): show/set/add/del/enable/disable server/backend/map/acl/table/ssl, show stat/info/sess, master CLI, seamless reload (передача сокетов) | mgmt 9.3/9.4 (164) | |
| 7 | Веб-интерфейс поверх runtime API и статистики | — | |
| 8 | Глобальная секция: лимиты, tune.*, chroot/user/group/daemon, cpu-map, ssl-defaults, stats socket, log targets (syslog UDP/TCP, rings, log-forward) | 3.x (319) | |
| 9 | Журнал: log-format с псевдонимами `%`, профили, уровни, захват заголовков | 8.x (65) | |
| 10 | Кеш, сжатие (gzip/brotli), http-errors / errorfile, userlist + basic auth | 6.x, прочее | |
| 11 | Peers (синхронизация stick tables), resolvers (DNS), mailers, rings | 11.x, 5.3 | |
| 12 | Фильтры: SPOE-аналог, bandwidth limit, trace; WASM вместо Lua | 9.x | |
| 13 | HTTP/3/QUIC (quinn-proto), io_uring, IOCP, splice/sendfile | — | |
| 14 | Docker/K8s discovery (как Traefik), FastCGI | 10.x | |
| 15 | Производительность: балансировка accept между потоками, выключаемые серверные гистограммы, паритет памяти | bench | |
| 15b | SIMD на горячих местах (runtime-выбор SSE2/AVX2/NEON, только с замером на стенде): конец головы `\r\n\r\n`, валидация символов заголовков, разбор чанков, Huffman HPACK, base64 | bench | |
| 15c | Флейк CLI-тестов под параллельной нагрузкой: редкое совпадение `free_port()` у двух тестов (с `SO_REUSEPORT` порт делят два процесса) — выдавать порты из одного источника | tests | |
| 15d | Аудит: `show table` собирает все записи в память разом (HAProxy выдаёт потоком); для больших таблиц — постраничная выдача или потоковый ответ | uniproxy-http/api.rs | |
| 15e | Мастер-процесс держит разобранный конфиг ради адресов листенеров; после `addresses()` его можно освободить | uniproxy/supervisor.rs | |
| 15f | p99 с журналом доступа 11 мс против 3,3 мс без него (пропускная 433k против 501k): гипотеза — поток-писатель вытесняет поток событий на занятых ядрах; проверить на стенде с `--repeat 3`, затем пониженный приоритет писателя или запись из потоков событий | uniproxy-log | |
| 15g | Убрать `chrono` (заброшен, RUSTSEC-2026-0543): даты форматировать своим кодом и `uniproxy_io::utc_offset_secs` | uniproxy-acl | |
| 15h | Дробление больших файлов и функций: сделано для config, acl, import, http; осталось `h2srv/conn.rs` (1295), `service.rs::build` (300), `main.rs::run` (244), `rules/parse.rs`, `rules/eval.rs`, `stick.rs`, `peers/session.rs` | все | частично |
| 15j | Запросы с телом и POST идут по новым соединениям с сервером: переиспользовать живые (проверка `MSG_PEEK`), как `http-reuse safe` | uniproxy-http/exchange | |
| 15k | HTTP/2: окно потока возвращать по мере отправки тела серверу, а не по приёму: тогда один медленный сервер не останавливает чтение всего соединения | uniproxy-h2srv, uniproxy-http/h2 | |
| 15l | Обмен в обе стороны сразу (ответ идёт, пока тело ещё отправляется) и HTTP/2 к серверам: нужно для gRPC | uniproxy-http/exchange | |
| 15a | Плавающий тест: один раз упал на Linux (uniproxy/uniproxy-rt/uniproxy-http, 2026-11-25), не воспроизвёлся в 9 повторах — найти длинным циклом | tests | |
| 16 | Охота на уязвимости: длинный фаззинг всех парсеров, difftest на все функции, CVE-регрессии HAProxy | — | частично (фаззер, difftest) |
| 17 | Независимый аудит агентом на Opus | — | |

## Готово

См. `git log` и `docs/parity.md`. Крупное: ввод-вывод kqueue/epoll, рантайм thread-per-core,
HTTP/1.1 и TCP-прокси, TLS + ACME, балансировка (5 алгоритмов), health checks TCP/HTTP,
PROXY protocol, rate limit, журнал, метрики Prometheus, импорт `haproxy.cfg`,
HTTP→HTTPS редирект, заголовки ответа, HTTP/2, правила, сжатие, кеш, mTLS, runtime API,
stick-таблицы, мастер-процесс с перезапуском и перезагрузкой без потерь, менеджер перегрузки,
watchdog.
