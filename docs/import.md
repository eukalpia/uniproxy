# Импорт `haproxy.cfg` в UniProxy

Та же программа переводит и конфиг Caddy: [«Импорт `Caddyfile`»](#импорт-caddyfile), в конце этого файла.

`uniproxy-import` переводит конфиг HAProxy в YAML-формат UniProxy (`docs/config.md`). Он не
переносит всё подряд: то, что нельзя перенести без потери безопасности или маршрутизации, даёт
ошибку. Импортёр никогда не выдаёт YAML, который не проходит `uniproxy_config::from_yaml`, и никогда
не выдаёт правило, которое не проходит проверку парсерами UniProxy.

Ориентир — не полная совместимость, а честный перевод: каждая строка либо учтена, либо названа
в предупреждении, либо остановила конвертацию ошибкой с номером строки.

## Использование

```sh
uniproxy-import haproxy.cfg > uniproxy.yaml
```

- YAML идёт в stdout. Шапка YAML перечисляет предупреждения.
- Предупреждения и ошибки идут в stderr: `файл:строка: предупреждение|ошибка: сообщение`.
- Если есть ошибки, YAML не выдаётся вообще: частичный конфиг опасен.
- Относительные пути map-файлов ищутся рядом с `haproxy.cfg`.

Коды выхода:

| Код | Значение |
|---|---|
| 0 | конвертировано без диагностик |
| 1 | есть ошибки (YAML не выдан) или неверное использование |
| 2 | конвертировано с предупреждениями (YAML выдан) |

Код 0 на практике недостижим, пока формат не умеет отключить listener, который HAProxy не
открывал (см. ниже «Ограничения формата»), и пока TLS-сертификат из одного PEM-файла требует
предупреждения. Поэтому считайте код 2 обычным успехом и читайте предупреждения.

## Политика: предупреждение или ошибка

- **Ошибка** — директива меняет безопасность или маршрутизацию, и её молчаливое отбрасывание
  открыло бы доступ или отправило бы запросы не туда. Примеры: `verify` без `ca-file`,
  `cookie ... postonly` (меняет, когда ставится привязка), `compression algo raw-deflate` (нет такого
  алгоритма в UniProxy), `cache-use` с условием (кеш сайта не выбирает запросы), правило, которое
  UniProxy не принимает.
- **Правило, которое UniProxy не принимает, — ошибка** с номером строки `haproxy.cfg`: неизвестное
  действие, выборка или ACL, правило на несуществующий ACL. Такое правило
  не переносится молча.
- **Слово, которого UniProxy не принимает** (имя, цель журнала, размер), — ошибка на строке, где оно
  написано. Ошибка «внутренняя ошибка» без строки — это ошибка самого импортёра: сообщите о ней.
- **Предупреждение** — директива не переносится, но её отсутствие не открывает доступ и не
  меняет маршрутизацию. Примеры: `log` в секции (журнал один на процесс), `daemon`,
  `compression offload`, `retry-on junk-response` (принимается,
  но такой отказ не повторяется). Также предупреждения выдаются для приближённых переносов
  (см. ниже).
- **Неизвестная директива — ошибка.** Импортёр не знает, меняет она поведение или нет, поэтому
  выбирает безопасный путь. Список известных безвредных директив явный: `IGNORED_PROXY` и
  `global_directive` в `crates/uniproxy-import/src`.

Все ошибки собираются за один проход, в порядке строк. Ошибка в секции, которая не прошла
проверку (например, в фронтенде с неверным `bind`), может скрыть ошибки в бэкенде, который
использует её маршрут: такие бэкенды не разбираются дальше.

## Соответствие HAProxy → UniProxy

| HAProxy | UniProxy | Примечание |
|---|---|---|
| `defaults`, `defaults NAME`, `from NAME` | наследование строк при разборе | как в HAProxy: секция наследует последний `defaults` выше по файлу или явный `from`; анонимный `defaults` сбрасывает настройки |
| `frontend` с `mode http` | сайты (`sites`) | каждый хост из правил — отдельный сайт |
| `frontend` с `mode tcp` | TCP-листенер (`tcp`) по одному на каждый `bind` | |
| `backend` | бэкенды маршрута (`to`) | |
| `mailers NAME`, `mailer NAME ip:port`, `timeout mail` | `mailers` (верхний уровень) | без `mailer` секция пропускается с предупреждением; неизвестная секция в `email-alert` — ошибка |
| `email-alert` в `backend`, `listen` (и в `defaults`) | `alerts` маршрута или TCP-листенера | без `mailers`, `from` или `to` — предупреждение и без писем, как в HAProxy; `email-alert` во `frontend` — предупреждение; имя хоста `mailer` в имени не сохраняется |
| `listen` | фронтенд и бэкенд в одной секции | если правил по хосту нет, маршрут ведёт на сам `listen` |
| `mode http` / `mode tcp` / `mode spop` | режим секции; без `mode` — `tcp` (как в HAProxy); `mode spop` — только в `backend` для агентов SPOE | режимы фронтенда и бэкенда должны совпадать; `mode spop` во фронтенде — ошибка |
| `bind :80`, `bind IP:PORT` | `listen.http`; у остальных фронтендов — `listen.more.<имя фронтенда>` | см. «Фронтенды на разных портах» |
| несколько `bind` одного вида во фронтенде | список адресов одного слушателя | параметры сокета у них должны совпадать; `:80` и `[::]:80` — один адрес |
| `bind :443 ssl crt FILE` | `listen.https` (или `listen.more.<имя>` с `tls: true`) и `tls: {cert: FILE, key: FILE}` у сайтов | предупреждение: PEM с ключом должен приниматься UniProxy |
| `bind :993 ssl crt ...` во фронтенде `mode tcp` | `tls` TCP-листенера: `cert`, `certs`, `alpn`, `client_auth`, версии | у каждого `bind` свой набор |
| `default-crt FILE`, первый `crt` | `tls.default_cert` (в TCP — `tls.cert`) | его получает клиент с незнакомым именем или без SNI; у HTTPS-фронтендов он один, у остальных предупреждение; если первым в `bind` стоит `crt-list`, `default_cert` не пишется: действует первая строка списка |
| `crt-list FILE` | `tls.crt_lists` (в TCP — `tls.crt_lists` листенера) | файл читает сам UniProxy; строки, которых он не разбирает, — ошибка с номером строки |
| `strict-sni`, `no-strict-sni` | `strict_sni: true` / `default_cert` | у всех HTTPS-фронтендов одинаково, иначе ошибка |
| `alpn h2,http/1.1` | так и есть | для HTTPS другое — предупреждение; в TCP любое, в `tls.alpn` |
| `bind ... backlog N`, `defer-accept`, `tfo`, `mss N`, `interface X`, `v4v6`, `v6only`, `transparent`, `tcp-ut T`, `idle-ping T` | `listen.http` / `listen.https` (объектная форма) или `listen` TCP-листенера | сокетные параметры; у HTTP-`bind` одного вида на одном слушателе все должны совпадать, иначе ошибка |
| `bind ... accept-proxy` | `listen.http.proxy_protocol` / `listen.https` или `tcp.accept_proxy: true` | |
| `bind ... ssl-min-ver`, `ssl-max-ver`, `no-tlsv12`, `no-tlsv13`, `tls-tickets`, `no-tls-tickets` | `tls: {min_version, max_version, tickets}` | у всех TLS-`bind` одно значение (`bind` без этих ключей — умолчания); `TLSv1.0`, `TLSv1.1`, `SSLv3` — ошибка (UniProxy не принимает TLS ниже 1.2); `no-sslv3`, `no-tlsv10`, `no-tlsv11` — принимаются, ничего не меняют; `npn`, `ecdhe` — ошибка |
| `bind ... verify required\|optional ca-file FILE` | `client_auth: {ca, verify}` сайта или TCP-листенера | на HTTP-фронтенд один набор; `verify` без `ca-file` — ошибка; `crl-file` — `client_auth.crl` |
| `acl h hdr(host) -i a.com` | сайт `a.com` | имя переносится в нижний регистр |
| `acl h hdr_dom(host) -i a.com` | сайты `a.com` и `*.a.com` | приближение, предупреждение |
| `acl h hdr_end(host) -i .a.com` | сайт `*.a.com` | только с ведущей точкой |
| `acl p path /x` | `path: /x` | точное совпадение, если ACL используется в `use_backend` |
| `acl p path_beg /x/` | `path: /x/*` | приближение: граница сегмента, см. ниже |
| `acl m method GET POST` | `methods: [GET, POST]` | |
| `acl k hdr(name) value` | `header: {name: value}` | точное значение; `-m found` даёт `*` |
| `acl ... \|\| ...` в `use_backend` | несколько маршрутов | |
| `use_backend B if COND`, `unless COND` | маршрут на `B` в порядке объявления | первое совпадение побеждает. Хост, путь, метод и заголовок становятся условиями маршрута, остальное идёт в его `if` или `unless` как есть. Бэкенд, на который ведут несколько правил или сайтов, — один маршрут с именем бэкенда, остальные берут его через `use_route`: серверы, их пределы и проверки остаются общими; в `mode tcp` — маршрут TCP-листенера (`routes`) со своим пулом, условие переносится как есть |
| `default_backend B` | последний маршрут каждого сайта и сайт `"*"` для остальных хостов | с лимитом частоты сайт `"*"` не создаётся: лимит в HAProxy один на все хосты, предупреждение |
| фронтенды HTTP и HTTPS с одинаковыми правилами | один сайт на обоих портах | если правила одного хоста различаются, один из фронтендов уходит на свой адрес в `listen.more` |
| фронтенд HTTP, который только перенаправляет на HTTPS (`redirect scheme https`) | то же правило у сайтов HTTPS, `unless { ssl_fc }` | если у него есть и правила, которые отказывают клиентам или считают их (`deny`, `tarpit`, `silent-drop`, `auth`, `track-sc*`…), перед перенаправлением встают все его правила с их ACL, для клиентов без TLS. Имя ACL, которое у фронтенда с TLS значит другое, — ошибка. Условие самого перенаправления не переносится: предупреждение |
| сайт только на фронтенде HTTPS (или только HTTP), когда открыты оба порта | правило `deny unless { ssl_fc }` (`deny if { ssl_fc }`) | предупреждение: у UniProxy сайты общие для обоих портов, и без правила сайт отвечал бы и там, где HAProxy его не отдаёт |
| `acl NAME КРИТЕРИЙ` в правилах | `acls` сайта: `NAME: "КРИТЕРИЙ"` | см. «ACL и правила» ниже |
| `http-request redirect location URL code N if COND` | `redirect: {to, code}` | нативно: абсолютный `http(s)://`, коды 301, 302, 303, 307, 308; редиректы идут раньше `use_backend`, как в HAProxy |
| `http-request redirect` в иных формах (`scheme`, `prefix`, `location` с `%`) | `http_request` сайта или маршрута, как есть | см. «ACL и правила» |
| `http-request set-header NAME VALUE` (без условия, без `%`) | `headers.set` на маршрутах | `X-Forwarded-*` — предупреждение |
| `http-request del-header NAME` (без условия) | `headers.remove` | |
| `http-request` и `http-response` с условием, `%`-выражениями, `deny`, `auth`, `return`, `replace-*` и др. | `http_request` / `http_response` | текст без ключевого слова, как в haproxy.cfg; см. «ACL и правила» |
| `http-after-response ...` | `http_after_response` сайта (фронтенд) или маршрута (бэкенд) | как есть, после всех `http-response`; ACL как у остальных правил |
| `balance roundrobin` / `leastconn` / `first` / `source` / `random` / `uri` / `hdr(X)` | `balance` | `round-robin`, `least-conn`, `first`, `source`, `random`, `uri`, `header:x`; у `uri` и `hdr` в TCP — ошибка |
| `server NAME ADDR:PORT [weight W] [backup]` | `to` с `weight` и `backup` | вес 0 — ошибка; `disabled` — пропуск с предупреждением |
| `server ... check` и `inter`, `fall`, `rise` | `health` | проверки общие для бэкенда: все серверы должны совпадать |
| `server ... fastinter`, `downinter`, `init-state`, `check-sni` | `health.fastinter`, `downinter`, `init_state`, `sni` | общие для бэкенда; без `check` не действуют (предупреждение) |
| `server ... agent-check`, `agent-port`, `agent-inter`, `agent-send` | `health.agent: {port, inter, send}` | общие для бэкенда; `agent-check` без `agent-port` — ошибка |
| `server ... observe`, `error-limit`, `on-error` | `health.observe`, `error_limit`, `on_error` | общие для бэкенда; без `check` — ошибка |
| `server ... pool-max-conn`, `pool-purge-delay` | `pool_max_conn`, `pool_purge_delay` маршрута | общие для бэкенда; в TCP — предупреждение (пула нет) |
| `server ... minconn N` с `option fullconn` | `to[].minconn` | без `fullconn` или без `maxconn` не действует (предупреждение) |
| `server ... cookie V` | `to[].cookie` | значение persistence-cookie сервера |
| `server ... proto h2`, `server ... ssl alpn h2,http/1.1` | `to` с `http2: true` | `proto fcgi` — ошибка |
| `server ... ssl`, `verify`, `ca-file`, `sni` | `to` с `tls: true`, `backend_tls` маршрута | TLS к бэкенду; `verify`, `ca-file`, `sni str(имя)` и `check-sni` общие для бэкенда |
| `server ... verifyhost`, `no-verifyhost`, `ssl-reuse`, `no-ssl-reuse`, `force-tlsv12`, `force-tlsv13`, `no-tlsv12`, `no-tlsv13` | `backend_tls`: `verify_host`, `session_reuse`, `min_version`, `max_version` | общие для бэкенда: все TLS-серверы должны совпадать; `force-sslv3`, `force-tlsv10`, `force-tlsv11` — ошибка; `no-sslv3`, `no-tlsv10`, `no-tlsv11` — принимаются, ничего не меняют |
| `source АДРЕС[:ПОРТ] [usesrc ...] [interface ИМЯ]` бэкенда и сервера | `server_socket` маршрута или listener-а, `to[].socket` | `source`, `transparent`, `interface`; имя вместо адреса — ошибка; `usesrc hdr_ip(H,N)` — `transparent: "%[req.hdr_ip(H,N)]"`, в TCP — ошибка: HAProxy там не соединил бы никого |
| `server ... tfo`, `no-tfo`, `tcp-ut T` | `server_socket.tfo`, `tcp_user_timeout` | |
| `option srvtcpka`, `clitcpka`, `tcpka` и `srvtcpka-*`, `clitcpka-*` | `server_socket.keepalive` и `keepalive` слушателя | числа без опции не действуют, как в HAProxy; у фронтендов на одном порту keep-alive включён, если его просит хотя бы один (предупреждение) |
| `option nolinger` | `nolinger` слушателя (фронтенд), `server_socket.nolinger` (бэкенд) | у фронтендов на одном порту — если его просят все (предупреждение) |
| `server ... max-reuse N`, `no-backup`, `no-send-proxy`, `no-send-proxy-v2`, `enabled`, `no-sni-auto` | `to[].max_reuse`, `backup`, `send_proxy`, `disabled` | `max-reuse` с `proto h2` — ошибка; `send-proxy-v2` побеждает `send-proxy`, как в HAProxy; `no-sni-auto` принимается: SNI и так берётся из адреса |
| `server ... strict-maxconn`, `idle-ping T`, `pool-conn-name ВЫРАЖЕНИЕ` | `to[].strict_max_connections`, `idle_ping`, `pool_name: "%[ВЫРАЖЕНИЕ]"` | `strict-maxconn` без `maxconn` и `idle-ping` без `proto h2` опускаются с предупреждением; `pool-conn-name` в TCP — тоже |
| `server ... send-proxy-v2-ssl`, `send-proxy-v2-ssl-cn`, `proxy-v2-options`, `set-proxy-v2-tlv-fmt(ТИП) ФОРМАТ` | `to[].proxy_v2` | без `send-proxy-v2` опции ничего не делают (предупреждение, как и в HAProxy они бездействуют); тип `0x03` — ошибка: сумму считает `crc32c` |
| `server ... sni-auto`, `id`, `guid`, `npn`, `ws`, `pool-low-conn`, `tls-tickets`, `no-tls-tickets` | нет | ошибка: этих параметров UniProxy не выполняет, а молча пропускать их нельзя |
| `server ... resolvers ИМЯ`, `resolve-prefer`, `resolve-net` | `dns` или `dns.zones.<имя>` | выбор по имени, а не по серверу; см. «Резолвинг имён» |
| `server ... resolve-opts` | нет | `allow-dup-ip` молча; `prevent-dup-ip` и `ignore-weight` — предупреждение |
| `server ... init-addr` | нет | без `none` и с `last` — предупреждение: UniProxy не отказывается запускаться из-за имени; IP-адрес игнорируется, с предупреждением |
| `server-template ПРЕФИКС N` или `ПРЕФИКС A-B` с `FQDN[:порт]` | `to[].replicas` | мест столько, сколько номеров; на каждый адрес имени — место; `_служба._протокол.домен` — по записям SRV, без порта |
| `resolvers ИМЯ` с `nameserver`, `parse-resolv-conf`, `accepted_payload_size`, `resolve_retries`, `timeout`, `hold` | `dns` и `dns.zones` | см. «Резолвинг имён» |
| `cookie NAME [insert\|rewrite\|prefix] [флаги] [domain D] [maxidle T] [maxlife T] [dynamic]` | `cookie` маршрута | `indirect`, `nocache`, `httponly`, `secure`, `preserve`; `postonly`, `attr` — ошибка; без `insert`, `rewrite` и `prefix` — `rewrite` с предупреждением |
| `dynamic-cookie-key K` | `cookie.dynamic_cookie_key` | нужен `dynamic` в `cookie` |
| `option persist` | `persist: true` | |
| `force-persist if\|unless УСЛОВИЕ` / `ignore-persist if\|unless УСЛОВИЕ` | `force_persist` / `ignore_persist` | условие целиком, как в haproxy.cfg |
| `use-server NAME [if\|unless УСЛОВИЕ]` | `use_server` маршрута и `name:` сервера | `name:` ставится только тем серверам, на которые ссылаются |
| `retries N` | `retries` маршрута | 0..10, по умолчанию 3 |
| `retry-on КЛЮЧ...` | `retry_on` | без `retry-on` GET, HEAD, OPTIONS и TRACE повторяются и тогда, когда сервер умер, не ответив; `conn-failure`, `empty-response`, `response-timeout`, `all-retryable-errors`, `none`, коды 401–504 из списка; `junk-response`, `0rtt-rejected` — предупреждение |
| `option redispatch [N]` / `no option redispatch` | `redispatch` | без `N` — `-1` (последний повтор), как в HAProxy |
| `option allbackups`, `option prefer-last-server` | `allbackups`, `prefer_last_server` | в TCP `allbackups` — ошибка, `prefer-last-server` — предупреждение |
| `option abortonclose` / `no option abortonclose` | `abort_on_close` | без опции — как в HAProxy: в HTTP включено, в TCP выключено. Во фронтенде опция касается только рукопожатий TLS: для ушедших клиентов UniProxy не делает их никогда |
| `option idle-close-on-response` | — | UniProxy при остановке всегда закрывает соединение только вместе с ответом (см. `run.close_spread`) |
| `fullconn N` | `fullconn` маршрута | |
| `timeout connect` | `timeouts.connect` | |
| `timeout queue`, `timeout tarpit`, `timeout tunnel`, `timeout client-fin`, `timeout server-fin` | `timeouts.queue`, `tarpit`, `tunnel`, `client_fin`, `server_fin` | в TCP `timeout tunnel` заменяет `client` и `server`, как в HAProxy |
| `timeout http-request`, `timeout http-keep-alive`, `timeout client-hs` | `limits.header_timeout`, `keepalive_timeout`, `handshake_timeout` | одни на процесс: у фронтендов с разными значениями берётся меньшее, с предупреждением. Без `http-keep-alive` берётся `http-request`, потом `client`, как в HAProxy |
| `timeout server` | `timeouts.request` и `timeouts.idle` | |
| `timeout client` | `timeouts.client` | и в HTTP, и в TCP |
| `maxconn N` во фронтенде | `max_connections` у TCP-слушателя, `listen.http`, `listen.https` или адреса из `listen.more` | `0` — без своего предела |
| `rate-limit sessions N` | `max_connections_per_second` там же | `0` — без предела |
| `maxsslconn`, `maxconnrate`, `maxsessrate`, `maxsslrate` | `limits.max_tls_connections`, `max_connections_per_second`, `max_sessions_per_second`, `max_tls_per_second` | `0` — без предела |
| `maxcomprate`, `maxcompcpuusage`, `maxzlibmem` | `limits.max_compression_rate`, `max_compression_cpu`, `max_compressions` | память переводится в число ответов, по 300 КиБ на каждый |
| `maxconn N` в `global` | `limits.max_connections` | диапазон 1..10 000 000 |
| `stats socket` в `global` | `listen.command_sockets` | `level`, `mode`, `user`/`uid`, `group`/`gid`, `severity-output`, `backlog` и параметры `unix-bind`; `expose-fd listeners` не нужен: порты держит мастер. Адрес, до которого доходят другие машины, — `insecure: true` и предупреждение; `ssl` и `accept-proxy` — ошибка |
| `stats timeout` | `api.session_timeout` | `stats maxconn` — предупреждение: предел свой, 64 |
| `log <цель>` в `global` | `log.targets` и `log.access: off` | цели, в порядке объявления; `ring@` — ошибка; `log` в секции — предупреждение |
| `loggers NAME` с `log <цель>` | `loggers: {NAME: [цели]}` | именованный список; цели проверяются как `log.targets` |
| `log to NAME[,NAME]` в `global`, `frontend` и `listen` | `log.to` и `log.to` сайта / TCP-слушателя | имя без секции `loggers` — ошибка на строке импорта |
| `do-log [profile P] to NAME` в правилах | та же строка правила | переносится как написана; имя проверяет загрузка |
| `log-tag T` | `log.tag` | буквы, цифры, `_`, `.`, `-`; до 32 знаков |
| `log-format F` | `log.format` | строка в синтаксисе HAProxy; при разных форматах берётся первый, с предупреждением |
| `option httplog [clf]`, `option httpslog` | `log.format: httplog / clf / httpslog` | формат на процесс |
| `option dontlognull` | — | соединения без запроса и так не журналируются |
| `option dontlog-normal` | `options.dontlog_normal` | |
| `option originalto` | `options.originalto` | `except`/`header` — ошибка |
| `option forwarded [параметры]` | `options.forwarded` | без параметров — `proto` и `for`; `*-expr` — ошибка |
| `option forwardfor [except N] [header H] [if-none]` | — или правила `add-header` | без аргументов — предупреждение про `trusted_proxies` |
| `option httpclose`, `option http-server-close`, `option http-keep-alive` | `options.connection` | на сайт; разные режим во фронтенде и бэкендах — ошибка |
| `http-send-name-header N` | `options.send_name_header` | |
| `http-restrict-req-hdr-names preserve\|delete\|reject` | `options.restrict_req_hdr_names` | |
| `capture request\|response header N len L` | `captures` сайта | до 16 на направление, `len` 1..4096; `declare capture request\|response len L` — захват без `header`, его заполняет правило `capture EXPR id N` |
| `unique-id-format F`, `unique-id-header H` | `unique_id: {format, header}` | только во фронтенде; без формата заголовок не действует (предупреждение) |
| `errorfile КОД ФАЙЛ`, `errorloc КОД URL`, `errorloc303 КОД URL` | `errors` сайта | во фронтенде; `errorloc` — 302. Из двух страниц одного кода действует последняя. Страницы из `defaults` у бэкенда — те же, что у фронтенда; своя страница бэкенда — ошибка |
| `errorfiles ИМЯ` и `http-errors ИМЯ` (секция) | `errorfiles: ИМЯ` сайта и `http_errors` | секция `http-errors` может содержать только `errorfile` и `errorloc*` |
| `http-check disable-on-404` | `health.disable_on_404` | |
| `http-check send meth M uri U hdr N V` | `health.method`, `path`, `host`, `headers` | `ver` — предупреждение; `body` — ошибка |
| `http-check expect [!] status\|rstatus\|string\|rstring\|header` | `health.expect` | `min-recv` — ошибка |
| `option redis-check`, `option smtpchk` (`HELO localhost` или без аргументов) | `health.type: redis` / `smtp` | |
| `option log-health-checks` | `health.log_checks` | |
| `tcp-check connect`, `send`, `send-binary`, `expect string\|rstring\|binary` | `health.tcp` (шаги) | нужен `option tcp-check`; без него шаги не переносятся (предупреждение) |
| `option httpchk [МЕТОД] /p` / `http-check send meth GET uri /p` | `health.path`, `health.method` | без метода — `OPTIONS`, как в HAProxy |
| `check` без `option httpchk`, `option tcp-check` | `health.type: tcp` | проверка — само соединение |
| `option mysql-check`, `pgsql-check`, `ldap-check`, `ssl-hello-chk` | `health.type`, `user`, `mysql` | |
| `option spop-check`, `healthcheck` с `type spop-check` | `health.type: spop` (для SPOE — `spoe.<имя>.health`) | SPOP `HELLO` с флагом `healthcheck` |
| `hash-type`, `hash-balance-factor` | `hash` | без `hash-type` остаётся наш `rendezvous`: ключи попадут не на те же серверы, что у HAProxy, но при отказе сервера переедут только его ключи |
| `stick-table` любой секции | `stick_tables`, имя — имя секции | таблица, которую UniProxy не умеет (`write-to`, `key`, без `size` или `store`), — предупреждение, а правило, которое её называет, — ошибка |
| `track-sc0..2`, `sc-inc-gpc*`, `sc-add-gpc`, `sc-set-gpt*`, `sc*_*`, `src_*`, `table_*`, `in_table` в `http-request`, `http-response`, `tcp-request` | те же строки правил | как есть; где правило не называет таблицу (`track-sc0 src`, `src_conn_rate gt 10`), дописывается таблица секции: в HAProxy имеется в виду она |
| `use_backend %[req.hdr(host),lower,map(FILE)]` | сайт на каждую запись файла | `map_dom` — приближение; значение по умолчанию карты получают остальные хосты |
| `use_backend %[...]` с другим выражением | `use_route: "%[...]"` | бэкенды, имя которых может получиться, переносятся маршрутами с `by_name` |
| `tcp-request connection\|session\|content\|inspect-delay` во фронтенде `mode tcp` | `tcp.tcp_request` | как есть; `acl`, на которые они ссылаются, — в `tcp.acls` |
| `tcp-request connection\|session` во фронтенде `mode http` | `listen.tcp_request` | у адреса из `listen.more` — свой список; у главных адресов он общий: при разных фронтендах каждое правило получает условие `{ fe_name http }` или `{ fe_name https }`; разные правила на одном адресе — ошибка, как и `content` |
| `tcp-request content` во фронтенде `mode http` | первые правила `http_request` каждого сайта фронтенда | как HAProxy, для каждого запроса, до `http-request`; `inspect-delay` пропускается; `accept` кончает правила, стоящие за ним, и даёт им `unless` с его условием (если условие с `\|\|`, это ошибка с номером строки); условие только из `WAIT_END` опускается; `req.payload`, `req.len`, `req.ssl_hello_type` — ошибка |
| `tcp-request content` в backend `mode http` | первые правила `http_request` маршрута этого бэкенда | как во фронтенде |
| `tcp-response content` в backend `mode http` | первые правила `http_response` маршрута | `reject` в ответе закрывает соединение без ответа клиенту (расширение UniProxy: HAProxy такого не знает) |
| `tcp-request content` в backend `mode tcp` | правила `tcp_request` слушателя, в конце его списка | только у пула по умолчанию без маршрутов; при маршрутах — ошибка с подсказкой |
| `filter spoe [engine NAME] config FILE`, `filter-config spoe id ID enabled ...` | блок `spoe` и `spoe: [NAME]` у сайта, маршрута или TCP-листенера | см. «Внешние агенты (SPOE)» |
| `send-spoe-group ENGINE GROUP [if\|unless]` | та же строка правила в `http_request`/`http_response`/`tcp_request`/`tcp_response` | неизвестный движок или группа — ошибка с номером строки |
| `userlist NAME` с `user` и `group` | `userlists` | см. «Списки пользователей» |
| `compression algo`, `compression type` | `compress` сайта | см. «Сжатие» |
| `cache NAME` и `http-request cache-use NAME` / `http-response cache-store NAME` | `cache` сайта | см. «Кеш» |
| `${VAR}` в кавычках | значение записано как есть, предупреждение | переменные не подставляются |

### Лимиты частоты

`track-sc0` с `deny if { sc_http_req_rate(0) gt N }` остаётся такими же правилами. Наш `rate_limit`
короче, но это не то же самое: он считает иначе и отвечает 429, а `deny` — 403. Перейти на него можно
потом, вручную.

## Фронтенды на разных портах

У HAProxy каждый фронтенд живёт сам по себе. Здесь главные адреса `listen.http` и `listen.https` делят
один набор сайтов, а остальные стоят в `listen.more`, каждый со своими сайтами (`"example.com@internal"`),
правилами `tcp-request`, `maxconn` и счётчиками. Имя адреса — имя фронтенда; если у фронтенда есть и
открытый `bind`, и `ssl`, второй называется `<имя>-tls`, а занятые имена `http` и `https` получают порт
(`https-8443`).

Главным становится:

- единственный адрес своего вида (открытый или с TLS);
- из нескольких — тот, где есть HTTP/3 или `crt-list`, потом порты 80 и 443, потом первый по файлу;
- секция, в которой только страница статистики, — последней, и только если никому не мешает.

Если фронтенды на :80 и :443 хотят разного от одного и того же хоста, один из них уходит в `listen.more`:
открытый, а когда сертификаты выдаёт ACME — тот, что с TLS, потому что ACME спрашивает через
`listen.http`. Два фронтенда на одном адресе с разными правилами для одного хоста — по-прежнему ошибка.
Фронтенд, который только перенаправляет на HTTPS со своего порта, получает сайт `*` с этим правилом.
Фронтенд без единого сайта порта не открывает (предупреждение).

## ACL и правила (`acls`, `http_request`, `http_response`, `http_after_response`, `tcp.acls`, `tcp.tcp_request`)

Правила переносятся **как есть**: текст после ключевого слова (`http-request`, `http-response`,
`http-after-response`, `tcp-request`) берётся из `haproxy.cfg` без изменений, включая кавычки.
Экранирование в YAML делает сам импортёр; проверка — `uniproxy_config::from_yaml` и парсеры правил
UniProxy.

- **Где правило попадает.** Правило фронтенда (`http-request`, `http-response`,
  `http-after-response`) становится правилом сайта, в порядке объявления. Правило бэкенда становится
  правилом каждого маршрута, который ведёт на этот бэкенд. Порядок UniProxy: сначала правила сайта,
  затем маршрута для запроса; сначала маршрута, затем сайта для ответа. Это совпадает с порядком
  HAProxy.
- **ACL.** `acl NAME КРИТЕРИЙ` попадает в `acls` сайта, если на `NAME` ссылается перенесённое
  правило. Фронтенд отдаёт свои ACL всем сайтам, бэкенд — сайтам своих маршрутов. Если правило
  бэкенда ссылается на ACL фронтенда, определение копируется на сайт (это не поведение HAProxy:
  там ACL живёт в своей секции, но UniProxy держит ACL сайта общими для его маршрутов).
  Несколько строк `acl NAME` в одной секции становятся списком условий: подходит любое. Если же
  две секции сайта дают одному имени разный смысл, это ошибка. ACL, на которые ссылаются `force-persist`, `ignore-persist` и
  `use-server`, попадают в `acls` так же.
- **`http-request allow` в бэкенде** кончает в HAProxy только правила самого бэкенда: вход на страницу
  статистики и `option forwardfor` идут после них. Здесь это один список, поэтому `allow` с условием
  становится `set-var(txn.uniproxy.allowed)`, а правила за ним смотрят на эту переменную.
- **Нативные правила не дублируются.** `redirect location` с абсолютным адресом становится
  маршрутом (`redirect`), `set-header` / `del-header` без условия и без `%` — заголовками маршрута,
  `deny` по счётчику — лимитом частоты. В `http_request` они не попадают.
- **Проверка.** Каждое правило и каждый ACL сайта проходят `uniproxy_acl::cond::AclSet` и
  `uniproxy_rules::RuleSet::parse` (для TCP — `uniproxy_core::tcp_rules::TcpRules::compile`) тем
  же путём, что сервис при запуске. Ошибка идёт с номером строки в `haproxy.cfg`. ACL, на которые
  нет ссылок в правилах, в YAML не попадают и не проверяются: неподдерживаемый ACL, который никто
  не использует, не мешает переносу.
- **Порядок с нативными заголовками.** UniProxy применяет нативные `set-header` / `del-header`
  после правил, HAProxy — по порядку. Поэтому импортёр выдаёт ошибку, если правило стоит после
  `set-header` / `del-header` того же заголовка в той же секции, или если правило бэкенда трогает
  заголовок, заданный во фронтенде. Правило, которое стоит после нативного `redirect` (маршрута),
  тоже ошибка: в UniProxy оно выполняется раньше редиректа.
- **`tcp-request`** переносится во фронтенде `mode tcp` целиком, а во фронтенде `mode http` — `connection`
  и `session`. В бэкенде — ошибка.

## Списки пользователей (`userlist` → `userlists`)

- `user X password HASH` → хеш (`"$5$..."`, `"$6$..."`, `"$2b$..."`), проверяется
  `uniproxy_auth::Userlist::parse` так же, как в сервисе.
- `user X insecure-password P` → `{insecure_password: P}` с предупреждением: открытый пароль
  в конфиге хранить небезопасно.
- `group G users a,b` — членство: `G` добавляется в поле `groups` каждого из `a`, `b`. Группы из
  `user X ... groups g1,g2` сохраняются. Порядок: сначала явные группы пользователя, затем членство.
  Пользователь в `group`, которого нет в списке, — ошибка.
- Повтор пользователя в одном списке — ошибка. Ссылка `http_auth(NAME)` в правиле или ACL на
  несуществующий список — ошибка с номером строки.

## Сжатие (`compression` → `compress`)

- `compression algo gzip deflate br` → `compress.algorithms` в том же порядке. `identity`
  пропускается (он ничего не сжимает). `raw-deflate` — ошибка: в UniProxy нет raw deflate.
  Неизвестный алгоритм — ошибка.
- `compression type text/html application/json` → `compress.types`. Тип без `/` — ошибка.
- `compression algo-req gzip` → `compress.requests` (сжатие тел запросов для серверов). Берётся
  первое имя; остальные — предупреждение.
- `compression algo-res` — то же, что `algo`. `compression type-req` → список типов запросов;
  `type` и `type-res` — список типов ответов. Без списка HAProxy сжимает любой тип: здесь `*/*`.
- `compression minsize-req|minsize-res N` → `min_size`. У HAProxy по умолчанию 0; здесь
  наименьший размер, `1b`. Если сжимаются и запросы, и ответы, их пороги должны совпасть.
- `compression direction request|response|both`: `request` выключает сжатие ответов, `response`
  выключает сжатие запросов.
- `compression offload` → `compress.offload`.
- Сжатие задаётся на сайт. Берётся сжатие фронтенда и бэкендов его маршрутов. Если они различаются,
  это ошибка (UniProxy держит одно сжатие на сайт). Если сжатие задано только бэкендом, а у
  других бэкендов сайта его нет, предупреждение: сжатие получат все маршруты сайта.
- `compression type` без `algo` (и без `algo-req`) ничего не сжимает: так же в HAProxy.
  Предупреждение.

## Распаковка (`decompression` → `decompress`)

- `decompression mode-req auto|always` (фронтенд) и `mode-res` (бэкенд); `none` — выключено. Режим
  без `algo-req`/`algo-res` ничего не распаковывает: предупреждение.
- `decompression algo-req gzip deflate` → `decompress.algorithms`; `raw-deflate` — это `deflate`.
  `uslz-auto` и секции `mode tcp` — ошибка: распаковка только для HTTP.
- Один список алгоритмов на сайт: если распаковываются оба направления и списки разные, ошибка.
- `max_ratio: 100` — предупреждение: у HAProxy предела роста тела нет, здесь он есть (`off` снимает).
- `filter comp-req|comp-res|decomp-req|decomp-res` (и `filter-config http-comp-*|decomp-*`) только
  называют то, что делают директивы: строка ничего не меняет. `filter-sequence` — предупреждение:
  порядок фильтров у UniProxy фиксированный.

## Кеш (`cache` → `cache` сайта)

Секция `cache NAME` переводится в блок `cache` сайта, который ссылается на неё через
`http-request cache-use NAME` (запрос) или `http-response cache-store NAME` (ответ) на фронтенде
или бэкенде. Сами правила `cache-use` / `cache-store` в YAML не попадают: их заменяет кеш сайта.

| HAProxy | UniProxy | Примечание |
|---|---|---|
| `total-max-size N` (мегабайты) | `cache.size` | если не задано, 1 МБ (значение по умолчанию HAProxy; проверьте для своей версии) |
| `max-object-size N` (байты) | `cache.max_object` | если не задано, `size / 256`, как в UniProxy |
| `max-age N` (секунды) | `cache.max_age` | если не задано, 60 секунд |
| `process-vary on\|off` | `cache.vary` | если не задано, `off` (значение по умолчанию HAProxy) |

- `max-object-size` больше половины `total-max-size` — ошибка.
- Условие у `cache-use` / `cache-store` (`if`, `unless`) — ошибка: кеш сайта не выбирает запросы.
- Имя, которого нет среди секций `cache`, — ошибка. На сайте может быть одна секция `cache`.
- Предупреждение всегда: UniProxy кеширует **все** GET и HEAD сайта, а не выбранные запросы.

## Резолвинг имён (`resolvers` → `dns`)

HAProxy выбирает секцию `resolvers` для каждого сервера. UniProxy выбирает DNS-серверы для домена:
`dns` — для всех имён, `dns.zones.<домен>` — для домена и всего ниже. Поэтому импорт сопоставляет так:

- Секция, которую назвали больше всего серверов, становится основным блоком `dns`. Каждая другая
  секция становится зоной: по одной на каждое имя, которое её использует.
- Имя без `resolvers` рядом с серверами, у которых `resolvers` есть, становится зоной с
  `servers: system`: в HAProxy такое имя при запуске ищется средствами системы.
- Одно имя с двумя разными секциями, или с `resolvers` на одном сервере и без него на другом, —
  ошибка на строке второго сервера.
- Серверы одного блока должны совпадать в `resolve-prefer` и `resolve-net`: в UniProxy они задаются
  на блок, а не на сервер. Умолчание HAProxy для `resolve-prefer` — ipv6, поэтому `prefer: ipv6`
  пишется явно (в UniProxy по умолчанию ipv4).
- Блок записывается целиком, все ключи: зона не наследует значения основного блока.
- Учитываются все серверы всех бэкендов файла, в том числе не используемых маршрутами.

| Директива HAProxy | Что получается |
|---|---|
| `nameserver ИМЯ АДРЕС[:порт]` | `servers`, порт 53 по умолчанию. `udp@`, `udp4@`, `udp6@`, `dgram+` — то же самое. `tcp@` — ошибка. Имя вместо IP-адреса — ошибка. Параметры после адреса — предупреждение |
| `parse-resolv-conf` | `servers: system`, если нет ни одного `nameserver`. С `nameserver` — предупреждение, берутся только `nameserver` |
| `accepted_payload_size N` | `packet_size`: от 512 до 8192. Больше 8192 — предупреждение и 8192; меньше 512 — ошибка |
| `resolve_retries N` | `attempts`: от 1 до 10. Больше 10 — предупреждение и 10; 0 — ошибка |
| `timeout retry T` | `timeout`, по умолчанию 1s, как в HAProxy |
| `timeout resolve T` | `every`, по умолчанию 1s, как в HAProxy: с этим сроком HAProxy снова ищет имена серверов |
| `hold valid T` | ничего: в HAProxy это срок ответа, который больше никому не нужен (`do-resolve`), на имена серверов он не влияет |
| `hold nx\|refused\|timeout\|other T` | `hold`, по умолчанию 30s, как в HAProxy |
| `hold obsolete T` | `hold.obsolete`, по умолчанию 0 |

Единицы те же, что у HAProxy: без единицы — миллисекунды (`hold refused 2000` — 2s).

Приближения этого раздела:

- Имя без `resolvers` UniProxy ищет средствами системы раз в `every`, а HAProxy — один раз при запуске.
- `parse-resolv-conf` переносится как системный резолвер: UniProxy спрашивает систему, а не
  серверы из `resolv.conf` напрямую.
- Места `server-template` безымянные: `use-server` по именам `ПРЕФИКСN` не работает (предупреждение).
- Секция `resolvers`, на которую никто не ссылается, не переносится (предупреждение).

## Внешние агенты (`filter spoe` → `spoe`)

- `filter spoe [engine NAME] config FILE` (и `filter-config spoe id ID enabled ...`) читает файл
  конфигурации SPOE относительно каталога `haproxy.cfg`: области `[NAME]`, секции `spoe-agent`,
  `spoe-message` (`args`, `event ... [if|unless]`, `acl`) и `spoe-group` (`messages`).
  `filter-config spoe` без `enabled` пропускается с предупреждением.
- `use-backend` агента должен указывать на `backend` в режиме `spop` или `tcp`; его серверы
  переносятся в `spoe.<имя>.to`, а `option spop-check` / `server ... check` — в `spoe.<имя>.health`.
- Переносятся таймауты (`hello`, `idle`, `processing`), `max-frame-size`, `max-waiting-frames`,
  `register-var-names`, `log`, `option pipelining`, `continue-on-error`, `force-set-var`,
  `dontlog-normal`, `set-on-error`, `set-process-time`, `set-total-time`, `var-prefix` (и `no option ...`).
- Устаревшие директивы HAProxy (`maxconnrate`, `maxerrrate`, `option async`,
  `option send-frag-payload`) пропускаются с предупреждением.
- Неизвестные движки/группы, отсутствующие области `[NAME]`, неверные события для HTTP/TCP и
  неизвестные директивы в файле SPOE дают ошибку с номером строки.

## Ограничения формата, найденные при импорте

Эти пункты требуют изменения формата (`docs/config.md`), а не импортёра:

1. **Лимит частоты задаётся на сайт.** В HAProxy счётчик общий для всех хостов фронтенда.
   Фронтенд с несколькими хостами и лимитом — ошибка.
2. **Один сертификат на фронтенд.** `crt` объединённого PEM-файла переносится как
   `cert` и `key` с одним путём: нужно подтвердить, что UniProxy такой файл принимает.
3. **Кеш сайта без выбора запросов.** Кешируются все GET и HEAD сайта (см. «Кеш»).
4. **Журнал один на процесс.** `log`, `log-format`, `log-tag` и `option httplog` из разных секций
   сводятся в одно значение: берётся первое, о других — предупреждение. Цели `log` берутся только из `global`.
5. **Страницы ошибок и клиентские сертификаты на сайт.** `errorfile`, `errorfiles` и `verify`
   относятся к фронтенду; в бэкенде — ошибка.
6. **Параметры сокета одни на слушатель.** `bind` одного вида у фронтенда становятся одним слушателем
   со списком адресов; разные параметры у них — ошибка.
7. **TLS один на процесс.** Версии, шифры, `strict-sni`, набор сертификатов из каталога (`crt DIR`) и
   `crt-list` общие для всех адресов; фронтенды, у которых они разные, — ошибка. HTTP/3 и `crt-list`
   есть только у `listen.https`.

## `crt-store`: `ocsp`, `issuer`, `ocsp-update`, `jwt`

`load crt FILE ocsp R issuer I ocsp-update on` даёт `tls.cert_options: [{cert: FILE, ocsp: R,
issuer: I, ocsp_update: true}]`; относительные `R` и `I` идут от `crt-base`, как сам файл.
`ocsp FILE.ocsp` не пишется: такой файл читается и без настройки. `jwt on` даёт
запись `tls.jwt_certs` под тем именем, под которым сертификат знает HAProxy: `@STORE/ALIAS`, без `alias` — `@STORE/FILE`,
а в безымянном хранилище без `alias` — путь. Выражения `jwt_verify_cert(...)` поэтому не меняются.

## ACME (`acme NAME`, `crt-store` с `acme`)

- Каждая секция `acme NAME` становится секцией `acme: {NAME: ...}` UniProxy. Одна секция, на которую
  не ссылается ни одна запись `crt-store`, остаётся ключами `tls.acme_*` (как раньше).
- Запись `load crt FILE acme NAME domains ... alias ... generate-dummy on keytype ECDSA curves P-256`
  становится записью `tls.crt_store`. Файл записи не переносится: UniProxy выпускает сертификат сам
  (предупреждение). `keytype RSA`, `bits` и `ips` — ошибка с номером строки.
- Bind, который ссылается на запись ACME (`crt "@/NAME"`), — ошибка с номером строки: сертификат
  сайта задаётся `tls: {acme: NAME}` у самого сайта, а такой перенос пока не сделан.
- `ips` записи становится `ips` в `crt_store`, `reuse-key on` — `reuse_key` секции. `keytype RSA` и `bits` — ошибка: ключи RSA UniProxy не
  создаёт (но свой ключ возьмёт, см. `acme_reuse_key`).
- `provider-name` и `acme-vars` переносятся как `provider_name` и `vars` секции (текст без кавычек).
- `challenge-ready dns` переносится как `dns_check`: TXT-запись ищут у серверов `dns`.
- `acme.scheduler auto|off` в глобальной секции — `tls.acme_scheduler`.

## `monitor-uri` и `monitor fail`

Становятся первыми правилами `http_request` сайтов фронтенда: `return status 503`, пока держится
условие `monitor fail`, и `return status 200` для `{ pathq -m str <uri> }`. Такие запросы, в
отличие от HAProxy, попадают в журнал. Несколько строк `monitor fail unless` — ошибка.

## `stats enable`, `stats uri` и остальные

Страница статистики секции становится маршрутом `stats` (см. `docs/config.md`):

| HAProxy | UniProxy |
|---|---|
| `stats enable` в `frontend`, `listen` | первый маршрут каждого сайта фронтенда, после `http-request` и `http-request redirect` |
| то же в `backend` | маршрут с условием каждого `use_backend` на этот бэкенд, перед маршрутом на серверы; `http-request` бэкенда — его правила. Бэкенду, где есть только страница, серверы не нужны |
| то же в `defaults` | у каждой секции. Первая своя строка `stats` в секции отменяет все из `defaults`, как в HAProxy |
| `stats uri` | `uri`; без него `/haproxy?stats` |
| `stats auth`, `stats realm` | список `stats-<секция>` в `userlists` (пароли открытым текстом, с предупреждением) и правило `auth realm ...` маршрута |
| `stats http-request` | правила `http_request` маршрута |
| `stats admin if\|unless` | `admin` |
| `stats scope` | `scope`: `web` → `http` и `https` по его `bind` или имя его адреса в `listen.more`, бэкенд — имя маршрута, секция TCP — `tcp:<адрес>`, `.` — сама секция |
| `stats refresh`, `show-node`, `show-desc`, `show-legends`, `show-version`, `hide-version` | `refresh`, `node`, `description`, `legends`, `version` |

Если в конфиге есть страница, серверы сохраняют имена из `haproxy.cfg`. `listen stats` со своим
адресом (`bind :8404`) остаётся на нём: `listen.more.stats` и сайт `"*@stats"`.

О чём предупреждает:

- страница без `stats auth`, без `stats http-request` и без условия по адресу получает `public: true`: её видят все;
- `stats admin` на такой странице не переносится: менять серверы мог бы кто угодно;
- `stats show-modules`: счётчиков модулей HAProxy нет; `show-legends` не показывает адреса серверов и cookie;
- `redirect` (не `http-request redirect`) в HAProxy на страницу не действует, здесь перенаправляет и её;
- имя в `scope`, которого нет в статистике.

Скрипту, который шлёт форму HAProxy (`s=...&action=...&b=...`), нужен ещё `token` из формы на странице.

## `anonkey`, `harden.reject-privileged-ports`

`anonkey N` — `run.anon_key: N`. `harden.reject-privileged-ports.tcp on` — первое правило фронтенда,
`connection reject if { src_port lt 1024 }`. На QUIC HAProxy отвергает такие порты и без строки, поэтому у фронтенда с
`bind quic4@` первым правилом `listen.quic_initial` становится `dgram-drop if { src_port lt 1024 }`; его убирает
`harden.reject-privileged-ports.quic off`.

## `h1-case-adjust`

`h1-case-adjust` и `h1-case-adjust-file` дают список имён; `option h1-case-adjust-bogus-client`
фронтенда ставит его в `options.h1_case_client` его сайтов, `-bogus-server` backend — в
`options.h1_case_server`.

## Приближения (с предупреждением)

- `path_beg /x` (без `/` в конце): UniProxy сопоставляет по границе сегмента (`/x` и `/x/...`),
  а HAProxy по строке, так что `/xy` совпадает там и не совпадает здесь.
- `hdr_dom(host)`: HAProxy совпадает с любой доменной частью, здесь — `X` и `*.X`.
- `expect status` переносится: критерий успеха проверки в UniProxy свой.
- Лимит частоты округляется вниз, если точного значения нет.
- Хост в `acl` без `-i` переносится в нижний регистр, с предупреждением.
- Сжатие и кеш задаются на сайт, а не на бэкенд: лишние маршруты сайта получают то же поведение.
- `option httplog` и `log-format` задают формат журнала на весь процесс, а не на секцию.
- `option forwardfor` без аргументов — то, что UniProxy делает и так: `X-Forwarded-For` с адресом клиента.
  Присланный клиентом список остаётся, только если запрос пришёл от `trusted_proxies`; об этом
  предупреждение. `except`, `header` и `if-none` становятся правилами `add-header` в конце маршрута.
- `http-reuse never` — `pool_max_conn: 0` на маршрутах бэкенда.
- `chroot DIR` — `run.chroot`; `opportunistic` не переносится (предупреждение), `auto` — ошибка: HAProxy
  без такой изоляции не запускается, а UniProxy каталог сам не создаёт.
- `set-header` и `del-header` становятся `headers:` маршрута, только если их порядок ни на что не влияет:
  ни одно правило, ACL или выбор бэкенда не читает этот заголовок. Иначе они остаются правилами.
- `peers` с `bind … ssl crt … ca-file … verify required` получает `tls` с `any_name: true`: HAProxy имя члена
  в сертификате не проверяет.

## Что не переносится и почему

| Директива | Причина |
|---|---|
| `dispatch` | сервер без имени и проверок; укажите его в `server` |
| `tcp-request connection\|session` в backend | клиента принимает фронтенд |
| `tcp-request content` в backend TCP при маршрутах листенера | условие маршрута не попадает в правила пула; перенесите правило во фронтенд |
| `tcp-response` в backend TCP | правила ответа задаются у листенера |
| `http-error` | подмена тела ответа не поддержана (`errorfile` переносится) |
| `cookie ... postonly`, `cookie ... attr` | в UniProxy нет таких атрибутов |
| `appsession` | привязка сессий по заголовкам не поддержана |
| `lua-load`, `filter trace`, `filter-sequence` | выполнение кода, отладочный фильтр и порядок фильтров (`bwlim-in/out`, `spoe`, сжатие и кеш переносятся) |
| `default-path`, `crt-base`, `setenv` | меняют пути или окружение, результат нельзя проверить здесь |
| `.if`, `.endif`, `.notice` | препроцессор: результат зависит от окружения |
| `peers`, `ring` и др. секции | не поддержаны |
| `monitor-uri`, `monitor` | ответ на мониторинг не переносится |
| `stats maxconn` | мест для соединений на сокетах команд всегда 64 (предупреждение) |
| `option tcplog` | TCP-журнал не переносится (предупреждение) |

## Тесты

`cargo test -p uniproxy-import`. Тесты разложены по файлам в `crates/uniproxy-import/tests/`:

- `directives.rs` — каждая поддерживаемая директива переходит в ожидаемое поле модели, плюс
  ошибки и предупреждения для неподдерживаемых;
- `defaults.rs` — наследование `defaults`, `from`, сброс настроек, `listen`;
- `resolvers.rs` — секции `resolvers`, сопоставление имён с `dns` и зонами, `hold` и сроки,
  `server-template` (число мест, диапазон, SRV), `resolve-*`, `init-addr`, ошибки с номерами строк;
- `routing.rs` — маршрутизация по хосту, порядок, дубликаты, map-файлы;
- `tcp.rs` — TCP-листенеры, PROXY protocol, таймауты, ошибки TCP-режима;
- `rules.rs` — `acl` и `http-request` / `http-response`: перенос в `acls`, `http_request`,
  `http_response`, копирование ACL, порядок правил, нативные правила без дублей, ошибки с номерами строк;
- `userlist.rs` — `userlist` → `userlists`, группы, открытые пароли, ссылки `http_auth`;
- `compress_cache.rs` — `compression` → `compress`, `cache` → `cache`, `cache-use` / `cache-store`;
- `tcp_rules.rs` — `tcp-request` и ACL TCP-фронтенда → `tcp.tcp_request` и `tcp.acls`;
- `front_rules.rs` — то же у HTTP-фронтендов → `listen.tcp_request` и `listen.acls`;
- `listeners.rs` — фронтенды на разных портах → `listen.more`: имена, сайты, правила, лимиты, выбор главных;
- `persistence.rs` — `cookie`, `persist`, `force/ignore-persist`, `use-server`, `retry-on`,
  `redispatch`, `fullconn`/`minconn`, пул серверов;
- `health_more.rs` — параметры серверов для проверок, агент, `observe`, `http-check`, `tcp-check`,
  `redis-check`, `smtpchk`;
- `logging.rs` — `log`, `log-tag`, `maxconn` в `global`; `log-format`, `option httplog|httpslog`;
- `listen.rs` — сокетные параметры `bind`, `accept-proxy`, `ssl-min-ver`, `verify`/`ca-file`;
- `site_opts.rs` — режим соединения, `forwarded`, захваты, `unique-id`, `http-after-response`,
  `errorfile`/`errorloc`, `timeout http-request`;
- `errorpages.rs` — секции `http-errors`, `errorfiles`;
- `roundtrip.rs` — враждебные строки правил (кавычки, обратный слеш, `#`, `{}`, `%[...]`, юникод)
  переживают YAML и совпадают побайтно;
- `errors.rs` — ошибки и предупреждения с номерами строк;
- `spoe.rs` — `filter spoe`, `filter-config spoe`, файл SPOE с областями `[NAME]`, `mode spop`,
  `option spop-check`, `healthcheck type spop-check`, пример из `SPOE.txt` 2.5, ошибки и предупреждения;
- `golden.rs` — реалистичный конфиг (`tests/golden/site.cfg`) и его ожидаемый YAML и диагностики;
- `invariants.rs` — детерминизм, примеры из поставки HAProxy не падают, свойства
  (случайный текст и структурный фаззинг по словарю директив), выданный YAML всегда загружается;
- `cli.rs` — коды выхода и вывод.

Каждый тест, который выдаёт YAML, загружает его через `from_yaml`.

## Чего в TLS-библиотеке нет

UniProxy работает на rustls, а не на OpenSSL. Со строкой и причиной об этом говорит сам импорт:

- `ktls on` (bind, server, `tune.ssl.ktls-unsafe`), `renegotiate`, `pha`, `quic-cc-algo` у сервера — предупреждение:
  соединения работают и без них.
- `ech` у bind — ошибка: без него имена, которые скрывал ECH, пошли бы открытыми. Уберите `ech` и ключи ECH из
  записей HTTPS в DNS.
- `sctl` в crt-store и crt-list — ошибка: метки SCT отдельным расширением rustls не отдаёт; метки внутри самого
  сертификата работают.
- `npn` — ошибка: вместо него ALPN.

# Импорт `Caddyfile`

```sh
uniproxy-import Caddyfile > uniproxy.yaml
uniproxy-import --caddy любое-имя > uniproxy.yaml
```

Caddyfile узнаётся по имени: `Caddyfile`, `Caddyfile.*`, `*.caddyfile`; для других имён есть `--caddy`. Вывод, коды
выхода и обещание те же, что у `haproxy.cfg`: каждая строка либо перенесена, либо названа в предупреждении, либо
остановила импорт ошибкой с номером. То, что кого-то не пускает (`basic_auth`, `client_auth`, `remote_ip`,
`request_body`, фильтры журнала), одним предупреждением не теряется никогда: или перенесено, или ошибка. Готовый YAML
проверяет сам UniProxy.

Файлы из `import` и страницы из `handle_errors` читаются рядом с Caddyfile, `{$ИМЯ}` берётся из окружения импорта. Значение
попадает в YAML как есть, об этом сказано в предупреждении; переменная без значения и без умолчания — ошибка: Caddy
поставил бы пустую строку. С секретами иначе, см. [«Секреты»](#секреты-caddyfile). Ошибка во вставленном файле называет строку `import`, а в тексте — сам файл и его строку.

## Порядок директив

Caddy выполняет директивы не в порядке файла, а в своём: `redir` раньше `rewrite`, `rewrite` раньше `handle`,
`handle` раньше `respond`, `respond` раньше `reverse_proxy`, `file_server` последним; из одноимённых первой идёт та, у
которой путь длиннее, без матчера — последней. Написанный порядок хранит только `route`. Импорт проходит сайт так, как это
сделал бы Caddy:

- то, что стоит до первой развилки, становится правилами сайта (`http_request`), в порядке Caddy;
- каждый конец пути — `reverse_proxy`, `file_server`, ответ внутри `handle` — становится маршрутом, а то, что было по дороге к нему, — его
  правилами. Маршруты стоят в том порядке, в котором Caddy дошёл бы до них;
- из блоков `handle` одного уровня срабатывает один. Блок, из которого вышли без ответа, продолжается тем, что за ним;
- условие, которое видит уже изменённый запрос (путь после `handle_path`, заголовок после `request_header`), таким его и
  видит: такие изменения переходят в правила сайта под меткой `txn.way…`;
- `order` в глобальных настройках учитывается.

Директива, до которой запрос не доходит ни в одном случае, названа в предупреждении: в Caddy она тоже не действует. Блоки, из которых
можно выйти без ответа, удваивают число путей; больше 500 маршрутов у сайта — ошибка.

**Пути.** Caddy не различает в них регистр, раскодирует `%XX` и убирает двойные `/`. `path` маршрута UniProxy регистр различает, а
`/api/*` в нём — это и сам `/api`. Поэтому импорт пишет условие на переменную `txn.path`: первое правило сайта кладёт
туда путь в одном написании, и `/ADMIN`, `//admin`, `/%61dmin` попадают в тот же блок, что `/admin`.

## Соответствие Caddy → UniProxy

| Caddy | UniProxy | Примечание |
|---|---|---|
| адрес сайта: имя, `*.имя`, `:порт`, `http://`, `https://`, несколько через запятую | `sites`, `listen`, `listen.more` | блок с несколькими адресами пишется один раз, в `snippets`; порты кроме главных — `listen.more.port_N`. Один хост с разным содержимым для HTTP и HTTPS — один сайт с `http: serve` и условием `{ ssl_fc }` |
| `bind`, `default_bind` | адреса в `listen` | IP и `unix//путь`; имя интерфейса — ошибка |
| `tls` без слов, `tls почта`, `ca`, `issuer acme [адрес]` с `dir`, `email`, `profile`, `disable_http_challenge` | `tls: auto`, секции `acme` | сайт, который говорит своё, получает секцию `acme_N`. Несколько `issuer` — берётся первый, с предупреждением |
| `acme_dns`, `dns`, `tls { dns … }`, `propagation_delay`, `propagation_timeout` | `acme_dns_provider`, `dns_provider`, `dns_delay`, `dns_timeout` | см. [«Сертификаты»](#сертификаты-caddyfile) |
| `on_demand_tls { ask … }`, `permission http`, `tls { on_demand }` | `tls.on_demand.ask`, `tls: on_demand` | без `ask` — ошибка |
| `eab`, `acme_eab` | `eab: {key_id_file, mac_key_file}` | значения кладёте в файлы вы |
| `key_type p256`, `p384`, `reuse_private_keys` | `key_curve`, `reuse_key` | ключи RSA и ed25519 — предупреждение, берётся P-256 |
| сайт — IP-адрес | `tls.crt_store` с `ips` | см. [«Сертификаты»](#сертификаты-caddyfile) |
| `tls файл ключ`, `load` | `tls: {cert, key}`, `tls.certs` | |
| `tls internal`, `local_certs`, имена `localhost`, `*.internal`, `*.local`, `*.home.arpa` | `tls: internal` | корень у UniProxy свой: клиентам его нужно установить заново |
| `protocols`, `ciphers`, `curves` | `tls.min_version`, `max_version`, `cipher_suites`, `curves` | в UniProxy одни на все сайты: разные у разных сайтов — ошибка |
| `client_auth` с `trust_pool file` | `client_auth` сайта | режимы `request` и `require` (никто не проверяет) — ошибка |
| `handle`, `handle_path`, `route`, `invoke` и `&(имя)` | маршруты | см. «Порядок директив» |
| `reverse_proxy`: адреса, `to`, `unix/`, `h2c://`, `https://`, диапазон портов | `to` | подстановка в адресе — ошибка |
| `dynamic srv`, `dynamic a` | `to: _служба._протокол.имя`, `replicas: 20` | |
| `lb_policy` | `balance`, `weight`, `cookie` | без него и с несколькими серверами — `random`, как в Caddy |
| `lb_retries`, `lb_try_duration` | `retries` | не больше 10 |
| `health_*` | `health` | без них `health: off`: Caddy сам никого не проверяет |
| `fail_duration`, `max_fails`, `unhealthy_status` | `health: {type: tcp, observe, error_limit, on_error: mark-down}` | сервер возвращает не время, а удачное соединение |
| `unhealthy_request_count`, `max_conns_per_host` | `to[].max_connections` | лишние запросы ждут в очереди |
| `header_up`, `header_down`, `method`, `rewrite` | правила маршрута, `headers` | |
| `transport http`: таймауты, `tls_*`, `versions`, `keepalive`, `proxy_protocol` | `timeouts`, `backend_tls`, `h2://`, `pool_*`, `send_proxy` | |
| `handle_response`, `replace_status` | `http_response` маршрута | внутри переносятся `respond`, `redir`, `header`, `copy_response` |
| `php_fastcgi`, `transport fastcgi` | `fastcgi` | см. ниже |
| `root`, `file_server`, `index`, `browse`, `precompressed`, `hide`, `status`, `pass_thru` | `files`, правила | |
| `try_files {path} … файл` или `=404` перед `file_server` | `files.fallback` | первым — только `{path}` |
| матчер `file` у `file_server` или у `handle`, в котором только он | `files` вместе с `to` | файл, если он есть, иначе то, что дальше. Остальные условия на файлы — ошибка |
| `rewrite`, `uri`, `method` | `set-path`, `set-pathq`, `set-query`, `replace-path`, `set-method` | |
| `redir`, `respond`, `error`, `abort` | `redirect`, `return`, `deny`, `reject` | |
| `handle_errors` | `errors` сайта | текст, файл или `redir`: у UniProxy на код одна страница. Файл становится частью конфигурации; `reverse_proxy` — ошибка |
| `header`, `request_header` | `http_after_response`, `http_response`, `http_request` | см. «Заголовки ответа» |
| `basic_auth` (bcrypt) | `userlists` и правило `auth` | другие хеши — ошибка |
| `forward_auth` | `forward_auth` и маршрут с `by_name: only` | `Поле>Другое` в `copy_headers` — правилами маршрута |
| `request_body max_size` | `max_body` маршрута | |
| `encode` | `compress` сайта | в UniProxy сжатие одно на сайт; `zstd` нет, остаётся `gzip` |
| `vars`, `map` | `set-var-fmt` | |
| матчеры `path`, `path_regexp`, `host`, `method`, `header`, `header_regexp`, `query`, `remote_ip`, `client_ip`, `protocol`, `vars`, `vars_regexp`, `not` | `if` маршрута и правил | группы выражений — `{re.имя.1}` |
| `expression` | то же | сравнения с постоянной, `in`, `startsWith` и подобные, матчеры-функции, `&&`, `\|\|`, `!`; остальное — ошибка |
| `log` | `log`, `log` сайта | см. ниже |
| `log_skip`, `log_append` | `set-log-level silent`, `log.fields` | |
| `email`, `acme_ca`, `http_port`, `https_port`, `auto_https`, `grace_period`, `key_type` | `tls.acme_*`, `listen`, `http` сайта, `run.hard_stop_after` | |
| `servers`: `timeouts`, `trusted_proxies static`, `client_ip_headers`, `protocols`, `max_header_size`, `proxy_protocol` | `limits`, `trusted_proxies`, правило `set-src`, `listen` | |

**Подстановки** (`{host}`, `{uri}`, `{header.X}`, `{remote_host}` и длинные имена) становятся выборками `%[…]`. Незнакомая — ошибка.

**Заголовки ответа.** `header Имя значение` Caddy пишет до ответа, и заголовок сервера с тем же именем встаёт рядом. Импорт делает так
же: `add-header`. Для полей, которые бывают одни (`Content-Type`, `ETag`, `Location`), остаётся значение сервера, а
`Strict-Transport-Security` ставится своё: клиенты берут первое. С `>`, `defer`, `match` или удалением в том же блоке поле заменяет то, что прислал
сервер, — `set-header`.

**PHP.** `php_fastcgi` — это `files` (то, что лежит на диске, кроме исходников PHP) и `to` с `fastcgi`: пути с `.php` идут приложению
как есть, остальные — `index.php`. Есть ли скрипт на диске, UniProxy не смотрит: на несуществующий `.php` ответит PHP-FPM, а
не `index.php`.

**Журнал.** Без `log` его нет, как в Caddy. Строки — UniProxy (`client`, `method`, `path`, `status`), а не Caddy: разбор журнала надо
поправить. Файл журнала в UniProxy один на все сайты: строки сайта со своим файлом идут в общий, с предупреждением. Делить
файл — дело `logrotate`. Что скрывает фильтр (`ip_mask`, `delete`, `query`), того нет и в новом журнале: импорт пишет для этого свой `format`.

## Сертификаты Caddyfile

**Запись в DNS** (`dns-01`), без которой нет сертификата на `*.example.com`. Провайдер из `acme_dns` — для всех сайтов, из `tls { dns … }` — для
одного; `dns` без имени берёт провайдера из глобальной настройки `dns`.

| Caddy | UniProxy | Примечание |
|---|---|---|
| `dns cloudflare ТОКЕН`, `api_token` | `cloudflare: {token}` | `zone_token` не переносится: токен один, дайте ему *Zone / Zone / Read* или допишите `zone_id` |
| `dns rfc2136 { server, key_name, key_alg, key }` | `rfc2136: {server, key, algorithm, secret}` | `server` — IP-адрес; `key_alg` — `hmac-sha256`, `-sha384`, `-sha512`. Другое — ошибка |
| `dns acmedns файл.json`, `dns acmedns { config_file_path файл.json }` | `acme_dns: {url, accounts: file:файл.json}` | файл тот же, адрес сервера берётся из его `server_url`: при импорте файл должен читаться |
| `dns acmedns { username, password, subdomain, server_url }` | `acme_dns: {url, accounts: file:acme-dns.json}` | файл с учётной записью составляете вы, вид показан в предупреждении |
| `dns acmeproxy адрес { username, password }` | `webhook: {url, user, password}` | протокол тот же |
| другой провайдер | ошибка | `webhook` со своим сервисом, CNAME `_acme-challenge` на acme-dns или свой сертификат |

`dns_challenge_override_domain` писать некуда и незачем: UniProxy сам идёт по CNAME `_acme-challenge.<имя>`. `resolvers`,
`dns_ttl` и `propagation_timeout -1` — предупреждение: запись проверяется у серверов зоны.

**По первому обращению.** `on_demand` без `ask` — ошибка. «Да» — только ответ `200`, а в Caddy любой `2xx`: проверьте свой сервис. `interval` и `burst` заменяет `tls.on_demand.per_hour`. `permission` кроме `http` — ошибка.

**IP-адрес вместо имени.** Caddy выпускает такому сайту сертификат своего центра, а UniProxy своим центром адресам не выдаёт. Импорт просит
сертификат у публичного (`tls.crt_store`, у Let's Encrypt — профиль `shortlived`) и пишет правило с переходом на HTTPS. Порт HTTPS открывается,
только если рядом есть сайт с именем. Поэтому ошибка: сайт на адресе в одиночку, на другом порту, с `client_auth`, на частном адресе
(`10.…`, `192.168.…`, `127.…`). Во всех этих случаях нужен `tls <файл> <ключ>`.

**Свой центр ACME.** Его корень (`ca_root`, `acme_ca_root`, `trusted_roots`) в YAML не задаётся: UniProxy берёт его из файла PEM, который назван в переменной
`UNIPROXY_ACME_CA_ROOT`, один на все центры.

## Секреты Caddyfile

Токенов и паролей в своей конфигурации UniProxy не держит, поэтому импорт их туда не пишет, а в предупреждении называет строку и говорит, что куда
положить. Самого секрета нет ни в YAML, ни в сообщениях.

| В Caddyfile | В YAML | Что сделать |
|---|---|---|
| `{env.CF_API_TOKEN}`, `{$CF_API_TOKEN}` | `env:CF_API_TOKEN` | задать переменную процессу UniProxy. При импорте она не нужна |
| `{file./run/secrets/cf}` | `file:/run/secrets/cf` | ничего |
| сам токен | `file:cloudflare.token` | положить его в этот файл рядом с `uniproxy.yaml`, с правами `0600` |

Файлы зовутся `cloudflare.token`, `tsig.secret`, `acme-dns.json`, `webhook.password`, `eab.key_id`, `eab.mac_key`; второй секрет того же вида —
`cloudflare-2.token`. Без переменной или файла провайдера UniProxy не запустится. Значение из частей (`abc{env.X}`) — ошибка.

## Чем UniProxy отличается от Caddy

О большинстве этих мест импорт говорит предупреждением, об остальных — нет: они есть у каждого сайта.

| Что | Caddy | После импорта |
|---|---|---|
| HTTPS и перенаправление с HTTP | сами, `308` | так же, и для `https://` без имени; для сайта на другом порту и на IP-адресе перенаправление пишется правилом |
| HTTP/2, HTTP/3 | включены | так же (`listen.http3: on`); откройте UDP |
| `X-Forwarded-For`, `-Proto`, `-Host` | пишет сам, чужим не верит | так же. За своим прокси клиент — первый справа адрес, который не в `trusted_proxies` (в Caddy так с `trusted_proxies_strict`) |
| `Server: Caddy`, `Via` | добавляет | не добавляет; `Server` сервера проходит |
| `Host` серверу с `https://` | адрес сервера (с версии 2.11) | так же; у нескольких серверов с разными именами — ошибка |
| неизвестный хост | пустой ответ 200 | 404 |
| ни одна директива не ответила | пустой ответ 200 | так же |
| ответа сервера ждёт | сколько угодно | 1 час (`request`, `idle`), туннель — сутки. Соединение — 3 с, как в Caddy |
| клиент молчит посреди тела | 1 минута | так же (`timeouts.client`) |
| заголовки запроса | 1 минута, до 1 МБ | 10 секунд, до 16 КБ (`limits.header_timeout`, `max_header`), если `servers` не говорит другого |
| простаивающее соединение | 5 минут | 60 секунд (`limits.keepalive_timeout`), если `idle` не задан |
| отказ соединения с сервером | ответ 502 | сначала до трёх повторов, на другом сервере, если он есть |
| остановка | ждёт запросы без срока | 30 секунд (`run.hard_stop_after`), если нет `grace_period` |
| файлы с точки, ссылки наружу, исходники PHP | отдаёт | нет; первые два разрешают `files.hidden` и `files.symlinks` |
| каталог без `/` в конце, `try_files {path} /index.html` | `/index.html` | перенаправление на каталог |
| `Cache-Control` из `header` на ошибках самого прокси (404 файла, 502) | есть | нет: страница ошибки не должна жить в кеше год |
| хранилище сертификатов | своё | своё: при первом запуске сертификаты выпускаются заново. Лимиты Let's Encrypt считают их вместе |

## Что из Caddyfile не переносится

| Директива | Причина |
|---|---|
| `dns` с другим провайдером, сайт `*.имя` без `dns` и без своего сертификата | см. [«Сертификаты»](#сертификаты-caddyfile) |
| `on_demand` без `ask`, сайт `https://` без `on_demand` и без своего сертификата | сертификат получал бы любой; а без имени его не на что выпускать |
| `get_certificate`, `issuer zerossl` без другого `issuer acme` | у ZeroSSL есть и ACME: `issuer acme https://acme.zerossl.com/v2/DV90` с `eab` |
| `tls internal` у IP-адреса и у `https://` | свои сертификаты UniProxy выпускает только на имена |
| матчер `file` как условие, `try_files`, где первым не `{path}` или есть `?` | условия на файлы нет |
| `try_files` перед `reverse_proxy` или условием по пути | Caddy сначала перепишет путь, и условие увидит уже `/index.html`. Обычно это ошибка в самом Caddyfile: поместите то и другое в свои `handle` |
| `templates`, `intercept`, `metrics`, `acme_server`, `fs`, плагины | в UniProxy этого нет |
| `push`, `tracing`, `timeouts`, `log_name`, `storage`, `admin`, `debug` и подобное | предупреждение с тем, что есть вместо |

Проверяют это тесты `crates/uniproxy-import-caddy/tests`: почти все они спрашивают запущенный сервис через сокет. `simulated.rs` составляет сайты
наугад и сравнивает ответы с маленькой моделью Caddy.
