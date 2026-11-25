# 31. Prometheus: совместимость с встроенным экспортером HAProxy

Прочитано:
- `reference/haproxy/addons/promex/service-prometheus.c`: `promex_dump_{global,front,back,srv}_metrics`
  (порядок семейств, метки, HELP и TYPE), `promex_st_gettype` и `promex_global_gettype`
  (counter или gauge), `promex_st_srv_metrics_names` (`active`, `backup` для серверов),
  `promex_st_metric_desc` (HELP-переопределения), `promex_srv_status` (состояния сервера),
  `promex_back_st`, `promex_front_st`, `promex_hrsp_code` (коды классов).
- `reference/haproxy/addons/promex/README`: областей (scope), фильтры `metrics=`, `no-maint`.
- `reference/haproxy/src/stats.c` (`stat_cols_info`: имена процесса) и
  `reference/haproxy/src/stats-proxy.c` (`stat_cols_px`: `alt_name`, `desc`, маска L/F/B/S).
- `reference/haproxy/doc/management.txt`, раздел 9.1 (строки 1211-1320): смысл `act`, `bck`,
  `weight`, `chkdown`, `lastchg`, `ctime`, `rtime`, `ttime`.

Код: `crates/uniproxy-stats/src/prometheus.rs` (рендер), `snapshot.rs` (поля
`BackendStats::{servers_active, servers_backup, weight}`), `hist.rs` (корзины).
Тесты: `crates/uniproxy-stats/tests/render.rs` (строгий парсер формата и проверка каждого
семейства), `tests/bench.rs` (`bench_prometheus_1000_servers`),
`crates/uniproxy-http/tests/proxy.rs` (`admin_metrics_count_proxied_requests`).

## Как устроено у HAProxy

Экспортёр встроен в HAProxy как сервис: на фронтенде правило
`http-request use-service prometheus-exporter if { path /metrics }`.

- Семейство выводится целиком: все значения одного показателя по всем прокси, затем следующий
  показатель. Мы выводим в том же порядке.
- Метки: `proxy` (имя фронтенда, бэкенда или сервера), `server` (только у серверов), `state`
  (у статусов), `code` (у HTTP-ответов: `1xx`, `2xx`, `3xx`, `4xx`, `5xx`, `other`).
- Тип: счётчики (`FN_COUNTER`) выводятся как `counter`, остальное как `gauge`. Имена счётчиков в HAProxy уже оканчиваются на `_total`.
- Статус сервера: один ряд на каждое состояние, значение 1 у текущего. Состояния:
  `DOWN`, `UP`, `MAINT`, `DRAIN`, `NOLB`. Статус бэкенда: `DOWN` или `UP`. Бэкенд `UP`, если
  у него нет серверов или есть сервер с ненулевым весом (`tot_weight > 0`).
- `haproxy_server_active` равен 1, если сервер не backup. `haproxy_server_backup` равен 1 для
  backup-сервера. У бэкенда те же данные выведены как `active_servers` и `backup_servers`
  (число UP-серверов с ненулевым весом).
- Средние времена HAProxy считает в миллисекундах по последним 1024 запросам и выводит в секундах
  (`*_average_seconds`). Гистограмм у HAProxy нет.

## Что выводим

Все имена HAProxy, кроме оговорённых в конце списка.

Процесс (без меток):
- `haproxy_process_nbthread` (gauge), `haproxy_process_uptime_seconds` (gauge),
- `haproxy_process_current_connections` (gauge), `haproxy_process_connections_total` (counter),
  `haproxy_process_requests_total` (counter).

Фронтенд (`proxy`):
- `haproxy_frontend_current_sessions` (gauge), `haproxy_frontend_sessions_total`,
  `haproxy_frontend_connections_total` (counter),
- `haproxy_frontend_http_requests_total`, `haproxy_frontend_http_responses_total{code}` (counter),
- `haproxy_frontend_bytes_in_total`, `haproxy_frontend_bytes_out_total` (counter),
- `haproxy_frontend_requests_denied_total`, `haproxy_frontend_request_errors_total` (counter),
- `haproxy_frontend_current_session_rate` (gauge): соединения за последнюю секунду.

Бэкенд (`proxy`):
- `haproxy_backend_status{state}` (gauge), `haproxy_backend_active_servers`,
  `haproxy_backend_backup_servers`, `haproxy_backend_weight` (gauge),
- `haproxy_backend_current_sessions` (gauge), `haproxy_backend_sessions_total` (counter),
- `haproxy_backend_http_requests_total`, `haproxy_backend_http_responses_total{code}` (counter),
- `haproxy_backend_bytes_in_total`, `haproxy_backend_bytes_out_total` (counter),
- `haproxy_backend_connection_errors_total`, `haproxy_backend_response_errors_total`,
  `haproxy_backend_retry_warnings_total` (counter),
- `haproxy_backend_connect_time_average_seconds`, `haproxy_backend_response_time_average_seconds`,
  `haproxy_backend_total_time_average_seconds` (gauge),
- `haproxy_backend_current_session_rate` (gauge): запросы за последнюю секунду. HAProxy
  считает для бэкенда и сервера сессиями именно запросы.

Сервер (`proxy`, `server`):
- `haproxy_server_status{state}` (gauge, пять состояний), `haproxy_server_weight`,
  `haproxy_server_active`, `haproxy_server_backup` (gauge),
- `haproxy_server_current_sessions` (gauge), `haproxy_server_sessions_total` (counter),
- `haproxy_server_http_requests_total`, `haproxy_server_http_responses_total{code}` (counter),
- `haproxy_server_bytes_in_total`, `haproxy_server_bytes_out_total` (counter),
- `haproxy_server_connection_errors_total`, `haproxy_server_response_errors_total`,
  `haproxy_server_retry_warnings_total` (counter),
- `haproxy_server_check_failures_total`, `haproxy_server_check_up_down_total` (counter),
- `haproxy_server_check_last_change_seconds` (gauge),
- `haproxy_server_connect_time_average_seconds`, `haproxy_server_response_time_average_seconds`,
  `haproxy_server_total_time_average_seconds` (gauge),
- `haproxy_server_current_session_rate` (gauge): запросы за последнюю секунду.

Наши расширения, которых у HAProxy нет:
- HTTP-запросы в секунду на фронтенде (gauge): `uniproxy_frontend_http_requests_rate`. У HAProxy
  для этого `req_rate` без `alt_name`, экспортёр его не отдаёт.
- гистограммы задержек: `uniproxy_{backend,server}_{connect,response,total}_time_seconds`
  (см. ниже).

Чего у нас нет, и поэтому не выводим (выдумывать значения нельзя):
`haproxy_frontend_status`, `haproxy_server_check_status`, `haproxy_server_last_session_seconds`,
очередь (`queue_time`, `qcur`, `qmax`), максимумы (`*_max_*_time_seconds`),
`haproxy_backend_check_up_down_total` (в HAProxy это число переходов всего бэкенда в DOWN,
а у нас такого счётчика нет), `haproxy_process_max_connections`,
`haproxy_process_start_time_seconds`, `haproxy_process_build_info`. Для статусов серверов
моделируются только UP и DOWN, остальные три состояния всегда 0.

## Переименования

Это ломает наши дашборды и алерты, написанные под старые имена. Значения сохранены.

| Было | Стало |
|---|---|
| `uniproxy_frontend_connections_total` | `haproxy_frontend_connections_total` (и `haproxy_frontend_sessions_total`) |
| `uniproxy_frontend_current_connections` | `haproxy_frontend_current_sessions` |
| `uniproxy_frontend_{bytes_in,bytes_out}_total` | `haproxy_frontend_{bytes_in,bytes_out}_total` |
| `uniproxy_frontend_requests_denied_total` | `haproxy_frontend_requests_denied_total` |
| `uniproxy_frontend_request_errors_total` | `haproxy_frontend_request_errors_total` |
| `uniproxy_frontend_http_requests_total`, `..._http_responses_total` | `haproxy_frontend_...` (то же имя) |
| `uniproxy_{backend,server}_retries_total` | `haproxy_{backend,server}_retry_warnings_total` |
| `uniproxy_{backend,server}_{connection,response}_errors_total` | `haproxy_{backend,server}_...` (то же имя) |
| `uniproxy_{backend,server}_{sessions_total,current_sessions}` | `haproxy_{backend,server}_...` (то же имя) |
| `uniproxy_{backend,server}_{bytes_in,bytes_out}_total` | `haproxy_{backend,server}_...` (то же имя) |
| `uniproxy_{backend,server}_http_requests_total`, `..._http_responses_total` | `haproxy_{backend,server}_...` (то же имя) |
| `uniproxy_backend_status` | `haproxy_backend_status` |
| `uniproxy_server_status` (два состояния) | `haproxy_server_status` (пять состояний) |
| `uniproxy_server_weight` | `haproxy_server_weight` |
| `uniproxy_server_backup` | `haproxy_server_backup` (плюс `haproxy_server_active`) |
| `uniproxy_server_check_failures_total` | `haproxy_server_check_failures_total` |
| `uniproxy_server_down_transitions_total` | `haproxy_server_check_up_down_total` |
| `uniproxy_server_last_status_change_seconds` | `haproxy_server_check_last_change_seconds` |
| `uniproxy_frontend_connections_rate` | `haproxy_frontend_current_session_rate` |
| `uniproxy_{backend,server}_http_requests_rate` | `haproxy_{backend,server}_current_session_rate` (у бэкенда и сервера HAProxy считает запросы сессиями) |

Что изменилось по смыслу:
- `haproxy_backend_status` у бэкенда без серверов теперь `UP`, как у HAProxy. Раньше было `DOWN`.
- `haproxy_server_status` имеет пять меток `state`. Запрос `sum(...)` по состояниям не меняется,
  а `== 1` по `state="UP"` или `state="DOWN"` работает как раньше.

Удалённых значений нет: все показатели, которые мы выводили, сохранены. Новые:
`haproxy_process_*`, `haproxy_backend_{active_servers,backup_servers,weight}`,
`haproxy_*_average_seconds`, `haproxy_*_current_session_rate`, `haproxy_frontend_sessions_total`,
`haproxy_server_active`.

Сохранены без изменений имени: `uniproxy_frontend_http_requests_rate` и
`uniproxy_{backend,server}_{connect,response,total}_time_seconds`.

## Гистограммы

Латентности выводим как обычные гистограммы Prometheus: `_bucket{le}` (накопительно), `_sum`
(секунды) и `_count`. Границы `le`: 0.0005, 0.001, 0.002, ..., 65.536 секунды (степени двойки,
начиная с 0.5 мс), и `+Inf`. Всего 19 корзин, из которых 18 конечных.

Квантиль по корзинам оценивается линейной интерполяцией внутри корзины. Ошибка не больше
одной корзины, то есть в два раза на границах. Для точных квантилей нужны сырые значения.

## Примеры PromQL

Частота запросов по бэкендам:

```promql
sum by (proxy) (rate(haproxy_backend_http_requests_total[5m]))
```

Доля ответов 5xx по бэкендам:

```promql
sum by (proxy) (rate(haproxy_backend_http_responses_total{code="5xx"}[5m]))
  /
sum by (proxy) (rate(haproxy_backend_http_responses_total[5m]))
```

p99 полного времени запроса по бэкендам, из наших гистограмм:

```promql
histogram_quantile(0.99,
  sum by (proxy, le) (rate(uniproxy_backend_total_time_seconds_bucket[5m])))
```

p99 времени соединения по серверам:

```promql
histogram_quantile(0.99,
  sum by (proxy, server, le) (rate(uniproxy_server_connect_time_seconds_bucket[5m])))
```

Сервер перестал принимать проверки, у бэкенда не осталось UP-серверов с весом:

```promql
haproxy_backend_status{state="DOWN"} == 1
```

Флаппинг серверов за 10 минут:

```promql
increase(haproxy_server_check_up_down_total[10m]) > 0
```

## Проверка

- `cargo test -p uniproxy-stats`: 41 тест без бенчмарков (18 модульных, 12 в `render.rs`,
  9 в `counters.rs`, 2 документационных). Строгий парсер в `render.rs` проверяет грамматику строк,
  что у каждого семейства ровно один HELP и один TYPE (и они стоят до сэмплов), что семейства идут
  одним блоком, что счётчики кончаются на `_total`, что нет дублей серий, и что гистограммы
  монотонны, а `+Inf` равен `_count`. Отдельные тесты проверяют имена всех семейств (сверку с
  таблицей), экранирование меток на враждебных именах прокси и серверов, все пять состояний
  сервера и статус бэкенда.
- Бенчмарк: `cargo test --release -p uniproxy-stats --test bench -- --ignored --nocapture bench_prometheus_1000_servers`.
  На 1000 серверах (100 бэкендов по 10) и 100 фронтендах: `prometheus()` в переиспользуемый
  `String` занимает 3.9-5.4 мс (38-52 нс на строку, два прогона). Всего 102 тыс. строк и 8.3 МБ. Большая
  часть объёма приходится на гистограммы (19 корзин на каждую из трёх латентностей, на каждый
  сервер и бэкенд). Снапшот при этом занимает около 0.55 мс.
