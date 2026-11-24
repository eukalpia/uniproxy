# Этап 1: TCP-прокси (L4) — план реализации

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** бинарник `uniproxy`, который по секции `tcp:` конфига принимает TCP-соединения на всех ядрах, выбирает бэкенд (round-robin / least-conn / random / source / first, веса, backup), проверяет живость бэкендов, пересылает данные в обе стороны с таймаутами и полузакрытием, умеет PROXY protocol v1/v2 и на стенде не медленнее HAProxy в `mode tcp`.

**Architecture:** новый крейт `uniproxy-core` поверх `uniproxy-rt`. Состояние серверов общее (`Arc<Server>` с атомиками `active` и `up`), выбор сервера идёт без блокировок; состояние алгоритма (текущие веса smooth-WRR, счётчик) у каждого потока своё. Health checks идут на потоке 0 и пишут `up`. Бинарник `crates/uniproxy` читает конфиг, резолвит имена при старте и запускает `Runtime` на `available_parallelism()` потоков.

**Tech Stack:** Rust 1.99, `uniproxy-rt`, `uniproxy-config`; без новых runtime-зависимостей.

**Spec:** `docs/superpowers/specs/2026-11-25-uniproxy-design.md`

## Global Constraints

- Правила этапа 0 в силе: `unsafe` только в `uniproxy-io`; в `uniproxy-core` и `uniproxy` стоит `#![forbid(unsafe_code)]`; сборка только в `target/`; код HAProxy не копировать (GPLv2).
- Никаких блокировок в пути выбора сервера и в цикле пересылки. Атомики `Relaxed`, если не нужен порядок.
- Соединение и его буферы не покидают поток, принявший соединение.
- Все сетевые тесты — на `127.0.0.1` с портом 0; проходят на macOS и в `scripts/test-linux.sh`.

## Review Focus

1. **Бэкенд принял соединение и сразу закрыл / сбросил его**: клиент получает закрытие, прокси не паникует и не держит fd (тест в задаче 6).
2. **Все бэкенды лежат**: новое соединение закрывается сразу, без зависания до таймаута; backup используется, только когда основные лежат (задачи 4, 6).
3. **Полузакрытие**: клиент сделал `shutdown(WR)`, но ждёт ответ — ответ доходит полностью, соединение закрывается только после EOF в обе стороны (задача 6).
4. **Медленный или неполный PROXY-заголовок** при `accept_proxy`: таймаут, а не вечное ожидание; мусор вместо заголовка — закрытие (задачи 3, 6).
5. **Бэкенд восстановился**: после `rise` успешных проверок снова получает трафик (задача 5).

---

### Task 1: Полузакрытие и адрес собеседника в рантайме

**Files:**
- Modify: `crates/uniproxy-io/src/sock.rs` (добавить `shutdown_write`, `peer_addr`)
- Modify: `crates/uniproxy-rt/src/net.rs` (`TcpStream::shutdown_write`, `TcpStream::peer_addr`)
- Test: `crates/uniproxy-rt/tests/net.rs`

**Interfaces:**
- Produces: `uniproxy_io::sock::shutdown_write(&Sock) -> io::Result<()>` (`shutdown(SHUT_WR)`, `ENOTCONN` → `Ok`), `uniproxy_io::sock::peer_addr(&Sock) -> io::Result<SocketAddr>`, `TcpStream::shutdown_write(&self) -> io::Result<()>`, `TcpStream::peer_addr(&self) -> io::Result<SocketAddr>`.

- [ ] **Step 1:** тест `shutdown_write_sends_eof_but_keeps_reading`: клиент `std::net::TcpStream`, сервер в рантайме делает `send_all(b"bye")`, `shutdown_write()`; клиент читает `b"bye"` и затем EOF; клиент пишет `b"late"` — сервер его получает через `recv`.
- [ ] **Step 2:** FAIL → реализовать → PASS на macOS и Linux.
- [ ] **Step 3:** Commit `feat(rt): shutdown_write and peer_addr`.

### Task 2: PROXY protocol и лимиты в конфиге

**Files:**
- Modify: `crates/uniproxy-config/src/model.rs`, `src/decode.rs`, `src/schema_json.rs`, `docs/config.md`, `docs/config.schema.json`
- Test: `crates/uniproxy-config/tests/schema.rs`

**Interfaces:**
- Produces: в `TcpListener`: `pub accept_proxy: bool` (по умолчанию `false`), `pub send_proxy: ProxyProtocol` (`Off` | `V1` | `V2`, по умолчанию `Off`), `pub max_connections: u32` (по умолчанию `100_000`, диапазон 1..=10_000_000), `pub retries: u32` (по умолчанию `3`, 0..=10). YAML-ключи: `accept_proxy: true`, `send_proxy: v2`, `max_connections: 50000`, `retries: 2`.

- [ ] **Step 1:** тесты: значения по умолчанию видны в модели; `send_proxy: v3` → ошибка с позицией и подсказкой «допустимо: off, v1, v2»; `accept_proxy: yes` → ошибка (не bool); `max_connections: 0` → ошибка; `retries: 11` → ошибка. Пример `examples/tcp-only.yaml` дополнить новыми ключами.
- [ ] **Step 2:** FAIL → реализовать → PASS; тест актуальности `docs/config.schema.json` проходит.
- [ ] **Step 3:** Commit `feat(config): proxy protocol, max_connections, retries for tcp`.

### Task 3: PROXY protocol v1/v2 (sans-IO)

**Files:**
- Create: `crates/uniproxy-core/Cargo.toml`, `crates/uniproxy-core/src/lib.rs`, `crates/uniproxy-core/src/proxy_protocol.rs`
- Create: `docs/learn/06-proxy-protocol.md`
- Test: `crates/uniproxy-core/tests/proxy_protocol.rs`

**Interfaces:**
- Produces:
  - `pub struct ProxyHeader { pub src: SocketAddr, pub dst: SocketAddr }` или `Local` (команда LOCAL / `UNKNOWN`): `pub enum ProxyInfo { Proxied(ProxyHeader), Local }`.
  - `pub fn encode_v1(h: &ProxyHeader, out: &mut Vec<u8>)`, `pub fn encode_v2(h: &ProxyHeader, out: &mut Vec<u8>)`.
  - `pub fn parse(buf: &[u8]) -> Result<Option<(ProxyInfo, usize)>, ProxyError>` — `None`, пока данных не хватает; `usize` — длина заголовка. Принимает v1 и v2, различая по сигнатуре.
  - Лимиты: v1 ≤ 107 байт со CRLF (иначе ошибка, а не ожидание), v2 ≤ 16 + 216 байт адресной части + TLV до 4096 байт всего. TLV v2 пропускаются, но проверяются на корректную длину.

- [ ] **Step 1:** прочитать `reference/haproxy/doc/proxy-protocol.txt` (это спецификация протокола) и `src/connection.c` (функции `conn_recv_proxy`, `make_proxy_line_v1/v2`), записать заметку: строгие правила, где HAProxy исторически ошибался.
- [ ] **Step 2:** тесты: примеры из спецификации (TCP4, TCP6, UNKNOWN для v1; PROXY/LOCAL, AF_INET/AF_INET6 для v2) парсятся в ожидаемые адреса; encode → parse — тот же заголовок (proptest на случайных адресах обоих семейств); любой префикс валидного заголовка → `Ok(None)`; v1 длиннее 107 байт без CRLF → ошибка; v1 с лишним пробелом, портом `65536`, адресом `1.2.3` → ошибка; v2 с версией ≠ 2, командой > 1, длиной больше буфера-лимита → ошибка; произвольные байты никогда не паникуют.
- [ ] **Step 3:** FAIL → реализовать → PASS; clippy чисто.
- [ ] **Step 4:** Commit `feat(core): PROXY protocol v1/v2`.

### Task 4: Пул серверов и балансировка

**Files:**
- Create: `crates/uniproxy-core/src/lb.rs`
- Create: `docs/learn/07-load-balancing.md`
- Test: `crates/uniproxy-core/tests/lb.rs`

**Interfaces:**
- Produces:
  - `pub struct Server { pub addr: SocketAddr, pub weight: u16, pub backup: bool, /* private */ active: AtomicU32, up: AtomicBool }` с методами `active() -> u32`, `is_up() -> bool`, `set_up(bool)`.
  - `pub struct Pool` (`Send + Sync`): `Pool::new(servers: Vec<(SocketAddr, u16 /*weight*/, bool /*backup*/)>, balance: Algo) -> Arc<Pool>`, `servers(&self) -> &[Arc<Server>]`.
  - `pub enum Algo { RoundRobin, LeastConn, Random, Source, First }` (+ `From<&uniproxy_config::Balance>` → `Option<Algo>`).
  - `pub struct Picker` (на поток, `!Send`): `Pool::picker(self: &Arc<Pool>, thread_index: usize) -> Picker`; `Picker::pick(&self, client: IpAddr, avoid: &[usize]) -> Option<Lease>` (`avoid` — индексы серверов, уже не ответивших в этой попытке).
  - `pub struct Lease` — держит `Arc<Server>` и индекс; `+1 active` при создании, `-1` в `Drop`; `server(&self) -> &Arc<Server>`, `index(&self) -> usize`.
  - Правила: выбираются только `up` серверы; backup — только если ни один основной не `up`; при нескольких backup — по тому же алгоритму.
  - RoundRobin: smooth weighted round-robin (как в nginx), состояние на поток; потоки начинают с разного сдвига (`thread_index`), чтобы не бить все в первый сервер.
  - LeastConn: минимум `active / weight` (сравнивать `a.active * b.weight` и `b.active * a.weight` в `u64`), при равенстве — по кругу на поток.
  - Random: взвешенный случайный (xorshift на поток, сид от `thread_index`).
  - Source: rendezvous (HRW) hashing по IP клиента с весами — при падении сервера переезжают только его клиенты.
  - First: первый `up` сервер в порядке конфига.

- [ ] **Step 1:** прочитать `reference/haproxy/src/lb_fwrr.c`, `lb_fwlc.c`, `lb_chash.c`, `lb_map.c`, `src/backend.c` (`assign_server`), записать заметку: что делают глобальные деревья и блокировки HAProxy, почему у нас поточное состояние и атомики, какие свойства теряем (точность least-conn между потоками) и как это проверяем.
- [ ] **Step 2:** тесты (все без сети):
  - `round_robin_respects_weights`: веса 5/1/1, 7000 выборов → 5000/1000/1000 точно; последовательность не содержит 5 одинаковых подряд для веса 5 (smooth).
  - `round_robin_threads_start_at_different_servers`: `picker(0)` и `picker(1)` первыми выбирают разные серверы при 2+ серверах.
  - `least_conn_prefers_fewest_active_by_weight`: держим 3 `Lease` на сервер A (вес 1) и 2 на B (вес 2) → следующий выбор B.
  - `lease_drop_decrements_active`.
  - `down_servers_are_skipped_and_backup_used_only_when_all_primary_down`.
  - `all_down_returns_none`.
  - `avoid_list_is_respected` и `avoid_all_returns_none`.
  - `source_is_stable_and_moves_only_affected_clients`: 10 000 IP, 4 сервера; один уходит в down → IP, бывшие на других серверах, не переехали; доли примерно по весам (±5 %).
  - `random_respects_weights_roughly`: веса 3/1, 40 000 выборов → 75 % ±2 %.
  - `first_picks_first_up_in_order`.
  - `pool_is_send_sync_and_picker_is_not` (static assertions).
- [ ] **Step 3:** FAIL → реализовать → PASS; clippy чисто.
- [ ] **Step 4:** Commit `feat(core): server pool and load balancing algorithms`.

### Task 5: Health checks (TCP)

**Files:**
- Create: `crates/uniproxy-core/src/health.rs`
- Test: `crates/uniproxy-core/tests/health.rs`

**Interfaces:**
- Consumes: `Pool`, `Server::set_up`, `rt::TcpStream::connect`, `rt::timeout`, `rt::sleep`.
- Produces: `pub async fn run_tcp_checks(pool: Arc<Pool>, every: Duration, timeout: Duration, rise: u32, fall: u32)` — бесконечный цикл, запускается через `rt::spawn` на одном потоке; на каждый сервер — своя задача со сдвигом старта (`every * i / n`), чтобы проверки не шли пачкой. Сервер стартует `up`. Переход фиксируется после `fall` неудач подряд / `rise` успехов подряд. Переходы пишутся в stderr: `uniproxy: server 10.0.0.1:8080 DOWN (connect: Connection refused)` / `UP`.

- [ ] **Step 1:** тесты (`every` = 20 мс, `timeout` = 50 мс): `server_goes_down_after_fall_failures` (порт без слушателя, fall 3 → down в пределах ~100 мс, не раньше 3 проверок); `server_comes_back_after_rise_successes` (поднять слушатель на том же порту → up после rise 2); `slow_server_counts_as_failure` (слушатель с backlog, который не принимает? — использовать адрес из TEST-NET `192.0.2.1:9` → таймаут); `single_failure_does_not_flip_state`.
- [ ] **Step 2:** FAIL → реализовать → PASS.
- [ ] **Step 3:** Commit `feat(core): tcp health checks`.

### Task 6: TCP-прокси

**Files:**
- Create: `crates/uniproxy-core/src/tcp.rs`
- Test: `crates/uniproxy-core/tests/tcp.rs`

**Interfaces:**
- Consumes: `LocalAccept`, `Picker`, `Lease`, `proxy_protocol::{parse, encode_v1, encode_v2}`, `TcpStream::{shutdown_write, peer_addr, local_addr}`.
- Produces:
  - `pub struct TcpProxyConfig { pub connect_timeout: Duration, pub idle_timeout: Duration, pub retries: u32, pub accept_proxy: bool, pub send_proxy: SendProxy /* Off|V1|V2 */, pub max_connections: u32, pub proxy_header_timeout: Duration /* 5 s */ }`.
  - `pub async fn serve(accept: LocalAccept, picker: Picker, cfg: Rc<TcpProxyConfig>, live: Rc<Cell<u32>>)` — цикл accept; на соединение `rt::spawn(handle(...))`. `max_connections` делится на потоки (`ceil(max / threads)`); сверх лимита — accept и сразу закрыть.
  - `handle`: (1) при `accept_proxy` — читать заголовок с `proxy_header_timeout`; (2) выбрать сервер и подключиться с `connect_timeout`; при ошибке — до `retries` повторов на другие серверы (передавая `avoid`); никого нет — закрыть клиента; (3) при `send_proxy` отправить заголовок с адресами клиента (из PROXY-заголовка, если он был, иначе `peer_addr`/`local_addr`); (4) пересылка в обе стороны одновременно: две задачи или одна future с двумя половинами; EOF с одной стороны → `shutdown_write` другой; конец, когда обе стороны дали EOF или любая — ошибку; (5) idle: если ни в одну сторону не прошло ни байта за `idle_timeout` — закрыть обе.
  - Первые байты клиента, прочитанные до подключения к бэкенду (после PROXY-заголовка), не теряются.

- [ ] **Step 1:** тесты (настоящие сокеты, эхо-бэкенды на std-потоках или в рантайме):
  - `proxies_echo_both_ways` (1 МБ туда и обратно одновременно).
  - `round_robin_spreads_connections` (3 бэкенда, 30 соединений → по 10).
  - `retries_on_dead_backend` (1 мёртвый + 1 живой, round-robin → все 10 соединений успешны).
  - `all_backends_dead_closes_client_quickly` (< 500 мс при `connect_timeout` 2 с, т.к. отказ мгновенный).
  - `half_close_delivers_full_response` (клиент: write, shutdown(WR), read до EOF — получает весь ответ бэкенда, который отвечает только после EOF).
  - `backend_reset_closes_client`.
  - `idle_timeout_closes_silent_connection` (idle 100 мс → клиент видит EOF за < 1 с) и `active_transfer_is_not_idle` (клиент молчит, бэкенд шлёт поток 500 мс при idle 100 мс → соединение живо).
  - `send_proxy_v1_and_v2_reach_backend` (бэкенд парсит заголовок: src = адрес клиента).
  - `accept_proxy_uses_header_addresses_for_source_balance_and_send_proxy`.
  - `garbage_instead_of_proxy_header_closes` и `slow_proxy_header_times_out`.
  - `max_connections_rejects_excess`.
- [ ] **Step 2:** FAIL → реализовать → PASS на macOS и Linux.
- [ ] **Step 3:** Commit `feat(core): tcp proxy`.

### Task 7: Бинарник `uniproxy`

**Files:**
- Create: `crates/uniproxy/Cargo.toml` (`[[bin]] name = "uniproxy"`), `crates/uniproxy/src/main.rs`
- Test: `crates/uniproxy/tests/cli.rs`

**Interfaces:**
- Consumes: `uniproxy_config::from_yaml`, `Pool`, `run_tcp_checks`, `serve`, `Runtime`.
- Produces: CLI `uniproxy -c <file>` (запуск), `uniproxy -c <file> --check` (как `haproxy -c`: печатает ошибки конфига и выходит с кодом 1, при успехе `Configuration is valid` и код 0), `--threads N` (по умолчанию `available_parallelism`). Имена бэкендов резолвятся при старте (`ToSocketAddrs`, первый адрес); не резолвится — ошибка старта с указанием имени. Секция `sites:` на этом этапе — предупреждение «HTTP-сайты появятся на этапе 2, пропущено». Сигналы: SIGINT/SIGTERM — завершение процесса (graceful reload — этап 6).

- [ ] **Step 1:** тесты: `check_valid_config_exits_0`, `check_invalid_config_prints_positions_and_exits_1`, `proxies_tcp_end_to_end` (запуск бинарника с временным конфигом на порт 0 нельзя — выбрать свободный порт заранее; эхо-бэкенд; соединиться, проверить эхо; убить процесс), `unresolvable_backend_fails_startup_with_name`.
- [ ] **Step 2:** FAIL → реализовать → PASS.
- [ ] **Step 3:** Commit `feat: uniproxy binary with tcp listeners`.

### Task 8: Сравнение на стенде (TCP)

**Files:**
- Create: `bench/proxies/uniproxy/Dockerfile` (multi-stage: сборка `--release` для Linux в образе `rust:1-bookworm`, запуск в `debian:bookworm-slim`), шаблон конфига в формате UniProxy
- Modify: `bench/gen.py`, `bench/run.sh` — сценарий `tcp` (прокси в L4, HTTP/1.1 keep-alive через него, 1 «сайт»), для HAProxy — `mode tcp`.
- Modify: `bench/README.md`

- [ ] **Step 1:** `bench/run.sh haproxy --scenario tcp` и `bench/run.sh uniproxy --scenario tcp` → таблицы в `bench/results/`.
- [ ] **Step 2:** сравнить: запр./с, p99, память, CPU прокси. Если UniProxy медленнее — профилировать (`perf` в контейнере), записать причину и план в `docs/learn/08-tcp-perf.md`, не закрывать этап до паритета.
- [ ] **Step 3:** Commit `bench: tcp mode haproxy vs uniproxy`.
