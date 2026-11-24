# Этап 0: ввод-вывод, рантайм, стенд — план реализации

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** однопоточный и многопоточный рантайм thread-per-core с вводом-выводом по модели завершения на kqueue (macOS) и epoll (Linux), пулы буферов и стенд, который меряет HAProxy по сценариям из таблицы пользователя.

**Architecture:** `uniproxy-io` даёт `Driver`: принимает операции (accept/recv/send/connect) с токеном и возвращает `Completion` с результатом и буфером. На kqueue и epoll это эмулируется поверх готовности. `uniproxy-rt` поверх драйвера даёт исполнитель `async` на поток, таймеры, `TcpListener`/`TcpStream` с буферами во владении и `Runtime` на N потоков. Стенд — docker compose (nginx-бэкенд, прокси, wrk/h2load).

**Tech Stack:** Rust 1.99, edition 2024; `libc`; docker; nginx, haproxy, wrk, h2load (nghttp2); python3 (stdlib) для генерации конфигов.

**Spec:** `docs/superpowers/specs/2026-11-25-uniproxy-design.md`

## Global Constraints

- Зависимости в `uniproxy-buf`, `uniproxy-io`, `uniproxy-rt`: только `libc`. Никаких tokio, mio, async-std.
- `unsafe` только в `uniproxy-io`. В `uniproxy-buf` и `uniproxy-rt` стоит `#![forbid(unsafe_code)]`.
- Соединение живёт на потоке, где его приняли; `Buf`, `TcpStream`, задачи — `!Send`.
- Код HAProxy не копировать и не переводить построчно (GPLv2). Только читать и писать своё.
- Сборка только в `target/` проекта. Linux-тесты в docker собираются в `target/linux` (тот же `target/`, не новый каталог вне проекта).
- Одна комбинация features и RUSTFLAGS на все запуски.
- Тесты должны проходить и на macOS (kqueue), и в Linux-контейнере (epoll): `cargo test` и `scripts/test-linux.sh`.

## Review Focus

1. **Собеседник оборвал соединение посреди send/recv** (ECONNRESET, EPIPE): операция завершается ошибкой, процесс не падает от SIGPIPE (macOS — `SO_NOSIGPIPE`, Linux — `MSG_NOSIGNAL`). Тест в задаче 3.
2. **Future с операцией в полёте дропнули** (таймаут): операция отменена, буфер не утёк, поздний completion для старого токена игнорируется. Тест в задаче 5.
3. **Кончились дескрипторы (EMFILE) на accept:** ошибка приходит как completion, драйвер не крутится в пустом цикле. Тест в задаче 3.
4. **Connect на закрытый порт:** `ECONNREFUSED` в completion, без зависания. Тест в задаче 3.
5. **Одновременные recv и send на одном сокете** (прокси всегда полнодуплексный): обе операции завершаются независимо. Тест в задаче 3.

---

### Task 1: Workspace и `uniproxy-buf`

**Files:**
- Create: `Cargo.toml` (workspace, `resolver = "3"`, `[workspace.package] edition = "2024"`, `[profile.release] lto = "fat", codegen-units = 1, panic = "abort"`)
- Create: `crates/uniproxy-buf/Cargo.toml`, `crates/uniproxy-buf/src/lib.rs`
- Create: `scripts/test-linux.sh`
- Test: `crates/uniproxy-buf/tests/pool.rs`

**Interfaces:**
- Produces:
  - `BufPool::new(buf_size: usize, max_cached: usize) -> BufPool` (`Clone`, внутри `Rc`)
  - `BufPool::get(&self) -> Buf`
  - `Buf`: данные — `[pos..len]`, свободное место — `[len..cap]`.
    `as_slice(&self) -> &[u8]`, `spare_mut(&mut self) -> &mut [u8]`, `commit(&mut self, n: usize)` (len += n),
    `advance(&mut self, n: usize)` (pos += n), `clear(&mut self)`, `len(&self) -> usize` (= len − pos), `capacity(&self) -> usize`, `is_empty`.
    `Buf::from_vec(Vec<u8>) -> Buf` (без пула, для тестов и статических ответов).
  - При `Drop` буфер возвращается в пул, если в кэше меньше `max_cached`.
  - `BufPool::cached(&self) -> usize` — для тестов.

- [ ] **Step 1: Тесты**

```rust
#[test] fn get_returns_empty_buf_of_requested_capacity() { let p = BufPool::new(16384, 8); let b = p.get(); assert_eq!(b.capacity(), 16384); assert!(b.is_empty()); }
#[test] fn dropped_buf_returns_to_pool_and_is_reused_cleared() { let p = BufPool::new(64, 8); let mut b = p.get(); b.spare_mut()[..3].copy_from_slice(b"abc"); b.commit(3); drop(b); assert_eq!(p.cached(), 1); let b = p.get(); assert!(b.is_empty()); assert_eq!(p.cached(), 0); }
#[test] fn pool_never_caches_more_than_max() { let p = BufPool::new(64, 2); let v: Vec<_> = (0..5).map(|_| p.get()).collect(); drop(v); assert_eq!(p.cached(), 2); }
#[test] fn advance_and_commit_track_window() { let mut b = Buf::from_vec(b"hello".to_vec()); b.advance(2); assert_eq!(b.as_slice(), b"llo"); assert_eq!(b.len(), 3); }
#[test] #[should_panic] fn commit_past_capacity_panics() { let p = BufPool::new(4, 1); let mut b = p.get(); b.commit(5); }
```

- [ ] **Step 2:** `cargo test -p uniproxy-buf` → FAIL (не компилируется).
- [ ] **Step 3:** Реализовать. `scripts/test-linux.sh`: `docker run --rm -v "$PWD":/src -w /src -e CARGO_TARGET_DIR=/src/target/linux -v uniproxy-cargo:/usr/local/cargo/registry rust:1-bookworm cargo test --workspace "$@"`.
- [ ] **Step 4:** `cargo test -p uniproxy-buf` и `scripts/test-linux.sh -p uniproxy-buf` → PASS.
- [ ] **Step 5:** Commit `feat(buf): buffer pool`.

### Task 2: `uniproxy-io` — сокеты

**Files:**
- Create: `crates/uniproxy-io/Cargo.toml` (dep `libc`), `src/lib.rs`, `src/sock.rs`
- Test: `crates/uniproxy-io/tests/sock.rs`

**Interfaces:**
- Produces:
  - `pub struct Sock(OwnedFd)` (на unix); `as_raw(&self) -> RawFd`. `Send`, чтобы передавать между потоками до регистрации.
  - `sock::listen(addr: SocketAddr, opts: ListenOpts) -> io::Result<Sock>`; `ListenOpts { backlog: i32 /* 1024 */, reuse_port: bool }`. Неблокирующий, `SO_REUSEADDR`, при `reuse_port` — `SO_REUSEPORT` (FreeBSD: `SO_REUSEPORT_LB`).
  - `sock::tcp_for(addr: &SocketAddr) -> io::Result<Sock>`: неблокирующий сокет нужного семейства, `TCP_NODELAY`, на macOS `SO_NOSIGPIPE`.
  - `sock::local_addr(&Sock) -> io::Result<SocketAddr>`.
  - Все сокеты создаются с `CLOEXEC`.

- [ ] **Step 1: Тесты**

```rust
#[test] fn listen_on_port_zero_gets_real_port() { let s = listen("127.0.0.1:0".parse().unwrap(), ListenOpts::default()).unwrap(); assert_ne!(local_addr(&s).unwrap().port(), 0); }
#[test] fn listen_ipv6_works() { /* [::1]:0 */ }
#[test] fn two_listeners_same_port_with_reuse_port() { let a = listen(.., ListenOpts{reuse_port:true,..}); let port = local_addr(&a)?.port(); assert!(listen(format!("127.0.0.1:{port}").parse()?, ListenOpts{reuse_port:true,..}).is_ok()); }
#[test] fn second_listener_without_reuse_port_fails_addr_in_use() { /* kind() == AddrInUse */ }
#[test] fn sockets_are_nonblocking_and_cloexec() { /* fcntl F_GETFL & O_NONBLOCK, F_GETFD & FD_CLOEXEC */ }
```

- [ ] **Step 2:** `cargo test -p uniproxy-io --test sock` → FAIL.
- [ ] **Step 3:** Реализовать через `libc`.
- [ ] **Step 4:** PASS на macOS и в `scripts/test-linux.sh`.
- [ ] **Step 5:** Commit `feat(io): socket helpers`.

### Task 3: `uniproxy-io` — `Driver` на kqueue

**Files:**
- Create: `docs/learn/01-polling.md`
- Create: `crates/uniproxy-io/src/driver.rs` (общие типы), `src/kqueue.rs` (`#[cfg(any(target_os = "macos", target_os = "freebsd"))]`)
- Test: `crates/uniproxy-io/tests/driver.rs` (общие для всех бэкендов), `crates/uniproxy-io/tests/emfile.rs` (отдельный бинарник: меняет `RLIMIT_NOFILE`)

**Interfaces:**
- Consumes: `Sock`, `Buf` (dep на `uniproxy-buf`).
- Produces:
  - `pub type Token = u64` — выдаёт вызывающий, токены никогда не переиспользуются.
  - `Driver::new() -> io::Result<Driver>`
  - `Driver::accept(&mut self, listener: &Sock, token: Token)`
  - `Driver::recv(&mut self, s: &Sock, buf: Buf, token: Token)` — пишет в `buf.spare_mut()`, делает `commit(n)`
  - `Driver::send(&mut self, s: &Sock, buf: Buf, token: Token)` — отправляет `buf.as_slice()`, возвращает число байт; `advance` делает вызывающий
  - `Driver::connect(&mut self, s: &Sock, addr: SocketAddr, token: Token)`
  - `Driver::cancel(&mut self, token: Token)` — после отмены completion по этому токену может всё ещё прийти; вызывающий его игнорирует
  - `Driver::deregister(&mut self, s: &Sock)` — перед закрытием сокета
  - `Driver::poll(&mut self, timeout: Option<Duration>, out: &mut Vec<Completion>) -> io::Result<()>`
  - `Driver::notifier(&self) -> Notifier`; `Notifier: Send + Sync + Clone`, `notify(&self)` будит `poll` из другого потока (kqueue: `EVFILT_USER`)
  - `pub struct Completion { pub token: Token, pub op: Op }`
  - `pub enum Op { Accept(io::Result<(Sock, SocketAddr)>), Recv(io::Result<usize>, Buf), Send(io::Result<usize>, Buf), Connect(io::Result<()>) }`
  - Ограничение: на сокет не больше одной операции чтения (recv/accept) и одной записи (send/connect) одновременно; нарушение — `debug_assert`.
  - Быстрый путь: сначала пытаемся выполнить syscall сразу; регистрируемся в kqueue, только если `EAGAIN`. Completion быстрого пути отдаётся на ближайшем `poll`.
  - `recv` с результатом 0 — это `Ok(0)` (EOF).

- [ ] **Step 1:** Прочитать `reference/haproxy/src/ev_kqueue.c`, `src/ev_epoll.c`, `src/fd.c`, `doc/internals/notes-polling.txt`, `doc/internals/core-principles.txt`, `doc/internals/fd-migration.txt`. Написать `docs/learn/01-polling.md`: как HAProxy хранит состояние fd и обновления, почему у них обновления пакетные, что такое fd migration и почему у нас её нет, что мы делаем иначе (модель завершения, токены).
- [ ] **Step 2: Тесты** (`tests/driver.rs`; хелпер `fn run_until(d: &mut Driver, n: usize) -> Vec<Completion>` с таймаутом 5 с на ожидание)

```rust
#[test] fn accept_completes_with_peer_addr() { /* listen, d.accept(l, 1), std::net::TcpStream::connect; Op::Accept(Ok((_, peer))) с token 1, peer.ip() == 127.0.0.1 */ }
#[test] fn recv_fills_buf_and_commits() { /* клиент пишет b"ping"; Op::Recv(Ok(4), buf), buf.as_slice() == b"ping" */ }
#[test] fn recv_returns_zero_on_eof() { /* клиент закрыт; Op::Recv(Ok(0), _) */ }
#[test] fn send_reports_bytes_written() { /* Op::Send(Ok(n), _), n == 4, клиент читает b"pong" */ }
#[test] fn large_send_is_partial_or_full_never_more() { /* 8 МБ, клиент не читает; Ok(n), 0 < n <= 8 МБ */ }
#[test] fn concurrent_recv_and_send_on_same_socket() { /* recv(tok 1) и send(tok 2) на одном сокете; обе completion приходят */ }
#[test] fn connect_to_closed_port_is_refused() { /* порт занять и освободить; Op::Connect(Err(e)), e.kind() == ConnectionRefused */ }
#[test] fn connect_succeeds_to_listener() { /* Op::Connect(Ok(())) */ }
#[test] fn send_to_reset_peer_errors_without_sigpipe() { /* клиент с SO_LINGER 0 закрыт; повторные send до Err; процесс жив */ }
#[test] fn cancelled_recv_produces_no_completion() { /* recv(tok 7), cancel(7), клиент пишет; poll 200 мс — completion с tok 7 нет */ }
#[test] fn notifier_wakes_poll_from_other_thread() { /* poll(None) в основном потоке, notify() из другого через 50 мс; poll вернулся < 2 с */ }
```

`tests/emfile.rs`:
```rust
#[test] fn accept_reports_emfile_and_does_not_spin() { /* setrlimit NOFILE до текущих+2, занять, d.accept; Op::Accept(Err(e)), raw_os_error == EMFILE; следующий poll(100 мс) не отдаёт новых completion без нового accept() */ }
```

- [ ] **Step 3:** `cargo test -p uniproxy-io` → FAIL.
- [ ] **Step 4:** Реализовать kqueue-бэкенд: `EV_ONESHOT` на каждую ожидающую операцию, состояние на fd в `Slab`-подобном `Vec`, `kevent` пачкой изменений за один вызов в `poll`.
- [ ] **Step 5:** `cargo test -p uniproxy-io` → PASS на macOS.
- [ ] **Step 6:** Commit `feat(io): kqueue driver`.

### Task 4: `uniproxy-io` — `Driver` на epoll

**Files:**
- Create: `crates/uniproxy-io/src/epoll.rs` (`#[cfg(target_os = "linux")]`)
- Test: те же `tests/driver.rs`, `tests/emfile.rs`

**Interfaces:**
- Produces: тот же `Driver` API, что в задаче 3; `Notifier` на `eventfd`. На Linux `send` с `MSG_NOSIGNAL`.

- [ ] **Step 1:** `scripts/test-linux.sh -p uniproxy-io` → FAIL (нет бэкенда).
- [ ] **Step 2:** Реализовать: `EPOLLONESHOT` не используем; регистрация fd один раз с `EPOLLIN | EPOLLOUT | EPOLLET | EPOLLRDHUP`, ожидающие операции хранятся в состоянии fd и выполняются по событию.
- [ ] **Step 3:** `scripts/test-linux.sh -p uniproxy-io` → PASS; `cargo test -p uniproxy-io` на macOS — по-прежнему PASS.
- [ ] **Step 4:** Commit `feat(io): epoll driver`.

### Task 5: `uniproxy-rt` — исполнитель и TCP

**Files:**
- Create: `crates/uniproxy-rt/Cargo.toml`, `src/lib.rs`, `src/exec.rs`, `src/net.rs`
- Test: `crates/uniproxy-rt/tests/net.rs`

**Interfaces:**
- Consumes: `Driver`, `Completion`, `Op`, `Sock`, `sock::*`, `BufPool`, `Buf`.
- Produces:
  - `rt::block_on<F: Future>(f: F) -> F::Output` — создаёт на текущем потоке исполнитель и драйвер; цикл: выполнить готовые задачи → `poll` драйвера (таймаут 0, если есть готовые задачи) → разбудить задачи по токенам.
  - `rt::spawn<F: Future<Output = ()> + 'static>(f: F) -> JoinHandle` (`!Send`, только внутри `block_on`); `JoinHandle::abort()`, дроп `JoinHandle` задачу не отменяет.
  - `rt::buf_pool() -> BufPool` — пул потока, буферы 16 КБ, кэш 4096.
  - `TcpListener::bind(addr: SocketAddr) -> io::Result<TcpListener>`, `TcpListener::from_sock(Sock) -> TcpListener`, `accept(&self) -> io::Result<(TcpStream, SocketAddr)>`, `local_addr()`.
  - `TcpStream::connect(addr: SocketAddr) -> io::Result<TcpStream>`, `recv(&self, buf: Buf) -> (io::Result<usize>, Buf)`, `send(&self, buf: Buf) -> (io::Result<usize>, Buf)`, `send_all(&self, buf: Buf) -> (io::Result<()>, Buf)`.
  - Дроп future `recv`/`send`/`accept`/`connect` до завершения вызывает `Driver::cancel`. Дроп `TcpStream` вызывает `deregister` и закрывает сокет.
  - Пробуждение задач — через `std::task::Wake` (безопасный код). Пробуждение из чужого потока кладёт id в общую очередь и вызывает `Notifier::notify`.

- [ ] **Step 1: Тесты**

```rust
#[test] fn echo_roundtrip() { block_on(async { /* listener, spawn эхо-цикл recv→send_all; клиент TcpStream::connect, send_all(b"hello"), recv → b"hello" */ }) }
#[test] fn hundred_concurrent_clients() { /* 100 клиентских задач по 1 КБ каждая, все получают свои данные */ }
#[test] fn dropped_recv_cancels_and_stream_still_works() { /* select-вручную: poll recv один раз и дроп; потом клиент пишет; новый recv получает данные; ни паники, ни потерянных байт */ }
#[test] fn late_completion_for_dropped_op_is_ignored() { /* 1000 раз: начать recv, дропнуть, затем записать данные; рантайм не паникует */ }
#[test] fn abort_stops_task() { /* spawn бесконечный accept; abort(); listener потом можно дропнуть */ }
#[test] fn wake_from_other_thread() { /* future с ручным waker; std::thread пробуждает через 50 мс; block_on возвращается */ }
```

- [ ] **Step 2:** `cargo test -p uniproxy-rt` → FAIL.
- [ ] **Step 3:** Реализовать. Задачи — в `Slab`. Токен — счётчик `u64` на поток (никогда не повторяется), соответствие токен → слот операции в `HashMap`; completion с неизвестным токеном отбрасывается.
- [ ] **Step 4:** PASS на macOS и в Linux.
- [ ] **Step 5:** Commit `feat(rt): local executor and tcp`.

### Task 6: `uniproxy-rt` — таймеры

**Files:**
- Create: `docs/learn/02-scheduler-and-timers.md`
- Create: `crates/uniproxy-rt/src/time.rs`
- Test: `crates/uniproxy-rt/tests/time.rs`

**Interfaces:**
- Produces: `rt::sleep(d: Duration) -> Sleep`, `rt::timeout<F: Future>(d: Duration, f: F) -> impl Future<Output = Result<F::Output, Elapsed>>`, `rt::now() -> Instant` (кэшируется на итерацию цикла, как `now_ms` у HAProxy). Таймаут ближайшего таймера передаётся в `Driver::poll`.

- [ ] **Step 1:** Прочитать `reference/haproxy/src/task.c`, `include/haproxy/task.h`, `doc/internals/api/scheduler.txt` (если есть), раздел про ebtree. Написать `docs/learn/02-scheduler-and-timers.md`: tasklets против tasks, как HAProxy хранит таймеры и почему в ebtree, что мы берём, а что нет.
- [ ] **Step 2: Тесты**

```rust
#[test] fn sleep_waits_at_least_duration() { /* sleep(50ms); elapsed >= 50ms && < 500ms */ }
#[test] fn timeout_fires_on_stuck_recv() { /* recv без данных, timeout 100ms → Err(Elapsed), за < 1 с */ }
#[test] fn timeout_passes_through_fast_result() { /* timeout(1s, ready(5)) → Ok(5) */ }
#[test] fn ten_thousand_timers_fire_in_order() { /* 10 000 sleep со случайными 0..200 мс; порядок срабатывания неубывающий по дедлайну */ }
#[test] fn dropped_sleep_does_not_wake_loop_later() { /* дропнуть sleep(10s); block_on завершается сразу */ }
```

- [ ] **Step 3:** FAIL → реализовать (`BinaryHeap` по дедлайну с ленивым удалением отменённых; колесо — позже по замерам) → PASS на обеих ОС.
- [ ] **Step 4:** Commit `feat(rt): timers`.

### Task 7: `uniproxy-rt` — `Runtime` на N потоков

**Files:**
- Create: `crates/uniproxy-rt/src/runtime.rs`, `src/channel.rs`
- Test: `crates/uniproxy-rt/tests/runtime.rs`

**Interfaces:**
- Consumes: `block_on`, `spawn`, `TcpListener::from_sock`, `Notifier`.
- Produces:
  - `Runtime::new(threads: usize) -> Runtime`; `Runtime::run<F, Fut>(self, f: F) -> io::Result<()>` где `F: Fn(ThreadCtx) -> Fut + Send + Sync + 'static`, `Fut: Future<Output = ()>`; блокирует до завершения всех потоков.
  - `ThreadCtx { pub index: usize, pub threads: usize }`.
  - `rt::channel::<T: Send>() -> (Sender<T>, Receiver<T>)`; `Sender: Send + Clone`, `send(&self, T)` будит поток получателя; `Receiver::recv(&self).await -> Option<T>` (`None`, когда все отправители дропнуты).
  - `Runtime::listen(&self, addr: SocketAddr) -> io::Result<SharedListener>`; `SharedListener: Send + Sync + Clone`; в потоке `shared.local(&ctx) -> LocalAccept`, `LocalAccept::accept().await -> io::Result<(TcpStream, SocketAddr)>`.
    Стратегия: Linux и FreeBSD — свой сокет с `SO_REUSEPORT` на каждый поток; macOS — поток 0 принимает и раздаёт `Sock` по кругу через `channel`.

- [ ] **Step 1: Тесты**

```rust
#[test] fn every_thread_runs_with_its_index() { /* 4 потока, каждый кладёт index в Mutex<Vec>; отсортировано == [0,1,2,3] */ }
#[test] fn channel_delivers_across_threads_and_wakes_receiver() { /* поток 0 шлёт 1000 чисел потоку 1; сумма совпадает */ }
#[test] fn channel_recv_returns_none_after_senders_dropped() {}
#[test] fn shared_listener_serves_all_connections() { /* 4 потока, эхо; 400 клиентов из std-потоков; все 400 получили эхо */ }
#[test] fn connections_spread_over_threads() { /* те же 400; каждый поток принял >= 1 соединение (счётчик на поток) */ }
```

- [ ] **Step 2:** FAIL → реализовать → PASS на обеих ОС.
- [ ] **Step 3:** Commit `feat(rt): multi-thread runtime`.

### Task 8: Стенд

**Files:**
- Create: `bench/README.md`, `bench/compose.yaml`, `bench/gen.py`, `bench/run.sh`
- Create: `bench/backend/nginx.conf` (ответ `/` 13 байт, `/64k` — файл 64 КБ, keep-alive, `worker_processes` по числу CPU бэкенда, `access_log off`)
- Create: `bench/proxies/haproxy/Dockerfile` (`haproxy:3.2`), `bench/proxies/haproxy/template.cfg`
- Create: `bench/results/.gitkeep`

**Interfaces:**
- Produces:
  - `python3 bench/gen.py --proxy haproxy --sites {1|500} --log {on|off} --out bench/.gen/haproxy.cfg`. Сайты `site{N}.test`, маршрутизация по Host через map, все бэкенды указывают на nginx. `.gen/` в `.gitignore`.
  - `bench/run.sh <proxy> [--duration 30] [--connections 256]` прогоняет: 1/500 сайтов × HTTP/1.1 (wrk `-t4 -c256`, Host из 500 сайтов по кругу через lua-скрипт wrk) × HTTP/2 h2c (h2load `-t4 -c256 -m10`) × 64 КБ; плюс 500 сайтов HTTP/1.1 с журналом; память — RSS прокси после прогона 500 сайтов (`docker stats --no-stream`).
  - Вывод: `bench/results/<YYYY-MM-DD>-<hostname>-<proxy>.md` — таблица в формате пользователя: запр./с, p99 для HTTP/1.1, память.
  - Контейнеры с `cpuset`: клиент, прокси, бэкенд на непересекающихся CPU (в README — как поменять под свой стенд).
  - Добавить прокси = создать `bench/proxies/<name>/` с Dockerfile и шаблоном и поддержать его в `gen.py`.

- [ ] **Step 1:** Прочитать `reference/haproxy/doc/configuration.txt` про `use_backend` с `map`, `option http-use-htx`, `log stdout`; составить `template.cfg` (`nbthread` = CPU прокси, `maxconn 100000`, `timeout` 30 с, `http-reuse always`, `option forwardfor` выключен в обоих прокси).
- [ ] **Step 2:** `python3 bench/gen.py --proxy haproxy --sites 500 --log off --out bench/.gen/haproxy.cfg && docker run --rm -v $PWD/bench/.gen:/c haproxy:3.2 haproxy -c -f /c/haproxy.cfg` → `Configuration file is valid`.
- [ ] **Step 3:** `bench/run.sh haproxy --duration 5` → файл результатов с ненулевыми значениями во всех ячейках, без ошибок wrk/h2load (non-2xx = 0).
- [ ] **Step 4:** Полный прогон `bench/run.sh haproxy`, закоммитить результат как опорный для этой машины. В README отметить, что на Docker Desktop для macOS цифры ниже, чем на стенде пользователя, и сравнивать надо только колонки одного прогона.
- [ ] **Step 5:** После прогона `docker compose -f bench/compose.yaml down -v`, убедиться, что `docker ps` пуст от контейнеров стенда.
- [ ] **Step 6:** Commit `feat(bench): haproxy baseline stand`.
