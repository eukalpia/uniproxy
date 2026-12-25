# Паритет UniProxy с HAProxy

<!-- Файл создан scripts/parity.py. Не редактировать вручную: правьте docs/parity-status.yaml. -->

Источник списка: `reference/haproxy/doc/configuration.txt` и `management.txt`. Статусы: `docs/parity-status.yaml`. Список ключевых слов получен из документации HAProxy автоматически; статусы проставлены вручную по коду репозитория.

## Сводка

Прогресс: готово = 1, частично = 0.5, заменено = 1, н/п не учитывается. Знаменатель — всё, кроме н/п.

| Раздел | Всего | Готово | Частично | Заменено | Н/П | Todo | Прогресс |
|---|---:|---:|---:|---:|---:|---:|---:|
| Глобальная секция (3.x) | 319 | 72 | 23 | 26 | 110 | 88 | 52.4% |
| Ключевые слова proxy (4.1 / 4.2) | 201 | 88 | 50 | 11 | 4 | 48 | 62.9% |
| Действия правил (4.3 / 4.4) | 82 | 52 | 8 | 4 | 4 | 14 | 76.9% |
| Опции bind (5.1) | 82 | 40 | 10 | 5 | 8 | 19 | 67.6% |
| Опции server и default-server (5.2) | 129 | 83 | 17 | 2 | 5 | 22 | 75.4% |
| Секция resolvers (5.3.2) | 7 | 3 | 3 | 1 | 0 | 0 | 78.6% |
| Кеш (6.2) | 7 | 5 | 1 | 0 | 0 | 1 | 78.6% |
| Флаги ACL (7.1) | 7 | 5 | 2 | 0 | 0 | 0 | 85.7% |
| Методы сопоставления ACL, -m (7.1.x) | 11 | 11 | 0 | 0 | 0 | 0 | 100.0% |
| Конвертеры (7.3.1) | 181 | 168 | 2 | 0 | 2 | 9 | 94.4% |
| Выборки: внутреннее состояние (7.3.2) | 62 | 49 | 2 | 0 | 0 | 11 | 80.6% |
| Выборки: уровень 4 (7.3.3) | 239 | 182 | 54 | 0 | 1 | 2 | 87.8% |
| Выборки: уровень 5 (7.3.4) | 116 | 70 | 8 | 0 | 26 | 12 | 82.2% |
| Выборки: буфер, уровень 6 (7.3.5) | 32 | 23 | 3 | 0 | 0 | 6 | 76.6% |
| Выборки: HTTP, уровень 7 (7.3.6) | 97 | 88 | 6 | 0 | 0 | 3 | 93.8% |
| Выборки: для разработчиков (7.3.7) | 14 | 0 | 0 | 0 | 0 | 14 | 0.0% |
| Предопределённые ACL (7.4) | 23 | 22 | 0 | 0 | 0 | 1 | 95.7% |
| Псевдонимы log-format, % (8.2.6) | 65 | 57 | 7 | 0 | 0 | 1 | 93.1% |
| Фильтры (9.x) | 21 | 4 | 0 | 0 | 0 | 17 | 19.0% |
| FastCGI-приложения (10.x) | 13 | 9 | 1 | 3 | 0 | 0 | 96.2% |
| Параметры FastCGI по умолчанию (10.2) | 19 | 19 | 0 | 0 | 0 | 0 | 100.0% |
| Stick-таблицы (11.1) | 44 | 20 | 23 | 1 | 0 | 0 | 73.9% |
| Секция peers (11.2) | 11 | 2 | 9 | 0 | 0 | 0 | 59.1% |
| Секция traces (12.1) | 2 | 0 | 0 | 0 | 0 | 2 | 0.0% |
| Секция userlist (12.2) | 3 | 2 | 0 | 1 | 0 | 0 | 100.0% |
| Секция mailers (12.3) | 3 | 2 | 1 | 0 | 0 | 0 | 83.3% |
| Секция http-errors (12.4) | 2 | 2 | 0 | 0 | 0 | 0 | 100.0% |
| Секция ring (12.5) | 9 | 7 | 2 | 0 | 0 | 0 | 88.9% |
| Секция log-forward (12.6) | 10 | 6 | 3 | 0 | 1 | 0 | 83.3% |
| Хранилище сертификатов (12.7) | 19 | 3 | 4 | 0 | 0 | 12 | 26.3% |
| Секция acme (12.8) | 19 | 2 | 5 | 0 | 0 | 12 | 23.7% |
| Секция healthcheck (12.9) | 21 | 13 | 6 | 0 | 0 | 2 | 76.2% |
| HTTP hardening (12.10) | 1 | 0 | 0 | 1 | 0 | 0 | 100.0% |
| Команды runtime API (management 9.3) | 154 | 51 | 62 | 0 | 9 | 32 | 56.6% |
| Команды master CLI (management 9.4.1) | 10 | 0 | 0 | 0 | 0 | 10 | 0.0% |
| **Итого** | **2035** | **1160** | **312** | **55** | **170** | **338** | **73.5%** |

## Обозначения статусов

- `done` — реализовано и покрыто тестом (имя теста в колонке «Наш эквивалент»).
- `partial` — реализована часть поведения; в примечании написано, чего не хватает.
- `replaced` — осознанно заменено другим решением; в колонке указано чем.
- `n/a` — неприменимо: ОС-специфика или проприетарная библиотека; причина в примечании.
- `todo` — не реализовано. Всё, что не записано в `docs/parity-status.yaml`, имеет статус `todo`.

## Глобальная секция (3.x)

Раздел HAProxy: 3.x. Ключ категории: `global`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `51degrees-allow-unmatched` | 3.x (стр. 1802) | n/a | нет | 51Degrees — проприетарная библиотека; вне scope |
| `51degrees-cache-size` | 3.x (стр. 1803) | n/a | нет | 51Degrees — проприетарная библиотека; вне scope |
| `51degrees-data-file` | 3.x (стр. 1804) | n/a | нет | 51Degrees — проприетарная библиотека; вне scope |
| `51degrees-difference` | 3.x (стр. 1805) | n/a | нет | 51Degrees — проприетарная библиотека; вне scope |
| `51degrees-drift` | 3.x (стр. 1806) | n/a | нет | 51Degrees — проприетарная библиотека; вне scope |
| `51degrees-property-name-list` | 3.x (стр. 1807) | n/a | нет | 51Degrees — проприетарная библиотека; вне scope |
| `51degrees-property-separator` | 3.x (стр. 1808) | n/a | нет | 51Degrees — проприетарная библиотека; вне scope |
| `51degrees-use-performance-graph` | 3.x (стр. 1809) | n/a | нет | 51Degrees — проприетарная библиотека; вне scope |
| `51degrees-use-predictive-graph` | 3.x (стр. 1810) | n/a | нет | 51Degrees — проприетарная библиотека; вне scope |
| `acceptable-http-request-violations` | 3.x (стр. 1811) | replaced | crates/uniproxy-h1: строгий парсер; тест smuggling_attempts_are_rejected_before_reaching_the_backend | режимов приёма нарушений нет: нарушения отвергаются всегда |
| `acceptable-http-response-violations` | 3.x (стр. 1812) | replaced | crates/uniproxy-h1: строгий парсер ответов | режимов приёма нарушений нет: нарушения отвергаются всегда |
| `acme.scheduler` | 3.x (стр. 1813) | todo |  |  |
| `ca-base` | 3.x (стр. 1814) | done | crates/uniproxy-import/src/bases.rs (apply_ca); тесты tests/bases.rs ca_base_is_put_in_front_of_a_relative_ca_file, an_absolute_ca_file_ignores_ca_base, a_server_has_its_own_lists_versions_and_files | ca-file и crl-file строк bind и server |
| `chroot` | 3.x (стр. 1815) | partial | run.chroot -> crates/uniproxy-io/src/privs.rs; тесты as_root_the_groups_of_the_user_are_found_with_a_chroot, chroot_is_run_chroot_and_a_required_verification_is_silent | auto и opportunistic не переносятся |
| `cluster-secret` | 3.x (стр. 1816) | todo |  |  |
| `cpu-affinity` | 3.x (стр. 1817) | todo |  |  |
| `cpu-map` | 3.x (стр. 1818) | partial | run.cpu_map: auto -> crates/uniproxy-io/src/lib.rs (pin_current_thread), crates/uniproxy/src/main.rs; тест cpu_map_auto_pins_each_runtime_thread_to_its_cpu (Linux) | только auto: поток i на i-й разрешённый CPU; карт группа-CPU как в HAProxy нет; вне Linux игнорируется |
| `cpu-policy` | 3.x (стр. 1819) | todo |  |  |
| `cpu-set` | 3.x (стр. 1820) | todo |  |  |
| `crt-base` | 3.x (стр. 1821) | partial | crates/uniproxy-import/src/certstore.rs (global_crt_base, apply); тест global_crt_base_starts_the_relative_crt_paths (crates/uniproxy-import/tests/store_acme.rs) | относительный путь идёт от каталога конфига UniProxy, а HAProxy — от текущего каталога; у crt-store свой crt-base, глобальный на его записи не действует |
| `daemon` | 3.x (стр. 1822) | replaced | нет демонизации: crates/uniproxy/src/supervisor.rs (мастер на переднем плане), run.pidfile | демонизацию делает systemd или контейнер; для этого HAProxy daemon не нужен |
| `default-path` | 3.x (стр. 1823) | partial | crates/uniproxy-import/src/bases.rs (global); тесты: tests/bases.rs default_path_origin_is_the_base_of_ca_files_too, default_path_parent_is_a_warning_not_an_error | current и config — как у UniProxy: относительные пути от каталога конфига; origin DIR ставит базу для crt, ca и key; parent — предупреждение, не переносится |
| `description` | 3.x (стр. 1824) | done | run.description -> crates/uniproxy-config/src/decode/global.rs (run), crates/uniproxy-admin/src/api/mod.rs (show info), ui/app.js (заголовок); тесты: uniproxy/tests/run_identity.rs show_info_names_the_node_and_describes_it, uniproxy-config/tests/run_identity.rs, uniproxy-import/tests/bases.rs node_and_description_become_run_settings | в show info и на странице статистики; в журнале не выводится (HAProxy тоже) |
| `deviceatlas-json-file` | 3.x (стр. 1825) | n/a | нет | определение устройств через проприетарную библиотеку DeviceAtlas; вне scope |
| `deviceatlas-log-level` | 3.x (стр. 1826) | n/a | нет | DeviceAtlas — проприетарная библиотека; вне scope |
| `deviceatlas-properties-cookie` | 3.x (стр. 1827) | n/a | нет | DeviceAtlas — проприетарная библиотека; вне scope |
| `deviceatlas-separator` | 3.x (стр. 1828) | n/a | нет | DeviceAtlas — проприетарная библиотека; вне scope |
| `dns-accept-family` | 3.x (стр. 1829) | todo |  |  |
| `expose-deprecated-directives` | 3.x (стр. 1830) | n/a | нет: устаревших директив в конфиге нет (строгая схема) | ключи, которых нет в схеме, отвергаются |
| `expose-experimental-directives` | 3.x (стр. 1831) | n/a | нет: экспериментальных директив нет (строгая схема) | ключи, которых нет в схеме, отвергаются |
| `external-check` | 3.x (стр. 1832) | todo |  |  |
| `filter-api` | 3.x (стр. 1833) | todo |  |  |
| `fd-hard-limit` | 3.x (стр. 1834) | done | run.open_files_hard -> crates/uniproxy-io/src/rlimit.rs; тест: uniproxy-import tests/process_keys.rs ulimit_n_fd_hard_limit_and_strict_limits_come_across | жёсткий предел; повысить его без root нельзя, это ошибка системы |
| `gid` | 3.x (стр. 1835) | done | run.group; импортёр: crates/uniproxy-import/src/interp/process.rs; тест: uniproxy-import tests/process_keys.rs uid_and_gid_take_numbers | синоним group |
| `grace` | 3.x (стр. 1836) | n/a | нет | устаревшая директива: задержка перед мягкой остановкой по SIGUSR1. У UniProxy SIGUSR1 запрашивает у рабочего его состояние (см. server_state), мягкая остановка по этому сигналу не делается; импорт предупреждает |
| `group` | 3.x (стр. 1837) | done | run.group -> crates/uniproxy-io/src/privs.rs; импортёр: crates/uniproxy-import/src/interp/process.rs; тесты: uniproxy-import tests/process_keys.rs user_and_group_become_the_account_of_the_process, uniproxy tests/run_identity.rs numeric_user_and_group_pass_the_check | имя или числовой gid |
| `h1-accept-payload-with-any-method` | 3.x (стр. 1838) | todo |  |  |
| `h1-case-adjust` | 3.x (стр. 1839) | todo |  |  |
| `h1-case-adjust-file` | 3.x (стр. 1840) | todo |  |  |
| `h1-do-not-close-on-insecure-transfer-encoding` | 3.x (стр. 1841) | todo |  |  |
| `h2-workaround-bogus-websocket-clients` | 3.x (стр. 1842) | done | limits.http2.websocket: false (crates/uniproxy-config/src/model/http2.rs, crates/uniproxy-http/src/h2/{settings,extended}.rs); crates/uniproxy-import/src/interp/tune.rs, emit/limits.rs; тесты: uniproxy-http tests/websocket.rs it_can_be_switched_off, a_stream_of_http2_is_a_websocket; uniproxy-import tests/tune_h2.rs websocket_over_http2_can_be_switched_off | SETTINGS_ENABLE_CONNECT_PROTOCOL не объявляется, браузер открывает для WebSocket соединение HTTP/1.1 |
| `hard-stop-after` | 3.x (стр. 1843) | done | run.hard_stop_after -> crates/uniproxy/src/main.rs (HARD_STOP, поток сигналов); тест hard_stop_after_cuts_a_long_request |  |
| `harden.reject-privileged-ports.tcp` | 3.x (стр. 1844) | todo |  |  |
| `harden.reject-privileged-ports.quic` | 3.x (стр. 1845) | todo |  |  |
| `insecure-fork-wanted` | 3.x (стр. 1846) | todo |  |  |
| `insecure-setuid-wanted` | 3.x (стр. 1847) | todo |  |  |
| `issuers-chain-path` | 3.x (стр. 1848) | partial | crates/uniproxy-import/src/lib.rs (global_directive): ошибка с номером строки; тест tests/cert_files.rs issuers_chain_path_is_an_error_with_its_line | UniProxy не достраивает цепочку из каталога: без промежуточных сертификатов в файле клиенты не пройдут проверку. Импорт — ошибка, чтобы это не осталось тихо. Полная цепочка в файле работает |
| `jwt.allow_none_alg` | 3.x (стр. 1849) | todo |  |  |
| `jwt.decrypt_alg_list` | 3.x (стр. 1850) | todo |  |  |
| `jwt.decrypt_enc_list` | 3.x (стр. 1851) | todo |  |  |
| `key-base` | 3.x (стр. 1852) | done | crates/uniproxy-import/src/certstore.rs (load, store_line) -> tls.certs {cert, key}; тесты: tests/cert_files.rs a_crt_store_key_elsewhere_in_a_set_is_a_pair_of_tls_certs, tests/bases.rs key_base_accepts_a_relative_key_that_sits_next_to_the_certificate; uniproxy/tests/cert_pairs.rs a_key_in_another_file_is_served_with_its_certificate | key-base задаёт каталог относительного ключа crt-store; ключ в другом месте становится парой {cert, key}. Ключ, не подходящий сертификату, — ошибка запуска с именами обоих файлов |
| `limited-quic` | 3.x (стр. 1853) | n/a | crates/uniproxy-import/src/interp/quic.rs (global), crates/uniproxy-import/tests/quic.rs: limited_quic_is_nothing | нужен только OpenSSL без QUIC (USE_QUIC_OPENSSL_COMPAT); QUIC даёт rustls, импорт молча принимает |
| `localpeer` | 3.x (стр. 1854) | partial | импорт: crates/uniproxy-import/src/peers.rs (localpeer); тест the_local_member_can_take_the_bind_address | имя задаётся в секции peers (localpeer); глобального localpeer и флага -L нет |
| `log` | 3.x (стр. 1855) | partial | log.access -> crates/uniproxy-log; log.targets -> crates/uniproxy-syslog; тест access_log_records_each_request_and_escapes_paths, udp_target_on_localhost_gets_an_rfc3164_line | stdout, stderr, файл или только цели syslog и ring@ (буфер из rings); формат: default, json, httplog, clf или строка log-format; разбор по сайтам есть; log-profile не сделан |
| `log-send-hostname` | 3.x (стр. 1856) | done | log.send_hostname -> crates/uniproxy-config/src/decode/log.rs, crates/uniproxy/src/services.rs (logger), crates/uniproxy-log/src/lib.rs (system_hostname); тесты udp_target_on_localhost_gets_an_rfc3164_line, global_log_send_hostname_with_name_is_that_name, send_hostname_defaults_to_run_node_or_system_and_takes_off_or_a_name | как в HAProxy, имя из параметра; без параметра — run.node, иначе имя машины; значения default и off — зарезервированы и не могут быть именем узла |
| `log-tag` | 3.x (стр. 1857) | replaced | log.tag -> crates/uniproxy-config/src/decode/log.rs (LOG_KEYS), crates/uniproxy/src/services.rs (logger); тест log_tag_with_bad_characters_is_error | тег syslog, задаётся в log.tag; на уровне секции тега пока нет |
| `lua-load` | 3.x (стр. 1858) | n/a | нет | Lua не входит в план: скриптинг будет на WASM (отдельная функция, а не паритет с Lua) |
| `lua-load-per-thread` | 3.x (стр. 1859) | n/a | нет | Lua не входит в план: скриптинг будет на WASM (отдельная функция, а не паритет с Lua) |
| `lua-prepend-path` | 3.x (стр. 1860) | n/a | нет | Lua не входит в план: скриптинг будет на WASM (отдельная функция, а не паритет с Lua) |
| `max-threads-per-group` | 3.x (стр. 1861) | n/a | нет | группы потоков не используются: один уровень потоков (--threads) |
| `mworker-max-reloads` | 3.x (стр. 1862) | partial | run.mworker_max_reloads -> crates/uniproxy/src/supervisor.rs (reload count, SIGKILL); тест crates/uniproxy/tests/shutdown.rs a_worker_that_outlives_the_reload_limit_is_killed | старому процессу при замене посылается SIGTERM как мягкое завершение (соединения дорабатывают до hard_stop_after); HAProxy после N перезагрузок шлёт ему SIGTERM, у нас это SIGKILL. 0 здесь — без предела, в HAProxy 0 значит каждый раз. Импорт переносит значение. |
| `nbthread` | 3.x (стр. 1863) | replaced | crates/uniproxy/src/main.rs: --threads (по умолчанию available_parallelism) | поток на ядро без ручной настройки; отдельного nbthread нет |
| `node` | 3.x (стр. 1864) | done | run.node -> crates/uniproxy-config/src/decode/global.rs (run), crates/uniproxy-admin/src/api/mod.rs (show info), uniproxy-log syslog_targets_as (имя узла в заголовке syslog); тесты: uniproxy/tests/run_identity.rs, uniproxy-log/tests/syslog.rs the_hostname_of_the_header_is_the_one_given | по умолчанию имя машины, как в HAProxy; в syslog-заголовке заменяет имя машины |
| `numa-cpu-mapping` | 3.x (стр. 1865) | n/a | нет | NUMA-привязка — ОС-специфика (Linux), вне текущего scope |
| `ocsp-update.disable` | 3.x (стр. 1866) | todo |  |  |
| `ocsp-update.maxdelay` | 3.x (стр. 1867) | todo |  |  |
| `ocsp-update.mindelay` | 3.x (стр. 1868) | todo |  |  |
| `ocsp-update.httpproxy` | 3.x (стр. 1869) | todo |  |  |
| `ocsp-update.mode` | 3.x (стр. 1870) | todo |  |  |
| `on-unreliable-rules` | 3.x (стр. 1871) | todo |  |  |
| `pidfile` | 3.x (стр. 1872) | done | run.pidfile -> crates/uniproxy/src/main.rs (write_pidfile), crates/uniproxy/src/supervisor.rs; тест pidfile_holds_the_master_pid_and_is_removed_at_exit |  |
| `pp2-never-send-local` | 3.x (стр. 1873) | todo |  |  |
| `presetenv` | 3.x (стр. 1874) | replaced | crates/uniproxy-import/src/env.rs (preset), sections.rs; тест: tests/env.rs presetenv_keeps_a_value_that_is_already_set | UniProxy не меняет своё окружение: переменные задаёт запуск (systemd, shell); импортёр применяет директиву при чтении файла, как HAProxy |
| `prealloc-fd` | 3.x (стр. 1875) | n/a | импорт: предупреждение (crates/uniproxy-import/src/lib.rs); тест crates/uniproxy-import/tests/process_keys.rs (prealloc_fd_and_no_memory_trimming_are_warnings_not_errors) | предвыделение дескрипторов ядра под HAProxy; UniProxy открывает дескрипторы по мере надобности, это только настройка скорости |
| `resetenv` | 3.x (стр. 1876) | replaced | crates/uniproxy-import/src/env.rs (reset), sections.rs; тест: tests/env.rs resetenv_with_no_names_clears_everything_set_before_it | UniProxy не меняет своё окружение: переменные задаёт запуск (systemd, shell); импортёр применяет директиву при чтении файла, как HAProxy |
| `set-dumpable` | 3.x (стр. 1877) | n/a | нет | prctl(PR_SET_DUMPABLE) — Linux-специфика |
| `set-var` | 3.x (стр. 1878) | done | set_vars[].expr -> crates/uniproxy-core/src/global_vars.rs; тесты: uniproxy-core tests/global_vars.rs a_variable_can_be_made_of_those_before_it_and_of_the_process, an_expression_that_reads_a_request_is_an_error_at_load; uniproxy tests/global_vars.rs; uniproxy-import tests/global_vars.rs | Только proc. Выборка, которой нужен запрос, соединение или сервер, — ошибка при загрузке |
| `setenv` | 3.x (стр. 1879) | replaced | crates/uniproxy-import/src/env.rs, sections.rs (apply_env_directive), lexer.rs (подстановка ${VAR}); тесты: tests/env.rs setenv_is_seen_by_the_lines_after_it, a_line_before_setenv_keeps_the_default | UniProxy не меняет своё окружение: переменные задаёт запуск (systemd, shell); импортёр применяет директиву при чтении файла, как HAProxy |
| `ssl-default-bind-ciphers` | 3.x (стр. 1880) | done | crates/uniproxy-import/src/interp/tls_defaults.rs, crates/uniproxy-import/src/interp/tls_lists.rs; тесты a_line_has_its_own_lists_or_the_default_ones, cipher_lists_are_read_as_openssl_reads_them, no_cipher_left_is_an_error_with_its_line | для bind без своего списка |
| `ssl-default-bind-ciphersuites` | 3.x (стр. 1881) | done | crates/uniproxy-import/src/interp/tls_defaults.rs, crates/uniproxy-import/src/interp/tls_lists.rs; тест ciphersuites_alone_keep_every_tls12_suite_and_take_the_given_tls13_ones | для bind без своего списка |
| `ssl-default-bind-client-sigalgs` | 3.x (стр. 1882) | partial | uniproxy-import/src/interp/tls_defaults.rs (lists); тест uniproxy-import tests/tls_lists.rs sigalgs_in_the_defaults_apply_to_a_bind_and_a_server_without_their_own | как bind/client-sigalgs |
| `ssl-default-bind-curves` | 3.x (стр. 1883) | done | crates/uniproxy-import/src/interp/tls_defaults.rs, crates/uniproxy-import/src/interp/tls_lists.rs; тест curves_keep_the_known_ones_under_their_canonical_names | для bind без своего списка |
| `ssl-default-bind-options` | 3.x (стр. 1884) | partial | ssl-default-bind-options -> crates/uniproxy-import/src/interp/tls_defaults.rs (bind_options), interp/bind_opts.rs (take_defaults); тесты no_tlsv13_in_the_defaults_caps_every_listener_at_tls12, a_bind_line_keeps_its_own_version_setting_over_the_default, a_force_of_sslv3_or_tls11_in_the_defaults_is_an_error_with_its_line, default_bind_options_do_not_touch_a_plain_bind_without_ssl | ssl-min-ver, ssl-max-ver, no-tlsv12/13, force-tlsv12/13, no-tls-tickets, strict-sni, prefer-client-ciphers (порядок клиента); force-sslv3/tlsv10/tlsv11 — ошибка |
| `ssl-default-bind-sigalgs` | 3.x (стр. 1885) | partial | uniproxy-import/src/interp/tls_defaults.rs (lists); тест uniproxy-import tests/tls_defaults.rs a_bad_sigalg_in_the_defaults_is_an_error_with_its_line, tests/tls_lists.rs sigalgs_in_the_defaults_apply_to_a_bind_and_a_server_without_their_own | как bind/sigalgs для bind без своего списка |
| `ssl-default-server-ciphers` | 3.x (стр. 1886) | done | crates/uniproxy-import/src/interp/tls_defaults.rs, crates/uniproxy-import/src/interp/tls_lists.rs; тесты server_defaults_reach_the_route_of_the_tls_servers, a_server_has_its_own_lists_versions_and_files | для server без своего списка |
| `ssl-default-server-ciphersuites` | 3.x (стр. 1887) | done | crates/uniproxy-import/src/interp/tls_defaults.rs, crates/uniproxy-import/src/interp/tls_lists.rs; тест server_defaults_reach_the_route_of_the_tls_servers | для server без своего списка |
| `ssl-default-server-client-sigalgs` | 3.x (стр. 1888) | partial | uniproxy-import/src/interp/tls_defaults.rs (lists); тест uniproxy-import tests/tls_defaults.rs a_bad_sigalg_in_the_defaults_is_an_error_with_its_line | как server/client-sigalgs |
| `ssl-default-server-curves` | 3.x (стр. 1889) | done | crates/uniproxy-import/src/interp/tls_defaults.rs, crates/uniproxy-import/src/interp/tls_lists.rs; тест server_defaults_reach_the_route_of_the_tls_servers | для server без своего списка |
| `ssl-default-server-options` | 3.x (стр. 1890) | partial | ssl-default-server-options -> crates/uniproxy-import/src/interp/tls_defaults.rs (server_options), routes/backend.rs; тесты server_no_tls_tickets_turns_resumption_off_with_a_warning, a_server_without_ssl_is_not_changed_by_the_defaults, force_of_tls11_for_servers_is_an_error | no-tlsv12/13, force-tlsv12/13, ssl-min-ver, ssl-max-ver; no-tls-tickets выключает возобновление сессий к серверам целиком (rustls не отключает билеты отдельно); renegotiate — предупреждение; собственная строка server имеет приоритет на версии, а не в сочетании с default |
| `ssl-default-server-sigalgs` | 3.x (стр. 1891) | partial | uniproxy-import/src/interp/tls_defaults.rs (lists); тест uniproxy-import tests/tls_lists.rs sigalgs_in_the_defaults_apply_to_a_bind_and_a_server_without_their_own | как server/sigalgs |
| `ssl-dh-param-file` | 3.x (стр. 1892) | replaced | crates/uniproxy-tls: rustls, только ECDHE | DH-параметры не нужны: rustls согласует только ECDHE |
| `ssl-propquery` | 3.x (стр. 1893) | n/a | нет (TLS на rustls) | свойства OpenSSL — не применимо к rustls |
| `ssl-provider` | 3.x (стр. 1894) | n/a | нет (TLS на rustls) | провайдер OpenSSL — не применимо к rustls |
| `ssl-provider-path` | 3.x (стр. 1895) | n/a | нет (TLS на rustls) | путь к провайдеру OpenSSL — не применимо |
| `ssl-security-level` | 3.x (стр. 1896) | n/a | нет (TLS на rustls) | уровень безопасности OpenSSL — не применимо |
| `ssl-server-verify` | 3.x (стр. 1897) | replaced | backend_tls.verify -> crates/uniproxy-config/src/model.rs (BackendTls); проверка бэкенда по умолчанию включена | ssl-server-verify (none\|required) задаёт то же, что backend_tls.verify: false\|true |
| `ssl-skip-self-issued-ca` | 3.x (стр. 1898) | n/a | нет (TLS на rustls) | параметр OpenSSL — не применимо |
| `stats` | 3.x (стр. 1899) | todo |  |  |
| `stats-file` | 3.x (стр. 1900) | todo |  |  |
| `strict-limits` | 3.x (стр. 1901) | done | run.strict_limits -> crates/uniproxy/src/open_files.rs; тесты: a_refused_open_files_limit_stops_the_start_only_when_strict, connections_that_have_no_room_under_the_limit_on_open_files_are_not_taken (crates/uniproxy/tests/run_identity.rs) | true: лимит, который система отказала выставить, — ошибка запуска; иначе заметка в журнале |
| `uid` | 3.x (стр. 1902) | done | run.user; импортёр: crates/uniproxy-import/src/interp/process.rs; тест: uniproxy-import tests/process_keys.rs uid_and_gid_take_numbers | синоним user |
| `ulimit-n` | 3.x (стр. 1903) | done | run.max_open_files -> crates/uniproxy-io/src/rlimit.rs (set_open_files), crates/uniproxy/src/open_files.rs; тесты: uniproxy-io rlimit::tests::keeping_the_current_limits_succeeds, uniproxy tests/run_identity.rs a_refused_open_files_limit_stops_the_start_only_when_strict; uniproxy-import tests/process_keys.rs ulimit_n_fd_hard_limit_and_strict_limits_come_across | мягкий предел RLIMIT_NOFILE; без ключа поднимается сам под limits.max_connections, а если система не даёт, уменьшается число соединений; жёсткий предел — fd-hard-limit |
| `unix-bind` | 3.x (стр. 1904) | replaced | listen.*.mode, user, group -> crates/uniproxy-config/src/decode/listen_opts.rs; импорт: crates/uniproxy-import/src/interp/place.rs; тест unix_bind_completes_the_unix_sockets_only | общих умолчаний нет: импортёр дописывает prefix, mode, user и group каждому unix-сокету, у которого их нет |
| `unsetenv` | 3.x (стр. 1905) | replaced | crates/uniproxy-import/src/env.rs (unset), sections.rs; тест: tests/env.rs unsetenv_removes_the_variable_for_the_lines_after_it | UniProxy не меняет своё окружение: переменные задаёт запуск (systemd, shell); импортёр применяет директиву при чтении файла, как HAProxy |
| `user` | 3.x (стр. 1906) | done | run.user -> crates/uniproxy-io/src/privs.rs (lookup_user: имя или число), импортёр: crates/uniproxy-import/src/interp/process.rs; тесты: uniproxy-import tests/process_keys.rs user_and_group_become_the_account_of_the_process, a_bad_account_name_is_an_error_at_its_line; uniproxy tests/run_identity.rs numeric_user_and_group_pass_the_check | имя или числовой uid; смена пользователя после открытия портов — как у run.user |
| `worker-id` | 3.x (стр. 1907) | todo |  |  |
| `wurfl-cache-size` | 3.x (стр. 1908) | n/a | нет | WURFL — проприетарная библиотека определения устройств; вне scope |
| `wurfl-data-file` | 3.x (стр. 1909) | n/a | нет | WURFL — проприетарная библиотека определения устройств; вне scope |
| `wurfl-information-list` | 3.x (стр. 1910) | n/a | нет | WURFL — проприетарная библиотека определения устройств; вне scope |
| `wurfl-information-list-separator` | 3.x (стр. 1911) | n/a | нет | WURFL — проприетарная библиотека определения устройств; вне scope |
| `busy-polling` | 3.x (стр. 1914) | n/a | нет | SO_BUSY_POLL — Linux-специфика |
| `max-spread-checks` | 3.x (стр. 1915) | done | limits.max_spread_checks -> crates/uniproxy-core/src/health/spread.rs (first_span), health.rs (run_checks); тест crates/uniproxy/tests/spread.rs max_spread_checks_brings_the_first_checks_together | начальные проверки лежат в пределах наименьшего интервала (с разбросом spread-checks) и не дальше max-spread-checks |
| `maxcompcpuusage` | 3.x (стр. 1916) | done | limits.max_compression_cpu -> crates/uniproxy-rt/src/overload.rs (idle_here), crates/uniproxy-http/src/exchange/compress.rs; тест the_idle_part_of_a_loop_is_measured | занятость потока за последние полсекунды; сверх предела новые ответы уходят несжатыми |
| `maxcomprate` | 3.x (стр. 1917) | done | limits.max_compression_rate -> crates/uniproxy-core/src/gate.rs, crates/uniproxy-http/src/exchange/compress.rs; тесты above_the_rate_nothing_is_compressed, what_is_compressed_is_counted_in_bytes | сверх предела новые ответы уходят несжатыми; уровень начатого сжатия не снижается |
| `maxconn` | 3.x (стр. 1918) | done | limits.max_connections: пауза приёма на лимите; тест http_connection_limit_holds_excess_clients_until_a_slot_frees |  |
| `maxconnrate` | 3.x (стр. 1919) | done | limits.max_connections_per_second -> crates/uniproxy-core/src/gate.rs; тесты connections_that_come_too_fast_wait, every_rate_has_its_own_clients, rates_of_the_process_become_limits | лишние клиенты ждут, а не отбрасываются, как в HAProxy |
| `maxpipes` | 3.x (стр. 1920) | n/a | нет | копирование в user space: splice и zero-copy не используются (см. nosplice) |
| `maxsessrate` | 3.x (стр. 1921) | done | limits.max_sessions_per_second -> crates/uniproxy-core/src/gate.rs; тесты the_unwelcome_do_not_use_up_the_sessions, every_rate_has_its_own_clients | считаются соединения, которые пропустили правила connection |
| `maxsslconn` | 3.x (стр. 1922) | partial | limits.max_tls_connections -> crates/uniproxy-core/src/gate.rs; тест clients_with_tls_have_a_limit_of_their_own | считаются только соединения клиентов; TLS к серверам в предел не входит |
| `maxsslrate` | 3.x (стр. 1923) | done | limits.max_tls_per_second -> crates/uniproxy-core/src/gate.rs; тест every_rate_has_its_own_clients | считается до рукопожатия, как в HAProxy |
| `maxzlibmem` | 3.x (стр. 1924) | replaced | limits.max_compressions: число одновременных сжатий; crates/uniproxy-import/src/emit/limits.rs; тест rates_of_the_process_become_limits | память на одно сжатие известна (около 300 КиБ), поэтому предел задаётся числом ответов; импортёр переводит мегабайты в число |
| `no-memory-trimming` | 3.x (стр. 1925) | n/a | импорт: предупреждение (crates/uniproxy-import/src/lib.rs); тест crates/uniproxy-import/tests/process_keys.rs (prealloc_fd_and_no_memory_trimming_are_warnings_not_errors) | возврат памяти системе у HAProxy; у UniProxy память освобождается средствами Rust, отдельной настройки нет |
| `noepoll` | 3.x (стр. 1926) | n/a | crates/uniproxy-io: poller выбирается автоматически (kqueue, epoll) | ручной выбор poller не нужен |
| `noevports` | 3.x (стр. 1927) | n/a | crates/uniproxy-io: poller выбирается автоматически | event ports (Solaris) не поддерживаются |
| `nogetaddrinfo` | 3.x (стр. 1928) | n/a | нет (адреса резолвит std) | переключатель внутреннего резолвера HAProxy |
| `nokqueue` | 3.x (стр. 1929) | n/a | crates/uniproxy-io: kqueue используется автоматически | ручное отключение kqueue не нужно |
| `noktls` | 3.x (стр. 1930) | n/a | нет (kTLS не используется) | kTLS — ОС-специфичная функция ядра |
| `nopoll` | 3.x (стр. 1931) | n/a | crates/uniproxy-io: poller выбирается автоматически | poll-бэкенд не используется |
| `noreuseport` | 3.x (стр. 1932) | replaced | crates/uniproxy-io/src/sock.rs (SO_REUSEPORT / SO_REUSEPORT_LB на каждом слушателе потока); импортёр: crates/uniproxy-import/src/interp/process.rs | каждый поток принимает со своего сокета, ядро распределяет соединения; общего сокета с выключенным reuseport нет |
| `nosplice` | 3.x (стр. 1933) | n/a | crates/uniproxy-core/src/pipe.rs: копирование в user space | splice(2) — Linux-специфика, отключать нечего |
| `profiling.memory` | 3.x (стр. 1934) | todo |  |  |
| `profiling.tasks` | 3.x (стр. 1935) | todo |  |  |
| `server-state-base` | 3.x (стр. 1936) | replaced | server_state.file: импортёр склеивает server-state-base и server-state-file (crates/uniproxy-import/src/server_state.rs); тест the_state_file_is_joined_with_its_base_and_is_only_read | отдельного ключа нет: путь уже склеен; относительный путь — от каталога конфигурации, как у всех путей UniProxy (HAProxy — от текущего каталога) |
| `server-state-file` | 3.x (стр. 1937) | done | server_state.file -> crates/uniproxy/src/server_state.rs, supervisor.rs (запись мастером), lifecycle.rs (ответ рабочего), uniproxy-io/src/link.rs; тесты crates/uniproxy/tests/server_state.rs: weight_drain_maint_and_an_address_set_by_the_api_survive_a_reload, the_admin_state_of_each_disabled_and_enabled_server_survives_a_reload, a_server_down_by_its_check_stays_down_for_the_new_process, a_weight_changed_in_the_configuration_wins_over_the_saved_one, a_broken_state_file_never_stops_the_start, a_file_written_by_haproxy_is_read_and_not_written_back, the_state_is_saved_when_the_process_stops_in_place_of_a_symlink, a_stale_temporary_file_does_not_stop_the_save, a_moved_address_survives_a_reload_only_while_the_configuration_keeps_its_address, a_named_server_without_an_address_takes_the_file_address_with_the_configured_port, a_worker_that_does_not_answer_does_not_hold_a_reload, a_reload_with_a_state_file_is_quick; uniproxy-io tests/link.rs | save: true пишет мастер при перезагрузке (до старта нового процесса) и при остановке; save: false только читает. Адрес-число, поставленный командой, восстанавливается, пока в конфигурации тот же адрес (строка `# moved` в нашем файле); HAProxy восстанавливает только lastaddr для init-addr last, поэтому здесь отличие. Серверы из add server в файл не попадают. srv_fqdn, srvrecord, use_ssl, адрес и порт проверки, агент не применяются из файла. |
| `spread-checks` | 3.x (стр. 1938) | done | limits.spread_checks -> crates/uniproxy-core/src/health/spread.rs (jitter), health.rs (check_loop); импорт: crates/uniproxy-import/src/interp/tune.rs; тесты crates/uniproxy/tests/spread.rs spread_checks_moves_the_intervals_at_random, crates/uniproxy-import/tests/spread_checks.rs both_keep_their_values_in_limits | каждый интервал проверки смещается наугад на до N процентов, как в check.c; поток один на все проверки UniProxy, поэтому распределения по потокам у HAProxy нет |
| `ssl-engine` | 3.x (стр. 1939) | n/a | нет (TLS на rustls) | OpenSSL engine — не применимо к rustls |
| `ssl-mode-async` | 3.x (стр. 1940) | n/a | нет (TLS на rustls) | асинхронный режим OpenSSL — не применимо |
| `tune.applet.zero-copy-forwarding` | 3.x (стр. 1941) | n/a | нет | копирование в user space: splice и zero-copy не используются (см. nosplice) |
| `tune.buffers.limit` | 3.x (стр. 1942) | todo |  |  |
| `tune.buffers.reserve` | 3.x (стр. 1943) | todo |  |  |
| `tune.bufsize` | 3.x (стр. 1944) | replaced | crates/uniproxy-rt/src/exec.rs: BUF_SIZE = 16 KiB | размер буферов фиксирован (16 KiB), настройки нет |
| `tune.bufsize.large` | 3.x (стр. 1945) | n/a | нет | классов буферов нет: размер буфера задаёт UniProxy (uniproxy-buf) |
| `tune.bufsize.small` | 3.x (стр. 1946) | n/a | нет | классов буферов нет: размер буфера задаёт UniProxy (uniproxy-buf) |
| `tune.cli.max-payload-size` | 3.x (стр. 1947) | todo |  |  |
| `tune.comp.maxlevel` | 3.x (стр. 1948) | todo |  |  |
| `tune.comp.res.ring` | 3.x (стр. 1949) | todo |  |  |
| `tune.debug-file-directory` | 3.x (стр. 1950) | n/a | crates/uniproxy-import/src/lib.rs (global: tune.*): предупреждение при импорте | каталог отладочных файлов HAProxy; у UniProxy его нет |
| `tune.defaults.purge` | 3.x (стр. 1951) | todo |  |  |
| `tune.disable-elf-symbols` | 3.x (стр. 1952) | n/a | crates/uniproxy-import/src/lib.rs (global: tune.*): предупреждение при импорте | управляет символами ELF в дампах HAProxy; у UniProxy своя схема отладки |
| `tune.disable-fast-forward` | 3.x (стр. 1953) | n/a | нет | копирование в user space: splice и zero-copy не используются (см. nosplice) |
| `tune.disable-zero-copy-forwarding` | 3.x (стр. 1954) | n/a | нет | копирование в user space: splice и zero-copy не используются (см. nosplice) |
| `tune.epoll.mask-events` | 3.x (стр. 1955) | n/a | нет | опрос событий внутри uniproxy-io (epoll/kqueue) не настраивается (см. noepoll) |
| `tune.events.max-events-at-once` | 3.x (стр. 1956) | n/a | нет | опрос событий внутри uniproxy-io (epoll/kqueue) не настраивается (см. noepoll) |
| `tune.fail-alloc` | 3.x (стр. 1957) | n/a | нет | отладочный режим HAProxy для его разработчиков; в UniProxy не нужен |
| `tune.fd.edge-triggered` | 3.x (стр. 1958) | n/a | нет | опрос событий внутри uniproxy-io (epoll/kqueue) не настраивается (см. noepoll) |
| `tune.fd.tables` | 3.x (стр. 1959) | n/a | нет | таблица дескрипторов HAProxy; дескрипторы выдаёт ядро, таблица не нужна |
| `tune.h1.be.glitches-threshold` | 3.x (стр. 1960) | replaced | crates/uniproxy-h1 | ошибочный ответ HTTP/1.1 сразу закрывает соединение: копить нечего |
| `tune.h1.fe.glitches-threshold` | 3.x (стр. 1961) | replaced | crates/uniproxy-h1 | ошибочное сообщение HTTP/1.1 сразу закрывает соединение: копить нечего |
| `tune.h1.zero-copy-fwd-recv` | 3.x (стр. 1962) | n/a | нет | копирование в user space: splice и zero-copy не используются (см. nosplice) |
| `tune.h1.zero-copy-fwd-send` | 3.x (стр. 1963) | n/a | нет | копирование в user space: splice и zero-copy не используются (см. nosplice) |
| `tune.h2.be.glitches-threshold` | 3.x (стр. 1964) | done | crates/uniproxy-config/src/model/http2.rs, decode/http2.rs (limits.http2, limits.http2_upstream); crates/uniproxy-http/src/h2/settings.rs; crates/uniproxy-import/src/interp/tune.rs, emit/limits.rs; тест: uniproxy-import tests/tune_h2.rs the_backend_side_comes_across |  |
| `tune.h2.be.initial-window-size` | 3.x (стр. 1965) | done | crates/uniproxy-config/src/model/http2.rs, decode/http2.rs (limits.http2, limits.http2_upstream); crates/uniproxy-http/src/h2/settings.rs; crates/uniproxy-import/src/interp/tune.rs, emit/limits.rs; тест: uniproxy-import tests/tune_h2.rs the_global_streams_and_window_apply_to_both_sides | от 64k до 1m |
| `tune.h2.be.max-concurrent-streams` | 3.x (стр. 1966) | done | crates/uniproxy-config/src/model/http2.rs, decode/http2.rs (limits.http2, limits.http2_upstream); crates/uniproxy-http/src/h2/settings.rs; crates/uniproxy-import/src/interp/tune.rs, emit/limits.rs; тест: uniproxy-import tests/tune_h2.rs the_backend_side_comes_across | потоков к серверу на соединение |
| `tune.h2.be.max-frames-at-once` | 3.x (стр. 1967) | n/a | нет | очерёдность кадров между соединениями задаёт планировщик потоков; число кадров за раз не ограничивается |
| `tune.h2.be.rxbuf` | 3.x (стр. 1968) | partial | crates/uniproxy-config/src/model/http2.rs, decode/http2.rs (limits.http2, limits.http2_upstream); crates/uniproxy-http/src/h2/settings.rs; crates/uniproxy-import/src/interp/tune.rs, emit/limits.rs; тест: uniproxy-import tests/tune_h2.rs the_backend_side_comes_across | окно соединения к серверу (limits.http2_upstream.connection_window); делится по окну, а не по tune.bufsize |
| `tune.h2.fe.enabled` | 3.x (стр. 1969) | done | crates/uniproxy-config/src/model/http2.rs, decode/http2.rs (limits.http2, limits.http2_upstream); crates/uniproxy-http/src/h2/settings.rs; crates/uniproxy/src/services.rs (ALPN без h2), crates/uniproxy-http/src/h1.rs и serve.rs (h2c); тест: uniproxy-http tests/http2_limits.rs with_http2_disabled_a_client_that_starts_with_the_preface_gets_no_http2; uniproxy-import tests/tune_h2.rs the_kill_switch_takes_http2_off | off: h2 убран из ALPN и не принимается с предисловием |
| `tune.h2.fe.glitches-threshold` | 3.x (стр. 1970) | done | crates/uniproxy-config/src/model/http2.rs, decode/http2.rs (limits.http2, limits.http2_upstream); crates/uniproxy-http/src/h2/settings.rs; crates/uniproxy-import/src/interp/tune.rs, emit/limits.rs; тест: uniproxy-import tests/tune_h2.rs the_frontend_limits_against_attacks_come_across | по умолчанию 100, а не 0 (выключено): нарушения протокола всегда ограничены |
| `tune.h2.fe.initial-window-size` | 3.x (стр. 1971) | done | crates/uniproxy-config/src/model/http2.rs, decode/http2.rs (limits.http2, limits.http2_upstream); crates/uniproxy-http/src/h2/settings.rs; crates/uniproxy-import/src/interp/tune.rs, emit/limits.rs; тест: uniproxy-import tests/tune_h2.rs a_frontend_setting_wins_over_the_global_one_whatever_the_order | от 64k до 1m |
| `tune.h2.fe.max-concurrent-streams` | 3.x (стр. 1972) | done | crates/uniproxy-config/src/model/http2.rs, decode/http2.rs (limits.http2, limits.http2_upstream); crates/uniproxy-http/src/h2/settings.rs; crates/uniproxy-import/src/interp/tune.rs, emit/limits.rs; тест: uniproxy-import tests/tune_h2.rs a_frontend_setting_wins_over_the_global_one_whatever_the_order; uniproxy-h2conn tests/total_streams.rs | отказ потокам сверх предела — REFUSED_STREAM (uniproxy-h2conn tests/streams.rs one_hundred_streams_are_accepted_and_the_101st_is_refused) |
| `tune.h2.fe.max-frames-at-once` | 3.x (стр. 1973) | n/a | нет | очерёдность кадров между соединениями задаёт планировщик потоков; число кадров за раз не ограничивается |
| `tune.h2.fe.max-rst-at-once` | 3.x (стр. 1974) | replaced | crates/uniproxy-h2conn/src/conn/frames.rs (peer_resets_per_window), limits.http2.max_resets_per_second; тест: uniproxy-h2conn tests/abuse.rs rapid_reset_over_the_limit_closes_with_enhance_your_calm | UniProxy не ставит RST-флуд в очередь, а закрывает соединение по лимиту в секунду (не выше 1000) |
| `tune.h2.fe.max-total-streams` | 3.x (стр. 1975) | done | crates/uniproxy-config/src/model/http2.rs, decode/http2.rs (limits.http2, limits.http2_upstream); crates/uniproxy-http/src/h2/settings.rs; crates/uniproxy-import/src/interp/tune.rs, emit/limits.rs; uniproxy-h2conn tests/total_streams.rs the_stream_that_reaches_the_limit_is_served_and_then_a_graceful_goaway_follows, a_stream_after_the_limit_is_refused | GOAWAY после N потоков: последний принятый поток дообслуживается |
| `tune.h2.fe.rxbuf` | 3.x (стр. 1976) | partial | crates/uniproxy-config/src/model/http2.rs, decode/http2.rs (limits.http2, limits.http2_upstream); crates/uniproxy-http/src/h2/settings.rs; crates/uniproxy-import/src/interp/tune.rs, emit/limits.rs; тест: uniproxy-import tests/tune_h2.rs the_frontend_limits_against_attacks_come_across | окно соединения (limits.http2.connection_window): сколько данных одного клиента держит прокси; в HAProxy буфер делится по tune.bufsize, здесь — окно |
| `tune.h2.header-table-size` | 3.x (стр. 1977) | done | crates/uniproxy-config/src/model/http2.rs, decode/http2.rs (limits.http2, limits.http2_upstream); crates/uniproxy-http/src/h2/settings.rs; crates/uniproxy-import/src/interp/tune.rs, emit/limits.rs; тест: uniproxy-import tests/tune_h2.rs the_frontend_limits_against_attacks_come_across | HPACK-таблица не больше 64k: большая таблица — сверх границы, ошибка импорта |
| `tune.h2.initial-window-size` | 3.x (стр. 1978) | done | crates/uniproxy-config/src/model/http2.rs, decode/http2.rs (limits.http2, limits.http2_upstream); crates/uniproxy-http/src/h2/settings.rs; crates/uniproxy-import/src/interp/tune.rs, emit/limits.rs; тест: uniproxy-import tests/tune_h2.rs the_global_streams_and_window_apply_to_both_sides | от 64k до 1m |
| `tune.h2.max-concurrent-streams` | 3.x (стр. 1979) | done | crates/uniproxy-config/src/model/http2.rs, decode/http2.rs (limits.http2, limits.http2_upstream); crates/uniproxy-http/src/h2/settings.rs; crates/uniproxy-import/src/interp/tune.rs, emit/limits.rs; тесты: uniproxy-import tests/tune_h2.rs the_global_streams_and_window_apply_to_both_sides, uniproxy-http tests/h2.rs (существующие) | общий для клиентов и серверов, если tune.h2.fe/be не задают свой; предел 1–10 000 |
| `tune.h2.max-frame-size` | 3.x (стр. 1980) | partial | crates/uniproxy-config/src/model/http2.rs, decode/http2.rs (limits.http2, limits.http2_upstream); crates/uniproxy-http/src/h2/settings.rs; crates/uniproxy-import/src/interp/tune.rs, emit/limits.rs; тест: uniproxy-import tests/tune_h2.rs the_frontend_limits_against_attacks_come_across | только для клиентов: к серверам UniProxy запрашивает 16k |
| `tune.h2.zero-copy-fwd-send` | 3.x (стр. 1981) | n/a | нет | копирование в user space: splice и zero-copy не используются (см. nosplice) |
| `tune.http.cookielen` | 3.x (стр. 1982) | replaced | captures.len: crates/uniproxy-config/src/decode/captures.rs | длина захвата у каждого захвата своя, ограничена сверху |
| `tune.http.logurilen` | 3.x (стр. 1983) | replaced | limits.max_header: crates/uniproxy-http (журнал пишет адрес целиком) | адрес в журнале не обрезается; длину ограничивает limits.max_header |
| `tune.http.maxhdr` | 3.x (стр. 1984) | done | limits.max_header_fields: crates/uniproxy-h1/src/limits.rs, crates/uniproxy-http/src/service/build.rs; crates/uniproxy-import/src/interp/tune.rs, emit/limits.rs; тесты: uniproxy-http tests/http2_limits.rs a_request_with_more_header_fields_than_allowed_is_refused, uniproxy-import tests/tune_h2.rs maxhdr_is_the_header_field_count | по умолчанию 101 для HTTP/1.1 и HTTP/2 (раньше в HTTP/2 было 256); отказ — 431, как и прежде |
| `tune.idle-pool.shared` | 3.x (стр. 1985) | n/a | crates/uniproxy-import/src/lib.rs (global: tune.*): предупреждение при импорте | общий пул простаивающих соединений HAProxy между потоками; у UniProxy поток на ядро и свой пул, по архитектуре |
| `tune.idletimer` | 3.x (стр. 1986) | todo |  |  |
| `tune.lua.bool-sample-conversion` | 3.x (стр. 1987) | n/a | нет | Lua не входит в план: скриптинг будет на WASM (отдельная функция, а не паритет с Lua) |
| `tune.lua.burst-timeout` | 3.x (стр. 1988) | n/a | нет | Lua не входит в план: скриптинг будет на WASM (отдельная функция, а не паритет с Lua) |
| `tune.lua.forced-yield` | 3.x (стр. 1989) | n/a | нет | Lua не входит в план: скриптинг будет на WASM (отдельная функция, а не паритет с Lua) |
| `tune.lua.log.loggers` | 3.x (стр. 1990) | n/a | нет | Lua не входит в план: скриптинг будет на WASM (отдельная функция, а не паритет с Lua) |
| `tune.lua.log.stderr` | 3.x (стр. 1991) | n/a | нет | Lua не входит в план: скриптинг будет на WASM (отдельная функция, а не паритет с Lua) |
| `tune.lua.maxmem` | 3.x (стр. 1992) | n/a | нет | Lua не входит в план: скриптинг будет на WASM (отдельная функция, а не паритет с Lua) |
| `tune.lua.openlibs` | 3.x (стр. 1993) | n/a | нет | Lua не входит в план: скриптинг будет на WASM (отдельная функция, а не паритет с Lua) |
| `tune.lua.service-timeout` | 3.x (стр. 1994) | n/a | нет | Lua не входит в план: скриптинг будет на WASM (отдельная функция, а не паритет с Lua) |
| `tune.lua.session-timeout` | 3.x (стр. 1995) | n/a | нет | Lua не входит в план: скриптинг будет на WASM (отдельная функция, а не паритет с Lua) |
| `tune.lua.task-timeout` | 3.x (стр. 1996) | n/a | нет | Lua не входит в план: скриптинг будет на WASM (отдельная функция, а не паритет с Lua) |
| `tune.max-checks-per-thread` | 3.x (стр. 1997) | todo |  |  |
| `tune.maxaccept` | 3.x (стр. 1998) | n/a | нет | предела принятых соединений за проход цикла нет: распределяет планировщик потоков; импортёр предупреждает |
| `tune.maxpollevents` | 3.x (стр. 1999) | n/a | нет | опрос событий внутри uniproxy-io (epoll/kqueue) не настраивается (см. noepoll) |
| `tune.maxrewrite` | 3.x (стр. 2000) | n/a | нет | резерв под переписывание в буферах: у UniProxy нет буфера фиксированного размера, переписывание ограничено limits.max_header |
| `tune.max-rules-at-once` | 3.x (стр. 2001) | todo |  |  |
| `tune.memory.hot-size` | 3.x (стр. 2002) | n/a | crates/uniproxy-import/src/lib.rs (global: tune.*): предупреждение при импорте | кэш памяти HAProxy между потоками; UniProxy выделяет память средствами Rust, отдельного кэша нет |
| `tune.pattern.cache-size` | 3.x (стр. 2003) | todo |  |  |
| `tune.peers.max-updates-at-once` | 3.x (стр. 2004) | partial | crates/uniproxy-config/src/model/global.rs (peers_max_updates), decode/global.rs; тест peers_max_updates_is_a_limit_with_default_200; driver: crates/uniproxy/src/peers/link.rs | лимит в limits.peers_max_updates; импорт пока не переносит значение |
| `tune.pipesize` | 3.x (стр. 2005) | n/a | нет | копирование в user space: splice и zero-copy не используются (см. nosplice) |
| `tune.pool-high-fd-ratio` | 3.x (стр. 2006) | n/a | crates/uniproxy-import/src/lib.rs (global: tune.*): предупреждение при импорте | порог пула дескрипторов HAProxy; UniProxy пулов дескрипторов не держит |
| `tune.pool-low-fd-ratio` | 3.x (стр. 2007) | n/a | crates/uniproxy-import/src/lib.rs (global: tune.*): предупреждение при импорте | порог пула дескрипторов HAProxy; UniProxy пулов дескрипторов не держит |
| `tune.pt.zero-copy-forwarding` | 3.x (стр. 2008) | n/a | нет | копирование в user space: splice и zero-copy не используются (см. nosplice) |
| `tune.quic.be.cc.cubic-min-losses` | 3.x (стр. 2009) | todo |  |  |
| `tune.quic.be.cc.hystart` | 3.x (стр. 2010) | todo |  |  |
| `tune.quic.be.cc.max-frame-loss` | 3.x (стр. 2011) | todo |  |  |
| `tune.quic.be.cc.max-win-size` | 3.x (стр. 2012) | todo |  |  |
| `tune.quic.be.cc.reorder-ratio` | 3.x (стр. 2013) | todo |  |  |
| `tune.quic.be.max-idle-timeout` | 3.x (стр. 2014) | todo |  |  |
| `tune.quic.be.sec.glitches-threshold` | 3.x (стр. 2015) | todo |  |  |
| `tune.quic.be.stream.data-ratio` | 3.x (стр. 2016) | todo |  |  |
| `tune.quic.be.stream.max-concurrent` | 3.x (стр. 2017) | todo |  |  |
| `tune.quic.be.stream.rxbuf` | 3.x (стр. 2018) | todo |  |  |
| `tune.quic.be.tx.pacing` | 3.x (стр. 2019) | todo |  |  |
| `tune.quic.be.tx.udp-gso` | 3.x (стр. 2020) | todo |  |  |
| `tune.quic.fe.cc.cubic-min-losses` | 3.x (стр. 2021) | n/a | crates/uniproxy-import/src/interp/quic.rs (NOT_TAKEN, предупреждение при импорте) | порог потерь Cubic задаёт алгоритм UniProxy; при импорте предупреждение с именем |
| `tune.quic.fe.cc.hystart` | 3.x (стр. 2022) | n/a | crates/uniproxy-import/src/interp/quic.rs (NOT_TAKEN, предупреждение при импорте) | HyStart++ UniProxy не переключает; при импорте предупреждение с именем |
| `tune.quic.fe.cc.max-frame-loss` | 3.x (стр. 2023) | n/a | crates/uniproxy-import/src/interp/quic.rs (NOT_TAKEN, предупреждение при импорте) | предел потерянных кадров UniProxy не задаёт; при импорте предупреждение с именем |
| `tune.quic.fe.cc.max-win-size` | 3.x (стр. 2024) | done | crates/uniproxy-import/src/interp/quic.rs (global), crates/uniproxy-import/tests/quic.rs: the_global_quic_settings_go_to_limits; limits.http3.send_window | предел окна соединения; память передачи на все соединения — отдельная настройка (mem.tx-max) |
| `tune.quic.fe.cc.reorder-ratio` | 3.x (стр. 2025) | n/a | crates/uniproxy-import/src/interp/quic.rs (NOT_TAKEN, предупреждение при импорте) | порог переупорядочивания UniProxy задаёт сам; при импорте предупреждение с именем |
| `tune.quic.fe.max-idle-timeout` | 3.x (стр. 2026) | done | crates/uniproxy-import/src/interp/quic.rs (global), crates/uniproxy-import/tests/quic.rs: the_global_quic_settings_go_to_limits; limits.http3.idle_timeout | 0 (в HAProxy без тайм-аута) становится 10m с предупреждением; UniProxy тайм-аут не отключает |
| `tune.quic.fe.sec.glitches-threshold` | 3.x (стр. 2027) | done | crates/uniproxy-config/src/model/http3.rs, crates/uniproxy-h3 (tests/glitches.rs), crates/uniproxy-import/src/interp/quic.rs, tests/quic.rs; limits.http3.glitches_threshold | по умолчанию 100, а не 0 (выключено): нарушения протокола всегда ограничены |
| `tune.quic.fe.sec.retry-threshold` | 3.x (стр. 2028) | partial | crates/uniproxy-import/src/interp/quic.rs (global), crates/uniproxy-import/tests/quic.rs: the_retry_threshold_is_counted_per_thread_and_says_so; limits.http3.retry_from | HAProxy считает полуоткрытые рукопожатия по фронтенду, UniProxy по каждому потоку: порог применён к каждому |
| `tune.quic.fe.sock-per-conn` | 3.x (стр. 2029) | replaced | crates/uniproxy-import/src/interp/quic.rs (предупреждение), crates/uniproxy-import/tests/quic.rs: the_socket_and_the_algorithm_only_tuning_are_warnings | сокет соединения выбирает поток; при импорте предупреждение |
| `tune.quic.fe.stream.data-ratio` | 3.x (стр. 2030) | todo |  |  |
| `tune.quic.fe.stream.max-concurrent` | 3.x (стр. 2031) | done | crates/uniproxy-import/src/interp/quic.rs (global), crates/uniproxy-import/tests/quic.rs: the_global_quic_settings_go_to_limits; limits.http3.max_streams | больше 10000 — 10000, с предупреждением |
| `tune.quic.fe.stream.max-total` | 3.x (стр. 2032) | done | crates/uniproxy-config/src/model/http3.rs, crates/uniproxy-h3 (tests/glitches.rs), crates/uniproxy-import/src/interp/quic.rs, tests/quic.rs; limits.http3.max_total_streams |  |
| `tune.quic.fe.stream.rxbuf` | 3.x (стр. 2033) | done | crates/uniproxy-import/src/interp/quic.rs (global), crates/uniproxy-import/tests/quic.rs: the_global_quic_settings_go_to_limits; limits.http3.connection_window | окно всего соединения, не окно одного потока; 0 (авто в HAProxy) не переносится |
| `tune.quic.fe.tx.pacing` | 3.x (стр. 2034) | n/a | crates/uniproxy-import/src/interp/quic.rs (NOT_TAKEN, предупреждение при импорте) | темп отправки UniProxy задаёт сам; при импорте предупреждение с именем |
| `tune.quic.fe.tx.udp-gso` | 3.x (стр. 2035) | done | crates/uniproxy-import/src/interp/quic.rs (global), crates/uniproxy-import/tests/quic.rs: the_global_quic_settings_go_to_limits; limits.http3.segmentation |  |
| `tune.quic.interop` | 3.x (стр. 2036) | n/a | crates/uniproxy-import/src/interp/quic.rs (NOT_TAKEN, предупреждение при импорте) | тестов совместимости QUIC нет; при импорте предупреждение с именем |
| `tune.quic.listen` | 3.x (стр. 2037) | done | crates/uniproxy-import/src/routes/http3.rs (finish), crates/uniproxy-import/tests/quic.rs: listen_off_means_no_listener | off: listen.http3 не пишется, предупреждение; клиенты остаются на HTTPS |
| `tune.quic.mem.tx-max` | 3.x (стр. 2038) | todo |  |  |
| `tune.quic.sec.stateless-reset-rate` | 3.x (стр. 2039) | todo |  |  |
| `tune.quic.zero-copy-fwd-send` | 3.x (стр. 2040) | n/a | crates/uniproxy-import/src/interp/quic.rs (NOT_TAKEN, предупреждение при импорте) | копирование при передаче UniProxy выбирает сам; при импорте предупреждение с именем |
| `tune.renice.runtime` | 3.x (стр. 2041) | todo |  |  |
| `tune.renice.startup` | 3.x (стр. 2042) | todo |  |  |
| `tune.rcvbuf.backend` | 3.x (стр. 2043) | done | limits.sockets.server.rcvbuf -> crates/uniproxy-io/src/sockbuf.rs (apply_server, в tcp_for_with); тест: uniproxy-import tests/tune_sockets.rs frontend_and_backend_name_the_client_and_server_sides | соединения к серверам |
| `tune.rcvbuf.client` | 3.x (стр. 2044) | done | limits.sockets.client.rcvbuf (см. tune.rcvbuf.frontend); тест: uniproxy-import tests/tune_sockets.rs frontend_and_backend_name_the_client_and_server_sides | синоним frontend |
| `tune.rcvbuf.frontend` | 3.x (стр. 2045) | done | limits.sockets.client.rcvbuf -> crates/uniproxy-io/src/sockbuf.rs (apply_client, в uniproxy-rt net.rs accept); тест: uniproxy-io sockbuf::tests::a_requested_receive_buffer_is_at_least_what_was_asked; uniproxy-import tests/tune_sockets.rs frontend_and_backend_name_the_client_and_server_sides | принятые соединения |
| `tune.rcvbuf.server` | 3.x (стр. 2046) | done | limits.sockets.server.rcvbuf (см. tune.rcvbuf.backend); тест: uniproxy-import tests/tune_sockets.rs | синоним backend |
| `tune.recv_enough` | 3.x (стр. 2047) | todo |  |  |
| `tune.ring.queues` | 3.x (стр. 2048) | todo |  |  |
| `tune.runqueue-depth` | 3.x (стр. 2049) | n/a | crates/uniproxy-import/src/lib.rs (global: tune.*): предупреждение при импорте | глубина очереди задач планировщика HAProxy; у UniProxy задачи локальны потоку, очереди HAProxy нет |
| `tune.sched.low-latency` | 3.x (стр. 2050) | n/a | crates/uniproxy-import/src/lib.rs (global: tune.*): предупреждение при импорте | настройка планировщика HAProxy; у UniProxy поток на ядро, задачи не переходят между потоками |
| `tune.sched.remote-work-budget` | 3.x (стр. 2051) | n/a | crates/uniproxy-import/src/lib.rs (global: tune.*): предупреждение при импорте | настройка планировщика HAProxy; у UniProxy задачи не переходят между потоками |
| `tune.sndbuf.backend` | 3.x (стр. 2052) | done | limits.sockets.server.sndbuf -> crates/uniproxy-io/src/sockbuf.rs; тест: uniproxy-import tests/tune_sockets.rs | соединения к серверам |
| `tune.sndbuf.client` | 3.x (стр. 2053) | done | limits.sockets.client.sndbuf; тест: uniproxy-import tests/tune_sockets.rs a_buffer_out_of_bounds_becomes_the_nearest_one_with_a_warning | синоним frontend |
| `tune.sndbuf.frontend` | 3.x (стр. 2054) | done | limits.sockets.client.sndbuf -> crates/uniproxy-io/src/sockbuf.rs; тест: uniproxy-import tests/tune_sockets.rs frontend_and_backend_name_the_client_and_server_sides | принятые соединения |
| `tune.sndbuf.server` | 3.x (стр. 2055) | done | limits.sockets.server.sndbuf; тест: uniproxy-import tests/tune_sockets.rs | синоним backend |
| `tune.streams-elasticity` | 3.x (стр. 2056) | todo |  |  |
| `tune.stick-counters` | 3.x (стр. 2057) | todo |  |  |
| `tune.ssl.cachesize` | 3.x (стр. 2058) | partial | uniproxy-import/src/interp/tls_defaults.rs (session_tune) -> session_cache; тесты uniproxy-import tests/tls_defaults.rs tune_ssl_lifetime_and_cachesize_are_the_sessions_of_every_listener; uniproxy-tls tests/tickets.rs a_session_id_is_resumed_only_while_the_cache_keeps_it | считается сессиями, а не блоками по 200 байт; 0 — не помнить ни одной. У каждого слушателя своя память, в HAProxy одна на процесс |
| `tune.ssl.capture-buffer-size` | 3.x (стр. 2059) | n/a | нет | отладочный захват данных OpenSSL; у rustls такого нет |
| `tune.ssl.capture-cipherlist-size` | 3.x (стр. 2060) | n/a | нет | отладочный захват данных OpenSSL; у rustls такого нет |
| `tune.ssl.certificate-compression` | 3.x (стр. 2061) | todo |  |  |
| `tune.ssl.default-dh-param` | 3.x (стр. 2062) | n/a | нет | rustls не поддерживает DHE, DH-параметры не нужны (см. ssl-dh-param-file) |
| `tune.ssl.force-private-cache` | 3.x (стр. 2063) | todo |  |  |
| `tune.ssl.hard-maxrecord` | 3.x (стр. 2064) | todo |  |  |
| `tune.ssl.keylog` | 3.x (стр. 2065) | todo |  |  |
| `tune.ssl.keyupdate-rate-limit` | 3.x (стр. 2066) | todo |  |  |
| `tune.ssl.lifetime` | 3.x (стр. 2067) | done | uniproxy-import/src/interp/tls_defaults.rs (session_tune) -> tls.session_lifetime -> uniproxy-tls/src/session_cache.rs, tickets.rs; тесты uniproxy-import tests/tls_defaults.rs tune_ssl_lifetime_and_cachesize_are_the_sessions_of_every_listener, a_tcp_listener_has_the_sessions_of_the_global_section_too; uniproxy-tls tests/tickets.rs a_session_id_is_resumed_only_while_the_cache_keeps_it, a_ticket_older_than_the_lifetime_is_not_opened | срок сессии в памяти сервера и в билете; не больше 7 дней (RFC 8446) |
| `tune.ssl.maxrecord` | 3.x (стр. 2068) | todo |  |  |
| `tune.ssl.ssl-ctx-cache-size` | 3.x (стр. 2069) | n/a | нет | кэш SSL_CTX в OpenSSL; конфиг rustls строится один раз при старте, аналога нет |
| `tune.ssl.ocsp-update.maxdelay` | 3.x (стр. 2070) | todo |  |  |
| `tune.ssl.ocsp-update.mindelay` | 3.x (стр. 2071) | todo |  |  |
| `tune.takeover-other-tg-connections` | 3.x (стр. 2072) | n/a | нет | группы потоков не используются: один уровень потоков (--threads) |
| `tune.vars.from-map.max` | 3.x (стр. 2073) | todo |  |  |
| `tune.vars.global-max-size` | 3.x (стр. 2074) | done | limits.vars.global -> crates/uniproxy-rules/src/vars.rs; тест: uniproxy-rules tests/vars_limits.rs the_global_limit_is_for_the_variables_of_all_and_what_is_dropped_makes_room | Без этого предела и предела proc общий счётчик не ведётся: он один на все потоки |
| `tune.vars.proc-max-size` | 3.x (стр. 2075) | done | limits.vars.proc -> crates/uniproxy-rules/src/vars.rs; тест: uniproxy-rules tests/vars_limits.rs the_global_limit_is_for_the_variables_of_all_and_what_is_dropped_makes_room | Считает то же, что global, как и в HAProxy |
| `tune.vars.reqres-max-size` | 3.x (стр. 2076) | done | limits.vars.reqres -> crates/uniproxy-rules/src/vars.rs; тест: uniproxy-rules tests/vars_limits.rs those_of_the_request_and_the_response_have_a_limit_within_the_transaction | req. и res. считаются вместе до конца запроса; HAProxy забывает req. перед ответом |
| `tune.vars.sess-max-size` | 3.x (стр. 2077) | done | limits.vars.sess -> crates/uniproxy-rules/src/vars.rs; тест: uniproxy-rules tests/vars_limits.rs what_a_transaction_has_counts_for_its_session_until_it_ends | Переменные запросов соединения считаются вместе с его собственными |
| `tune.vars.txn-max-size` | 3.x (стр. 2078) | done | limits.vars.txn -> crates/uniproxy-rules/src/vars.rs; тесты: uniproxy-rules tests/vars_limits.rs a_text_that_finds_no_room_is_false_until_there_is_some, a_variable_without_room_for_itself_does_not_come_into_being | Вместе с req. и res. |
| `tune.zlib.memlevel` | 3.x (стр. 2079) | todo |  |  |
| `tune.zlib.windowsize` | 3.x (стр. 2080) | todo |  |  |
| `anonkey` | 3.x (стр. 2083) | todo |  |  |
| `debug.counters` | 3.x (стр. 2084) | todo |  |  |
| `force-cfg-parser-pause` | 3.x (стр. 2085) | todo |  |  |
| `quiet` | 3.x (стр. 2086) | todo |  |  |
| `warn-blocked-traffic-after` | 3.x (стр. 2087) | todo |  |  |
| `zero-warning` | 3.x (стр. 2088) | todo |  |  |
| `httpclient.resolvers.disabled` | 3.x (стр. 2091) | n/a | нет | HTTP-клиент для Lua-скриптов; Lua не входит в план (WASM) |
| `httpclient.resolvers.id` | 3.x (стр. 2092) | n/a | нет | HTTP-клиент для Lua-скриптов; Lua не входит в план (WASM) |
| `httpclient.resolvers.prefer` | 3.x (стр. 2093) | n/a | нет | HTTP-клиент для Lua-скриптов; Lua не входит в план (WASM) |
| `httpclient.retries` | 3.x (стр. 2094) | n/a | нет | HTTP-клиент для Lua-скриптов; Lua не входит в план (WASM) |
| `httpclient.ssl.ca-file` | 3.x (стр. 2095) | n/a | нет | HTTP-клиент для Lua-скриптов; Lua не входит в план (WASM) |
| `httpclient.ssl.verify` | 3.x (стр. 2096) | n/a | нет | HTTP-клиент для Lua-скриптов; Lua не входит в план (WASM) |
| `httpclient.timeout.connect` | 3.x (стр. 2097) | n/a | нет | HTTP-клиент для Lua-скриптов; Lua не входит в план (WASM) |
| `close-spread-time` | 3.x (стр. 2393) | done | run.close_spread -> crates/uniproxy-core/src/stop.rs; тест a_stop_ends_the_connections_over_the_given_time | infinite: never |
| `http-err-codes` | 3.x (стр. 3090) | done | http_err_codes -> crates/uniproxy-config/src/model/global.rs (StatusCodes::apply), decode/http_codes.rs; импорт: crates/uniproxy-import/src/interp/http_codes.rs; счёт: crates/uniproxy-core/src/stick/count.rs (classify, set_codes); тесты: uniproxy-config tests/http_codes.rs signs_add_and_remove_from_the_set_they_are_given_to, a_replacement_lists_exactly_its_ranges; uniproxy-core tests/status_codes.rs a_code_is_taken_out_of_errors_and_put_into_them_by_the_settings | набор — битовая карта 100..599, проверка без ветвления по диапазонам; замена (без знака) очищает набор один раз на аргумент, как написано в руководстве (пример 400,402-444,... задаёт именно эти коды). В исходнике HAProxy (http.c) очистка стоит на каждом диапазоне, и остаётся только последний: здесь этого нет |
| `http-fail-codes` | 3.x (стр. 3113) | done | http_fail_codes -> crates/uniproxy-config/src/model/global.rs, decode/http_codes.rs; импорт: crates/uniproxy-import/src/interp/http_codes.rs; тесты: uniproxy-config tests/http_codes.rs the_defaults_are_haproxys; uniproxy-core tests/status_codes.rs the_defaults_count_4xx_as_errors_and_5xx_as_failures_but_not_501_and_505 | как http-err-codes; по умолчанию 500-599 без 501 и 505. Как и в исходнике HAProxy, влияет только на счётчики таблиц |
| `master-worker` | 3.x (стр. 3325) | done | мастер-процесс по умолчанию -> crates/uniproxy/src/supervisor.rs; тесты a_killed_worker_is_restarted_and_waiting_clients_are_served, sighup_reloads_without_failing_a_single_request |  |
| `ocsp-update.timeout` | 3.x (стр. 3416) | todo |  |  |
| `set-var-fmt` | 3.x (стр. 3561) | done | set_vars[].fmt -> crates/uniproxy-core/src/global_vars.rs; тесты: uniproxy-core tests/global_vars.rs a_global_format_is_set_too, a_variable_can_be_made_of_those_before_it_and_of_the_process | Из псевдонимов — %H, %pid и время. Остальным нужен запрос: ошибка при загрузке, HAProxy пишет вместо них - |
| `setcap` | 3.x (стр. 3578) | replaced | crates/uniproxy-io/src/privs.rs Rights: после run.user остаются только права, без которых конфигурация не работает; тест as_root_only_the_rights_that_are_named_outlive_the_change_of_the_user | перечислять права не нужно; если нужного нет, старт останавливается и называет его |
| `shm-stats-file` | 3.x (стр. 3609) | replaced | crates/uniproxy-stats: счётчики в памяти процесса, /metrics | статистика не разделяется через общую память между процессами |
| `shm-stats-file-max-objects` | 3.x (стр. 3625) | todo |  |  |
| `ssl-passphrase-cmd` | 3.x (стр. 3813) | n/a | нет (TLS на rustls) | команда пароля для ключа OpenSSL — не применимо, пока ключи без пароля |
| `ssl-load-extra-del-ext` | 3.x (стр. 3873) | partial | crates/uniproxy-import/src/lib.rs (global_directive): ошибка с номером строки; тест tests/cert_files.rs ssl_load_extra_del_ext_is_an_error_with_its_line | ключ foo.key вместо foo.crt.key не ищется: в tls.certs нет такого правила; импорт — ошибка. Пары {cert, key} дают то же для файлов, которые названы явно |
| `ssl-load-extra-files` | 3.x (стр. 3887) | partial | crates/uniproxy-import/src/certstore.rs (extra_files); тесты tests/cert_files.rs ssl_load_extra_files_all_and_issuer_convert_silently_and_ocsp_warns | всегда ищется ключ <файл>.key рядом, каталоги объединяются по именам; none — предупреждение (ключ ищется всё равно); ocsp и sctl — предупреждение: OCSP и SCT не делаются; issuer и bundle не нужны без OCSP (как в HAProxy) |
| `stats calculate-max-counters` | 3.x (стр. 3994) | todo |  |  |
| `stats maxconn` | 3.x (стр. 3999) | n/a | нет | относится к сокету статистики, которого нет |
| `stats socket` | 3.x (стр. 4003) | replaced | listen.admin -> crates/uniproxy-admin/src/pages.rs: /metrics, /stats.json, /stats.csv, /healthz; тест admin_metrics_count_proxied_requests | сокета нет, вместо него HTTP-эндпоинт на отдельном порту; с api.token команды управления; TLS и проверка клиентских сертификатов: listen.admin: {tls, client_auth}, тесты the_admin_endpoint_speaks_tls_and_requires_the_client_certificate, a_broken_admin_certificate_stops_the_start |
| `stats timeout` | 3.x (стр. 4014) | n/a | нет | относится к сокету статистики, которого нет (см. listen.admin) |
| `stress-level` | 3.x (стр. 4024) | n/a | нет | отладочный режим HAProxy для его разработчиков; в UniProxy не нужен |
| `thread-group` | 3.x (стр. 4038) | n/a | нет | группы потоков не используются: один уровень потоков (--threads) |
| `thread-groups` | 3.x (стр. 4049) | replaced | --threads -> crates/uniproxy/src/main.rs (parse_args) | групп потоков нет: один уровень потоков, по умолчанию по одному на ядро |
| `thread-hard-limit` | 3.x (стр. 4058) | n/a | нет | группы потоков не используются: один уровень потоков (--threads) |
| `wurfl-patch-file` | 3.x (стр. 4205) | n/a | нет | WURFL — проприетарная библиотека определения устройств; вне scope |
| `tune.glitches.kill.cpu-usage` | 3.x (стр. 4741) | todo |  |  |
| `tune.h2.log-errors` | 3.x (стр. 5072) | todo |  |  |
| `tune.listener.default-shards` | 3.x (стр. 5175) | todo |  |  |
| `tune.listener.multi-queue` | 3.x (стр. 5200) | todo |  |  |
| `tune.notsent-lowat.client` | 3.x (стр. 5472) | done | limits.sockets.client.notsent_lowat -> crates/uniproxy-io/src/sockbuf.rs; тест: uniproxy-import tests/tune_sockets.rs notsent_lowat_has_its_own_side_setting; uniproxy-config tests/http2_limits.rs socket_buffers_are_read_per_side_and_bounded | только Linux; на других ОС ошибка выставления |
| `tune.notsent-lowat.server` | 3.x (стр. 5473) | done | limits.sockets.server.notsent_lowat; тест: uniproxy-import tests/tune_sockets.rs notsent_lowat_has_its_own_side_setting | только Linux |
| `tune.ssl.ktls-unsafe` | 3.x (стр. 6074) | todo |  |  |
| `quick-exit` | 3.x (стр. 6265) | todo |  |  |

## Ключевые слова proxy (4.1 / 4.2)

Раздел HAProxy: 4.1, 4.2. Ключ категории: `proxy`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `acl` | 4.1 (стр. 6550) | done | crates/uniproxy-import/src/interp.rs (acl); тест crates/uniproxy-import/tests/healthcheck_section.rs (a_server_takes_the_section_as_its_check: acl h hdr(host) -i ... use_backend app if h) |  |
| `backlog` | 4.1 (стр. 6551) | todo |  |  |
| `balance` | 4.1 (стр. 6552) | partial | route.balance, tcp.balance -> crates/uniproxy-core/src/lb/algo.rs (Algo); uri [len\|depth\|whole\|path-only], url_param:<имя>, hdr(<имя>) use_domain_only, random draws N (Algo::RandomDraws) -> crates/uniproxy-config/src/value.rs, crates/uniproxy-http/src/service.rs (HashBy); тесты uri_modifiers_are_read, url_param_and_hdr_domain_are_read, random_with_draws_is_power_of_n_choices, random_draws_prefers_the_less_loaded_server, uri_len_ignores_the_part_after_the_length, url_param_hashes_the_named_parameter_only, hdr_use_domain_only_sends_one_domain_to_one_backend | round-robin, least-conn, random, random draws N, source, first, uri, url_param, hdr; rdp-cookie не реализован (для TCP и HTTP); uri и hdr только для HTTP |
| `be-unpublished` | 4.1 (стр. 6553) | done | crates/uniproxy-config/src/decode/proxy.rs (be_unpublished), crates/uniproxy-http/src/decide/rules.rs (takes_requests), crates/uniproxy-import/src/routes/http.rs; тесты uniproxy-http/tests/api_publish.rs an_unpublished_route_is_passed_over_until_it_is_published, when_no_other_route_matches_the_answer_is_503_and_not_404; uniproxy-config/tests/publish.rs a_route_of_files_alone_cannot_be_unpublished; uniproxy-import/tests/publish.rs a_listen_section_never_passes_itself_over | ключ маршрута be_unpublished (у маршрута с files без to - ошибка). Проверки серверов идут. TCP: у слушателя один бэкенд, пропустить его нельзя, импорт отказывает |
| `bind` | 4.1 (стр. 6554) | partial | listen.http, listen.https, tcp[].listen; тест proxies_tcp_end_to_end | адрес без опций bind; опции см. раздел bind |
| `capture cookie` | 4.1 (стр. 6555) | todo |  |  |
| `capture request header` | 4.1 (стр. 6556) | done | crates/uniproxy-http/src/site_opts.rs (capture_value), crates/uniproxy-config/src/decode.rs (captures); тест request_and_response_header_captures_are_cut_to_their_length | захват по `captures.request`, в журнале %hr/%hrl; до 16 захватов, len до 4096 |
| `capture response header` | 4.1 (стр. 6557) | done | crates/uniproxy-http/src/site_opts.rs; crates/uniproxy-http/src/exchange/respond.rs (ex.resp_captures); тест request_and_response_header_captures_are_cut_to_their_length | захват ответа берётся с ответа бэкенда; для ответов самого прокси захватов нет |
| `clitcpka-cnt` | 4.1 (стр. 6558) | done | listen.*.keepalive.count -> crates/uniproxy-io/src/sockopt.rs set_keepalive; тест keepalive_values_are_read_back |  |
| `clitcpka-idle` | 4.1 (стр. 6559) | done | listen.*.keepalive.idle -> crates/uniproxy-io/src/sockopt.rs set_keepalive; тест keepalive_values_are_read_back |  |
| `clitcpka-intvl` | 4.1 (стр. 6560) | done | listen.*.keepalive.interval -> crates/uniproxy-io/src/sockopt.rs set_keepalive; тест keepalive_values_are_read_back |  |
| `compression` | 4.1 (стр. 6561) | done | sites.*.compress -> crates/uniproxy-compress, conn.rs compression; тесты negotiated_coding_is_applied_and_framing_is_chunked, h2c_responses_are_compressed_when_the_site_compresses | алгоритмы br/gzip/deflate, типы, min_size, level; offload и direction request не настраиваются |
| `cookie` | 4.1 (стр. 6562) | partial | cookie: { name, mode, preserve, indirect, nocache, httponly, secure, domain, maxidle, maxlife, dynamic_cookie_key } -> crates/uniproxy-core/src/cookie.rs, crates/uniproxy-http/src/persist.rs, conn.rs; тесты insert_sets_the_cookie_and_a_client_with_it_stays_on_its_server, indirect_removes_the_cookie_before_the_backend_and_direct_keeps_it, nocache_adds_cache_control_private_only_with_a_cookie, maxidle_writes_the_last_seen_date_in_haproxy_format, an_expired_cookie_counts_as_absent, set_cookie_insert_matches_haproxy_example, cookie_block_with_every_option, prefix_mode_puts_the_server_id_in_front_and_strips_it_from_requests, rewrite_mode_replaces_the_server_cookie_value_with_the_server_id, preserve_leaves_a_cookie_the_server_sets_itself | postonly и attr не реализованы; Set-Cookie и переписывание в HTTP/2 не делаются (выбор сервера по cookie в HTTP/2 работает); сервер без cookie: получает id из адреса, а не отсутствие cookie |
| `crt` | 4.1 (стр. 6563) | todo |  |  |
| `declare capture` | 4.1 (стр. 6564) | done | sites.captures без header -> crates/uniproxy-http/src/txn.rs; тесты what_the_rules_capture_is_there_until_the_log_line, declared_slots_are_numbered_with_the_captured_headers | не больше 16 слотов на направление |
| `decompression` | 4.1 (стр. 6565) | todo |  |  |
| `default-server` | 4.1 (стр. 6566) | partial | crates/uniproxy-import/src/interp.rs (default_server); тесты crates/uniproxy-import/tests/directives.rs (on_marked_down_and_up_are_carried_over, enabled_undoes_default_server_disabled) | опции переносятся так же, как у server (см. строки server/*); то, что не переносится, даёт предупреждение или ошибку в строке |
| `default_backend` | 4.1 (стр. 6567) | partial | короткая форма to: -> маршрут path /*; тест shorthand_to_becomes_one_catch_all_route_with_defaults_filled | аналог через catch-all маршрут, отдельного ключа нет |
| `description` | 4.1 (стр. 6568) | n/a | crates/uniproxy-import/src/interp/tables.rs (IGNORED_PROXY): предупреждение при импорте | текст для страницы статистики HAProxy; у UniProxy прокси называются своим name, описаний нет, маршруты от него не меняются |
| `disabled` | 4.1 (стр. 6569) | done | crates/uniproxy-import/src/lib.rs (disabled: секция пропускается, backend остаётся с серверами в обслуживании); тесты crates/uniproxy-import/tests/disabled.rs (a_disabled_section_is_skipped_with_a_warning, a_disabled_backend_stays_known_to_its_frontend_with_its_servers_in_maintenance, a_backend_disabled_by_defaults_is_kept_too), crates/uniproxy-http/tests/server_options.rs (a_route_whose_servers_are_all_in_maintenance_answers_503) |  |
| `email-alert from` | 4.1 (стр. 6570) | done | alerts.from -> crates/uniproxy-config/src/value.rs (parse_mail_address); тесты an_address_with_a_line_end_a_space_a_nul_or_brackets_is_refused, alerts_of_a_site_with_to_are_its_route_s; импорт: interp/email_alert.rs; тест an_address_with_a_space_in_it_is_an_error_on_its_line | адрес без пробелов, управляющих символов и угловых скобок: отвергается при загрузке, иначе можно было бы вставить команду или заголовок |
| `email-alert level` | 4.1 (стр. 6571) | done | alerts.level -> crates/uniproxy-config/src/value.rs (parse_syslog_level), crates/uniproxy-core/src/mail/mod.rs (Alert::report); тесты alerts_default_to_level_alert_and_the_to_key_takes_one_address, an_unknown_level_and_a_bad_hostname_are_errors, a_server_that_goes_down_is_mailed_once_with_the_facts; импорт: level_is_taken_as_written | по умолчанию alert; письмо уходит, если его уровень не мягче level. Уровни переходов: DOWN alert (notice при drain), UP notice, строки проверок info |
| `email-alert mailers` | 4.1 (стр. 6572) | done | alerts.mailers -> crates/uniproxy-config/src/decode/mail.rs (complete, check_references), crates/uniproxy-core/src/mail/mod.rs; импорт: crates/uniproxy-import/src/interp/email_alert.rs, routes/alerts.rs; тесты an_alerts_block_that_names_an_undeclared_mailers_section_is_an_error_at_that_place, an_alert_that_names_no_mailers_section_is_an_error_on_its_line, the_alerts_of_a_backend_go_to_its_route_with_the_level_alert_by_default | ключ `alerts` сайта, маршрута или TCP-листенера; с routes сайт передаёт его маршрутам по ключам; неизвестная секция — ошибка загрузки и импорта |
| `email-alert myhostname` | 4.1 (стр. 6573) | done | alerts.hostname -> crates/uniproxy-config/src/value.rs (parse_mail_hostname), crates/uniproxy-core/src/mail/deliver.rs (EHLO); тест an_unknown_level_and_a_bad_hostname_are_errors | имя в EHLO и в Message-ID; по умолчанию имя машины, в котором буквы, цифры, «-» и точки |
| `email-alert to` | 4.1 (стр. 6574) | done | alerts.to -> crates/uniproxy-config/src/decode/mail.rs (recipients); тесты alerts_of_a_site_with_to_are_its_route_s, a_recipient_with_a_line_end_is_refused_too; импорт: interp/email_alert.rs | один адрес или список до 32; в HAProxy один адрес |
| `enabled` | 4.1 (стр. 6575) | done | crates/uniproxy-import/src/interp.rs (enabled); тесты crates/uniproxy-import/tests/disabled.rs (enabled_after_disabled_in_a_section_enables_it, disabled_after_enabled_in_a_section_disables_it, a_section_inherits_disabled_from_defaults_and_enabled_reverts_it) |  |
| `errorfile` | 4.1 (стр. 6576) | done | crates/uniproxy-http/src/errors.rs (проверка и ответ), crates/uniproxy-config/src/decode.rs (errors); тест errorfile_answers_a_deny_of_the_site, errorfile_for_a_generated_503_replaces_the_builtin_page, a_missing_or_invalid_errorfile_fails_the_build; crates/uniproxy-http/tests/errors.rs, тест check_errorfile_never_panics_and_accepted_lengths_match | файл проверяется при старте и не обрезается (HAProxy обрезает с предупреждением); код статуса не сверяется с именем файла, как и у HAProxy |
| `errorfiles` | 4.1 (стр. 6577) | done | crates/uniproxy-http/src/errors.rs (импорт секции); тест inline_errors_override_the_imported_section | секция `http_errors` в корне конфига; импорт одной секцией на сайт (у HAProxy список секций и коды) |
| `errorloc` | 4.1 (стр. 6578) | done | crates/uniproxy-http/src/errors.rs (redirect); тест errorloc_without_a_code_is_302 |  |
| `errorloc302` | 4.1 (стр. 6579) | done | crates/uniproxy-http/src/errors.rs (redirect 302); тест errorloc_without_a_code_is_302 |  |
| `errorloc303` | 4.1 (стр. 6581) | done | crates/uniproxy-http/src/errors.rs (redirect 303); тест errorloc303_redirects_a_generated_503 |  |
| `error-log-format` | 4.1 (стр. 6582) | done | log.error_format -> crates/uniproxy-http/src/failure_log.rs, crates/uniproxy/src/tcp_log.rs (TcpFormat), crates/uniproxy-acl/src/conn_error.rs (причины HAProxy); тесты each_failure_has_its_reason_and_who_only_looks_is_left_out, syslog_gets_the_short_line_with_its_structured_data (crates/uniproxy/tests/failed_connections.rs) | один формат на процесс; без него — короткая строка HAProxy |
| `external-check command` | 4.1 (стр. 6583) | todo |  |  |
| `external-check path` | 4.1 (стр. 6584) | todo |  |  |
| `force-persist` | 4.1 (стр. 6585) | partial | force_persist -> crates/uniproxy-http/src/exchange/respond.rs (plan.force_persist); тест force_persist_takes_the_down_cookie_server_only_when_the_condition_holds | только HTTP; действует на cookie-персистентность |
| `force-be-switch` | 4.1 (стр. 6586) | done | crates/uniproxy-config/src/decode/proxy.rs (force_be_switch), crates/uniproxy-http/src/decide/rules.rs (takes_requests), crates/uniproxy-import/src/routes/http.rs; тесты uniproxy-http/tests/api_publish.rs force_be_switch_lets_an_unpublished_route_take_the_matching_requests; uniproxy-config/tests/publish.rs force_be_switch_needs_if_or_unless; uniproxy-import/tests/publish.rs force_be_switch_of_a_frontend_goes_to_the_routes_it_makes | условие стоит у маршрута; импорт ставит правило фронтенда каждому его маршруту |
| `filter` | 4.1 (стр. 6587) | todo |  |  |
| `filter-config` | 4.1 (стр. 6588) | todo |  |  |
| `filter-disable` | 4.1 (стр. 6589) | todo |  |  |
| `filter-enable` | 4.1 (стр. 6590) | todo |  |  |
| `filter-sequence` | 4.1 (стр. 6591) | todo |  |  |
| `fullconn` | 4.1 (стр. 6592) | partial | fullconn -> crates/uniproxy-core/src/lb/pool.rs (Server::limit); тест minconn_ramps_the_limit_with_the_pool_load; конфиг options_are_read | только HTTP; учитывается вместе с minconn |
| `guid` | 4.1 (стр. 6593) | todo |  |  |
| `hash-balance-factor` | 4.1 (стр. 6594) | done | hash.balance_factor -> crates/uniproxy-core/src/lb/hashed.rs (bound); импорт: crates/uniproxy-import/src/interp/hash.rs; тесты a_popular_key_spills_over_when_its_server_has_more_than_its_share, balance_factor_is_never_exceeded_while_leases_are_held | для consistent и rendezvous; map-based не учитывает, как HAProxy; для random и TCP нет |
| `hash-preserve-affinity` | 4.1 (стр. 6595) | todo |  |  |
| `hash-type` | 4.1 (стр. 6596) | done | hash.method/function/avalanche -> crates/uniproxy-core/src/lb/hashed.rs, crates/uniproxy-http/src/service.rs (HashKey); импорт: crates/uniproxy-import/src/interp/hash.rs; тесты hash_method_and_function_decide_the_server, map_based_picks_the_slot_of_hash_mod_len, consistent_moves_only_the_keys_of_a_server_that_goes_down, table_is_rebuilt_only_when_the_set_or_a_weight_changes | по умолчанию у нас rendezvous и wt6 с avalanche, у HAProxy map-based и sdbm; для source функция не используется; в TCP блока hash нет |
| `http-after-response` | 4.1 (стр. 6597) | done | crates/uniproxy-http/src/exchange/respond.rs (response_rules, after_reply); тесты a_cache_hit_gets_the_after_response_rules, the_cache_keeps_the_response_from_before_the_after_response_rules, after_response_edits_the_404_of_a_route_miss, after_response_edits_the_503_of_a_dead_backend, after_response_edits_proxied_responses_after_http_response, route_after_response_rules_run_for_that_route_only, after_response_also_edits_the_replies_of_deny_rules | правила выполняются на ответах бэкенда, файлов и кеша и на ответах самого прокси (deny, return, 403, 404, 413, 503). Кеш хранит ответ до них. Запрос, который не удалось разобрать, получает 400 без правил, как в HAProxy. Сжатие решается до этих правил, а в HAProxy после них |
| `http-check comment` | 4.1 (стр. 6598) | partial | health.expect[].comment -> crates/uniproxy-core/src/health/http_probe.rs (http_verdict), crates/uniproxy-import/src/interp/check_expect.rs; тест the_comment_of_a_failed_http_rule_is_in_the_reason (crates/uniproxy-core/tests/health_comments.rs) | относится к следующему expect и попадает в причину сбоя (comment: ...); для send не действует, как в HAProxy |
| `http-check connect` | 4.1 (стр. 6599) | partial | crates/uniproxy-import/src/interp/check_connect.rs (connect), crates/uniproxy-import/src/interp/check_list.rs; тесты crates/uniproxy-import/tests/check_links.rs (a_later_connect_is_a_link_with_its_options, a_connect_without_ssl_is_plain_text_as_in_haproxy, proto_is_an_error_in_a_tcp_list_and_linger_is_what_we_do_anyway, connect_port_as_a_sample_expression_is_an_error), crates/uniproxy-import/tests/check_links_order.rs (a_send_before_the_first_connect_is_refused_at_the_connect); рантайм: crates/uniproxy-core/src/health/connect.rs, crates/uniproxy-core/tests/health_links.rs (both_connections_are_made_and_the_check_passes_when_both_pass, a_variable_set_on_one_connection_is_read_by_the_next, a_failing_second_connection_takes_the_server_down_with_its_own_reason) | port-выражение и proto (для tcp) — ошибка при импорте; linger ничего не меняет: проверка и так закрывает соединение без сброса; proto h2/h1 переносится как вид HTTP-запроса |
| `http-check disable-on-404` | 4.1 (стр. 6600) | done | health.disable_on_404 -> crates/uniproxy-core/src/health.rs; тест disable_on_404_drains_the_server_and_recovers_when_the_check_passes_again | 404 переводит сервер в drain (не DOWN), когда проверка снова проходит, drain снимается |
| `http-check expect` | 4.1 (стр. 6601) | partial | health.expect -> crates/uniproxy-core/src/health/http_probe.rs (http_verdict, test_matches), crates/uniproxy-import/src/interp/check_expect.rs; тесты http_expect_status_list_and_rstatus, http_expect_string_and_negation_on_the_body, a_header_is_compared_in_the_way_asked_and_by_the_values_of_its_list, the_comment_of_a_failed_http_rule_is_in_the_reason, the_options_stand_before_the_match_or_after_it, header_rules_take_a_name_a_value_and_the_ways_to_compare_them | status, rstatus, string, rstring, hdr и fhdr с -m, !, comment, min-recv, ok-status, error-status, tout-status есть; string-lf, name-lf и value-lf — ошибка импорта; on-success, on-error, status-code — только текст журнала HAProxy, предупреждение |
| `http-check send` | 4.1 (стр. 6602) | partial | health.method, health.host, health.headers (форматы), health.path_fmt, health.body, health.body_fmt -> crates/uniproxy-core/src/health.rs; crates/uniproxy-import/src/interp/check_more.rs; тесты http_check_sends_its_method_host_and_headers, an_http_check_builds_its_request_from_formats_and_variables (crates/uniproxy-core/tests/health_vars.rs) | meth, uri, uri-lf, hdr (значение — формат), body и body-lf поддержаны; ver нет |
| `http-check send-state` | 4.1 (стр. 6603) | partial | health.send_state -> crates/uniproxy-core/src/health.rs (state_header); импорт: crates/uniproxy-import/src/interp/check_more.rs; тест send_state_puts_the_server_state_into_the_request (crates/uniproxy-core/tests/health_expect.rs) | заголовок X-Haproxy-Server-State: состояние с счётчиком, адрес, порт и имя сервера; node, weight и счётчики соединений HAProxy не входят |
| `http-check set-var` | 4.1 (стр. 6604) | partial | health.vars -> crates/uniproxy-core/src/health.rs (check_once, до запроса), crates/uniproxy-core/src/health/vars.rs; импорт: crates/uniproxy-import/src/interp/check_vars.rs; тест an_http_check_builds_its_request_from_formats_and_variables (crates/uniproxy-core/tests/health_vars.rs) | переменные задаются до запроса; set-var после send или expect — ошибка импорта, как и условия set-var; sess нет |
| `http-check unset-var` | 4.1 (стр. 6605) | done | health.vars (unset) -> crates/uniproxy-core/src/health/vars.rs; импорт: crates/uniproxy-import/src/interp/check_vars.rs | до запроса, как set-var |
| `http-error` | 4.1 (стр. 6606) | todo |  |  |
| `http-request` | 4.1 (стр. 6607) | done | sites.*.http_request и routes[].http_request -> crates/uniproxy-http/src/decide/rules.rs; тест request_edits_reach_the_backend_and_steer_routing |  |
| `http-response` | 4.1 (стр. 6608) | done | http_response сайта и маршрута -> conn.rs response_rules; тест response_rules_edit_headers_status_and_can_deny |  |
| `http-reuse` | 4.1 (стр. 6609) | done | crates/uniproxy-http/src/pool.rs, crates/uniproxy-http/src/exchange/attempt.rs (Kept); тесты get_with_keepalive_reuses_one_backend_connection, posts_reuse_a_live_server_connection_and_avoid_a_closed_one | поведение режима safe; never — pool_max_conn: 0; aggressive и always нет |
| `http-send-name-header` | 4.1 (стр. 6610) | done | crates/uniproxy-http/src/exchange/attempt.rs (insert_header); тест send_name_header_carries_the_chosen_server_address | значение — адрес выбранного сервера |
| `id` | 4.1 (стр. 6611) | todo |  |  |
| `ignore-persist` | 4.1 (стр. 6612) | partial | ignore_persist -> crates/uniproxy-http/src/exchange/respond.rs (plan.cookie_ignored); тест ignore_persist_drops_the_cookie_for_matching_requests | только HTTP; для запроса не читаются, не переписываются и не ставятся cookie |
| `load-server-state-from-file` | 4.1 (стр. 6613) | partial | server_state (один файл на конфигурацию); импорт: crates/uniproxy-import/src/server_state.rs; тест what_one_file_cannot_say_is_named_with_its_line | global читается как server_state; none и local не переносятся (предупреждение импорта): файл состояния задаётся на весь процесс, не на бэкенд |
| `log` | 4.1 (стр. 6614) | done | sites[].log и tcp[].log -> crates/uniproxy-config/src/log_routes.rs (Config::log_routes), crates/uniproxy-http/src/log_line.rs, crates/uniproxy/src/services.rs (loggers); импорт: crates/uniproxy-import/src/routes/logs.rs (site_log); тесты log_routes.rs (11 случаев), sites_with_nothing_of_their_own_share_the_global_logger, no_log_writes_nothing_for_the_site, log_lines_of_a_frontend_are_its_own_targets_and_global_is_kept_apart | no log -> off; log global -> общий вывод и общие цели плюс свои; log <цель> -> только свои цели; frontend без строк log не пишет журнал, как в HAProxy; ring@ есть. log-profile (tag, on close\|error\|any с format и sd, один профиль на секцию) переносится; on accept/request/connect/response/drop и log-steps — ошибка импорта: строка пишется одна на запрос при завершении |
| `log-format` | 4.1 (стр. 6615) | done | sites[].log.format, tcp[].log.format, log.format -> crates/uniproxy-config/src/log_routes.rs, crates/uniproxy-http/src/log_line.rs; тесты each_frontend_keeps_its_own_log_format, every_alias_of_the_table_compiles | по секциям; псевдонимы без данных в журнале см. раздел log-alias |
| `log-format-sd` | 4.1 (стр. 6616) | done | log.format_sd и sites[].log.format_sd -> crates/uniproxy-rules/src/logfmt.rs (compile_sd), crates/uniproxy-syslog/src/format.rs (SD в заголовке rfc5424), crates/uniproxy-log/src/ring.rs (log_sd_at), crates/uniproxy-config/src/log_routes.rs; тесты structured_data_goes_into_the_rfc5424_header_of_its_line, quote_bracket_and_backslash_of_a_value_are_escaped, syslog_gets_the_short_line_with_its_structured_data | по секциям; значения экранируются всегда; без получателя rfc5424 это ошибка настройки |
| `log-tag` | 4.1 (стр. 6617) | done | sites[].log.tag, tcp[].log.tag -> crates/uniproxy-config/src/log_routes.rs (writer_of), crates/uniproxy-log/src/logger.rs (handle_tagged); тесты a_tag_alone_keeps_the_outputs_of_the_global_writer | тег пишется в каждой строке секции; общий тег — log.tag |
| `log-steps` | 4.1 (стр. 6618) | todo |  |  |
| `max-keep-alive-queue` | 4.1 (стр. 6619) | done | max_keep_alive_queue -> crates/uniproxy-core/src/lb/picker.rs (kept_seat), crates/uniproxy-http/src/exchange/acquire.rs; тесты: uniproxy-http tests/item4_runtime.rs a_client_waits_for_its_last_server_or_goes_to_another; uniproxy-core tests/keep_alive_queue.rs a_full_server_is_waited_for_only_up_to_the_limit; uniproxy-import tests/keep_alive_queue.rs | Вместе с option prefer-last-server |
| `max-session-srv-conns` | 4.1 (стр. 6620) | todo |  |  |
| `maxconn` | 4.1 (стр. 6621) | done | limits.max_connections, listen.http.max_connections, tcp[].max_connections; тесты http_connection_limit_holds_excess_clients_until_a_slot_frees, limits_of_a_frontend_go_to_its_listener |  |
| `mode` | 4.1 (стр. 6622) | partial | две секции: sites (HTTP) и tcp (TCP) | режим задаётся секцией, а не ключом mode |
| `monitor fail` | 4.1 (стр. 6623) | todo |  |  |
| `monitor-uri` | 4.1 (стр. 6624) | replaced | listen.admin -> /healthz в crates/uniproxy-admin/src/pages.rs | отдельный эндпоинт на admin-порту, а не на сайте |
| `option abortonclose` | 4.1 (стр. 6625) | done | abort_on_close -> crates/uniproxy-http/src/exchange/watch.rs, crates/uniproxy-core/src/tcp.rs (abort_on_close), crates/uniproxy-tls/src/server.rs (accept_with); тесты the_server_hears_that_the_client_has_left, a_request_in_the_queue_leaves_with_its_client, also_over_tls, a_client_that_leaves_the_queue, a_client_that_has_gone_gets_no_handshake | в HTTP включено, в TCP выключено, как в HAProxy; соединение с сервером закрывается целиком (HAProxy: NOLINGER делает то же), клиент получает 400 |
| `option allbackups` | 4.1 (стр. 6626) | partial | allbackups -> crates/uniproxy-core/src/lb/pool.rs (PoolOptions, snapshot); тест allbackups_uses_every_backup_and_default_uses_the_first; конфиг options_are_read | по умолчанию (без allbackups) только первый доступный резервный сервер, как в HAProxy; TCP-маршруты пока без этой опции |
| `option checkcache` | 4.1 (стр. 6627) | done | checkcache -> crates/uniproxy-http/src/exchange/checkcache.rs; тесты: uniproxy/tests/checkcache.rs a_cookie_on_a_cacheable_response_is_not_sent_with_the_option, what_counts_is_the_response_as_the_rules_left_it; uniproxy-import tests/checkcache.rs | Проверка идёт и после http-after-response (HAProxy — перед ним): важно то, что увидит клиент |
| `option clitcpka` | 4.1 (стр. 6628) | done | listen.*.keepalive -> crates/uniproxy-io/src/sockopt.rs set_keepalive; тест keepalive_values_are_read_back | Задаётся на листенере (объектная форма listen), а не на прокси. Применяется к каждому принятому соединению. |
| `option contstats` | 4.1 (стр. 6629) | todo |  |  |
| `option disable-h2-upgrade` | 4.1 (стр. 6630) | partial | Upgrade: h2c не передаётся бэкенду никогда: crates/uniproxy-http/src/decide/plan.rs (names_h2); тест an_h2c_upgrade_never_reaches_the_server | отключить приём HTTP/2 с prior knowledge на открытом порту пока нельзя |
| `option dontlog-normal` | 4.1 (стр. 6631) | done | crates/uniproxy-http/src/access_log.rs (level); тест dontlog_normal_leaves_only_what_went_wrong; TCP: crates/uniproxy/src/tcp_log.rs (level) |  |
| `option dontlognull` | 4.1 (стр. 6632) | done | TCP: dontlog_null, crates/uniproxy/src/tcp_log.rs; тест a_connection_without_a_byte_can_be_left_out. HTTP: соединения без запроса не журналируются (crates/uniproxy-http/src/service.rs, Worker::lost); тест each_failure_has_its_reason_and_who_only_looks_is_left_out |  |
| `option external-check` | 4.1 (стр. 6634) | todo |  |  |
| `option forwardfor` | 4.1 (стр. 6635) | done | crates/uniproxy-http/src/head.rs (X-Forwarded-For всегда); тест hop_by_hop_and_spoofed_forwarding_headers_are_dropped | включено всегда; список клиента остаётся только от trusted_proxies; except, header и if-none импортёр пишет правилами |
| `option forwarded` | 4.1 (стр. 6636) | partial | options.forwarded -> crates/uniproxy-http/src/site_opts.rs (forwarded); тесты option_forwarded_writes_the_rfc7239_parameters_chosen, forwarded_quotes_what_the_grammar_requires | нет вариантов *-expr; присланный клиентом заголовок заменяется, а не дополняется |
| `option h1-case-adjust-bogus-client` | 4.1 (стр. 6637) | todo |  |  |
| `option h1-case-adjust-bogus-server` | 4.1 (стр. 6638) | todo |  |  |
| `option http-buffer-request` | 4.1 (стр. 6639) | replaced | правила с req.body* сами ждут тело (первые 16 КиБ): crates/uniproxy-http/src/decide/mod.rs (NeedBody), crates/uniproxy-http/src/io.rs (peek_body); тест rules_see_the_request_body_on_both_protocols | отдельная опция не нужна: в HAProxy без неё такие правила молча не срабатывают |
| `option http-drop-request-trailers` | 4.1 (стр. 6640) | replaced | тело переписывается без трейлеров всегда: crates/uniproxy-http/src/io.rs (forward_chunked); тест request_trailers_are_not_passed_on | передачи трейлеров пока нет вообще (понадобится для gRPC) |
| `option http-drop-response-trailers` | 4.1 (стр. 6641) | replaced | crates/uniproxy-http/src/io.rs (forward_chunked); тест response_trailers_are_not_passed_on | передачи трейлеров пока нет вообще |
| `option http-ignore-probes` | 4.1 (стр. 6642) | todo |  |  |
| `option http-keep-alive` | 4.1 (стр. 6643) | done | keep-alive на обеих сторонах (crates/uniproxy-http/src/exchange/mod.rs, pool.rs); тест get_with_keepalive_reuses_one_backend_connection | включено всегда |
| `option http-no-delay` | 4.1 (стр. 6644) | todo |  |  |
| `option http-pretend-keepalive` | 4.1 (стр. 6645) | todo |  |  |
| `option http-restrict-req-hdr-names` | 4.1 (стр. 6646) | done | crates/uniproxy-http/src/site_opts.rs (restrict); тесты restrict_req_hdr_names_reject_delete_and_preserve, restricted_names_are_exactly_the_alnum_hyphen_set, h2c_unique_id_reaches_the_backend_and_restricted_names_are_rejected | проверка после http-request; reject отвечает 403 (как HAProxy) |
| `option http-server-close` | 4.1 (стр. 6647) | done | crates/uniproxy-http/src/exchange/respond.rs (clean); тест server_close_keeps_the_client_connection_and_closes_the_server_side | серверное соединение не возвращается в пул (как HAProxy, по смыслу); клиентское живёт |
| `option http-use-proxy-header` | 4.1 (стр. 6648) | todo |  |  |
| `option httpchk` | 4.1 (стр. 6649) | partial | health.path, health.method, health.host, health.headers, health.expect -> crates/uniproxy-core/src/health.rs; у TCP-listener тоже (тест clients_go_with_the_primary); тест http_check_500_goes_down_and_200_stays_up; тест http_check_sends_its_method_host_and_headers; у маршрута с FastCGI: health.fcgi -> crates/uniproxy-core/src/health/fcgi_exchange.rs, crates/uniproxy-config/src/decode/fastcgi.rs (attach_checks); тесты a_fastcgi_ping_that_answers_200_passes_and_sends_the_script_name, a_fastcgi_ping_that_answers_503_takes_the_server_down (crates/uniproxy-core/tests/health_fcgi.rs) | version только HTTP/1.1 (или HTTP/2 через check-proto h2), прочие — предупреждение; host — log-format; у FastCGI-маршрута тело проверки и именованная HTTP-проверка сервера — ошибка |
| `option httpclose` | 4.1 (стр. 6650) | done | crates/uniproxy-http/src/decide/plan.rs (client_close, server_headers); тест httpclose_closes_both_sides_after_one_answer |  |
| `option httplog` | 4.1 (стр. 6651) | partial | log.format: httplog -> crates/uniproxy-rules/src/logfmt/builtin.rs; тест option_httplog_matches_the_example_of_8_2_3 | формат примера 8.2.3 совпадает байт в байт; журнал заполняет его значениями UniProxy, часть полей без данных; импортёр переносит option httplog в log.format (на процесс: разные форматы в секциях — ошибка) |
| `option httpslog` | 4.1 (стр. 6652) | partial | crates/uniproxy-config/src/decode.rs (log.format: httpslog); тест httpslog_format_is_selected_by_name | формат выбирается глобально (log.format), не на сайте |
| `option idle-close-on-response` | 4.1 (стр. 6653) | done | всегда так: crates/uniproxy-http/src/h1.rs закрывает соединение только с ответом, при остановке тоже; тест a_stop_ends_the_connections_over_the_given_time (never) |  |
| `option independent-streams` | 4.1 (стр. 6654) | todo |  |  |
| `option ldap-check` | 4.1 (стр. 6655) | done | health.type: ldap -> crates/uniproxy-core/src/health/protocols.rs (LDAP_BIND_REQUEST, ldap_bind_reply); импорт: crates/uniproxy-import/src/interp/option.rs (wire_kind); тесты ldap_success_error_split_truncated_and_garbage, ldap_bind_request_is_the_anonymous_bind_of_tcpcheck_c, ldap_length_beyond_the_read_limit_fails_at_once, ldap_check_through_the_health_loop_marks_the_server_up | анонимный bind, проходит resultCode 0; длина сообщения ограничена 16 KiB |
| `option log-health-checks` | 4.1 (стр. 6656) | done | health.log_checks -> crates/uniproxy-core/src/health.rs (check_loop); тест log_health_checks_tells_each_failure_and_the_state_change (crates/uniproxy-core/tests/health_target.rs) снимает строки цикла через uniproxy_rt::note::capture; без ключа тест without_log_health_checks_a_failure_is_not_told_as_a_check_line | как в HAProxy: одна строка на повторяющуюся причину; строки смены состояния пишутся всегда |
| `option log-separate-errors` | 4.1 (стр. 6657) | done | log.separate_errors -> crates/uniproxy-rules/src/edits.rs (LogLevel::of_line); тест syslog_gets_the_level_of_each_connection; импорт: log_separate_errors_of_any_frontend_is_for_the_whole_log | одна настройка на процесс, как и сам журнал: при импорте включается, если включена хотя бы у одного фронтенда |
| `option logasap` | 4.1 (стр. 6658) | partial | crates/uniproxy-http/src/access_log.rs (write_log после обмена) | строка пишется по окончании обмена, а не при получении заголовков ответа; клиент разницы не видит, журнал — да |
| `option mysql-check` | 4.1 (стр. 6659) | done | health.type: mysql (user, mysql: post41\|pre41) -> crates/uniproxy-core/src/health/protocols.rs (mysql_request, mysql_greeting, mysql_reply); импорт: crates/uniproxy-import/src/interp/option.rs (wire_kind); тесты mysql_success_error_split_truncated_and_garbage, mysql_request_is_the_handshake_of_tcpcheck_c, mysql_without_user_judges_only_the_greeting, mysql_check_with_user_and_mode_becomes_the_listener_health | приветствие, вход post-41 и pre-41, ответ OK или ERR с текстом ошибки, как в tcpcheck.c; post-80 и post-80-sha2 (AuthSwitchRequest) не переносятся |
| `option nolinger` | 4.1 (стр. 6660) | done | listen.*.nolinger и server_socket.nolinger; тесты nolinger_sets_linger_on_with_zero_timeout, the_options_are_those_of_the_socket, both_sides_of_a_tcp_listener | Сброс отбрасывает неотправленные данные, как в HAProxy. |
| `option originalto` | 4.1 (стр. 6661) | done | crates/uniproxy-http/src/site_opts.rs (server_headers); тест originalto_names_the_address_the_client_connected_to | адрес слушателя; параметров except и header у HAProxy нет |
| `option persist` | 4.1 (стр. 6662) | partial | persist -> crates/uniproxy-config decode.rs, crates/uniproxy-core/src/lb/picker.rs (pick_by_cookie forced), conn.rs; тесты persist_keeps_sending_to_a_down_cookie_server, force_persist_takes_the_down_cookie_server_only_when_the_condition_holds, persist_is_a_boolean_on_the_route | касается только cookie-персистентности; постоянство по источнику и другие методы не связаны с этой опцией |
| `option pgsql-check` | 4.1 (стр. 6663) | done | health.type: pgsql (user) -> crates/uniproxy-core/src/health/protocols.rs (pgsql_request, pgsql_reply); импорт: crates/uniproxy-import/src/interp/option.rs (wire_kind); тесты pgsql_success_error_split_truncated_and_garbage, pgsql_request_is_the_startup_message_of_tcpcheck_c, pgsql_error_message_is_bounded_and_clean, pgsql_ldap_and_ssl_hello_checks_import | стартовое сообщение с user, ответ R или E (текст поля M), как в tcpcheck.c |
| `option prefer-last-server` | 4.1 (стр. 6664) | partial | prefer_last_server -> crates/uniproxy-http/src/exchange/acquire.rs (last_server, acquire); тест prefer_last_server_keeps_a_client_connection_on_its_server | только HTTP, на уровне клиентского соединения; cookie и use_server важнее |
| `option redispatch` | 4.1 (стр. 6665) | done | redispatch -> crates/uniproxy-config decode.rs, crates/uniproxy-http/src/exchange/acquire.rs (redispatch_due, Tries); тесты redispatch_true_moves_the_last_retry_to_another_server, redispatch_interval_one_moves_on_the_first_retry, without_redispatch_retries_stay_on_the_cookie_server, redispatch_true_uses_the_last_retry_interval_and_integer_sets_it | интервал N как в stream.c (k % N, отрицательный N от конца); по умолчанию выключено, как в HAProxy |
| `option redis-check` | 4.1 (стр. 6666) | done | health.type: redis -> crates/uniproxy-core/src/health.rs (redis_steps); тест redis_check_passes_on_pong_and_fails_on_error | PING и ожидание +PONG, как в tcpcheck.c |
| `option smtpchk` | 4.1 (стр. 6667) | done | health.type: smtp -> crates/uniproxy-core/src/health.rs (smtp_steps); тест smtp_check_needs_the_banner_and_a_two_xx_reply_to_helo | баннер, HELO localhost, 2xx; QUIT не посылается |
| `option socket-stats` | 4.1 (стр. 6668) | todo |  |  |
| `option splice-auto` | 4.1 (стр. 6669) | n/a | crates/uniproxy-core/src/pipe.rs: user-space копирование | splice(2) — Linux-специфика |
| `option splice-request` | 4.1 (стр. 6670) | n/a | crates/uniproxy-core/src/pipe.rs: user-space копирование | splice(2) — Linux-специфика |
| `option splice-response` | 4.1 (стр. 6671) | n/a | crates/uniproxy-core/src/pipe.rs: user-space копирование | splice(2) — Linux-специфика |
| `option spop-check` | 4.1 (стр. 6672) | todo |  |  |
| `option srvtcpka` | 4.1 (стр. 6673) | done | server_socket.keepalive -> crates/uniproxy-io/src/connect.rs; тесты keepalive_values_are_read_back, tcp_listener_object_form_proxies_with_server_options, keep_alive_is_for_the_side_that_the_option_names |  |
| `option ssl-hello-chk` | 4.1 (стр. 6674) | done | health.type: ssl_hello -> crates/uniproxy-core/src/health/protocols.rs (ssl_hello_request, ssl_hello_reply); импорт: crates/uniproxy-import/src/interp/option.rs (wire_kind); тесты ssl_hello_accepts_a_tls_record_and_rejects_other_bytes, ssl_hello_request_is_the_client_hello_of_tcpcheck_c | ClientHello SSLv3 с 39 наборами шифров; ответ записи 0x15 или 0x16, как в tcpcheck.c |
| `option tcp-check` | 4.1 (стр. 6676) | partial | health.tcp -> crates/uniproxy-core/src/health.rs; тест redis_check_passes_on_pong_and_fails_on_error | шаги send и expect есть; шаг connect нет (порт и TLS берутся у сервера) |
| `option tcp-smart-accept` | 4.1 (стр. 6677) | todo |  |  |
| `option tcp-smart-connect` | 4.1 (стр. 6678) | todo |  |  |
| `option tcpka` | 4.1 (стр. 6679) | done | listen.*.keepalive (клиент) и server_socket.keepalive (сервер); тесты keepalive_values_are_read_back, keep_alive_is_for_the_side_that_the_option_names |  |
| `option tcplog` | 4.1 (стр. 6680) | done | log.tcp_format: tcplog и clf; crates/uniproxy/src/tcp_log.rs, crates/uniproxy-core/src/visit.rs; crates/uniproxy/src/tcp_log.rs, crates/uniproxy-core/src/visit.rs, crates/uniproxy-import/tests/logging.rs |  |
| `option use-small-buffers` | 4.1 (стр. 6681) | todo |  |  |
| `persist rdp-cookie` | 4.1 (стр. 6682) | todo |  |  |
| `quic-initial` | 4.1 (стр. 6683) | done | listen.quic_initial -> crates/uniproxy-core/src/front_rules.rs (on_first_datagram), crates/uniproxy-http/src/front.rs (judge); тесты crates/uniproxy-http/tests/front_rules.rs: a_client_of_http3_is_judged_by_its_first_datagram; crates/uniproxy-import/tests/quic.rs: the_rules_on_the_first_packet_go_to_the_listener | do-log в этих правилах нет |
| `rate-limit sessions` | 4.1 (стр. 6684) | done | listen.http.max_connections_per_second, tcp[].max_connections_per_second -> crates/uniproxy-core/src/gate.rs (Gate); тесты every_rate_has_its_own_clients, limits_of_a_frontend_go_to_its_listener | лишние соединения ждут, как в HAProxy |
| `redirect` | 4.1 (стр. 6685) | partial | routes[].redirect {to, code} -> crates/uniproxy-http/src/service.rs; тест redirect_route_answers_without_backend | только абсолютный to с кодом 301/302/303/307/308; формы scheme и prefix нет |
| `retries` | 4.1 (стр. 6687) | partial | tcp[].retries и routes[].retries / to.retries (crates/uniproxy-config decode.rs, Proxy.retries); crates/uniproxy-http/src/exchange/acquire.rs acquire; тесты retries_on_dead_backend, retries_is_read_and_bounded, retries_zero_gives_up_on_a_refused_connect_and_the_default_does_not | retry-on не реализован: повтор только при отказе подключения, без повтора после отправки запроса и без 503/502-ответов |
| `retry-on` | 4.1 (стр. 6688) | partial | retry_on -> crates/uniproxy-config decode.rs (RetryOn), crates/uniproxy-http/src/exchange/acquire.rs (Tries); тесты retry_on_503_moves_the_request_to_the_next_server, empty_response_is_retried_only_when_asked, a_small_post_body_is_replayed_as_haproxy_does_for_a_buffered_request, a_chunked_body_is_replayed_only_when_all_of_it_is_here, retry_on_none_turns_off_connection_failure_retries_too, retry_on_reads_keywords_and_status_codes_as_a_list_or_a_string | junk-response и 0rtt-rejected принимаются, но не повторяются; повтор на том же сервере не делается; response-timeout повторяется только для фазы ожидания заголовков; тело chunked повторяется, если оно уже целиком в буфере |
| `server` | 4.1 (стр. 6689) | partial | sites[].routes[].to, tcp[].to; тест single_backend_scalar_and_object_forms | адреса, weight, backup; опции server не реализованы |
| `server-state-file-name` | 4.1 (стр. 6690) | partial | импорт: crates/uniproxy-import/src/server_state.rs (предупреждение); тест what_one_file_cannot_say_is_named_with_its_line | файл на каждый бэкенд не поддержан: один файл server_state на всю конфигурацию |
| `server-template` | 4.1 (стр. 6691) | replaced | to[].replicas -> crates/uniproxy/src/servers.rs; тест every_address_of_a_name_is_a_server_of_its_own; импорт: crates/uniproxy-import/src/interp/server_template.rs, тест server_template_count_range_and_srv_are_replicas | число мест задаёт replicas; префикс и номера мест не переносятся (предупреждение импорта); SRV — replicas у имени _service._proto.домен |
| `source` | 4.1 (стр. 6692) | done | server_socket: {source, transparent, interface} -> crates/uniproxy-core/src/way.rs, crates/uniproxy-io/src/connect.rs; тесты all_connections_come_from_the_source, a_server_sees_the_client, a_connection_from_the_address_of_a_client_serves_that_client_only, a_check_comes_from_the_source | для HTTP и TCP; имя вместо адреса не принимается; hdr_ip знает и IPv6 |
| `srvtcpka-cnt` | 4.1 (стр. 6693) | done | server_socket.keepalive.count; тесты keepalive_values_are_read_back, keep_alive_is_for_the_side_that_the_option_names | до 100 |
| `srvtcpka-idle` | 4.1 (стр. 6694) | done | server_socket.keepalive.idle; тесты keepalive_values_are_read_back, keep_alive_is_for_the_side_that_the_option_names |  |
| `srvtcpka-intvl` | 4.1 (стр. 6695) | done | server_socket.keepalive.interval; тесты keepalive_values_are_read_back, keep_alive_is_for_the_side_that_the_option_names |  |
| `stats admin` | 4.1 (стр. 6696) | todo |  |  |
| `stats auth` | 4.1 (стр. 6697) | todo |  |  |
| `stats enable` | 4.1 (стр. 6698) | replaced | listen.admin -> crates/uniproxy-admin/src/pages.rs (/ui); тест crates/uniproxy-http/tests/ui.rs (ui_page_is_served_with_its_security_headers) | страница не строится на фронтенде: она на админ-порту listen.admin, и импорт его не создаёт, директива stats пропускается с предупреждением |
| `stats hide-version` | 4.1 (стр. 6699) | todo |  |  |
| `stats http-request` | 4.1 (стр. 6700) | todo |  |  |
| `stats realm` | 4.1 (стр. 6701) | todo |  |  |
| `stats refresh` | 4.1 (стр. 6702) | todo |  |  |
| `stats scope` | 4.1 (стр. 6703) | todo |  |  |
| `stats show-desc` | 4.1 (стр. 6704) | todo |  |  |
| `stats show-legends` | 4.1 (стр. 6705) | todo |  |  |
| `stats show-node` | 4.1 (стр. 6706) | todo |  |  |
| `stats show-version` | 4.1 (стр. 6707) | todo |  |  |
| `stats uri` | 4.1 (стр. 6708) | replaced | listen.admin -> crates/uniproxy-admin/src/pages.rs (/ui); тест crates/uniproxy-http/tests/ui.rs (ui_page_is_served_with_its_security_headers) | путь фиксирован: /ui на админ-порту, а не uri из haproxy.cfg; импорт не переносит |
| `stick match` | 4.1 (стр. 6710) | partial | stick: -> crates/uniproxy-rules/src/sticking.rs (parse_sticks), crates/uniproxy-http/src/stick/{route,sticking}.rs, decide/rules.rs, exchange/acquire.rs; тесты stick_on_src_keeps_a_client_on_the_server_that_first_answered, a_cookie_has_precedence_over_a_stick_match, a_stick_rule_with_a_condition_only_applies_when_it_holds | только HTTP (TCP-листенеры нет); server_id — хеш имени сервера (id сохраняется при перестановке), два сервера маршрута с одним хешем — ошибка загрузки; ignore_persist на stick не действует, как в HAProxy |
| `stick on` | 4.1 (стр. 6711) | partial | stick: on -> crates/uniproxy-rules/src/sticking.rs (две строки: match и store-request); тест stick_on_src_keeps_a_client_on_the_server_that_first_answered; импорт: crates/uniproxy-import/src/routes/stick.rs, тест stick_on_without_table_uses_the_backends_own_table | как match + store-request; без table берётся единственная таблица конфига, в импорте — таблица бэкенда |
| `stick store-request` | 4.1 (стр. 6712) | partial | stick: store-request -> crates/uniproxy-http/src/stick/sticking.rs (on_request, commit); тест the_entry_holds_the_server_that_answered_after_a_retry | запись пишется, когда ответил сервер (как в HAProxy, где process_store_rules идёт на ответ); до 8 записей на запрос; ключ вычисляется на запросе, а не после соединения |
| `stick store-response` | 4.1 (стр. 6713) | partial | stick: store-response -> crates/uniproxy-http/src/stick/sticking.rs (on_response), exchange/respond.rs (stick_stores); тест store_response_keeps_the_server_that_sent_the_cookie | правила ответа видят ответ сервера до http-response; записи с ответом, который переписал http-response, тоже пишутся |
| `stick-table` | 4.1 (стр. 6714) | partial | crates/uniproxy-stick/src/table.rs (шардированная таблица); тест lookup_replaces_expired_entry_with_fresh_state | внутренняя таблица для rate_limit; в конфиге её нельзя объявить |
| `tcp-check comment` | 4.1 (стр. 6715) | partial | health.tcp (comment step) -> crates/uniproxy-core/src/health/http_probe.rs (run_steps); тест the_comment_of_a_failed_expect_is_in_the_reason, тест a_tcp_check_comment_is_for_the_expects_up_to_the_next_send (crates/uniproxy-core/tests/health_comments.rs) | относится к следующему expect; после send не действует |
| `tcp-check connect` | 4.1 (стр. 6716) | partial | crates/uniproxy-import/src/interp/check_connect.rs (connect), crates/uniproxy-import/src/interp/check_list.rs; тесты crates/uniproxy-import/tests/check_links.rs (a_later_connect_is_a_link_with_its_options, a_connect_without_ssl_is_plain_text_as_in_haproxy, proto_is_an_error_in_a_tcp_list_and_linger_is_what_we_do_anyway, connect_port_as_a_sample_expression_is_an_error), crates/uniproxy-import/tests/check_links_order.rs (a_send_before_the_first_connect_is_refused_at_the_connect); рантайм: crates/uniproxy-core/src/health/connect.rs, crates/uniproxy-core/tests/health_links.rs (both_connections_are_made_and_the_check_passes_when_both_pass, a_variable_set_on_one_connection_is_read_by_the_next, a_failing_second_connection_takes_the_server_down_with_its_own_reason) | port-выражение и proto (для tcp) — ошибка при импорте; linger ничего не меняет: проверка и так закрывает соединение без сброса; proto h2/h1 переносится как вид HTTP-запроса |
| `tcp-check expect` | 4.1 (стр. 6717) | partial | health.tcp (expect) -> crates/uniproxy-core/src/health/http_probe.rs (run_steps, expect), crates/uniproxy-import/src/interp/check_expect.rs; тесты redis_check_passes_on_pong_and_fails_on_error, a_reply_is_judged_when_min_recv_bytes_or_its_end_have_come, a_rule_that_does_not_hold_drains_the_server_when_told_so, the_last_rule_that_holds_drains_the_server_when_told_so, a_rule_turned_around_holds_when_the_bytes_are_not_there, a_tcp_expect_has_the_same_options_and_the_same_mark | string, rstring, binary, !, comment, min-recv, ok-status, error-status, tout-status есть; rbinary, string-lf, binary-lf — ошибка импорта |
| `tcp-check send` | 4.1 (стр. 6718) | partial | health.tcp (send) -> crates/uniproxy-core/src/health/http_probe.rs (run_steps); тест redis_check_passes_on_pong_and_fails_on_error; тест a_send_format_sends_the_variable_and_the_server_gets_it (crates/uniproxy-core/tests/health_vars.rs) | send и send-lf поддержаны; comment у send нет |
| `tcp-check send-lf` | 4.1 (стр. 6719) | done | health.tcp (send_fmt) -> crates/uniproxy-core/src/health/http_probe.rs (run_steps), crates/uniproxy-rules/src/logfmt.rs (render_raw); импорт: crates/uniproxy-import/src/interp/check_more.rs; тест a_send_format_sends_the_variable_and_the_server_gets_it (crates/uniproxy-core/tests/health_vars.rs) | формат выводится как есть, без экранирования; comment нет |
| `tcp-check send-binary` | 4.1 (стр. 6720) | partial | health.tcp (send_binary) -> crates/uniproxy-config/src/decode/check_rules.rs, crates/uniproxy-core/src/health/http_probe.rs (run_steps); тест tcp_sequence_steps_decode_send_and_expect | send-binary и send-binary-lf (формат из hex) поддержаны; отправка send-binary тестом сети не покрыта |
| `tcp-check send-binary-lf` | 4.1 (стр. 6721) | done | health.tcp (send_binary_fmt) -> crates/uniproxy-core/src/health/http_probe.rs (run_steps); импорт: crates/uniproxy-import/src/interp/check_more.rs; тест tcp_check_send_lf_and_send_binary_lf_are_format_steps (crates/uniproxy-import/tests/health_vars.rs) | сетевой тест не сделан: проверено импортом и разбором hex |
| `tcp-check set-var` | 4.1 (стр. 6722) | partial | health.tcp (set_var) -> crates/uniproxy-core/src/health/vars.rs; импорт: crates/uniproxy-import/src/interp/check_vars.rs; тесты tcp_check_set_var_takes_its_scope_conditions_and_expression (crates/uniproxy-import/tests/health_vars.rs), a_proc_variable_set_by_one_check_is_read_by_another (crates/uniproxy-core/tests/health_vars.rs) | области check. и proc.; условия ifexists, ifnotexists, ifset, ifnotset, ifempty, ifnotempty, ifgt, iflt; sess нет; значение, которого нет, не задаёт переменную |
| `tcp-check unset-var` | 4.1 (стр. 6723) | done | health.tcp (unset_var) -> crates/uniproxy-core/src/health/vars.rs; импорт: crates/uniproxy-import/src/interp/check_vars.rs | удаляет переменную своей области |
| `tcp-request connection` | 4.1 (стр. 6724) | done | listen.tcp_request, tcp[].tcp_request (connection) -> crates/uniproxy-core/src/front_rules.rs; тесты crates/uniproxy-http/tests/front_rules.rs: a_client_that_is_not_wanted_is_turned_away_before_it_says_a_word, clients_of_http3_pass_the_same_rules; crates/uniproxy-core/tests/front_rules.rs: a_client_that_is_turned_away_gets_a_reset_whichever_rule_does_it; crates/uniproxy-core/tests/tcp_stick.rs |  |
| `tcp-request content` | 4.1 (стр. 6725) | partial | tcp[].tcp_request (content) -> crates/uniproxy-core/src/tcp_rules.rs; тесты content_rules_inspect_the_first_bytes_before_any_server_is_contacted, crates/uniproxy-core/tests/tcp_stick.rs: a_counter_set_in_session_is_read_in_content | для TCP-слушателей; у сайтов вместо них http_request; switch-mode и use-service не реализованы (ошибка в конфиге); tcp-response конфиг не принимает |
| `tcp-request inspect-delay` | 4.1 (стр. 6726) | partial | tcp[].tcp_request (inspect-delay) -> crates/uniproxy-core/src/tcp_rules.rs; тест content_rules_inspect_the_first_bytes_before_any_server_is_contacted; разбор: crates/uniproxy-rules/tests/tcp_parse.rs, тест inspect_delay_units | тест на истечение задержки в core отсутствует; решение по пришедшим байтам проверено на уровне правил (тест final_call_decides_with_the_data_it_has) |
| `tcp-request session` | 4.1 (стр. 6727) | done | listen.tcp_request, tcp[].tcp_request (session) -> crates/uniproxy-core/src/front_rules.rs; тесты crates/uniproxy-http/tests/front_rules.rs: a_session_rule_sees_what_the_handshake_has_told, what_the_first_rules_set_is_there_for_every_request; crates/uniproxy-core/tests/tcp_stick.rs: a_counter_set_in_session_is_read_in_content |  |
| `tcp-response content` | 4.1 (стр. 6728) | todo |  |  |
| `tcp-response inspect-delay` | 4.1 (стр. 6729) | todo |  |  |
| `timeout check` | 4.1 (стр. 6730) | done | health.timeout -> crates/uniproxy-core/src/health.rs; тест unreachable_server_times_out_and_goes_down | таймаут проверки задаётся health.timeout |
| `timeout client` | 4.1 (стр. 6731) | done | timeouts.client -> crates/uniproxy-core/src/pipe.rs (Patience), crates/uniproxy-http/src/io.rs (Idle); тесты a_client_that_stops_reading_is_given_up_by_its_own_limit, an_upload_that_stops_is_answered_408, the_one_that_may_be_silent_for_less_ends_it | без ключа — как timeouts.idle |
| `timeout client-fin` | 4.1 (стр. 6732) | done | timeouts.client_fin -> crates/uniproxy-core/src/pipe.rs; тест half_closed_connections_have_limits_of_their_own | TCP и туннели HTTP |
| `timeout client-hs` | 4.1 (стр. 6733) | done | limits.handshake_timeout -> crates/uniproxy-http/src/serve.rs; тест the_handshake_has_a_limit_of_its_own | один на все сайты; без ключа — limits.header_timeout |
| `timeout connect` | 4.1 (стр. 6734) | partial | routes[].timeouts.connect, tcp[].timeouts.connect; тест retries_on_dead_backend | есть для HTTP и TCP; отдельной проверки на HTTP-маршруте нет |
| `timeout http-keep-alive` | 4.1 (стр. 6735) | done | limits.keepalive_timeout -> crates/uniproxy-http/src/h1.rs, h2/serve.rs; тесты idle_keepalive_client_is_closed_silently, both_ends_have_timeouts_of_their_own | один на все сайты: следующий запрос может быть к другому |
| `timeout http-request` | 4.1 (стр. 6736) | partial | limits.header_timeout (10s); тест oversized_head_is_431_and_slow_head_is_408 | одно значение на все сайты: до конца заголовков сайт неизвестен |
| `timeout queue` | 4.1 (стр. 6737) | done | timeouts.queue (по умолчанию 5s); тест backend_max_connections_queues_requests_and_times_out_with_503 |  |
| `timeout server` | 4.1 (стр. 6738) | done | timeouts.request (заголовки ответа) и timeouts.idle (тела) -> crates/uniproxy-http/src/exchange/attempt.rs, io.rs; тесты a_slow_client_is_not_judged_by_the_limit_of_the_server, a_server_that_is_not_read_from_is_not_silent, timeouts_map_to_route_timeouts |  |
| `timeout server-fin` | 4.1 (стр. 6739) | done | timeouts.server_fin -> crates/uniproxy-core/src/pipe.rs; тест half_closed_connections_have_limits_of_their_own | TCP и туннели HTTP |
| `timeout tarpit` | 4.1 (стр. 6740) | done | crates/uniproxy-config/src/decode.rs (timeouts.tarpit); crates/uniproxy-http/src/service.rs (site_tarpit, route_tarpit); тест timeout_tarpit_sets_how_long_a_tarpit_holds_the_client | для правил сайта берётся tarpit первого маршрута; по умолчанию 5 с (как timeout connect у HAProxy по умолчанию) |
| `timeout tunnel` | 4.1 (стр. 6741) | done | timeouts.tunnel -> crates/uniproxy-http/src/exchange/respond.rs; тест timeout_tunnel_closes_an_idle_upgraded_connection |  |
| `unique-id-format` | 4.1 (стр. 6742) | done | crates/uniproxy-http/src/site_opts.rs (render_unique_id), crates/uniproxy-http/src/decide/rules.rs; тест unique_id_is_sent_to_the_backend_and_logged | формат строится по запросу как он пришёл; для ответов, которые прокси даёт до маршрутизации, id нет |
| `unique-id-header` | 4.1 (стр. 6743) | done | crates/uniproxy-http/src/decide/plan.rs (request_head); тесты unique_id_is_sent_to_the_backend_and_logged, h2c_unique_id_reaches_the_backend_and_restricted_names_are_rejected |  |
| `use_backend` | 4.1 (стр. 6744) | partial | routes[] с matcher-ами (path, methods, header, query) -> crates/uniproxy-route; тест first_matching_route_in_config_order_wins | условий на ACL нет, только простые matcher-ы |
| `use-fcgi-app` | 4.1 (стр. 6745) | done | crates/uniproxy-import/src/fcgi.rs (use_fcgi_app); тесты crates/uniproxy-import/tests/fcgi.rs (a_php_backend_becomes_a_route_that_names_the_application, use_fcgi_app_needs_fcgi_servers_and_a_declared_application) |  |
| `use-server` | 4.1 (стр. 6746) | partial | use_server -> crates/uniproxy-config decode.rs (UseServer), crates/uniproxy-http/src/service.rs (RoutePins), conn.rs (plan, acquire); тесты use_server_sends_matching_requests_to_the_named_backend, use_server_skips_a_down_server_and_the_balancer_picks, use_server_lists_name_and_optional_condition | условия ACL как у http_request; имя сервера в статистике не выводится; только HTTP |
| `dynamic-cookie-key` | 4.2 (стр. 8147) | done | cookie: { dynamic: true, dynamic_cookie_key } -> crates/uniproxy-config/src/decode/cookie.rs, crates/uniproxy-core/src/lb/dyncookie.rs, crates/uniproxy-http/src/service/build.rs; импорт: crates/uniproxy-import/src/interp/cookie.rs; тесты the_cookie_names_the_server_by_the_hash_of_the_key_and_follows_the_switch (uniproxy-http/tests/api_dynamic_cookie.rs) | ключ задаётся внутри cookie (с dynamic: true), а не отдельной строкой бэкенда; на сервер с собственным cookie не действует, как в HAProxy |
| `http-check set-var-fmt` | 4.2 (стр. 9574) | partial | health.vars (fmt) -> crates/uniproxy-core/src/health/vars.rs; импорт: crates/uniproxy-import/src/interp/check_vars.rs | как http-check set-var |
| `option accept-invalid-http-request` | 4.2 (стр. 10708) | replaced | crates/uniproxy-h1: строгий парсер; тест smuggling_attempts_are_rejected_before_reaching_the_backend | нарушения отвергаются всегда |
| `option accept-invalid-http-response` | 4.2 (стр. 10716) | replaced | crates/uniproxy-h1: строгий парсер ответов | нарушения отвергаются всегда |
| `option accept-unsafe-violations-in-http-request` | 4.2 (стр. 10724) | replaced | crates/uniproxy-h1: строгий парсер | небезопасные нарушения не принимаются |
| `option accept-unsafe-violations-in-http-response` | 4.2 (стр. 10802) | replaced | crates/uniproxy-h1: строгий парсер ответов | небезопасные нарушения не принимаются |
| `ssl-f-use` | 4.2 (стр. 13780) | todo |  |  |
| `stats show-modules` | 4.2 (стр. 14192) | todo |  |  |
| `tcp-check set-var-fmt` | 4.2 (стр. 14979) | partial | health.tcp (set_var с fmt) -> crates/uniproxy-core/src/health/vars.rs; импорт: crates/uniproxy-import/src/interp/check_vars.rs | как set-var, значение — формат |

## Действия правил (4.3 / 4.4)

Раздел HAProxy: 4.3, 4.4. Ключ категории: `action`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `accept` | 4.3: QUIC Ini, TCP RqCon, TCP RqSes, TCP RqCnt, TCP RsCnt (стр. 16179) | done | crates/uniproxy-rules/src/eval/tcp.rs (TcpVerdict::Accept); тест accept_is_final; crates/uniproxy-core/src/tcp_rules.rs; тест content_rules_inspect_the_first_bytes_before_any_server_is_contacted |  |
| `add-acl` | 4.3: HTTP Req, HTTP Res (стр. 16180) | done | crates/uniproxy-rules/src/eval/lists.rs; crates/uniproxy-http/tests/lists.rs: тест a_rule_puts_a_client_on_the_list_that_another_rule_reads | список, который никто не читает, — ошибка при запуске (HAProxy молча ничего не делает); правила добавляют не больше миллиона записей |
| `add-header` | 4.3: HTTP Req, HTTP Res, HTTP Aft (стр. 16181) | done | crates/uniproxy-rules/src/eval/mod.rs; тест add_header_keeps_existing_values |  |
| `add-headers-bin` | 4.3: HTTP Req, HTTP Res, HTTP Aft (стр. 16182) | todo |  |  |
| `allow` | 4.3: HTTP Req, HTTP Res, HTTP Aft (стр. 16183) | done | crates/uniproxy-rules/src/eval/mod.rs; тест allow_stops_evaluation_of_the_remaining_rules |  |
| `attach-srv` | 4.3: TCP RqSes (стр. 16184) | todo |  |  |
| `auth` | 4.3: HTTP Req (стр. 16185) | done | crates/uniproxy-rules/src/eval/mod.rs; тест auth_challenges_with_basic_realm |  |
| `cache-store` | 4.3: HTTP Res (стр. 16186) | replaced | sites.*.cache включает и запись; тест unsafe_requests_invalidate_and_vary_keeps_codings_apart | нет отдельного правила |
| `cache-use` | 4.3: HTTP Req (стр. 16187) | replaced | sites.*.cache включает и выдачу из кеша; тест fresh_responses_are_served_from_the_cache | нет отдельного правила: кеш сайта используется для всех GET/HEAD |
| `capture` | 4.3: TCP RqCnt, HTTP Req, HTTP Res, HTTP Aft (стр. 16188) | done | crates/uniproxy-rules/src/rule.rs (bind_captures), crates/uniproxy-http/src/txn.rs, crates/uniproxy-core/src/tcp_rules.rs; тесты capture_stores_at_most_len_bytes, what_the_rules_capture_is_there_until_the_log_line, the_rules_of_a_listener_capture_for_its_line |  |
| `close` | 4.3: TCP RsCnt (стр. 16189) | partial | crates/uniproxy-rules/src/eval/tcp.rs (TcpVerdict::Close); тест close_in_a_response_rule_is_final | только в tcp-response, который конфиг не принимает; вердикт нигде не исполняется |
| `del-acl` | 4.3: HTTP Req, HTTP Res (стр. 16190) | done | crates/uniproxy-rules/src/eval/lists.rs; crates/uniproxy-http/tests/lists.rs: тест a_rule_puts_a_client_on_the_list_that_another_rule_reads | список, который никто не читает, — ошибка при запуске (HAProxy молча ничего не делает); правила добавляют не больше миллиона записей |
| `del-header` | 4.3: HTTP Req, HTTP Res, HTTP Aft (стр. 16191) | done | crates/uniproxy-rules/src/eval/headers.rs; тест del_header_matching_methods; crates/uniproxy-http/tests/rules.rs; тест request_edits_reach_the_backend_and_steer_routing |  |
| `del-headers-bin` | 4.3: HTTP Req, HTTP Res, HTTP Aft (стр. 16192) | todo |  |  |
| `del-map` | 4.3: HTTP Req, HTTP Res, HTTP Aft (стр. 16193) | done | crates/uniproxy-rules/src/eval/lists.rs; crates/uniproxy-http/tests/lists.rs: тест a_map_is_changed_by_responses_and_by_the_api | список, который никто не читает, — ошибка при запуске (HAProxy молча ничего не делает); правила добавляют не больше миллиона записей |
| `deny` | 4.3: HTTP Req, HTTP Res (стр. 16194) | done | crates/uniproxy-rules/src/eval/reply.rs; тест deny_defaults_to_403_in_requests_and_502_in_responses; crates/uniproxy-http/tests/rules.rs; тест deny_and_return_answer_without_reaching_the_backend |  |
| `dgram-drop` | 4.3: QUIC Ini (стр. 16195) | done | listen.quic_initial -> crates/uniproxy-quic/src/listener.rs (Verdict::Ignore); тест a_client_of_http3_is_judged_by_its_first_datagram |  |
| `disable-l7-retry` | 4.3: HTTP Req (стр. 16196) | done | crates/uniproxy-http/src/decide/plan.rs (Times); crates/uniproxy-http/tests/timing_rules.rs: тест disable_l7_retry_keeps_a_503_from_being_retried |  |
| `do-log` | 4.3: QUIC Ini, TCP RqCon, TCP RqSes, TCP RqCnt, TCP RsCnt, HTTP Req, HTTP Res, HTTP Aft (стр. 16197) | todo |  |  |
| `do-ocsp-request` | 4.3: TCP RqCnt, HTTP Req (стр. 16198) | todo |  |  |
| `do-resolve` | 4.3: TCP RqCnt, HTTP Req (стр. 16199) | todo |  |  |
| `early-hint` | 4.3: HTTP Req (стр. 16200) | todo |  |  |
| `expect-netscaler-cip` | 4.3: TCP RqCon (стр. 16201) | n/a | нет | протокол NetScaler Client IP (проприетарный Citrix) — вне scope |
| `expect-proxy` | 4.3: TCP RqCon (стр. 16202) | done | tcp-request connection expect-proxy layer4 -> crates/uniproxy-core/src/front_rules.rs; тесты a_rule_expects_a_proxy_header_of_some_clients, a_rule_expects_the_proxy_header_of_some_clients; для всех клиентов: tcp[].accept_proxy, listen.http.proxy_protocol |  |
| `normalize-uri` | 4.3: HTTP Req (стр. 16203) | done | crates/uniproxy-rules/src/uri/normalize.rs (тест table: все случаи normalize_uri.vtc и враждебные входы); crates/uniproxy-http/tests/timing_rules.rs: тест normalizers_rewrite_the_target_the_server_gets, a_strict_normalizer_refuses_the_request_with_400_before_the_server | HAProxy требует глобальную директиву expose-experimental-directives; здесь нормализаторы доступны сразу |
| `pause` | 4.3: HTTP Req, HTTP Res (стр. 16204) | partial | crates/uniproxy-http/src/h1.rs (stays: пауза запроса HTTP/1), crates/uniproxy-http/src/exchange/respond.rs (пауза ответа); тесты pause_holds_the_request_and_the_rules_after_it_run, a_pause_in_the_response_holds_the_answer, a_paused_request_does_not_hold_up_the_others, a_client_that_goes_away_during_a_pause_costs_no_server_request | пауза ответа не проверяет, ушёл ли клиент: это видно при записи ответа |
| `redirect` | 4.3: HTTP Req, HTTP Res (стр. 16205) | done | crates/uniproxy-rules/src/eval/reply.rs; тест redirect_scheme_builds_https_url_from_host_and_uri | append-slash ставит / перед строкой запроса, а не после неё; Host, который не имя хоста, даёт 400 |
| `reject` | 4.3: QUIC Ini, TCP RqCon, TCP RqSes, TCP RqCnt, TCP RsCnt, HTTP Req (стр. 16206) | done | crates/uniproxy-io/src/parting.rs (сброс); тесты crates/uniproxy-core/tests/front_rules.rs: a_client_that_is_turned_away_gets_a_reset_whichever_rule_does_it; crates/uniproxy-http/tests/front_rules.rs: a_request_can_end_its_connection_without_an_answer, a_rejected_stream_takes_the_connection_with_it |  |
| `replace-header` | 4.3: HTTP Req, HTTP Res, HTTP Aft (стр. 16207) | done | crates/uniproxy-rules/src/eval/headers.rs; тест replace_header_uses_backreferences_and_replaces_whole_value |  |
| `replace-path` | 4.3: HTTP Req (стр. 16208) | done | crates/uniproxy-rules/src/eval/headers.rs; тест replace_path_prefixes_and_strips; crates/uniproxy-http/tests/rules.rs; тест request_edits_reach_the_backend_and_steer_routing |  |
| `replace-pathq` | 4.3: HTTP Req (стр. 16209) | done | crates/uniproxy-rules/src/eval/headers.rs; тест replace_pathq_and_replace_uri |  |
| `replace-uri` | 4.3: HTTP Req (стр. 16210) | done | crates/uniproxy-rules/src/eval/headers.rs; тест replace_pathq_and_replace_uri |  |
| `replace-value` | 4.3: HTTP Req, HTTP Res, HTTP Aft (стр. 16211) | done | crates/uniproxy-rules/src/eval/headers.rs; тест replace_value_works_on_each_comma_separated_value_and_keeps_separators |  |
| `return` | 4.3: HTTP Req, HTTP Res (стр. 16212) | done | crates/uniproxy-rules/src/eval/reply.rs; тест return_string_with_content_type_and_hdr_arguments; crates/uniproxy-http/tests/rules.rs; тест deny_and_return_answer_without_reaching_the_backend |  |
| `sc-add-gpc` | 4.3: TCP RqCon, TCP RqSes, TCP RqCnt, TCP RsCnt, HTTP Req, HTTP Res, HTTP Aft (стр. 16213) | partial | crates/uniproxy-core/src/stick/state.rs (StickState::apply); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест есть только для sc-inc-gpc0 |
| `sc-inc-gpc` | 4.3: TCP RqCon, TCP RqSes, TCP RqCnt, TCP RsCnt, HTTP Req, HTTP Res, HTTP Aft (стр. 16215) | partial | crates/uniproxy-core/src/stick/state.rs (apply); тест crates/uniproxy-core/tests/tcp_stick.rs: a_counter_set_in_session_is_read_in_content | реализовано для HTTP и TCP; сквозной тест есть только для sc-inc-gpc0 |
| `sc-inc-gpc0` | 4.3: TCP RqCon, TCP RqSes, TCP RqCnt, TCP RsCnt, HTTP Req, HTTP Res, HTTP Aft (стр. 16216) | done | crates/uniproxy-core/src/stick/state.rs (apply); тест crates/uniproxy-core/tests/tcp_stick.rs: a_counter_set_in_session_is_read_in_content |  |
| `sc-inc-gpc1` | 4.3: TCP RqCon, TCP RqSes, TCP RqCnt, TCP RsCnt, HTTP Req, HTTP Res, HTTP Aft (стр. 16217) | partial | crates/uniproxy-core/src/stick/state.rs (StickState::apply); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест есть только для sc-inc-gpc0 |
| `sc-set-gpt` | 4.3: TCP RqCon, TCP RqSes, TCP RqCnt, TCP RsCnt, HTTP Req, HTTP Res, HTTP Aft (стр. 16218) | partial | crates/uniproxy-core/src/stick/state.rs (StickState::apply); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест есть только для sc-inc-gpc0 |
| `sc-set-gpt0` | 4.3: TCP RqCon, TCP RqSes, TCP RqCnt, TCP RsCnt, HTTP Req, HTTP Res, HTTP Aft (стр. 16219) | partial | crates/uniproxy-core/src/stick/state.rs (StickState::apply); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест есть только для sc-inc-gpc0 |
| `send-retry` | 4.3: QUIC Ini (стр. 16220) | done | listen.quic_initial -> crates/uniproxy-quic/src/listener.rs (Verdict::Retry); тест a_client_of_http3_is_judged_by_its_first_datagram (первый ответ клиенту — пакет Retry) |  |
| `send-spoe-group` | 4.3: TCP RqCnt, TCP RsCnt, HTTP Req, HTTP Res (стр. 16221) | todo |  |  |
| `set-bandwidth-limit` | 4.3: TCP RqCnt, TCP RsCnt, HTTP Req, HTTP Res (стр. 16222) | done | crates/uniproxy-rules/src/parse/bandwidth.rs, eval/bandwidth.rs; crates/uniproxy-core/src/pace.rs; crates/uniproxy-pace; тесты: uniproxy-rules/tests/bandwidth.rs, uniproxy-http/tests/bandwidth.rs, uniproxy-core/tests/pace.rs | http_request, http_response, tcp_request content. tcp-response content нет, как и других правил tcp-response. Общий лимит считает точное виртуальное время на ключ, а не скользящую оценку таблицы |
| `set-bc-mark` | 4.3: TCP RqCnt, HTTP Req (стр. 16223) | done | Edits::to_server -> crates/uniproxy-core/src/announce.rs (Announce::marked), crates/uniproxy-io/src/connect.rs; тесты requests_share_a_connection_only_if_their_packets_are_alike, the_packets_are_what_they_are_told_to_be_from_the_first_one_on, marks_without_the_right_stop_the_start | Linux и FreeBSD; в других системах ошибка в конфиге. Соединение служит только запросам с той же меткой, как и в HAProxy |
| `set-bc-tos` | 4.3: TCP RqCnt, HTTP Req (стр. 16224) | done | Edits::to_server -> crates/uniproxy-core/src/announce.rs (Announce::marked), crates/uniproxy-io/src/connect.rs; тесты requests_share_a_connection_only_if_their_packets_are_alike, the_packets_are_what_they_are_told_to_be_from_the_first_one_on |  |
| `set-dst` | 4.3: TCP RqCon, TCP RqSes, TCP RqCnt, HTTP Req (стр. 16225) | done | crates/uniproxy-rules/src/edits/client.rs; тесты crates/uniproxy-core/tests/front_rules.rs: the_server_is_told_of_the_addresses_that_the_rules_have_set; crates/uniproxy-http/tests/front_rules.rs: a_rule_can_say_who_the_client_is |  |
| `set-dst-port` | 4.3: TCP RqCon, TCP RqSes, TCP RqCnt, HTTP Req (стр. 16226) | todo |  |  |
| `set-fc-mark` | 4.3: TCP RqCon, TCP RqSes, TCP RqCnt, TCP RsCnt, HTTP Req, HTTP Res (стр. 16227) | done | crates/uniproxy-io/src/parting.rs; тесты a_mark_is_set_or_the_process_may_not, marks_without_the_right_stop_the_start | Linux и FreeBSD; в других системах ошибка в конфиге |
| `set-fc-tos` | 4.3: TCP RqCon, TCP RqSes, TCP RqCnt, TCP RsCnt, HTTP Req, HTTP Res (стр. 16228) | done | crates/uniproxy-io/src/parting.rs; тесты the_type_of_service_is_set_for_both_families, a_rule_on_the_packets_does_not_disturb_the_client |  |
| `set-header` | 4.3: HTTP Req, HTTP Res, HTTP Aft (стр. 16229) | done | crates/uniproxy-rules/src/eval/mod.rs; тест set_header_replaces_all_case_insensitive_occurrences_and_appends; crates/uniproxy-http/tests/rules.rs; тест request_edits_reach_the_backend_and_steer_routing |  |
| `set-headers-bin` | 4.3: HTTP Req, HTTP Res, HTTP Aft (стр. 16230) | todo |  |  |
| `set-log-level` | 4.3: TCP RqCnt, TCP RsCnt, HTTP Req, HTTP Res, HTTP Aft (стр. 16231) | done | crates/uniproxy-rules/src/edits.rs (LogLevel), crates/uniproxy-http/src/txn.rs, crates/uniproxy-core/src/tcp_rules.rs; тесты set_log_level_last_one_wins, set_log_level_silent_leaves_out_the_line, syslog_gets_the_level_of_each_connection |  |
| `set-map` | 4.3: HTTP Req, HTTP Res, HTTP Aft (стр. 16232) | done | crates/uniproxy-rules/src/eval/lists.rs; crates/uniproxy-http/tests/lists.rs: тест a_map_is_changed_by_responses_and_by_the_api | список, который никто не читает, — ошибка при запуске (HAProxy молча ничего не делает); правила добавляют не больше миллиона записей |
| `set-mark` | 4.3: TCP RqCon, TCP RqSes, TCP RqCnt, TCP RsCnt, HTTP Req, HTTP Res (стр. 16233) | done | crates/uniproxy-io/src/parting.rs; тесты a_mark_is_set_or_the_process_may_not, marks_without_the_right_stop_the_start | Linux и FreeBSD; в других системах ошибка в конфиге. Право остаётся после run.user |
| `set-method` | 4.3: HTTP Req (стр. 16234) | done | crates/uniproxy-rules/src/eval/mod.rs; тест set_uri_and_set_method_are_visible_to_later_conditions |  |
| `set-nice` | 4.3: TCP RqCnt, TCP RsCnt, HTTP Req, HTTP Res (стр. 16235) | n/a | нет | nice приоритет процесса — ОС-специфика |
| `set-path` | 4.3: HTTP Req (стр. 16236) | done | crates/uniproxy-rules/src/eval/headers.rs; тест set_path_keeps_the_query_and_set_query_edits_it | пробел, #, ? и байты вне ASCII кодируются в проценты |
| `set-pathq` | 4.3: HTTP Req (стр. 16237) | done | crates/uniproxy-rules/src/eval/headers.rs; тест set_pathq_removes_the_query_when_empty_path_is_given |  |
| `set-priority-class` | 4.3: TCP RqCnt, HTTP Req (стр. 16238) | n/a | нет | приоритеты QoS — Linux-специфика |
| `set-priority-offset` | 4.3: TCP RqCnt, HTTP Req (стр. 16239) | n/a | нет | приоритеты QoS — Linux-специфика |
| `set-query` | 4.3: HTTP Req (стр. 16241) | done | crates/uniproxy-rules/src/eval/headers.rs; тест set_query_with_empty_value_keeps_the_question_mark |  |
| `set-retries` | 4.3: TCP RqCnt, HTTP Req (стр. 16242) | done | crates/uniproxy-rules/src/parse/timing.rs; crates/uniproxy-http/tests/timing_rules.rs: тест set_retries_replaces_the_route_count |  |
| `set-src` | 4.3: TCP RqCon, TCP RqSes, TCP RqCnt, HTTP Req (стр. 16243) | done | crates/uniproxy-rules/src/edits/client.rs; тесты crates/uniproxy-http/tests/front_rules.rs: a_rule_can_say_who_the_client_is, the_word_of_a_rule_goes_before_that_of_a_trusted_proxy; crates/uniproxy-core/tests/front_rules.rs: the_server_is_told_of_the_addresses_that_the_rules_have_set |  |
| `set-src-port` | 4.3: TCP RqCon, TCP RqSes, TCP RqCnt, HTTP Req (стр. 16244) | todo |  |  |
| `set-status` | 4.3: HTTP Res, HTTP Aft (стр. 16245) | done | crates/uniproxy-rules/src/eval/mod.rs; тест set_status_and_reason_in_response_are_visible_to_later_conditions; crates/uniproxy-http/tests/rules.rs; тест response_rules_edit_headers_status_and_can_deny |  |
| `set-timeout` | 4.3: HTTP Req, HTTP Res (стр. 16246) | done | crates/uniproxy-rules/src/parse/timing.rs; тест set_timeout_takes_a_known_timeout_and_a_time_or_expression; crates/uniproxy-http/tests/timing_rules.rs: тесты set_timeout_tarpit_replaces_the_route_delay, set_timeout_server_ends_the_wait_for_a_silent_server; crates/uniproxy-http/tests/client_timeouts.rs: a_client_that_stops_reading_is_given_up_by_its_own_limit | server меняет и timeouts.request, и timeouts.idle; в http-response — server и client |
| `set-tos` | 4.3: TCP RqCon, TCP RqSes, TCP RqCnt, TCP RsCnt, HTTP Req, HTTP Res (стр. 16247) | done | crates/uniproxy-io/src/parting.rs; тесты the_type_of_service_is_set_for_both_families, a_rule_on_the_packets_does_not_disturb_the_client |  |
| `set-uri` | 4.3: HTTP Req (стр. 16248) | done | crates/uniproxy-rules/src/eval/headers.rs; тест set_uri_and_set_method_are_visible_to_later_conditions |  |
| `set-var` | 4.3: TCP RqCon, TCP RqSes, TCP RqCnt, TCP RsCnt, HTTP Req, HTTP Res, HTTP Aft (стр. 16249) | done | crates/uniproxy-rules/src/eval/mod.rs, crates/uniproxy-acl/src/var_cond.rs, crates/uniproxy-http/src/txn.rs; тест the_response_rules_see_what_the_request_rules_set |  |
| `set-var-fmt` | 4.3: TCP RqCon, TCP RqSes, TCP RqCnt, TCP RsCnt, HTTP Req, HTTP Res, HTTP Aft (стр. 16250) | done | crates/uniproxy-rules/src/eval/mod.rs, crates/uniproxy-acl/src/var_cond.rs; тест set_var_fmt_renders_the_log_format |  |
| `set-vars-from-map` | 4.3: TCP RqCon, TCP RqSes, TCP RqCnt, TCP RsCnt, HTTP Req, HTTP Res, HTTP Aft (стр. 16251) | todo |  |  |
| `silent-drop` | 4.3: TCP RqCon, TCP RqSes, TCP RqCnt, TCP RsCnt, HTTP Req, HTTP Res (стр. 16252) | done | crates/uniproxy-io/src/parting.rs (TCP_REPAIR или TTL); тесты a_connection_that_vanishes_gets_the_hops_or_is_silenced, a_client_that_is_dropped_never_gets_an_answer, a_response_can_be_dropped_too | соединение HTTP/3 кончается обычным образом |
| `strict-mode` | 4.3: HTTP Req, HTTP Res, HTTP Aft (стр. 16253) | replaced | crates/uniproxy-h1: строгий парсер всегда включён | переключателя нет, строгость по умолчанию |
| `switch-mode` | 4.3: TCP RqCnt (стр. 16254) | todo |  |  |
| `tarpit` | 4.3: HTTP Req (стр. 16255) | done | crates/uniproxy-rules/src/eval/reply.rs; тест tarpit_responds_with_a_delay_and_500_by_default |  |
| `track-sc0` | 4.3: TCP RqCon, TCP RqSes, TCP RqCnt, HTTP Req, HTTP Res (стр. 16256) | done | crates/uniproxy-core/src/stick/state.rs (track); тесты crates/uniproxy-core/tests/tcp_stick.rs: a_limit_of_open_connections_per_source_lets_the_third_in_after_one_leaves; crates/uniproxy-http/tests/stick_counters.rs: http_counters_match_the_traffic_on_the_wire | в tcp_request connection и session ставит запись, как HAProxy; в content — к записи соединения, без sess_cnt; в http_request — как раньше |
| `track-sc1` | 4.3: TCP RqCon, TCP RqSes, TCP RqCnt, HTTP Req, HTTP Res (стр. 16257) | done | crates/uniproxy-core/src/stick/state.rs (track, слот 1); тест crates/uniproxy-core/tests/tcp_stick_more.rs: the_second_and_third_entries_count_and_can_be_read_by_a_rule | в connection, session и content ставит запись в слот 1 (как track-sc0); sess_cnt — как у слота 0 |
| `track-sc2` | 4.3: TCP RqCon, TCP RqSes, TCP RqCnt, HTTP Req, HTTP Res (стр. 16258) | done | crates/uniproxy-core/src/stick/state.rs (track, слот 2); тест crates/uniproxy-core/tests/tcp_stick_more.rs: the_second_and_third_entries_count_and_can_be_read_by_a_rule | в connection, session и content ставит запись в слот 2 (как track-sc0); sc2_* читается правилами |
| `unset-var` | 4.3: TCP RqCon, TCP RqSes, TCP RqCnt, TCP RsCnt, HTTP Req, HTTP Res, HTTP Aft (стр. 16259) | done | crates/uniproxy-rules/src/eval/mod.rs; тест unset_var_removes_the_variable_for_later_rules |  |
| `use-service` | 4.3: TCP RqCnt, HTTP Req (стр. 16260) | replaced | метрики Prometheus: listen.admin (/metrics); для Lua — нет | ошибка «not implemented yet» в правиле |
| `wait-for-body` | 4.3: HTTP Req, HTTP Res (стр. 16261) | partial | crates/uniproxy-rules/src/parse/timing.rs; crates/uniproxy-http/tests/timing_rules.rs: тест wait_for_body_answers_408_when_the_body_does_not_come, wait_for_body_sees_the_body_it_waited_for, wait_for_body_works_over_http2, wait_for_body_lets_a_long_body_pass | нет опций no-fail и use-large-buffer; не больше 32 КиБ; только в http-request |
| `wait-for-handshake` | 4.3: HTTP Req (стр. 16262) | todo |  |  |

## Опции bind (5.1)

Раздел HAProxy: 5.1. Ключ категории: `bind`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `accept-netscaler-cip` | 5.1 (стр. 18148) | n/a | нет | протокол NetScaler (проприетарный Citrix) — вне scope |
| `accept-proxy` | 5.1 (стр. 18162) | done | listen.http\|https.proxy_protocol: accept -> crates/uniproxy-core/src/greeting.rs; тесты a_proxy_header_counts_only_from_those_that_are_named, a_v1_header_and_the_request_behind_it, a_v2_header_with_its_fields, a_header_and_the_client_hello_in_one_packet, accept_proxy_takes_the_client_address_from_the_header, accept_proxy_refuses_a_client_without_the_header | HTTP, HTTPS и tcp[]; таймаут head_timeout. Можно назвать адреса, от которых заголовок принимается: остальные идут без него. |
| `allow-0rtt` | 5.1 (стр. 18176) | todo |  |  |
| `alpn` | 5.1 (стр. 18187) | partial | tcp[].tls.alpn; HTTPS: h2 и http/1.1, без h2 — limits.http2.enabled: false; тесты without_a_certificate_for_all_an_unknown_name_is_refused, ssl_on_a_tcp_bind_becomes_the_tls_of_its_listener | если общего протокола нет, рукопожатие отклоняется (RFC 7301), HAProxy продолжает без ALPN |
| `backlog` | 5.1 (стр. 18220) | done | listen.http\|https.backlog и tcp[].listen.backlog -> crates/uniproxy-io/src/sock.rs listen(); тесты backlog_makes_the_listener_accepting, http_listener_object_form_serves_with_socket_options |  |
| `ca-file` | 5.1 (стр. 18224) | partial | sites[].client_auth.ca -> crates/uniproxy-tls (server_config_client_auth); тест client_certificates_are_required_only_for_the_site_that_asks | CA задаётся на сайт, а не на bind; опции bind к CA (crt-ignore-err, ca-verify-file и др.) не переносятся |
| `ca-ignore-err` | 5.1 (стр. 18238) | todo |  |  |
| `ca-sign-file` | 5.1 (стр. 18249) | n/a | ошибка конфигурации: crates/uniproxy-import/src/interp/bind_opts.rs; тест a_second_verify_ca_file_and_signing_on_the_fly_are_errors | выпуск сертификатов на лету не делается: клиент с любым SNI получил бы новый сертификат, а кеша и предела нет |
| `ca-sign-pass` | 5.1 (стр. 18256) | n/a | ошибка конфигурации: crates/uniproxy-import/src/interp/bind_opts.rs; тест a_second_verify_ca_file_and_signing_on_the_fly_are_errors | как ca-sign-file |
| `ca-verify-file` | 5.1 (стр. 18262) | todo |  |  |
| `cc` | 5.1 (стр. 18269) | done | listen.*.congestion_control -> crates/uniproxy-io/src/sockopt.rs set_congestion; тесты the_congestion_control_is_the_one_that_is_named, congestion_control_and_signatures_map | Linux и FreeBSD. Алгоритм, которого нет, — ошибка при загрузке, а не предупреждение |
| `ciphers` | 5.1 (стр. 18288) | done | tls.cipher_suites, tcp[].tls.cipher_suites -> crates/uniproxy-import/src/interp/tls_lists.rs, crates/uniproxy-tls/src/params.rs; тесты cipher_lists_are_read_as_openssl_reads_them, a_line_has_its_own_lists_or_the_default_ones, a_client_that_offers_no_configured_suite_is_refused | список читается, как в OpenSSL; HTTPS-листенер один, его bind должны совпадать; наборы TLS 1.2 и 1.3 у нас в одном списке |
| `ciphersuites` | 5.1 (стр. 18298) | done | tls.cipher_suites -> crates/uniproxy-import/src/interp/tls_lists.rs; тесты a_line_has_its_own_lists_or_the_default_ones, negotiated_suite_and_curve_are_the_configured_ones_in_tls13 | в одном списке с ciphers |
| `client-sigalgs` | 5.1 (стр. 18324) | partial | uniproxy-tls/src/sigalgs.rs (LimitedClients), server.rs (assemble); тест uniproxy-tls tests/sigalgs.rs a_server_refuses_a_client_certificate_outside_its_client_list_in_both_versions | список в CertificateRequest и для проверки подписи клиента в TLS 1.2 и 1.3; подпись вне списка отвергается. Те же ограничения, что у sigalgs |
| `crl-file` | 5.1 (стр. 18331) | done | sites[].client_auth.crl -> crates/uniproxy-tls/src/server.rs (client_verifier); импорт: crates/uniproxy-import/src/interp/bind_opts.rs, routes/bind_tls.rs (client_auth); тесты a_revoked_client_certificate_is_refused_and_a_good_one_is_not, an_expired_crl_refuses_every_client_certificate_it_covers, an_unparsable_crl_stops_the_configuration; импорт: tests/cert_files.rs crl_file_becomes_the_crl_of_the_client_check | список отзыва на сайт; просроченный список отказывает, как OpenSSL; файл читается при запуске и перезагрузке. Без verify список не используется: предупреждение |
| `crt` | 5.1 (стр. 18337) | partial | tls.certs: файлы и каталоги -> crates/uniproxy/src/certs/files.rs, crates/uniproxy-tls/src/served.rs; tcp[].tls: {cert, certs}; тесты a_certificate_directory_serves_its_names_as_haproxy_would, an_empty_certificate_directory_stops_the_start; sites[].tls: {cert, key} -> тест sni_selects_the_exact_name_certificate | каталог и файлы: как в HAProxy (точечные файлы, .key, .issuer, .ocsp, .sctl пропускаются; порядок по имени, позднее побеждает); ключ из <файл>.key; .issuer, .ocsp, .sctl не читаются; SNI-фильтров нет: сертификат виден по своим SAN; сайт с tls: auto, чьё имя покрыто набором, не идёт в ACME; явный tls сайта побеждает набор |
| `crt-ignore-err` | 5.1 (стр. 18426) | todo |  |  |
| `crt-list` | 5.1 (стр. 18437) | partial | uniproxy-import/src/interp/bind.rs (CertSource::CrtList; crt_list_file.rs: разбор файла при импорте, относительные имена при crt-base); uniproxy-tls/src/crt_line.rs (разбор строк), crt_list.rs (правила, client_conflict), crt_resolver.rs (резолвер, маршрутизатор), crt_registry.rs (строки листенеров в книге сертификатов); uniproxy/src/certs/crt_lists.rs (загрузка), crt_lists/control.rs (add: только то, что в памяти); uniproxy-http/src/decide/crt_identity.rs (421); тесты: uniproxy-tls crt_list::tests::a_line_of_another_group_may_not_take_a_site_with_client_certificates, crt_registry::tests::*; uniproxy-http/tests/crt_lists.rs (a_certificate_of_another_ca_does_not_open_a_site_with_client_certificates, every_spelling_of_the_host_is_the_name_the_line_asks_for); uniproxy/tests/crt_lists_https.rs, uniproxy/tests/tcp_crt_lists.rs | строки читает процесс (tls.crt_lists для HTTPS, tcp[].tls.crt_lists для TCP): имя, подстановка, !исключение, * по умолчанию, параметры alpn, no-alpn, verify, ca-file, crl-file, no-ca-names, ssl-min-ver, ssl-max-ver, ciphers, ciphersuites, curves, sigalgs, client-sigalgs, key. Не сделано, ошибка с файлом и строкой: ocsp, ocsp-update, issuer, sctl, jwt, crt, ca-verify-file, ecdhe, npn, ktls, allow-0rtt. Нет с listen.http3, если строка задаёт параметры TLS (ошибка старта и add). Отличия: параметры задаёт первая строка, которая называет имя (HAProxy — та, чей сертификат выбран по виду ключа, ECDSA раньше RSA); строки с одним именем и разными параметрами — выигрывает первая; строка другой группы не может взять имя сайта с client_auth |
| `default-crt` | 5.1 (стр. 18558) | done | tls.default_cert, tcp[].tls.cert -> crates/uniproxy/src/certs.rs (fill, tcp); тесты unknown_names_get_the_default_certificate_or_are_refused, default_crt_is_the_default_certificate_and_is_served_with_the_others, the_first_crt_is_the_default_certificate_as_in_haproxy | первый crt без default-crt — тоже по умолчанию, как в HAProxy. Файл один, а не по одному на RSA и ECDSA; каталог — его первый файл |
| `curves` | 5.1 (стр. 18583) | done | tls.curves, tcp[].tls.curves -> crates/uniproxy-import/src/interp/tls_lists.rs, crates/uniproxy-tls/src/params.rs (CURVES); тест a_line_has_its_own_lists_or_the_default_ones | X25519, P-256, P-384 и синонимы; остальных кривых нет в ring |
| `defer-accept` | 5.1 (стр. 18591) | done | listen.*.defer_accept -> crates/uniproxy-io/src/sockopt.rs set_defer_accept; тесты defer_accept_is_read_back_on_linux, defer_accept_is_unsupported_elsewhere | Linux (TCP_DEFER_ACCEPT). На macOS такого сокетного параметра нет: конфиг с defer_accept не загружается, с ошибкой «not supported on this system». |
| `ecdhe` | 5.1 (стр. 18604) | partial | tls.curves -> crates/uniproxy-tls/src/params.rs (CURVES); тест negotiated_suite_and_curve_are_the_configured_ones_in_tls12; импорт: ошибка в bind_opts.rs | ключ ecdhe — ошибка конфигурации, задайте curves; выбор между кривыми делает rustls по списку клиента |
| `ech` | 5.1 (стр. 18609) | todo |  |  |
| `expose-fd listeners` | 5.1 (стр. 18639) | todo |  |  |
| `force-sslv3` | 5.1 (стр. 18646) | n/a | ошибка конфигурации: crates/uniproxy-import/src/interp/tls_versions.rs; тест bind_force_of_an_old_version_is_an_error_with_its_line | rustls не реализует SSLv3 |
| `force-tlsv10` | 5.1 (стр. 18652) | n/a | ошибка конфигурации: crates/uniproxy-import/src/interp/tls_versions.rs; тест bind_force_of_an_old_version_is_an_error_with_its_line | rustls не реализует TLS 1.0 |
| `force-tlsv11` | 5.1 (стр. 18657) | n/a | ошибка конфигурации: crates/uniproxy-import/src/interp/tls_versions.rs; тест bind_force_of_an_old_version_is_an_error_with_its_line | rustls не реализует TLS 1.1 |
| `force-tlsv12` | 5.1 (стр. 18662) | done | ssl_min и ssl_max -> crates/uniproxy-import/src/interp/tls_versions.rs; тест bind_force_tlsv12_and_tlsv13_pin_the_listener_to_one_version | min и max сразу; перекрывает ssl-min-ver и ssl-max-ver той же строки |
| `force-tlsv13` | 5.1 (стр. 18667) | done | ssl_min и ssl_max -> crates/uniproxy-import/src/interp/tls_versions.rs; тест bind_force_tlsv12_and_tlsv13_pin_the_listener_to_one_version | как force-tlsv12 |
| `generate-certificates` | 5.1 (стр. 18672) | n/a | ошибка конфигурации: crates/uniproxy-import/src/interp/bind_opts.rs; тест a_second_verify_ca_file_and_signing_on_the_fly_are_errors | как ca-sign-file |
| `gid` | 5.1 (стр. 18694) | done | listen.*.group (номер) -> crates/uniproxy/src/sockopts.rs access(); тест the_file_has_rights_and_an_owner |  |
| `group` | 5.1 (стр. 18701) | done | listen.*.group -> crates/uniproxy/src/sockopts.rs access(); тест the_file_has_rights_and_an_owner |  |
| `guid-prefix` | 5.1 (стр. 18708) | todo |  |  |
| `http-hardening` | 5.1 (стр. 18715) | replaced | crates/uniproxy-h1: строгий парсер | настраиваемой жёсткости нет, строгость по умолчанию |
| `id` | 5.1 (стр. 18724) | todo |  |  |
| `idle-ping` | 5.1 (стр. 18730) | done | listen.http.idle_ping, listen.https.idle_ping -> crates/uniproxy-http/src/h2/link.rs (tick); тесты a_client_that_is_gone_is_let_go_and_one_that_answers_is_not, clients_can_be_asked_for_signs_of_life | только HTTP/2, как в HAProxy; у TCP-слушателя опускается с предупреждением |
| `interface` | 5.1 (стр. 18746) | done | listen.*.interface -> crates/uniproxy-io/src/sockopt.rs bind_to_device; тесты bind_to_device_is_read_back_or_refused_without_privilege, interface_is_unsupported_elsewhere, an_option_the_system_refuses_fails_startup_with_its_name | Linux: SO_BINDTODEVICE, нужны права (CAP_NET_RAW на ядрах до 5.7). macOS: параметра нет, конфиг не загружается. |
| `ktls` | 5.1 (стр. 18760) | n/a | нет | kTLS — ОС-специфика |
| `label` | 5.1 (стр. 18767) | todo |  |  |
| `level` | 5.1 (стр. 18771) | todo |  |  |
| `maxconn` | 5.1 (стр. 18784) | partial | tcp[].max_connections -> crates/uniproxy-core/src/tcp.rs; тест http_connection_limit_holds_excess_clients_until_a_slot_frees | Для TCP-листенера есть свой лимит. Для HTTP-листенера своего лимита нет: общий limits.max_connections. Отдельный лимит потребует менять цикл приёма в conn.rs. |
| `mode` | 5.1 (стр. 18793) | done | listen.*.mode и tcp[].listen.mode -> crates/uniproxy-io/src/unix.rs listen(); тесты clients_and_servers_meet_through_files_that_go_with_the_listener, the_file_has_rights_and_an_owner | по умолчанию 660, а не по umask |
| `mss` | 5.1 (стр. 18799) | done | listen.*.mss -> crates/uniproxy-io/src/sockopt.rs set_mss; тесты mss_is_applied_to_the_listener, mss_on_a_listener_is_unsupported_elsewhere | Linux. На macOS TCP_MAXSEG задаётся только у соединённого сокета (уменьшает), поэтому на слушающем сокете конфиг не загружается. |
| `name` | 5.1 (стр. 18812) | todo |  |  |
| `namespace` | 5.1 (стр. 18816) | todo |  |  |
| `nbconn` | 5.1 (стр. 18822) | todo |  |  |
| `nice` | 5.1 (стр. 18832) | todo |  |  |
| `no-alpn` | 5.1 (стр. 18845) | done | crates/uniproxy-import/src/interp/bind_opts.rs | в TCP отменяет alpn; у HTTPS протоколы не выбираются на bind |
| `no-ca-names` | 5.1 (стр. 18855) | done | crates/uniproxy-import/src/interp/bind_opts.rs, crates/uniproxy-import/src/routes/bind_tls.rs -> client_auth.ca_names: false (crates/uniproxy-config/src/model/tls.rs); тесты no_ca_names_turns_off_the_names_of_the_request (uniproxy-import/tests/listen.rs), no_ca_names_only_tunes_so_it_is_a_warning_and_the_conversion_goes_on, without_ca_names_the_request_names_no_ca_and_the_certificate_is_still_checked (uniproxy/tests/client_ca.rs) | только строка bind с verify и ca-file; в ssl-default-bind-options не принимается; без verify — предупреждение |
| `no-sslv3` | 5.1 (стр. 18860) | replaced | crates/uniproxy-tls/src/server.rs: TLS 1.2 и 1.3 только (rustls) | SSLv3 не поддерживается никогда |
| `no-strict-sni` | 5.1 (стр. 18868) | done | tls.default_cert; тест no_strict_sni_keeps_the_default | отменяет strict-sni из ssl-default-bind-options |
| `no-tls-tickets` | 5.1 (стр. 18875) | done | tls.tickets: false -> crates/uniproxy-tls/src/server.rs (server_config_params); тест resumption_works_with_tickets_on_and_with_tickets_off | без ключа билетов возобновление идёт через кеш сессий на сервере, как в HAProxy |
| `no-tlsv10` | 5.1 (стр. 18885) | replaced | crates/uniproxy-tls/src/server.rs: TLS 1.2 и 1.3 только | TLS 1.0 не поддерживается |
| `no-tlsv11` | 5.1 (стр. 18893) | replaced | crates/uniproxy-tls/src/server.rs: TLS 1.2 и 1.3 только | TLS 1.1 не поддерживается |
| `no-tlsv12` | 5.1 (стр. 18901) | done | ssl_min и ssl_max -> crates/uniproxy-import/src/interp/tls_versions.rs (Versions::range); тесты uniproxy-import tests/listen.rs no_tlsv13_and_no_tlsv12_narrow_the_listener_and_both_is_an_error (HTTPS), no_tlsv12_and_no_tlsv13_narrow_a_tcp_listener_too (TCP) | как HAProxy: без 1.2 остаётся 1.3; рядом с ssl-min-ver, ssl-max-ver или force-… действует предупреждение, флаг опущен; без обеих версий — ошибка |
| `no-tlsv13` | 5.1 (стр. 18909) | done | ssl_min и ssl_max -> crates/uniproxy-import/src/interp/tls_versions.rs (Versions::range); тесты uniproxy-import tests/listen.rs no_tlsv13_and_no_tlsv12_narrow_the_listener_and_both_is_an_error (HTTPS), no_tlsv12_and_no_tlsv13_narrow_a_tcp_listener_too (TCP) | как no-tlsv12: остаётся 1.2 |
| `npn` | 5.1 (стр. 18917) | todo |  |  |
| `prefer-client-ciphers` | 5.1 (стр. 18931) | done | tls.cipher_order: client -> crates/uniproxy-tls/src/server.rs (server_config_params); тесты a_list_is_in_the_order_of_the_server, the_order_that_counts_is_the_configured_one | порядок клиента у нас по умолчанию; свой список шифров импортёр переносит с cipher_order: server |
| `proto` | 5.1 (стр. 18946) | todo |  |  |
| `quic-cc-algo` | 5.1 (стр. 18979) | done | crates/uniproxy-import/src/interp/quic.rs (parse_cc, option), crates/uniproxy-import/tests/quic.rs: the_keywords_of_the_bind_go_to_limits; limits.http3.congestion и send_window | nocc (отладка) не переносится: берётся cubic, с предупреждением |
| `quic-force-retry` | 5.1 (стр. 19010) | done | crates/uniproxy-import/src/interp/quic.rs (option), crates/uniproxy-import/tests/quic.rs: the_keywords_of_the_bind_go_to_limits; limits.http3.retry_from | retry_from: 0 на каждое соединение; tune.quic.fe.sec.retry-threshold тогда не действует |
| `quic-socket` | 5.1 (стр. 19026) | replaced | crates/uniproxy-import/src/interp/quic.rs (option, предупреждение), crates/uniproxy-import/tests/quic.rs: the_socket_and_the_algorithm_only_tuning_are_warnings | сокет соединения выбирает поток, опция не нужна; при импорте предупреждение |
| `severity-output` | 5.1 (стр. 19038) | todo |  |  |
| `shards` | 5.1 (стр. 19050) | todo |  |  |
| `sigalgs` | 5.1 (стр. 19080) | partial | uniproxy-import/src/interp/tls_lists.rs, routes/bind_tls.rs; uniproxy-tls/src/sigalgs.rs (LimitedCerts); тесты uniproxy-tls tests/sigalgs.rs (a_server_signs_with_the_algorithms_of_its_list_in_both_versions, a_client_that_accepts_fewer_algorithms_refuses_the_server_in_both_versions, a_server_list_without_a_fitting_algorithm_is_an_error_at_load, the_list_names_are_read_as_openssl_reads_them, a_name_rustls_cannot_use_is_an_error_that_lists_the_possible_ones), uniproxy-import tests/tls_keywords.rs signature_algorithm_lists_are_taken_on_binds_and_servers_and_a_bad_name_is_an_error, uniproxy src/certs/crt_lists.rs a_line_overrides_what_it_names_and_inherits_the_rest | ключ подписывает только алгоритмом из списка, в порядке списка. Ключ, которому не подходит ни один, — ошибка при загрузке (кроме строк crt-list: там рукопожатие не состоится, как в HAProxy). Если у имени два сертификата, rustls выбирает по списку клиента. Имена, которых нет в rustls с ring (ECDSA+SHA512, ed448, SHA-1, DSA), — ошибка |
| `ssl` | 5.1 (стр. 19088) | done | sites[].tls, tcp[].tls -> crates/uniproxy-tls, crates/uniproxy/src/certs.rs; тесты sni_selects_the_exact_name_certificate, a_client_gets_the_certificate_for_its_name_and_the_server_the_plain_stream, ssl_on_a_tcp_bind_becomes_the_tls_of_its_listener | у HTTPS сертификаты на сайт, а не на bind; ACME: tls: auto (тест tls_auto_site_gets_a_certificate_and_serves_it_without_restart) |
| `ssl-max-ver` | 5.1 (стр. 19096) | done | tls.max_version -> crates/uniproxy-tls/src/params.rs (TlsParams::versions); тесты max_1_2_refuses_a_client_that_offers_only_1_3, min_above_max_is_an_error; импорт: crates/uniproxy-import/src/interp/bind_opts.rs, тест ssl_max_ver_tls12_sets_the_global_maximum | наибольшая версия; min выше max — ошибка конфигурации |
| `ssl-min-ver` | 5.1 (стр. 19103) | done | tls.min_version -> crates/uniproxy-tls/src/params.rs (TlsParams::versions); тесты min_1_3_refuses_a_client_that_offers_only_1_2, tls_1_0_and_1_1_are_named_as_unsupported | TLS 1.0 и 1.1 не поддерживаются (ошибка конфигурации с пояснением) |
| `strict-sni` | 5.1 (стр. 19109) | done | tls.strict_sni, tcp[].tls.strict_sni -> crates/uniproxy-tls/src/crt_list.rs, crt_resolver.rs, cert.rs; тесты strict_sni_refuses_an_unknown_name_and_a_nameless_client, strict_sni_refuses_an_unknown_name_for_a_site_with_client_certificates (HTTPS), strict_sni_on_a_tcp_listener_refuses_an_unknown_name_and_a_nameless_client; импорт: strict_sni_on_a_bind_line_is_the_listener_setting | HTTPS-слушатель один: фронтенды с разным strict-sni — ошибка импорта |
| `tcp-md5sig` | 5.1 (стр. 19119) | done | listen.*.tcp_md5 -> crates/uniproxy-io/src/md5.rs; тесты only_who_knows_the_password_gets_a_connection, congestion_control_and_signatures_map | Linux 4.13. Подпись нужна от клиента с любым адресом; HAProxy ставит ключ на адрес самого слушателя, и под него подходит только клиент с этим адресом |
| `tcp-ss` | 5.1 (стр. 19129) | done | listen.<…>.save_syn: ip \| ethernet (crates/uniproxy-io/src/sockopt.rs); тесты the_first_packet_is_saved_as_tcp_ss_says, the_first_packet_is_given_once_if_it_was_saved | только Linux |
| `tcp-ut` | 5.1 (стр. 19142) | done | listen.*.tcp_user_timeout -> crates/uniproxy-io/src/sockopt.rs set_user_timeout; тест tcp_user_timeout_is_read_back_on_linux | Linux (TCP_USER_TIMEOUT), для принятых соединений. На macOS конфиг не загружается. |
| `tfo` | 5.1 (стр. 19155) | done | listen.*.tfo -> crates/uniproxy-io/src/sockopt.rs set_tfo_listen; тест tfo_queue_is_accepted_on_the_listener | TCP_FASTOPEN на слушающем сокете: Linux (длина очереди 128), macOS (включение). Клиентская сторона TFO: server_socket.tfo, только Linux. |
| `thread` | 5.1 (стр. 19168) | todo |  |  |
| `tls-tickets` | 5.1 (стр. 19229) | done | tls.tickets: true (по умолчанию) -> crates/uniproxy-import/src/interp/bind_opts.rs; тест uniproxy-tls tests/params.rs resumption_works_with_tickets_on_and_with_tickets_off | билеты включены по умолчанию; строка нужна, чтобы отменить no-tls-tickets из ssl-default-bind-options |
| `tls-ticket-keys` | 5.1 (стр. 19236) | partial | uniproxy-tls/src/tickets.rs; тесты uniproxy-import tests/tls_keywords.rs tls_ticket_keys_is_the_file_of_the_listener_and_is_not_used_without_tickets; uniproxy src/certs.rs the_file_of_ticket_keys_is_beside_the_configuration; uniproxy-tls tests/tickets.rs (two_servers_with_the_same_file_resume_each_others_sessions, the_penultimate_key_seals_and_every_key_of_the_file_opens, a_bad_file_is_an_error_with_its_line_and_no_key_in_it, a_ticket_does_not_open_a_server_that_asks_clients_for_more), src/tickets.rs only_a_whole_ticket_is_opened_and_only_with_its_key | файл тот же: base64, по строке на ключ, 48 или 80 байт, не меньше трёх, все одной длины; запечатывает предпоследний, открывают все. Сами билеты с HAProxy несовместимы: в них состояние rustls. Если ключей больше трёх, HAProxy берёт последние три, UniProxy — все. Билет привязан к правилам для клиентов (CA, CRL, verify), как session id context в HAProxy. Файл читается при запуске и перезагрузке; смены ключей на ходу (set ssl tls-key) нет |
| `transparent` | 5.1 (стр. 19251) | done | listen.*.transparent -> crates/uniproxy-io/src/sockopt.rs set_transparent; тест transparent_is_read_back_or_refused_without_privilege | Linux: IP_TRANSPARENT / IPV6_TRANSPARENT, нужен CAP_NET_ADMIN; без права сокет не создаётся, и загрузка падает с ошибкой. macOS: нет. |
| `uid` | 5.1 (стр. 19263) | done | listen.*.user (номер) -> crates/uniproxy/src/sockopts.rs access(); тест the_file_has_rights_and_an_owner |  |
| `user` | 5.1 (стр. 19270) | done | listen.*.user -> crates/uniproxy/src/sockopts.rs access(); тест the_file_has_rights_and_an_owner |  |
| `v4v6` | 5.1 (стр. 19277) | done | listen.*.v4v6 -> crates/uniproxy-io/src/sockopt.rs set_v6only; тест v6only_is_on_by_default_and_off_for_v4v6 |  |
| `v6only` | 5.1 (стр. 19284) | done | listen.*.v6only -> crates/uniproxy-io/src/sockopt.rs set_v6only; тест v6only_is_on_by_default_and_off_for_v4v6 |  |
| `verify` | 5.1 (стр. 19291) | partial | sites[].client_auth.verify (required, optional) -> crates/uniproxy-config/src/decode/tls.rs, crates/uniproxy-tls; тест client_certificates_are_required_only_for_the_site_that_asks | у HTTPS на сайт, а не на bind; tcp[].tls.client_auth: тест clients_show_a_certificate_and_the_rules_read_it; режим optional тестом не проверен; отозванные сертификаты: crl (bind/crl-file) |

## Опции server и default-server (5.2)

Раздел HAProxy: 5.2. Ключ категории: `server`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `from` | 5.2 (стр. 19319) | todo |  |  |
| `addr` | 5.2 (стр. 19356) | done | to[].check.addr и health.addr; тест a_check_addr_is_dialled_with_the_server_port (core, адрес ::1); импортёр port_and_addr_of_a_server_are_its_check_address | адрес проверки; на macOS 127.0.0.2 не назначен, поэтому тест берёт ::1 |
| `agent-check` | 5.2 (стр. 19366) | done | health.agent -> crates/uniproxy-core/src/health.rs (agent_loop), crates/uniproxy-core/src/agent.rs; тесты agent_reply_sets_weight_maxconn_and_drain, a_server_gets_traffic_only_when_checks_and_agent_both_allow_it |  |
| `agent-send` | 5.2 (стр. 19444) | partial | health.agent.send -> crates/uniproxy-core/src/health.rs (agent_once) | тестов нет; строка отправляется после соединения |
| `agent-inter` | 5.2 (стр. 19453) | done | health.agent.inter -> crates/uniproxy-core/src/health.rs (agent_loop); тест agent_reply_sets_weight_maxconn_and_drain | по умолчанию 2s, как у HAProxy |
| `agent-addr` | 5.2 (стр. 19471) | done | to[].check.agent.addr и health.agent.addr -> crates/uniproxy-core/src/health/agent_check.rs (agent_once), crates/uniproxy-config/src/decode/check_rules.rs (decode_agent); импорт: crates/uniproxy-import/src/routes/health_values.rs; тест a_server_with_its_own_observe_and_agent_keeps_them (crates/uniproxy-import/tests/health_per_server.rs) | адрес агента; без него — IP сервера. Порт агента берётся из agent-port |
| `agent-port` | 5.2 (стр. 19481) | done | health.agent.port -> crates/uniproxy-core/src/health/agent_check.rs (agent_once); тест an_agent_of_one_server_takes_it_down_and_brings_it_back (crates/uniproxy-core/tests/health_per_server.rs) | у сервера свой agent (check: {agent: ...}) или агент маршрута; без agent-addr адрес агента — IP сервера |
| `allow-0rtt` | 5.2 (стр. 19488) | todo |  |  |
| `alpn` | 5.2 (стр. 19497) | partial | http2: true с TLS предлагает h2,http/1.1 -> crates/uniproxy-core/src/upstream.rs (TlsBuilder); импорт: crates/uniproxy-import/src/interp/server.rs; тест alpn_takes_h2_and_http11_and_nothing_else | только h2 и http/1.1 (другие значения — ошибка), порядок задать нельзя |
| `backup` | 5.2 (стр. 19517) | done | backend.backup -> crates/uniproxy-core/src/lb/server.rs; тест down_servers_are_skipped_and_backup_used_only_when_all_primary_down | резервный бэкенд берётся, только если основные недоступны |
| `ca-file` | 5.2 (стр. 19527) | done | backend_tls.ca, to[].tls.ca -> crates/uniproxy-core/src/upstream.rs; тесты https_backend_is_verified_against_the_given_ca_and_name, each_server_is_verified_by_its_own_settings | @system-ca принимается как корни по умолчанию |
| `cc` | 5.2 (стр. 19540) | done | server_socket.congestion_control, to[].socket.congestion_control -> crates/uniproxy-io/src/connect.rs; тесты the_congestion_control_is_the_one_that_is_named, packets_may_be_paced_and_signed | Linux и FreeBSD. Алгоритм, которого нет, — ошибка при загрузке. Для алгоритма не для всех процесс оставляет себе CAP_NET_ADMIN |
| `check` | 5.2 (стр. 19556) | partial | health: проверки включены по умолчанию; у сервера to[].check: off или свои параметры -> crates/uniproxy-core/src/health/per_server.rs; тесты each_server_is_checked_in_its_own_way, what_is_different_stays_with_the_server, clients_go_with_the_primary | check-proto h2 и check-alpn с h2 переносятся (см. server/check-proto); check-proto h1 тоже |
| `check-reuse-pool` | 5.2 (стр. 19619) | todo |  |  |
| `check-send-proxy` | 5.2 (стр. 19639) | done | health.send_proxy (crates/uniproxy-core/src/health/target.rs header_for); тесты a_route_send_proxy_puts_a_local_header_on_a_moved_check, a_check_to_the_server_address_inherits_its_proxy_header, a_moved_check_has_no_proxy_header_unless_the_route_says_so | заголовок проверки LOCAL; v1, если у сервера нет своего send-proxy |
| `check-alpn` | 5.2 (стр. 19650) | partial | импорт: crates/uniproxy-import/src/interp/server_more.rs (check-alpn), тест check_alpn_with_h2_is_the_same_as_check_proto_h2 (crates/uniproxy-import/tests/health_h2.rs) | список с h2 и http/1.1 переносится как check-proto h2; другие протоколы ALPN — ошибка |
| `check-pool-conn-name` | 5.2 (стр. 19657) | todo |  |  |
| `check-proto` | 5.2 (стр. 19667) | partial | health.h2 и to[].check.h2 -> crates/uniproxy-core/src/health/request.rs (http2), crates/uniproxy-core/src/health/h2_exchange.rs, crates/uniproxy-core/src/health/per_server.rs (of_server); импорт: crates/uniproxy-import/src/interp/server_more.rs, crates/uniproxy-import/src/routes/health_values.rs; тесты crates/uniproxy-core/tests/health_h2.rs (an_http2_check_passes_and_its_request_is_an_http2_request, an_http2_check_fails_when_the_status_is_wrong), crates/uniproxy-import/tests/health_h2.rs | HTTP-проверка по HTTP/2: h2c без TLS и h2 по ALPN с TLS (TLS-вариант кодом проверен, сетевым тестом нет). Ответ ограничен по заголовкам (16 KiB) и телу (16 KiB). Для tcp-проверки check-proto h2 — предупреждение и без эффекта |
| `check-sni-auto` | 5.2 (стр. 19703) | done | health.host -> crates/uniproxy-core/src/health/per_server.rs (host_of); тесты a_check_goes_by_the_host_it_sends_when_names_come_with_requests, a_check_over_tls_needs_a_name | действует и для следующих соединений проверки (http-check connect), если у них нет своего sni |
| `check-sni` | 5.2 (стр. 19725) | done | health.sni и to[].check.sni -> crates/uniproxy-core/src/health/target.rs (plan); тест a_tls_check_verifies_the_server_and_shows_it_the_route_name_and_alpn |  |
| `check-ssl` | 5.2 (стр. 19732) | done | health.tls (crates/uniproxy-core/src/health/target.rs wants_tls); тесты crates/uniproxy-http/tests/health_tls.rs: a_tls_check_verifies_the_server_and_shows_it_the_route_name_and_alpn, a_tls_check_with_a_wrong_name_fails_and_never_completes_a_handshake, a_tls_check_presents_the_client_certificate_the_server_requires, a_check_to_another_port_is_plain_unless_the_route_says_tls | TLS проверки берут backend_tls маршрута (CA, sni, клиентский сертификат); check-alpn не переносится, ALPN проверки — как у трафика |
| `check-via-socks4` | 5.2 (стр. 19746) | done | health.socks4, to[].check.socks4, health.then[].connect.socks4; тесты checks_go_through_the_proxy_unless_they_are_told_not_to, an_agent_is_asked_through_the_proxy, checks_go_past_the_proxy_unless_they_are_told_not_to | без ключа проверка идёт дорогой трафика; импорт пишет socks4: false серверу без check-via-socks4, как в HAProxy |
| `ciphers` | 5.2 (стр. 19753) | done | backend_tls.cipher_suites -> crates/uniproxy-import/src/interp/tls_lists.rs, crates/uniproxy-core/src/upstream.rs (TlsBuilder); тесты a_server_has_its_own_lists_versions_and_files, backend_tls_keys_are_decoded | на маршрут или на сервер (to[].tls) |
| `ciphersuites` | 5.2 (стр. 19765) | done | backend_tls.cipher_suites -> crates/uniproxy-import/src/interp/tls_lists.rs; тест a_server_has_its_own_lists_versions_and_files | на маршрут |
| `client-sigalgs` | 5.2 (стр. 19778) | partial | uniproxy-tls/src/client.rs (identity, Limited key); тесты uniproxy-tls tests/sigalgs.rs a_client_signs_its_certificate_only_with_its_client_list, a_client_identity_without_a_fitting_algorithm_is_an_error_at_load | наш клиентский сертификат подписывается только алгоритмом списка; ключ без подходящего — ошибка при загрузке маршрута |
| `cookie` | 5.2 (стр. 19787) | done | to[].cookie -> crates/uniproxy-config decode.rs (Backend.cookie), crates/uniproxy-core/src/lb/server.rs (pick_by_cookie); тесты a_cookie_names_a_server, a_cookie_for_a_dead_server_is_redispatched_and_the_cookie_moves | значение cookie сервера; без него id выводится из адреса (default_id), в HAProxy такой сервер cookie не получает |
| `crl-file` | 5.2 (стр. 19798) | done | backend_tls.crl -> crates/uniproxy-import/src/bases.rs (apply_ca); тест a_server_has_its_own_lists_versions_and_files | на маршрут; ca-base действует |
| `crt` | 5.2 (стр. 19805) | done | backend_tls.cert, key -> crates/uniproxy-import/src/certstore.rs (resolve); тесты a_server_has_its_own_lists_versions_and_files, the_certificate_of_a_server_may_be_one_of_a_store | на маршрут; crt-base и @store/имя действуют |
| `curves` | 5.2 (стр. 19818) | done | backend_tls.curves -> crates/uniproxy-import/src/interp/tls_lists.rs; тест a_server_has_its_own_lists_versions_and_files | на маршрут |
| `disabled` | 5.2 (стр. 19827) | done | to[].disabled: сервер стартует в Maint (crates/uniproxy-core/src/lb/pool.rs), enable server возвращает его в строй; тесты a_disabled_server_gets_nothing_until_it_is_enabled, a_disabled_server_gets_no_requests, disabled_server_is_kept_as_a_disabled_backend, a_disabled_tcp_server_stays_disabled |  |
| `enabled` | 5.2 (стр. 19837) | done | crates/uniproxy-import/src/interp/server.rs; тест enabled_undoes_default_server_disabled | снимает disabled из default-server |
| `error-limit` | 5.2 (стр. 19846) | done | health.error_limit и to[].check.error_limit -> crates/uniproxy-core/src/passive.rs, crates/uniproxy-core/src/health/per_server.rs; тесты limit_consecutive_errors_queue_the_action_once, a_good_answer_resets_the_streak; импорт: crates/uniproxy-import/src/routes/health_values.rs | ошибки подряд, как в HAProxy |
| `fall` | 5.2 (стр. 19855) | done | crates/uniproxy-import/tests/server_line.rs (a_line_says_all_of_one_server); crates/uniproxy-core/tests/health_checks.rs (init_state_fully_up_needs_all_fall_failures) |  |
| `force-sslv3` | 5.2 (стр. 19862) | n/a | ошибка конфигурации: crates/uniproxy-import/src/interp/tls_versions.rs; тест tls_1_0_1_1_and_ssl3_asked_for_are_refused_by_name | rustls не реализует SSLv3, TLS 1.0 и TLS 1.1; строка с ними не переносится |
| `force-tlsv10` | 5.2 (стр. 19870) | n/a | ошибка конфигурации: crates/uniproxy-import/src/interp/tls_versions.rs; тест tls_1_0_1_1_and_ssl3_asked_for_are_refused_by_name | rustls не реализует TLS 1.0 |
| `force-tlsv11` | 5.2 (стр. 19877) | n/a | ошибка конфигурации: crates/uniproxy-import/src/interp/tls_versions.rs; тест tls_1_0_1_1_and_ssl3_asked_for_are_refused_by_name | rustls не реализует TLS 1.1 |
| `force-tlsv12` | 5.2 (стр. 19884) | done | backend_tls.min_version/max_version -> crates/uniproxy-import/src/routes/backend.rs; тест tls_versions_of_a_server_become_the_route_range | на маршрут или на сервер (to[].tls) |
| `force-tlsv13` | 5.2 (стр. 19891) | done | backend_tls.min_version/max_version -> crates/uniproxy-import/src/routes/backend.rs; тест tls_versions_of_a_server_become_the_route_range | как force-tlsv12 |
| `guid` | 5.2 (стр. 19898) | todo |  |  |
| `hash-key` | 5.2 (стр. 19906) | todo |  |  |
| `healthcheck` | 5.2 (стр. 19950) | partial | server ... healthcheck NAME -> crates/uniproxy-import/src/interp/server.rs (NamedRef), crates/uniproxy-import/src/routes/health_named.rs (resolve), crates/uniproxy-import/src/routes/health_server.rs (of_server); вывод: crates/uniproxy-import/src/emit/health.rs (use:, checks); в UniProxy: crates/uniproxy-config/src/decode/server_check.rs (use); тесты crates/uniproxy-import/tests/healthcheck_section.rs (a_server_takes_the_section_as_its_check, the_server_keeps_its_own_intervals_over_the_section, a_server_that_names_no_section_is_an_error_at_its_line, healthcheck_at_a_server_without_check_is_a_warning_and_no_check) | без check строка healthcheck не включает проверку (как в HAProxy, с предупреждением). Свои параметры сервера (inter, rise, port и др.) остаются у сервера. Не переносится: type spop-check; httpchk с Host из выражения (%[srv_name]); check-proto и check-alpn (см. server/check) |
| `http-hardening` | 5.2 (стр. 19962) | todo |  |  |
| `id` | 5.2 (стр. 19974) | todo |  |  |
| `idle-ping` | 5.2 (стр. 19985) | done | to[].idle_ping -> crates/uniproxy-http/src/h2/link.rs (tick); тесты a_server_that_answers_keeps_its_connection, a_server_that_is_gone_is_found_out_before_the_next_request | только HTTP/2, как в HAProxy; без proto h2 опускается с предупреждением |
| `init-addr` | 5.2 (стр. 20002) | replaced | crates/uniproxy-core/src/names/mod.rs; тест a_name_that_is_not_there_yet_gets_requests_once_it_is; импорт: crates/uniproxy-import/src/interp/server_dns.rs, тест init_addr_without_none_is_a_warning_and_last_is_named | имени может ещё не быть: запуск не прерывается, сервер включается, когда адрес появится; порядок last, libc, none не настраивается; в импорте last и IP-адрес — предупреждение |
| `inter` | 5.2 (стр. 20038) | done | crates/uniproxy-import/tests/server_line.rs (a_line_says_all_of_one_server: check inter 3s rise 4 fall 5); crates/uniproxy-core/tests/health_checks.rs (interval_follows_stability_and_state) |  |
| `fastinter` | 5.2 (стр. 20039) | done | health.fastinter -> crates/uniproxy-core/src/health.rs; тест fastinter_speeds_up_checks_while_a_transition_is_pending | на маршруте или listener; у сервера свой в to[].check |
| `downinter` | 5.2 (стр. 20040) | done | health.downinter -> crates/uniproxy-core/src/health.rs; тест downinter_slows_checks_of_a_down_server | на маршруте или listener; у сервера свой в to[].check |
| `init-state` | 5.2 (стр. 20077) | done | health.init_state и to[].check.init_state -> crates/uniproxy-core/src/health.rs (initial_state); тесты init_state_fully_down_starts_down_and_needs_rise_successes, init_state_up_goes_down_on_the_first_failure; импорт: crates/uniproxy-import/src/routes/health_values.rs | up, down, fully-up, fully-down; по умолчанию fully-up (как было до init-state); значения none нет, оно не нужно |
| `ktls` | 5.2 (стр. 20123) | todo |  |  |
| `log-bufsize` | 5.2 (стр. 20131) | todo |  |  |
| `log-proto` | 5.2 (стр. 20141) | todo |  |  |
| `maxconn` | 5.2 (стр. 20149) | done | to[].max_connections -> crates/uniproxy-core/src/lb/server.rs (CAS, общая FIFO-очередь); тесты limit_holds_across_threads_and_every_waiter_is_served, backend_max_connections_queues_requests_and_times_out_with_503 |  |
| `maxqueue` | 5.2 (стр. 20167) | done | to[].maxqueue -> crates/uniproxy-core/src/lb/picker.rs (wait_for), queue.rs: закреплённый клиент ждёт свой сервер, сверх maxqueue его берёт другой; тесты a_client_waits_for_its_own_server, maxqueue_bounds_those_who_wait_for_a_server, clients_wait_for_their_own_server_unless_too_many_do | HTTP-маршруты; в TCP-листенерах закреплённых клиентов нет, там это ошибка загрузки |
| `max-reuse` | 5.2 (стр. 20182) | partial | to[].max_reuse -> crates/uniproxy-http/src/pool.rs (IdlePool::put), crates/uniproxy-core/src/upstream.rs (count_ended_request); тесты max_reuse_closes_a_connection_after_that_many_requests (pool), max_reuse_closes_a_connection_after_that_many_requests и max_reuse_zero_means_no_keep_alive (server_reuse) | только HTTP/1; с proto h2 — ошибка, общее соединение HTTP/2 по счётчику не закрывается |
| `minconn` | 5.2 (стр. 20222) | partial | to[].minconn -> crates/uniproxy-core/src/lb/server.rs (Server::limit); тест minconn_is_a_backend_option_below_maxconn (конфиг), minconn_ramps_the_limit_with_the_pool_load (ядро) | только вместе с fullconn и max_connections; только HTTP |
| `namespace` | 5.2 (стр. 20234) | todo |  |  |
| `no-agent-check` | 5.2 (стр. 20242) | done | to[].check.agent: off -> crates/uniproxy-core/src/health/per_server.rs (of_server); импорт: crates/uniproxy-import/src/routes/health_values.rs; тест a_server_with_no_agent_is_not_moved_by_the_routes_agent (crates/uniproxy-core/tests/health_per_server.rs) |  |
| `no-backup` | 5.2 (стр. 20251) | done | to[].backup -> crates/uniproxy-import/src/interp/server.rs; тест backup_negation_undoes_default_server | снимает backup из default-server |
| `no-check` | 5.2 (стр. 20260) | done | to[].check: off -> crates/uniproxy-core/src/health/per_server.rs; тест each_server_is_checked_in_its_own_way |  |
| `no-check-reuse-pool` | 5.2 (стр. 20269) | todo |  |  |
| `no-check-sni-auto` | 5.2 (стр. 20275) | done | crates/uniproxy-import/src/routes/health_server.rs (own_name); тест a_check_over_tls_needs_a_name | имя для проверки — из адреса сервера |
| `no-check-ssl` | 5.2 (стр. 20284) | done | health.tls: false (crates/uniproxy-core/src/health/target.rs); тест a_check_to_another_port_is_plain_unless_the_route_says_tls | то же, что health.tls: false |
| `no-pha` | 5.2 (стр. 20293) | done | crates/uniproxy-import/src/interp/server_tls.rs (session_option): принимается, ничего не меняет | rustls не проверяет клиента после рукопожатия никогда |
| `no-renegotiate` | 5.2 (стр. 20302) | done | crates/uniproxy-import/src/interp/server_tls.rs (session_option): принимается, ничего не меняет | rustls не перезапускает рукопожатие никогда |
| `no-send-proxy` | 5.2 (стр. 20317) | done | to[].send_proxy -> crates/uniproxy-import/src/interp/server_proxy.rs; тест send_proxy_negations_undo_default_server_and_v2_wins_as_in_haproxy | флаги v1 и v2 раздельные, как в HAProxy: v2 побеждает, если заданы оба |
| `no-send-proxy-v2` | 5.2 (стр. 20326) | done | crates/uniproxy-import/src/interp/server_proxy.rs; тест send_proxy_negations_undo_default_server_and_v2_wins_as_in_haproxy | как purge server, для всех серверов бэкенда |
| `no-send-proxy-v2-ssl` | 5.2 (стр. 20335) | done | crates/uniproxy-import/src/interp/server_proxy.rs; тест send_proxy_negations_undo_default_server_and_v2_wins_as_in_haproxy | снимает и флаг v2, как в HAProxy |
| `no-send-proxy-v2-ssl-cn` | 5.2 (стр. 20344) | done | crates/uniproxy-import/src/interp/server_proxy.rs | как no-send-proxy-v2-ssl |
| `no-sni-auto` | 5.2 (стр. 20353) | done | умолчание: имя из адреса сервера -> crates/uniproxy-core/src/upstream.rs (TlsBuilder::server); тест the_name_for_tls_comes_from_the_host_unless_something_else_is_said | HAProxy тогда не шлёт SNI и не проверяет имя; у нас SNI — имя хоста из адреса (для IP не шлётся), и сертификат проверяется на него |
| `no-ssl` | 5.2 (стр. 20362) | todo |  |  |
| `no-ssl-reuse` | 5.2 (стр. 20375) | done | backend_tls.session_reuse: false -> crates/uniproxy-tls/src/client.rs (ClientOptions::session_reuse); тесты session_reuse_off_makes_every_handshake_a_full_one, session_reuse_is_a_backend_tls_switch_on_by_default | каждое соединение к серверу — полное рукопожатие; на маршрут или на сервер (to[].tls) |
| `no-sslv3` | 5.2 (стр. 20383) | done | crates/uniproxy-import/src/interp/tls_versions.rs (принимается, ничего не меняет) | UniProxy не говорит по SSLv3 никогда |
| `no-tls-tickets` | 5.2 (стр. 20392) | done | backend_tls.session_reuse: false -> crates/uniproxy-import/src/interp/server_tls.rs (session_option); тест a_server_has_its_own_lists_versions_and_files | клиент rustls возобновляет сессии билетами или никак, поэтому без билетов не возобновляет совсем |
| `no-tlsv10` | 5.2 (стр. 20405) | done | crates/uniproxy-import/src/interp/tls_versions.rs (принимается, ничего не меняет) | UniProxy не говорит по TLS 1.0 никогда |
| `no-tlsv11` | 5.2 (стр. 20417) | done | crates/uniproxy-import/src/interp/tls_versions.rs (принимается, ничего не меняет) | UniProxy не говорит по TLS 1.1 никогда |
| `no-tlsv12` | 5.2 (стр. 20429) | done | backend_tls.min_version/max_version -> crates/uniproxy-import/src/routes/backend.rs; тест tls_versions_of_a_server_become_the_route_range | без 1.2 остаётся только 1.3; без обеих версий — ошибка |
| `no-tlsv13` | 5.2 (стр. 20441) | done | backend_tls.min_version/max_version -> crates/uniproxy-import/src/routes/backend.rs; тест tls_versions_of_a_server_become_the_route_range | без 1.3 остаётся только 1.2; без обеих версий — ошибка |
| `no-verifyhost` | 5.2 (стр. 20453) | done | backend_tls.verify_host -> crates/uniproxy-import/src/interp/server_tls.rs; тест ssl_reuse_and_verifyhost_are_route_settings_of_the_tls_servers | на маршрут или на сервер (to[].tls) |
| `no-tfo` | 5.2 (стр. 20462) | done | crates/uniproxy-import/src/interp/server_socket.rs; тест what_all_servers_say_is_for_the_route |  |
| `non-stick` | 5.2 (стр. 20471) | todo |  |  |
| `npn` | 5.2 (стр. 20478) | n/a | ошибка конфигурации: crates/uniproxy-import/src/interp/server.rs | NPN устарел, ALPN его заменил; rustls NPN не реализует |
| `observe` | 5.2 (стр. 20491) | done | health.observe и to[].check.observe -> crates/uniproxy-core/src/passive.rs, crates/uniproxy-core/src/health/per_server.rs; вызовы crates/uniproxy-http/src/exchange/acquire.rs (observe, report_connect), respond.rs; тесты a_server_that_answers_with_errors_is_marked_down, layer4_looks_at_connections_only (crates/uniproxy-http/tests/observed.rs), layer7_counts_whatever_gives_no_response_and_connections_only_when_they_fail, a_layer7_server_among_layer4_ones_keeps_its_mode, layer7_in_tcp_mode_is_an_error_at_its_line | таблица ошибок как в HAProxy, для HTTP/1.1, HTTP/2 и FastCGI серверов |
| `on-error` | 5.2 (стр. 20504) | done | health.on_error и to[].check.on_error -> crates/uniproxy-core/src/health.rs (check_loop); тесты on_error_mark_down_takes_a_server_down_without_waiting_for_every, on_error_fail_check_counts_as_one_failed_check, on_error_fastinter_brings_the_next_check_nearer, on_error_sudden_death_makes_the_next_failed_check_the_last |  |
| `on-marked-down` | 5.2 (стр. 20517) | done | to[].on_marked_down: shutdown-sessions -> crates/uniproxy-core/src/cut.rs (в журнале D как в HAProxy); тесты sessions_end_when_their_server_leaves_if_it_is_to_be_so, half_an_answer_does_not_look_like_a_whole_one |  |
| `on-marked-up` | 5.2 (стр. 20533) | done | to[].on_marked_up: shutdown-backup-sessions -> crates/uniproxy-core/src/cut.rs; тест clients_leave_the_backup_server_when_a_better_one_is_back |  |
| `pha` | 5.2 (стр. 20549) | todo |  |  |
| `pool-conn-name` | 5.2 (стр. 20576) | done | to[].pool_name -> crates/uniproxy-core/src/announce.rs (Group); тесты a_connection_is_for_those_of_its_name, a_session_of_http2_is_for_those_of_its_name | запросы с разным SNI не делят соединения и тогда, когда имя у них одно: в HAProxy имя заменяет SNI, и запрос может уйти по соединению для чужого имени |
| `pool-low-conn` | 5.2 (стр. 20592) | n/a | ошибка конфигурации: crates/uniproxy-import/src/interp/server.rs | порог для кражи простаивающих соединений между потоками; у UniProxy соединения не переходят между потоками |
| `pool-max-conn` | 5.2 (стр. 20610) | partial | pool_max_conn -> crates/uniproxy-http/src/pool.rs (IdlePool::put), тесты pool_max_conn_zero_opens_a_new_server_connection_every_time, pool_max_conn_minus_one_is_unlimited_and_zero_is_none | лимит задаётся на маршрут, а не на сервер; проверены 0 и -1; значения больше нуля не проверены |
| `pool-purge-delay` | 5.2 (стр. 20620) | partial | pool_purge_delay маршрута (одно значение на все серверы) -> crates/uniproxy-http/src/exchange/acquire.rs; тест pool_purge_delay_ends_an_idle_connection_in_time | задаётся на маршрут, не на сервер; по умолчанию 30s, в HAProxy 5s |
| `port` | 5.2 (стр. 20627) | done | to[].check.port и health.port (crates/uniproxy-core/src/health/target.rs plan); тест a_check_port_is_dialled_and_the_server_port_is_not (core); тест импортёра port_and_addr_of_a_server_are_its_check_address | порт проверки, как у HAProxy check.port; адрес сервера следит за DNS |
| `proto` | 5.2 (стр. 20637) | partial | to: h2:// или h2c://, либо http2: true -> crates/uniproxy-http/src/h2/origin.rs, h2/call.rs; импорт: crates/uniproxy-import/src/interp/server.rs; тесты crates/uniproxy-http/tests/h2_backend.rs | h1, h2 и fcgi (fastcgi: <приложение>); none нет |
| `quic-cc-algo` | 5.2 (стр. 20674) | todo |  |  |
| `redir` | 5.2 (стр. 20684) | todo |  |  |
| `renegotiate` | 5.2 (стр. 20704) | todo |  |  |
| `rise` | 5.2 (стр. 20719) | done | crates/uniproxy-import/tests/server_line.rs (a_line_says_all_of_one_server); crates/uniproxy-core/tests/health_checks.rs (state_machine_matches_haproxy_counter) |  |
| `resolve-opts` | 5.2 (стр. 20726) | partial | импорт: crates/uniproxy-import/src/interp/server_dns.rs, тест server_resolution_params_are_checked_with_their_line | allow-dup-ip — поведение по умолчанию; prevent-dup-ip и ignore-weight — предупреждение, UniProxy их не делает |
| `resolve-prefer` | 5.2 (стр. 20767) | partial | dns.prefer; тест prefer_ipv6_asks_for_aaaa_first; импорт: crates/uniproxy-import/src/routes/dns.rs, тест server_resolution_params_are_checked_with_their_line | на домен, а не на сервер; импорт пишет prefer явно (умолчание HAProxy — ipv6); разные значения у имён одного блока — ошибка |
| `resolve-net` | 5.2 (стр. 20782) | partial | dns.networks; тест resolve_net_moves_matching_addresses_to_the_front; импорт: crates/uniproxy-import/src/interp/server_dns.rs | на домен, а не на сервер; разные значения у имён одного блока — ошибка импорта |
| `resolvers` | 5.2 (стр. 20796) | replaced | dns и dns.zones; тест zones_have_dns_servers_of_their_own; импорт: crates/uniproxy-import/src/routes/dns.rs, тест two_sections_the_most_used_is_main_and_each_name_of_the_other_is_a_zone | DNS-серверы выбирает домен имени, а не строка сервера; одно имя с двумя секциями — ошибка импорта |
| `send-proxy` | 5.2 (стр. 20811) | todo |  |  |
| `send-proxy-v2` | 5.2 (стр. 20831) | done | to[].send_proxy: v2; тесты send_proxy_of_an_http_server_becomes_its_backend_send_proxy, encoder_output_matches_spec_bytes | ALPN клиента передаётся всегда, как в HAProxy |
| `set-proxy-v2-tlv-fmt` | 5.2 (стр. 20843) | done | to[].proxy_v2.fields -> crates/uniproxy-core/src/announce.rs; тесты a_field_can_be_passed_on_as_it_is, a_kept_connection_is_for_those_who_are_announced_alike | тип 0x03 (CRC32C) — ошибка; из двух форматов для одного типа действует последний |
| `proxy-v2-options` | 5.2 (стр. 20861) | done | to[].proxy_v2.send -> crates/uniproxy-core/src/announce.rs; тесты the_fields_that_are_asked_for_are_sent, what_a_proxy_v2_header_says_besides_the_addresses | ssl, cert-cn, ssl-cipher, cert-sig, cert-key, authority, crc32c, unique-id |
| `send-proxy-v2-ssl` | 5.2 (стр. 20882) | done | to[].proxy_v2.send: [tls] -> crates/uniproxy-core/src/announce.rs; тесты the_fields_that_are_asked_for_are_sent, the_field_on_tls_says_who_was_verified | как purge server, для всех серверов бэкенда |
| `send-proxy-v2-ssl-cn` | 5.2 (стр. 20895) | done | to[].proxy_v2.send: [tls_cn] -> crates/uniproxy-core/src/announce.rs; тест what_a_proxy_v2_header_says_besides_the_addresses | как purge server, для всех серверов бэкенда |
| `shard` | 5.2 (стр. 20909) | todo |  |  |
| `sigalgs` | 5.2 (стр. 20929) | partial | uniproxy-import/src/interp/tls_lists.rs, routes/backend.rs (tls_of); uniproxy-core/src/upstream.rs; uniproxy-tls/src/sigalgs.rs (LimitedServer); тесты uniproxy-tls tests/sigalgs.rs a_client_refuses_a_backend_that_signs_outside_its_list_in_both_versions; uniproxy-import tests/tls_keywords.rs | на маршрут (как и остальные TLS-настройки серверов маршрута); список — и что принимаем от сервера, и что предлагаем в ClientHello |
| `slowstart` | 5.2 (стр. 20939) | done | to[].slowstart -> crates/uniproxy-core/src/lb/server.rs; тест slowstart_ramps_the_weight_after_coming_back_up |  |
| `sni` | 5.2 (стр. 20961) | done | backend_tls.sni и to[].tls.sni, имя или формат -> crates/uniproxy-core/src/announce.rs (NameOf), upstream.rs; тесты the_name_for_tls_can_come_from_the_request, each_server_is_verified_by_its_own_settings, the_name_of_the_client_goes_on_to_the_server | если выражение не дало имени, HAProxy не шлёт SNI и не проверяет имя в сертификате; у нас действует имя из адреса сервера |
| `sni-auto` | 5.2 (стр. 20979) | done | backend_tls.sni: "%[req.hdr(host),host_only]" -> crates/uniproxy-import/src/routes/backend.rs (name_of); тесты the_name_for_tls_can_come_from_the_request, the_name_for_tls_comes_from_the_host_unless_something_else_is_said | в своём конфиге включается явно: по умолчанию имя из адреса сервера; импортёр ставит его, как HAProxy 3.3 |
| `source` | 5.2 (стр. 21002) | done | to[].socket: {source, transparent, interface} -> crates/uniproxy-core/src/way.rs, crates/uniproxy-io/src/connect.rs; тесты each_server_is_reached_from_the_source_that_is_said, connections_to_different_servers_can_share_a_port, a_server_may_be_reached_in_its_own_way | с usesrc, interface и диапазоном портов (Linux 6.3); имя вместо адреса не принимается |
| `ssl` | 5.2 (стр. 21023) | done | backend.tls (https:// или tls: true) -> crates/uniproxy-core/src/upstream.rs; тест https_backend_is_verified_against_the_given_ca_and_name | TLS к бэкенду на уровне сервера; по умолчанию проверяется по корням Mozilla; клиентского сертификата к бэкенду нет |
| `ssl-max-ver` | 5.2 (стр. 21035) | done | backend_tls.max_version -> crates/uniproxy-import/src/interp/tls_versions.rs; тест a_server_has_its_own_lists_versions_and_files | на маршрут |
| `ssl-min-ver` | 5.2 (стр. 21042) | done | backend_tls.min_version -> crates/uniproxy-import/src/interp/tls_versions.rs; тест a_server_has_its_own_lists_versions_and_files, backend_tls_keys_are_decoded | на маршрут или на сервер (to[].tls); TLS 1.0 и 1.1 не поддерживаются |
| `ssl-reuse` | 5.2 (стр. 21049) | done | backend_tls.session_reuse -> crates/uniproxy-tls/src/client.rs (ClientOptions::session_reuse); тест session_reuse_off_makes_every_handshake_a_full_one | по умолчанию возобновление включено; на маршрут или на сервер (to[].tls) |
| `stick` | 5.2 (стр. 21058) | todo |  |  |
| `strict-maxconn` | 5.2 (стр. 21067) | done | to[].strict_max_connections -> crates/uniproxy-core/src/lb/rooms.rs; тесты a_strict_limit_counts_connections_that_rest, a_strict_limit_is_for_all_threads_together, threads_make_room_for_one_another | когда места нет, запрос ждёт его до таймаута соединения; HAProxy после нескольких попыток отвечает ошибкой |
| `socks4` | 5.2 (стр. 21081) | done | server_socket.socks4, to[].socket.socks4 -> crates/uniproxy-core/src/socks4.rs; тесты the_proxy_is_told_of_the_server_and_then_out_of_the_way, a_proxy_that_does_not_connect_us_says_so_and_nothing_goes_past_it, servers_may_be_behind_a_socks4_proxy | адрес прокси — только IP, имя при импорте ошибка; сервер с адресом IPv6 за SOCKS4 — ошибка при загрузке |
| `tcp-md5sig` | 5.2 (стр. 21088) | done | server_socket.tcp_md5, to[].socket.tcp_md5 -> crates/uniproxy-io/src/md5.rs; тесты only_who_knows_the_password_gets_a_connection, packets_may_be_paced_and_signed | Linux; в других системах ошибка при загрузке |
| `tcp-ut` | 5.2 (стр. 21100) | done | server_socket.tcp_user_timeout, to[].socket.tcp_user_timeout -> crates/uniproxy-io/src/connect.rs; тесты tcp_user_timeout_is_read_back_on_linux, the_nearest_source_counts | Linux; в других системах ошибка при загрузке |
| `tfo` | 5.2 (стр. 21117) | done | server_socket.tfo, to[].socket.tfo -> crates/uniproxy-io/src/connect.rs; тесты tfo_connect_is_read_back_on_linux, fast_open_is_for_who_begins_to_speak, the_nearest_source_counts | Linux; в других системах ошибка при загрузке. Только когда нам есть что сказать сразу |
| `track` | 5.2 (стр. 21127) | partial | to[].track: [маршрут/]имя сервера, name маршрута -> crates/uniproxy-core/src/lb/track.rs, crates/uniproxy-config/src/decode/track.rs; тесты a_tracking_server_follows_the_state_of_the_one_it_tracks, a_tracker_is_never_left_behind, a_tracking_server_is_down_when_the_server_it_tracks_is_down, track_chain_ends_at_a_check_and_loops_are_errors | только HTTP-маршруты; импортёр track пока не переносит |
| `tls-tickets` | 5.2 (стр. 21145) | done | crates/uniproxy-import/src/interp/server_tls.rs (session_option); тест a_server_has_its_own_lists_versions_and_files | отменяет no-tls-tickets из default-server и ssl-default-server-options |
| `verify` | 5.2 (стр. 21157) | done | backend_tls.verify, to[].tls.verify -> crates/uniproxy-config/src/decode/backend.rs; тесты unverifiable_backends_are_refused_by_default, each_server_is_verified_by_its_own_settings | значения none и required |
| `verifyhost` | 5.2 (стр. 21174) | done | backend_tls.verify_host -> crates/uniproxy-tls/src/client.rs (VerifyAs); тест verify_host_is_checked_against_the_certificate_and_the_sni_stays | имя проверяется вместо SNI; SNI остаётся прежним; на маршрут или на сервер (to[].tls) |
| `weight` | 5.2 (стр. 21187) | done | backend.weight 0..256 -> crates/uniproxy-core/src/lb/server.rs; тесты round_robin_respects_weights, a_server_with_weight_0_serves_only_its_own_clients | взвешенный round-robin |
| `ws` | 5.2 (стр. 21200) | done | to[].websocket: auto \| h1 (crates/uniproxy-config/src/decode/backend.rs) -> crates/uniproxy-http/src/h2/origin.rs (connect_websocket), h2/call.rs; импорт: crates/uniproxy-import/src/interp/server.rs; тесты: uniproxy-http tests/websocket.rs a_server_of_http2_gets_a_stream, a_server_of_http2_that_does_not_take_it_gets_http1, the_configuration_can_keep_it_to_http1; uniproxy-import tests/directives.rs ws_chooses_the_protocol_of_a_websocket | auto спрашивает сервер (SETTINGS_ENABLE_CONNECT_PROTOCOL) и при отказе идёт по HTTP/1.1; ws h2 становится auto: вместо ошибки от сервера без RFC 8441 — HTTP/1.1 |

## Секция resolvers (5.3.2)

Раздел HAProxy: 5.3.2. Ключ категории: `resolvers`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `resolvers` | 5.3.2 (стр. 21338) | done | dns и dns.zones -> crates/uniproxy-core/src/names/dns.rs; тест a_server_follows_its_name_and_keeps_it_when_dns_is_down |  |
| `accepted_payload_size` | 5.3.2 (стр. 21347) | partial | dns.packet_size (1232); тест datagram_larger_than_accepted_payload_is_dropped; импорт: crates/uniproxy-import/src/resolvers.rs, тест hold_and_timeouts_with_units_and_limits | до 8192 байт (в HAProxy до 65535): больше — предупреждение и 8192; меньше 512 — ошибка |
| `nameserver` | 5.3.2 (стр. 21360) | partial | dns.servers -> crates/uniproxy-core/src/names/dns.rs; тест a_long_answer_is_fetched_over_tcp | UDP с переходом на TCP; только TCP, только UDP и DNS поверх TLS не задаются; в импорте tcp@ — ошибка, udp@, udp4@, udp6@ и dgram+ — UDP, имя вместо IP-адреса — ошибка; тест unsupported_resolver_parts_are_diagnosed_with_their_line |
| `parse-resolv-conf` | 5.3.2 (стр. 21391) | replaced | dns.servers: system; тест without_the_block_the_system_is_asked | систему спрашивают её же средствами, вместе с /etc/hosts и доменами поиска |
| `hold` | 5.3.2 (стр. 21397) | partial | dns.hold {nx, refused, timeout, other, obsolete}; тест a_name_that_is_gone_for_longer_than_the_hold_takes_its_server_along; импорт: crates/uniproxy-import/src/routes/dns.rs, тест hold_and_timeouts_with_units_and_limits | hold valid нужен только do-resolve, который не сделан; nx, refused, timeout, other по умолчанию 30s, как в HAProxy (в UniProxy без hold — последние адреса служат, пока нет новых); obsolete по умолчанию 0 |
| `resolve_retries` | 5.3.2 (стр. 21448) | done | dns.attempts (3); тест retries_go_to_every_nameserver_and_give_up_after_resolve_retries |  |
| `timeout` | 5.3.2 (стр. 21457) | done | dns.every (10s, HAProxy timeout resolve) и dns.timeout (1s, timeout retry); тест retries_go_to_every_nameserver_and_give_up_after_resolve_retries; импорт: crates/uniproxy-import/src/resolvers.rs, тест hold_and_timeouts_with_units_and_limits |  |

## Кеш (6.2)

Раздел HAProxy: 6.2. Ключ категории: `cache`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `cache` | 6.2 (стр. 21547) | done | sites.*.cache -> crates/uniproxy-cache; тест fresh_responses_are_served_from_the_cache | кеш на поток |
| `early-hints` | 6.2 (стр. 21551) | todo |  |  |
| `max-age` | 6.2 (стр. 21578) | done | cache.max_age (60s); тест fresh_responses_are_served_from_the_cache |  |
| `max-object-size` | 6.2 (стр. 21585) | done | cache.max_object (по умолчанию size/256, не больше size/2); тест cache_config_errors_are_reported |  |
| `max-secondary-entries` | 6.2 (стр. 21590) | partial | фиксированно 10 (crates/uniproxy-cache CacheConfig); тест secondary_entries_are_limited_per_primary_key | в конфиге не настраивается; лишний вариант вытесняет самый давний, а не отбрасывается |
| `process-vary` | 6.2 (стр. 21595) | done | cache.vary (по умолчанию true); тест unsafe_requests_invalidate_and_vary_keeps_codings_apart |  |
| `total-max-size` | 6.2 (стр. 21608) | done | cache.size; тест a_hit_refreshes_recency_so_another_entry_is_evicted | байты, а не мегабайты; объём на поток |

## Флаги ACL (7.1)

Раздел HAProxy: 7.1. Ключ категории: `acl-flag`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `-i` | 7.1 (стр. 21754) | done | crates/uniproxy-acl/src/cond.rs; тест ignore_case_flag_and_double_dash |  |
| `-f` | 7.1 (стр. 21755) | done | crates/uniproxy-acl/src/cond.rs; тест pattern_file_with_mixed_case_flags |  |
| `-m` | 7.1 (стр. 21756) | done | crates/uniproxy-acl/src/cond.rs; тест explicit_method_overrides_the_keyword_method |  |
| `-n` | 7.1 (стр. 21757) | partial | crates/uniproxy-acl/src/cond.rs (принимается) | флаг только принимается, запрета DNS-разрешения нет; тест network_and_resolver_flags_are_accepted проверяет только разбор |
| `-M` | 7.1 (стр. 21758) | done | crates/uniproxy-acl/src/cond.rs; тест map_flag_keeps_only_the_first_column |  |
| `-u` | 7.1 (стр. 21759) | partial | crates/uniproxy-acl/src/cond.rs (игнорируется) | флаг принимается и игнорируется, уникальный id ACL не задаётся, теста нет |
| `--` | 7.1 (стр. 21760) | done | crates/uniproxy-acl/src/cond.rs; тест ignore_case_flag_and_double_dash; тест double_dash_ends_flags |  |

## Методы сопоставления ACL, -m (7.1.x)

Раздел HAProxy: 7.1.1-7.1.6. Ключ категории: `acl-match`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `found` | 7.1.x (стр. 21871) | done | crates/uniproxy-acl/src/pattern.rs; тест found_and_bool_take_no_pattern |  |
| `reg` | 7.1.x (стр. 21876) | done | crates/uniproxy-acl/src/pattern.rs; тест regex_match_and_case_flag |  |
| `beg` | 7.1.x (стр. 21899) | done | crates/uniproxy-acl/src/pattern.rs; тест prefix_match_from_the_doc_examples |  |
| `bool` | 7.1.x (стр. 21951) | done | crates/uniproxy-acl/src/pattern.rs; тест found_and_bool_take_no_pattern |  |
| `int` | 7.1.x (стр. 21960) | done | crates/uniproxy-acl/src/pattern.rs; тест integer_values_and_ranges; тест integer_operators |  |
| `str` | 7.1.x (стр. 22004) | done | crates/uniproxy-acl/src/pattern.rs; тест exact_string_match_and_case_flag |  |
| `sub` | 7.1.x (стр. 22007) | done | crates/uniproxy-acl/src/pattern.rs; тест substring_match |  |
| `end` | 7.1.x (стр. 22013) | done | crates/uniproxy-acl/src/pattern.rs; тест suffix_match_from_the_doc_examples |  |
| `dir` | 7.1.x (стр. 22016) | done | crates/uniproxy-acl/src/pattern.rs; тест subdir_match_from_the_doc_examples |  |
| `dom` | 7.1.x (стр. 22023) | done | crates/uniproxy-acl/src/pattern.rs; тест domain_match_from_the_doc_examples |  |
| `bin` | 7.1.x (стр. 22074) | done | crates/uniproxy-acl/src/pattern.rs; тест binary_match_is_hex |  |

## Конвертеры (7.3.1)

Раздел HAProxy: 7.3.1. Ключ категории: `converter`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `51d.single` | 7.3.1 (стр. 22312) | todo |  |  |
| `add` | 7.3.1 (стр. 22313) | done | crates/uniproxy-acl/src/conv.rs; тест integer_add_takes_a_variable_argument |  |
| `add_item` | 7.3.1 (стр. 22314) | done | crates/uniproxy-acl/src/conv.rs; тест concat_and_add_item |  |
| `aes_cbc_dec` | 7.3.1 (стр. 22315) | todo |  |  |
| `aes_cbc_enc` | 7.3.1 (стр. 22316) | todo |  |  |
| `aes_gcm_dec` | 7.3.1 (стр. 22317) | partial | crates/uniproxy-acl/src/conv/crypto.rs; тест aes_gcm_dec_published_vectors | ring не даёт AES-192 и нонс не 96 бит: такие входы дают пустой результат (HAProxy принимает); aes_gcm_enc не реализован |
| `aes_gcm_enc` | 7.3.1 (стр. 22318) | todo |  |  |
| `and` | 7.3.1 (стр. 22319) | done | crates/uniproxy-acl/src/conv.rs; тест concat_and_add_item |  |
| `b64dec` | 7.3.1 (стр. 22320) | done | crates/uniproxy-acl/src/conv.rs; тест ub64enc_is_unpadded_base64url |  |
| `base2` | 7.3.1 (стр. 22321) | done | crates/uniproxy-acl/src/conv.rs; тест base2_and_hex2i |  |
| `base64` | 7.3.1 (стр. 22322) | done | crates/uniproxy-acl/src/conv.rs; тест hex_and_base64 |  |
| `be2dec` | 7.3.1 (стр. 22323) | done | crates/uniproxy-acl/src/conv.rs; тест be2dec_examples |  |
| `le2dec` | 7.3.1 (стр. 22324) | done | crates/uniproxy-acl/src/conv.rs; тест le2dec_examples |  |
| `be2hex` | 7.3.1 (стр. 22325) | done | crates/uniproxy-acl/src/conv.rs; тест be2hex_examples |  |
| `be_sort` | 7.3.1 (стр. 22326) | done | crates/uniproxy-acl/src/conv.rs; тест be_sort_examples |  |
| `bool` | 7.3.1 (стр. 22327) | done | crates/uniproxy-acl/src/conv.rs; тест iif_on_a_boolean |  |
| `bytes` | 7.3.1 (стр. 22328) | done | crates/uniproxy-acl/src/conv.rs; тест bytes_examples |  |
| `capture-req` | 7.3.1 (стр. 22329) | done | crates/uniproxy-acl/src/conv/capture_write.rs, crates/uniproxy-rules/src/parse/mod.rs (check_captures), crates/uniproxy-http/src/service/build.rs (check_converter_captures), crates/uniproxy-http/src/txn.rs (keep); тесты capture_converters_store_the_sample_in_their_slot (crates/uniproxy-acl/tests/conv.rs), a_converter_stores_a_value_in_a_declared_capture_slot, a_converter_names_only_declared_slots (crates/uniproxy-http/tests/converter_runtime.rs) | как capture ... id: слот объявлен в captures; запись обрезается по длине слота при сохранении в транзакцию; в TCP-правилах ошибка при запуске. C молча не сохраняет в необъявленный слот, здесь это ошибка при запуске (правило проекта) |
| `capture-res` | 7.3.1 (стр. 22330) | done | crates/uniproxy-acl/src/conv/capture_write.rs, crates/uniproxy-http/src/service/build.rs (check_converter_captures); тесты capture_converters_store_the_sample_in_their_slot (crates/uniproxy-acl/tests/conv.rs), capture_converters_are_for_http_rules (crates/uniproxy-rules/tests/parse.rs) | как capture-req, для слотов ответа |
| `concat` | 7.3.1 (стр. 22331) | done | crates/uniproxy-acl/src/conv.rs; тест concat_and_add_item |  |
| `cpl` | 7.3.1 (стр. 22332) | done | crates/uniproxy-acl/src/conv.rs; тест integer_arithmetic_and_bit_operators |  |
| `crc32` | 7.3.1 (стр. 22333) | done | crates/uniproxy-acl/src/conv.rs; тест crc_and_simple_hashes; тест avalanche_argument_applies_full_hash |  |
| `crc32c` | 7.3.1 (стр. 22334) | done | crates/uniproxy-acl/src/conv.rs; тест crc_and_simple_hashes; тест avalanche_argument_applies_full_hash |  |
| `curve2name` | 7.3.1 (стр. 22335) | done | crates/uniproxy-acl/src/conv/curve.rs; тест curve2name_gives_the_name_in_the_asked_convention | таблица групп из ssl_utils.c (curves_list); IANA, ansi и nist; имя без соответствия в формате дает номер |
| `cut_crlf` | 7.3.1 (стр. 22336) | done | crates/uniproxy-acl/src/conv.rs; тест case_length_reverse_and_cut |  |
| `da-csv-conv` | 7.3.1 (стр. 22337) | todo |  |  |
| `date` | 7.3.1 (стр. 22338) | done | crates/uniproxy-acl/src/conv.rs; тест http_date_and_date |  |
| `debug` | 7.3.1 (стр. 22339) | done | crates/uniproxy-acl/src/conv/debug.rs, crates/uniproxy-http/src/place.rs (debug_line), crates/uniproxy-http/src/ctx.rs, crates/uniproxy-http/src/service/build.rs; тесты debug_writes_the_sample_and_passes_it_on, debug_cuts_a_long_sample_and_refuses_unknown_destinations (crates/uniproxy-acl/tests/conv.rs), debug_is_for_http_rules_and_not_for_log_formats (crates/uniproxy-rules/tests/parse.rs), debug_writes_the_sample_to_the_log_escaped, debug_needs_an_access_log_to_write_to (crates/uniproxy-http/tests/converter_runtime.rs) | buf0, stdout и stderr пишут в журнал доступа (поток запроса не пишет в терминал); в C buf0 — кольцо событий show events; без журнала доступа и в TCP — ошибка при запуске |
| `digest` | 7.3.1 (стр. 22341) | done | crates/uniproxy-acl/src/conv.rs; тест digests_match_published_vectors |  |
| `div` | 7.3.1 (стр. 22342) | done | crates/uniproxy-acl/src/conv.rs; тест integer_arithmetic_and_bit_operators |  |
| `djb2` | 7.3.1 (стр. 22343) | done | crates/uniproxy-acl/src/conv.rs; тест crc_and_simple_hashes; тест avalanche_argument_applies_full_hash |  |
| `eth.data` | 7.3.1 (стр. 22344) | done | crates/uniproxy-acl/src/conv/net.rs; тест ethernet_frame_fields |  |
| `eth.dst` | 7.3.1 (стр. 22345) | done | crates/uniproxy-acl/src/conv/net.rs; тест ethernet_frame_fields |  |
| `eth.hdr` | 7.3.1 (стр. 22346) | done | crates/uniproxy-acl/src/conv/net.rs; тест ethernet_frame_fields |  |
| `eth.proto` | 7.3.1 (стр. 22347) | done | crates/uniproxy-acl/src/conv/net.rs; тест ethernet_frame_fields |  |
| `eth.src` | 7.3.1 (стр. 22348) | done | crates/uniproxy-acl/src/conv/net.rs; тест ethernet_frame_fields |  |
| `eth.vlan` | 7.3.1 (стр. 22349) | done | crates/uniproxy-acl/src/conv/net.rs; тест ethernet_frame_fields |  |
| `even` | 7.3.1 (стр. 22350) | done | crates/uniproxy-acl/src/conv.rs; тест integer_arithmetic_and_bit_operators |  |
| `fe_exists` | 7.3.1 (стр. 22351) | done | crates/uniproxy-acl/src/conv/runtime.rs, crates/uniproxy-http/src/place.rs; тест fe_exists_is_false_for_any_other_name (crates/uniproxy-acl/tests/conv.rs) | имя то же, что у fe_conn(<frontend>): фронтенд, который есть у прокси сейчас |
| `field` | 7.3.1 (стр. 22352) | done | crates/uniproxy-acl/src/conv.rs; тест field_examples_from_the_doc |  |
| `fix_is_valid` | 7.3.1 (стр. 22353) | done | crates/uniproxy-acl/src/conv/fix.rs; тест fix_is_valid_checks_length_checksum_and_order |  |
| `fix_tag_value` | 7.3.1 (стр. 22354) | done | crates/uniproxy-acl/src/conv/fix.rs; тест fix_tag_value_by_number_and_name |  |
| `has_ctl` | 7.3.1 (стр. 22355) | done | crates/uniproxy-acl/src/conv.rs; тест has_ctl_masks |  |
| `hdng_rej_name` | 7.3.1 (стр. 22356) | done | crates/uniproxy-acl/src/conv.rs; тест hdng_rej_name_picks_the_lowest_reject_flag |  |
| `hex` | 7.3.1 (стр. 22357) | done | crates/uniproxy-acl/src/conv.rs; тест digests_match_published_vectors |  |
| `hex2i` | 7.3.1 (стр. 22358) | done | crates/uniproxy-acl/src/conv.rs; тест hex_and_base64 |  |
| `hmac` | 7.3.1 (стр. 22359) | done | crates/uniproxy-acl/src/conv.rs; тест hmac_sha256_published_vector |  |
| `host_only` | 7.3.1 (стр. 22360) | done | crates/uniproxy-acl/src/conv.rs; тест host_only_and_port_only |  |
| `htonl` | 7.3.1 (стр. 22361) | done | crates/uniproxy-acl/src/conv.rs; тест integer_arithmetic_and_bit_operators |  |
| `http_date` | 7.3.1 (стр. 22362) | done | crates/uniproxy-acl/src/conv.rs; тест http_date_and_date |  |
| `iif` | 7.3.1 (стр. 22363) | done | crates/uniproxy-acl/src/conv.rs; тест iif_on_a_boolean |  |
| `in_table` | 7.3.1 (стр. 22364) | done | crates/uniproxy-acl/src/conv/table.rs; тест in_table_reports_presence |  |
| `ip.data` | 7.3.1 (стр. 22365) | done | crates/uniproxy-acl/src/conv/net.rs; тест ipv4_header_fields; тест ipv6_header_fields |  |
| `ip.df` | 7.3.1 (стр. 22366) | done | crates/uniproxy-acl/src/conv/net.rs; тест ipv4_header_fields; тест ipv6_header_fields |  |
| `ip.dst` | 7.3.1 (стр. 22367) | done | crates/uniproxy-acl/src/conv/net.rs; тест ipv4_header_fields; тест ipv6_header_fields |  |
| `ip.fp` | 7.3.1 (стр. 22368) | done | crates/uniproxy-acl/src/conv/net.rs; тест ip_fingerprint_modes |  |
| `ip.hdr` | 7.3.1 (стр. 22369) | done | crates/uniproxy-acl/src/conv/net.rs; тест ipv4_header_fields; тест ipv6_header_fields |  |
| `ip.proto` | 7.3.1 (стр. 22370) | done | crates/uniproxy-acl/src/conv/net.rs; тест ipv4_header_fields; тест ipv6_header_fields |  |
| `ip.src` | 7.3.1 (стр. 22371) | done | crates/uniproxy-acl/src/conv/net.rs; тест ipv4_header_fields; тест ipv6_header_fields |  |
| `ip.tos` | 7.3.1 (стр. 22372) | done | crates/uniproxy-acl/src/conv/net.rs; тест ipv4_header_fields; тест ipv6_header_fields |  |
| `ip.ttl` | 7.3.1 (стр. 22373) | done | crates/uniproxy-acl/src/conv/net.rs; тест ipv4_header_fields; тест ipv6_header_fields |  |
| `ip.ver` | 7.3.1 (стр. 22374) | done | crates/uniproxy-acl/src/conv/net.rs; тест ipv4_header_fields; тест ipv6_header_fields |  |
| `ipmask` | 7.3.1 (стр. 22375) | done | crates/uniproxy-acl/src/conv.rs; тест ipmask_examples |  |
| `json` | 7.3.1 (стр. 22376) | done | crates/uniproxy-acl/src/conv.rs; тест json_escape_examples |  |
| `json_query` | 7.3.1 (стр. 22377) | done | crates/uniproxy-acl/src/conv.rs; тест json_query_examples |  |
| `jwt_decrypt_jwk` | 7.3.1 (стр. 22378) | todo |  |  |
| `jwt_decrypt_cert` | 7.3.1 (стр. 22379) | todo |  |  |
| `jwt_decrypt_secret` | 7.3.1 (стр. 22380) | todo |  |  |
| `jwt_header_query` | 7.3.1 (стр. 22381) | done | crates/uniproxy-acl/src/conv.rs; тест jwt_queries |  |
| `jwt_payload_query` | 7.3.1 (стр. 22382) | done | crates/uniproxy-acl/src/conv.rs; тест jwt_queries |  |
| `jwt_verify` | 7.3.1 (стр. 22384) | done | crates/uniproxy-acl/src/conv/jwt.rs, crates/uniproxy-acl/src/conv/jwt_key.rs; тесты a_token_is_good_with_the_key_that_signed_it, a_public_key_is_never_a_secret, no_token_is_good_without_a_signature, a_configuration_that_can_never_work_is_an_error | алгоритм может быть в переменной, но какие алгоритмы возможны, решает ключ: файл ключа никогда не служит секретом HMAC (в HAProxy от этого защищает отдельное правило). none и ES512 (кривой P-521 нет) — ошибка конфигурации; alg в заголовке токена должен совпадать, crit не принимается; сравнивать результат как логическое значение нельзя |
| `jwt_verify_cert` | 7.3.1 (стр. 22385) | done | crates/uniproxy-acl/src/conv/jwt.rs, crates/uniproxy-acl/src/conv/jwt_key.rs; тесты a_token_is_good_with_the_key_that_signed_it, a_public_key_is_never_a_secret, no_token_is_good_without_a_signature, a_configuration_that_can_never_work_is_an_error | сертификат или открытый ключ из файла; имя файла в переменной не принимается |
| `jwt_verify_secret` | 7.3.1 (стр. 22386) | done | crates/uniproxy-acl/src/conv/jwt.rs, crates/uniproxy-acl/src/conv/jwt_key.rs; тесты a_token_is_good_with_the_key_that_signed_it, a_public_key_is_never_a_secret, no_token_is_good_without_a_signature, a_configuration_that_can_never_work_is_an_error | пустой секрет ничего не подтверждает |
| `language` | 7.3.1 (стр. 22387) | done | crates/uniproxy-acl/src/conv.rs; тест language_picks_by_q_factor |  |
| `length` | 7.3.1 (стр. 22388) | done | crates/uniproxy-acl/src/conv.rs; тест case_length_reverse_and_cut |  |
| `lower` | 7.3.1 (стр. 22389) | done | crates/uniproxy-acl/src/conv.rs; тест case_length_reverse_and_cut |  |
| `ltime` | 7.3.1 (стр. 22390) | done | crates/uniproxy-acl/src/conv.rs; тест ltime_and_utime_match_the_c_library |  |
| `ltrim` | 7.3.1 (стр. 22391) | done | crates/uniproxy-acl/src/conv.rs; тест trimming_with_character_sets |  |
| `map` | 7.3.1 (стр. 22392) | done | crates/uniproxy-acl/src/conv.rs (map_*), crates/uniproxy-acl/src/conv/map.rs, crates/uniproxy-acl/src/lists/list.rs (find_regex); тесты map_file_errors, map_regm_expands_the_groups_of_the_first_match, map_regm_without_match_takes_the_default_or_fails | все map_<способ>[_<тип>] из таблицы и map_regm (группы \0-\9 в значении) |
| `map_match` | 7.3.1 (стр. 22393) | n/a |  | в таблице 7.3.1 это шаблон map_<способ>, а не имя; в исходниках HAProxy такого конвертера нет, поэтому его имя — ошибка при запуске |
| `map_match_output` | 7.3.1 (стр. 22394) | n/a |  | см. converter/map_match |
| `mod` | 7.3.1 (стр. 22395) | done | crates/uniproxy-acl/src/conv.rs; тест integer_arithmetic_and_bit_operators |  |
| `mqtt_field_value` | 7.3.1 (стр. 22396) | done | crates/uniproxy-acl/src/conv/mqtt.rs; тесты connect_v311_fields, connect_v5_fields_with_will, connack_v5_fields, truncated_connect_gives_no_value_at_every_length, field_names_are_checked_per_packet_type | поля других типов пакетов HAProxy принимает и никогда не находит; здесь это ошибка конфигурации |
| `mqtt_is_valid` | 7.3.1 (стр. 22397) | done | crates/uniproxy-acl/src/conv/mqtt.rs; тест publish_is_never_valid_here_but_waits_for_its_data; тест remaining_length_larger_than_the_data_needs_more_data; тест wrong_fixed_header_flags_are_invalid; тест zero_receive_maximum_is_invalid | признак MAY_CHANGE при нехватке данных не моделируется (значения нет в обоих случаях) |
| `ms_ltime` | 7.3.1 (стр. 22398) | done | crates/uniproxy-acl/src/conv.rs; тест ms_and_us_ltime_match_the_c_library |  |
| `ms_utime` | 7.3.1 (стр. 22399) | done | crates/uniproxy-acl/src/conv.rs; тест ms_and_us_utime |  |
| `mul` | 7.3.1 (стр. 22400) | done | crates/uniproxy-acl/src/conv.rs; тест integer_arithmetic_and_bit_operators |  |
| `nbsrv` | 7.3.1 (стр. 22401) | partial | crates/uniproxy-acl/src/conv.rs; значение берётся из Ctx::counter('nbsrv', имя); тест nbsrv_reads_the_backend_counter | зависит от реализации счётчика nbsrv в контексте; тест только на тестовом контексте |
| `neg` | 7.3.1 (стр. 22402) | done | crates/uniproxy-acl/src/conv.rs; тест integer_arithmetic_and_bit_operators |  |
| `not` | 7.3.1 (стр. 22403) | done | crates/uniproxy-acl/src/conv.rs; тест crc_and_simple_hashes |  |
| `ocsp_check_err_str` | 7.3.1 (стр. 22404) | todo |  |  |
| `odd` | 7.3.1 (стр. 22405) | done | crates/uniproxy-acl/src/conv.rs; тест integer_arithmetic_and_bit_operators |  |
| `or` | 7.3.1 (стр. 22406) | done | crates/uniproxy-acl/src/conv.rs; тест integer_arithmetic_and_bit_operators |  |
| `param` | 7.3.1 (стр. 22408) | done | crates/uniproxy-acl/src/conv.rs; тест param_examples_from_the_doc |  |
| `port_only` | 7.3.1 (стр. 22409) | done | crates/uniproxy-acl/src/conv.rs; тест host_only_and_port_only |  |
| `protobuf` | 7.3.1 (стр. 22410) | done | crates/uniproxy-acl/src/conv/proto.rs; тест protobuf_fields_by_type; тест protobuf_configuration_errors |  |
| `regsub` | 7.3.1 (стр. 22411) | done | crates/uniproxy-acl/src/conv.rs; тест regsub_examples_from_the_doc |  |
| `reverse` | 7.3.1 (стр. 22412) | done | crates/uniproxy-acl/src/conv.rs; тест case_length_reverse_and_cut |  |
| `reverse_dom` | 7.3.1 (стр. 22413) | done | crates/uniproxy-acl/src/conv.rs; тест case_length_reverse_and_cut |  |
| `rfc7239_field` | 7.3.1 (стр. 22414) | done | crates/uniproxy-acl/src/conv/rfc7239.rs, crates/uniproxy-acl/src/conv/rfc7239_parse.rs; тест field_examples_from_the_doc; тесты once_all_four_fields_are_read_the_rest_is_not_looked_at, ports_need_quotes_and_are_1_to_65535 | неизвестное имя поля (не proto, host, for, by) — ошибка при загрузке; HAProxy принимает и не находит значения |
| `rfc7239_is_valid` | 7.3.1 (стр. 22415) | done | crates/uniproxy-acl/src/conv/rfc7239.rs, crates/uniproxy-acl/src/conv/rfc7239_parse.rs; тест is_valid_examples_from_the_doc; тесты a_partial_header_is_valid_when_it_has_a_field, malformed_values_are_not_compliant |  |
| `rfc7239_n2nn` | 7.3.1 (стр. 22416) | done | crates/uniproxy-acl/src/conv/rfc7239.rs; тест nodename_and_nodeport_of_a_node | тип выхода — IP (адрес) или строка (unknown, _obfs); в конфигурации объявлен как ip, строка сравнивается как текст |
| `rfc7239_n2np` | 7.3.1 (стр. 22417) | done | crates/uniproxy-acl/src/conv/rfc7239.rs; тест nodename_and_nodeport_of_a_node | тип выхода — число (порт) или строка (_obfs); в конфигурации объявлен как int |
| `rfc7239_nn` | 7.3.1 (стр. 22418) | done | crates/uniproxy-acl/src/conv/rfc7239.rs; тест building_a_nodename |  |
| `rfc7239_np` | 7.3.1 (стр. 22419) | done | crates/uniproxy-acl/src/conv/rfc7239.rs; тест building_a_nodeport |  |
| `rtrim` | 7.3.1 (стр. 22420) | done | crates/uniproxy-acl/src/conv.rs; тест trimming_with_character_sets |  |
| `sdbm` | 7.3.1 (стр. 22421) | done | crates/uniproxy-acl/src/conv.rs; тест crc_and_simple_hashes; тест avalanche_argument_applies_full_hash |  |
| `secure_memcmp` | 7.3.1 (стр. 22422) | done | crates/uniproxy-acl/src/conv.rs; тест strcmp_and_secure_memcmp_against_a_variable |  |
| `set-var` | 7.3.1 (стр. 22423) | done | crates/uniproxy-acl/src/conv/var_write.rs, crates/uniproxy-acl/src/var_cond.rs, crates/uniproxy-rules/src/eval/mod.rs (settle), crates/uniproxy-rules/src/parse/mod.rs (check_writes); тесты set_var_stores_the_sample_and_passes_it_on, set_var_conditions_decide_whether_it_is_stored (crates/uniproxy-acl/tests/conv.rs), converter_writes_follow_the_scope_of_the_phase (crates/uniproxy-rules/tests/parse.rs), a_converter_sets_and_unsets_a_variable_for_the_rules_after_it (crates/uniproxy-http/tests/converter_runtime.rs) | запись после выражения правила, а не сразу: следующий конвертер того же правила её не видит; условие ifexists после unset-var видит, что переменной нет (как в vars.c) |
| `sha1` | 7.3.1 (стр. 22424) | done | crates/uniproxy-acl/src/conv.rs; тест digests_match_published_vectors |  |
| `sha2` | 7.3.1 (стр. 22425) | done | crates/uniproxy-acl/src/conv.rs; тест digests_match_published_vectors |  |
| `srv_is_up` | 7.3.1 (стр. 22426) | done | crates/uniproxy-acl/src/conv/runtime.rs, crates/uniproxy-http/src/place.rs; тест srv_is_up_and_srv_queue_take_the_server_from_the_input (crates/uniproxy-acl/tests/conv.rs) |  |
| `srv_queue` | 7.3.1 (стр. 22427) | done | crates/uniproxy-acl/src/conv/runtime.rs, crates/uniproxy-http/src/place.rs; тест srv_is_up_and_srv_queue_take_the_server_from_the_input (crates/uniproxy-acl/tests/conv.rs) |  |
| `strcmp` | 7.3.1 (стр. 22428) | done | crates/uniproxy-acl/src/conv.rs; тест strcmp_and_secure_memcmp_against_a_variable |  |
| `sub` | 7.3.1 (стр. 22429) | done | crates/uniproxy-acl/src/conv.rs; тест integer_arithmetic_and_bit_operators |  |
| `table_bytes_in_rate` | 7.3.1 (стр. 22430) | done | crates/uniproxy-acl/src/conv/table.rs; тест absent_entry_gives_zero_and_missing_table_fails; тест stored_key_with_unstored_data_fails |  |
| `table_bytes_out_rate` | 7.3.1 (стр. 22431) | done | crates/uniproxy-acl/src/conv/table.rs; тест absent_entry_gives_zero_and_missing_table_fails; тест stored_key_with_unstored_data_fails |  |
| `table_clr_gpc` | 7.3.1 (стр. 22432) | done | crates/uniproxy-acl/src/conv/table.rs; тест indexed_and_changing_converters |  |
| `table_clr_gpc0` | 7.3.1 (стр. 22433) | done | crates/uniproxy-acl/src/conv/table.rs; тест indexed_and_changing_converters |  |
| `table_clr_gpc1` | 7.3.1 (стр. 22434) | done | crates/uniproxy-acl/src/conv/table.rs; тест indexed_and_changing_converters |  |
| `table_conn_cnt` | 7.3.1 (стр. 22435) | done | crates/uniproxy-acl/src/conv/table.rs; тест absent_entry_gives_zero_and_missing_table_fails; тест stored_key_with_unstored_data_fails |  |
| `table_conn_cur` | 7.3.1 (стр. 22437) | done | crates/uniproxy-acl/src/conv/table.rs; тест absent_entry_gives_zero_and_missing_table_fails; тест stored_key_with_unstored_data_fails |  |
| `table_conn_rate` | 7.3.1 (стр. 22438) | done | crates/uniproxy-acl/src/conv/table.rs; тест absent_entry_gives_zero_and_missing_table_fails; тест stored_key_with_unstored_data_fails |  |
| `table_expire` | 7.3.1 (стр. 22439) | done | crates/uniproxy-acl/src/conv/table.rs; тест expire_and_idle_give_their_default_when_the_key_is_absent |  |
| `table_glitch_cnt` | 7.3.1 (стр. 22440) | done | crates/uniproxy-acl/src/conv/table.rs; тест absent_entry_gives_zero_and_missing_table_fails; тест stored_key_with_unstored_data_fails |  |
| `table_glitch_rate` | 7.3.1 (стр. 22441) | done | crates/uniproxy-acl/src/conv/table.rs; тест absent_entry_gives_zero_and_missing_table_fails; тест stored_key_with_unstored_data_fails |  |
| `table_gpc` | 7.3.1 (стр. 22442) | done | crates/uniproxy-acl/src/conv/table.rs; тест indexed_and_changing_converters; тест absent_entry_gives_zero_and_missing_table_fails |  |
| `table_gpc0` | 7.3.1 (стр. 22443) | done | crates/uniproxy-acl/src/conv/table.rs; тест absent_entry_gives_zero_and_missing_table_fails; тест stored_key_with_unstored_data_fails |  |
| `table_gpc0_rate` | 7.3.1 (стр. 22444) | done | crates/uniproxy-acl/src/conv/table.rs; тест absent_entry_gives_zero_and_missing_table_fails; тест stored_key_with_unstored_data_fails |  |
| `table_gpc1` | 7.3.1 (стр. 22445) | done | crates/uniproxy-acl/src/conv/table.rs; тест absent_entry_gives_zero_and_missing_table_fails; тест stored_key_with_unstored_data_fails |  |
| `table_gpc1_rate` | 7.3.1 (стр. 22446) | done | crates/uniproxy-acl/src/conv/table.rs; тест absent_entry_gives_zero_and_missing_table_fails; тест stored_key_with_unstored_data_fails |  |
| `table_gpc_rate` | 7.3.1 (стр. 22447) | done | crates/uniproxy-acl/src/conv/table.rs; тест indexed_and_changing_converters; тест absent_entry_gives_zero_and_missing_table_fails |  |
| `table_gpt` | 7.3.1 (стр. 22448) | done | crates/uniproxy-acl/src/conv/table.rs; тест indexed_and_changing_converters; тест absent_entry_gives_zero_and_missing_table_fails |  |
| `table_gpt0` | 7.3.1 (стр. 22449) | done | crates/uniproxy-acl/src/conv/table.rs; тест absent_entry_gives_zero_and_missing_table_fails; тест stored_key_with_unstored_data_fails |  |
| `table_http_err_cnt` | 7.3.1 (стр. 22450) | done | crates/uniproxy-acl/src/conv/table.rs; тест absent_entry_gives_zero_and_missing_table_fails; тест stored_key_with_unstored_data_fails |  |
| `table_http_err_rate` | 7.3.1 (стр. 22451) | done | crates/uniproxy-acl/src/conv/table.rs; тест absent_entry_gives_zero_and_missing_table_fails; тест stored_key_with_unstored_data_fails |  |
| `table_http_fail_cnt` | 7.3.1 (стр. 22452) | done | crates/uniproxy-acl/src/conv/table.rs; тест absent_entry_gives_zero_and_missing_table_fails; тест stored_key_with_unstored_data_fails |  |
| `table_http_fail_rate` | 7.3.1 (стр. 22453) | done | crates/uniproxy-acl/src/conv/table.rs; тест absent_entry_gives_zero_and_missing_table_fails; тест stored_key_with_unstored_data_fails |  |
| `table_http_req_cnt` | 7.3.1 (стр. 22454) | done | crates/uniproxy-acl/src/conv/table.rs; тест absent_entry_gives_zero_and_missing_table_fails; тест stored_key_with_unstored_data_fails |  |
| `table_http_req_rate` | 7.3.1 (стр. 22455) | done | crates/uniproxy-acl/src/conv/table.rs; тест absent_entry_gives_zero_and_missing_table_fails; тест stored_key_with_unstored_data_fails |  |
| `table_idle` | 7.3.1 (стр. 22456) | done | crates/uniproxy-acl/src/conv/table.rs; тест expire_and_idle_give_their_default_when_the_key_is_absent |  |
| `table_inc_gpc` | 7.3.1 (стр. 22457) | done | crates/uniproxy-acl/src/conv/table.rs; тест indexed_and_changing_converters |  |
| `table_inc_gpc0` | 7.3.1 (стр. 22458) | done | crates/uniproxy-acl/src/conv/table.rs; тест indexed_and_changing_converters |  |
| `table_inc_gpc1` | 7.3.1 (стр. 22459) | done | crates/uniproxy-acl/src/conv/table.rs; тест indexed_and_changing_converters |  |
| `table_kbytes_in` | 7.3.1 (стр. 22460) | done | crates/uniproxy-acl/src/conv/table.rs; тест absent_entry_gives_zero_and_missing_table_fails; тест stored_key_with_unstored_data_fails |  |
| `table_kbytes_out` | 7.3.1 (стр. 22462) | done | crates/uniproxy-acl/src/conv/table.rs; тест absent_entry_gives_zero_and_missing_table_fails; тест stored_key_with_unstored_data_fails |  |
| `table_server_id` | 7.3.1 (стр. 22463) | done | crates/uniproxy-acl/src/conv/table.rs; тест absent_entry_gives_zero_and_missing_table_fails; тест stored_key_with_unstored_data_fails |  |
| `table_sess_cnt` | 7.3.1 (стр. 22464) | done | crates/uniproxy-acl/src/conv/table.rs; тест absent_entry_gives_zero_and_missing_table_fails; тест stored_key_with_unstored_data_fails |  |
| `table_sess_rate` | 7.3.1 (стр. 22465) | done | crates/uniproxy-acl/src/conv/table.rs; тест absent_entry_gives_zero_and_missing_table_fails; тест stored_key_with_unstored_data_fails |  |
| `table_trackers` | 7.3.1 (стр. 22466) | done | crates/uniproxy-acl/src/conv/table.rs; тест absent_entry_gives_zero_and_missing_table_fails; тест stored_key_with_unstored_data_fails |  |
| `tcp.dst` | 7.3.1 (стр. 22467) | done | crates/uniproxy-acl/src/conv/net.rs; тест tcp_segment_fields |  |
| `tcp.flags` | 7.3.1 (стр. 22468) | done | crates/uniproxy-acl/src/conv/net.rs; тест tcp_segment_fields |  |
| `tcp.options.mss` | 7.3.1 (стр. 22469) | done | crates/uniproxy-acl/src/conv/net.rs; тест tcp_segment_fields |  |
| `tcp.options.sack` | 7.3.1 (стр. 22470) | done | crates/uniproxy-acl/src/conv/net.rs; тест tcp_segment_fields |  |
| `tcp.options.tsopt` | 7.3.1 (стр. 22471) | done | crates/uniproxy-acl/src/conv/net.rs; тест tcp_segment_fields |  |
| `tcp.options.tsval` | 7.3.1 (стр. 22472) | done | crates/uniproxy-acl/src/conv/net.rs; тест tcp_segment_fields |  |
| `tcp.options.wscale` | 7.3.1 (стр. 22473) | done | crates/uniproxy-acl/src/conv/net.rs; тест tcp_segment_fields |  |
| `tcp.options.wsopt` | 7.3.1 (стр. 22474) | done | crates/uniproxy-acl/src/conv/net.rs; тест tcp_segment_fields |  |
| `tcp.options_list` | 7.3.1 (стр. 22475) | done | crates/uniproxy-acl/src/conv/net.rs; тест tcp_segment_fields |  |
| `tcp.seq` | 7.3.1 (стр. 22476) | done | crates/uniproxy-acl/src/conv/net.rs; тест tcp_segment_fields |  |
| `tcp.src` | 7.3.1 (стр. 22477) | done | crates/uniproxy-acl/src/conv/net.rs; тест tcp_segment_fields |  |
| `tcp.win` | 7.3.1 (стр. 22478) | done | crates/uniproxy-acl/src/conv/net.rs; тест tcp_segment_fields |  |
| `tr` | 7.3.1 (стр. 22479) | done | crates/uniproxy-acl/src/conv.rs; тест tr_examples_from_the_doc; тест tr_flags_and_sets |  |
| `ub64dec` | 7.3.1 (стр. 22480) | done | crates/uniproxy-acl/src/conv.rs; тест ub64enc_is_unpadded_base64url |  |
| `ub64enc` | 7.3.1 (стр. 22481) | done | crates/uniproxy-acl/src/conv.rs; тест ub64enc_is_unpadded_base64url |  |
| `ungrpc` | 7.3.1 (стр. 22482) | done | crates/uniproxy-acl/src/conv/proto.rs; тест ungrpc_frames |  |
| `unset-var` | 7.3.1 (стр. 22483) | done | crates/uniproxy-acl/src/conv/var_write.rs; тесты unset_var_removes_and_passes_the_sample_on (crates/uniproxy-acl/tests/conv.rs), a_converter_sets_and_unsets_a_variable_for_the_rules_after_it (crates/uniproxy-http/tests/converter_runtime.rs) |  |
| `upper` | 7.3.1 (стр. 22484) | done | crates/uniproxy-acl/src/conv.rs; тест case_length_reverse_and_cut |  |
| `url_dec` | 7.3.1 (стр. 22485) | done | crates/uniproxy-acl/src/conv.rs; тест url_encoding |  |
| `url_enc` | 7.3.1 (стр. 22486) | done | crates/uniproxy-acl/src/conv.rs; тест url_encoding |  |
| `us_ltime` | 7.3.1 (стр. 22487) | done | crates/uniproxy-acl/src/conv.rs; тест ms_and_us_ltime_match_the_c_library |  |
| `us_utime` | 7.3.1 (стр. 22488) | done | crates/uniproxy-acl/src/conv.rs; тест ms_and_us_utime |  |
| `utime` | 7.3.1 (стр. 22489) | done | crates/uniproxy-acl/src/conv.rs; тест utime_examples |  |
| `when` | 7.3.1 (стр. 22490) | done | crates/uniproxy-acl/src/conv/when.rs, crates/uniproxy-http/src/place.rs (Fact::Anomaly, Fact::Forwarded), crates/uniproxy-http/src/access_log.rs (is_anomalous); тесты when_gives_the_input_only_when_the_condition_holds, when_acl_evaluates_the_named_acl_inline (crates/uniproxy-acl/tests/conv.rs), when_judges_the_exchange_in_the_log, when_in_a_rule_gives_nothing_until_the_answer_is_known (crates/uniproxy-http/tests/converter_runtime.rs) | error, normal, forwarded, processed, toapplet, stopping, acl: в правиле до ответа error и forwarded пусты (C отвечает по текущему состоянию); toapplet всегда ложь, приложений нет |
| `word` | 7.3.1 (стр. 22491) | done | crates/uniproxy-acl/src/conv.rs; тест every_documented_converter_is_accounted_for |  |
| `wt6` | 7.3.1 (стр. 22492) | done | crates/uniproxy-acl/src/conv.rs; тест wt6_matches_the_haproxy_hash; тест avalanche_argument_applies_full_hash |  |
| `x509_v_err_str` | 7.3.1 (стр. 22493) | done | crates/uniproxy-acl/src/conv/x509_err.rs; тест x509_v_err_str_names_the_openssl_code | коды и имена из x509_vfy.h OpenSSL; неизвестный код выводится числом |
| `xor` | 7.3.1 (стр. 22494) | done | crates/uniproxy-acl/src/conv.rs; тест integer_arithmetic_and_bit_operators |  |
| `xxh3` | 7.3.1 (стр. 22496) | done | crates/uniproxy-acl/src/conv.rs; тест xxh3_published_and_seeded_vectors |  |
| `xxh32` | 7.3.1 (стр. 22497) | done | crates/uniproxy-acl/src/conv.rs; тест xxhash_published_vectors; тест xxh_seed_is_truncated_like_haproxy |  |
| `xxh64` | 7.3.1 (стр. 22498) | done | crates/uniproxy-acl/src/conv.rs; тест xxhash_published_vectors; тест xxh_seed_is_truncated_like_haproxy |  |

## Выборки: внутреннее состояние (7.3.2)

Раздел HAProxy: 7.3.2. Ключ категории: `fetch-internal`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `acl` | 7.3.2 (стр. 25169) | todo |  |  |
| `act_conn` | 7.3.2 (стр. 25170) | done | crates/uniproxy-core/src/lb/counters.rs, crates/uniproxy-http/src/place.rs, crates/uniproxy-stats/src/snapshot.rs; тест the_rates_are_those_of_the_last_second (crates/uniproxy-http/tests/facts.rs) |  |
| `always_false` | 7.3.2 (стр. 25171) | done | crates/uniproxy-acl/src/fetch/misc.rs; тест constants_produce_their_declared_types |  |
| `always_true` | 7.3.2 (стр. 25172) | done | crates/uniproxy-acl/src/fetch/misc.rs; тест constants_produce_their_declared_types |  |
| `avg_queue` | 7.3.2 (стр. 25173) | done | crates/uniproxy-core/src/lb/counters.rs, crates/uniproxy-http/src/place.rs; тест rules_count_the_servers_of_any_backend_by_its_name (crates/uniproxy-http/tests/facts.rs) |  |
| `be_conn` | 7.3.2 (стр. 25174) | done | crates/uniproxy-core/src/lb/counters.rs, crates/uniproxy-http/src/place.rs; тест rules_count_the_servers_of_any_backend_by_its_name (crates/uniproxy-http/tests/facts.rs) |  |
| `be_conn_free` | 7.3.2 (стр. 25175) | done | crates/uniproxy-core/src/lb/counters.rs, crates/uniproxy-http/src/place.rs; тест rules_count_the_servers_of_any_backend_by_its_name (crates/uniproxy-http/tests/facts.rs) |  |
| `be_sess_rate` | 7.3.2 (стр. 25176) | done | crates/uniproxy-core/src/lb/counters.rs, crates/uniproxy-http/src/place.rs, crates/uniproxy-stats/src/snapshot.rs; тест the_rates_are_those_of_the_last_second (crates/uniproxy-http/tests/facts.rs) |  |
| `bin` | 7.3.2 (стр. 25177) | done | crates/uniproxy-acl/src/fetch/misc.rs; тест constants_produce_their_declared_types |  |
| `bool` | 7.3.2 (стр. 25178) | done | crates/uniproxy-acl/src/fetch/misc.rs; тест constants_produce_their_declared_types |  |
| `connslots` | 7.3.2 (стр. 25179) | done | crates/uniproxy-core/src/lb/counters.rs, crates/uniproxy-http/src/place.rs; тест rules_count_the_servers_of_any_backend_by_its_name (crates/uniproxy-http/tests/facts.rs) |  |
| `cpu_calls` | 7.3.2 (стр. 25180) | todo |  |  |
| `cpu_ns_avg` | 7.3.2 (стр. 25181) | todo |  |  |
| `cpu_ns_tot` | 7.3.2 (стр. 25182) | todo |  |  |
| `date` | 7.3.2 (стр. 25183) | done | crates/uniproxy-acl/src/fetch/misc.rs; тест date_is_epoch_seconds_plus_offset |  |
| `date_us` | 7.3.2 (стр. 25184) | done | crates/uniproxy-acl/src/fetch/misc.rs; тест date_us_is_the_microsecond_part_of_the_second |  |
| `env` | 7.3.2 (стр. 25185) | done | crates/uniproxy-acl/src/fetch/misc.rs; тест env_reads_a_variable_that_is_set |  |
| `fe_conn` | 7.3.2 (стр. 25186) | done | crates/uniproxy-core/src/lb/counters.rs, crates/uniproxy-http/src/place.rs, crates/uniproxy-stats/src/snapshot.rs; тест the_rates_are_those_of_the_last_second (crates/uniproxy-http/tests/facts.rs) |  |
| `fe_req_rate` | 7.3.2 (стр. 25187) | done | crates/uniproxy-core/src/lb/counters.rs, crates/uniproxy-http/src/place.rs, crates/uniproxy-stats/src/snapshot.rs; тест the_rates_are_those_of_the_last_second (crates/uniproxy-http/tests/facts.rs) |  |
| `fe_sess_rate` | 7.3.2 (стр. 25188) | done | crates/uniproxy-core/src/lb/counters.rs, crates/uniproxy-http/src/place.rs, crates/uniproxy-stats/src/snapshot.rs; тест the_rates_are_those_of_the_last_second (crates/uniproxy-http/tests/facts.rs) |  |
| `h2_enabled` | 7.3.2 (стр. 25189) | done | crates/uniproxy-acl/src/fetch/process.rs (limits.http2.enabled); тест what_the_program_says_of_itself |  |
| `hostname` | 7.3.2 (стр. 25190) | done | crates/uniproxy-acl/src/fetch/process.rs; тест hostname_is_the_system_name |  |
| `int` | 7.3.2 (стр. 25191) | done | crates/uniproxy-acl/src/fetch/misc.rs; тест constants_produce_their_declared_types |  |
| `ipv4` | 7.3.2 (стр. 25192) | done | crates/uniproxy-acl/src/fetch/misc.rs; тест constants_produce_their_declared_types |  |
| `ipv6` | 7.3.2 (стр. 25193) | done | crates/uniproxy-acl/src/fetch/misc.rs; тест constants_produce_their_declared_types |  |
| `last_entity` | 7.3.2 (стр. 25194) | todo |  |  |
| `last_rule_file` | 7.3.2 (стр. 25195) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест the_log_names_the_last_rule_and_the_cache (crates/uniproxy-http/tests/facts.rs) |  |
| `last_rule_line` | 7.3.2 (стр. 25196) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест the_log_names_the_last_rule_and_the_cache (crates/uniproxy-http/tests/facts.rs) |  |
| `lat_ns_avg` | 7.3.2 (стр. 25197) | todo |  |  |
| `lat_ns_tot` | 7.3.2 (стр. 25198) | todo |  |  |
| `master_id` | 7.3.2 (стр. 25199) | todo |  |  |
| `meth` | 7.3.2 (стр. 25200) | done | crates/uniproxy-acl/src/fetch/misc.rs; тест constants_produce_their_declared_types |  |
| `nbsrv` | 7.3.2 (стр. 25201) | done | crates/uniproxy-core/src/lb/counters.rs, crates/uniproxy-http/src/place.rs; тест rules_count_the_servers_of_any_backend_by_its_name (crates/uniproxy-http/tests/facts.rs) |  |
| `pid` | 7.3.2 (стр. 25202) | done | crates/uniproxy-acl/src/fetch/misc.rs; тест pid_is_this_process |  |
| `prio_class` | 7.3.2 (стр. 25203) | partial | crates/uniproxy-acl/src/fetch/process.rs; тест constants_for_one_process_and_one_thread_group | set-priority-class не реализован (отвергается при загрузке), значение всегда 0 (значение по умолчанию HAProxy) |
| `prio_offset` | 7.3.2 (стр. 25204) | partial | crates/uniproxy-acl/src/fetch/process.rs; тест constants_for_one_process_and_one_thread_group | set-priority-offset не реализован (отвергается при загрузке), значение всегда 0 (значение по умолчанию HAProxy) |
| `proc` | 7.3.2 (стр. 25205) | done | crates/uniproxy-acl/src/fetch/process.rs; тест constants_for_one_process_and_one_thread_group |  |
| `queue` | 7.3.2 (стр. 25206) | done | crates/uniproxy-core/src/lb/counters.rs, crates/uniproxy-http/src/place.rs; тест rules_count_the_servers_of_any_backend_by_its_name (crates/uniproxy-http/tests/facts.rs) |  |
| `quic_enabled` | 7.3.2 (стр. 25207) | done | crates/uniproxy-acl/src/fetch/process.rs (quic из listen.http3: crates/uniproxy/src/main.rs); тест what_the_program_says_of_itself (crates/uniproxy-acl/tests/fetch_process.rs) |  |
| `rand` | 7.3.2 (стр. 25208) | done | crates/uniproxy-acl/src/fetch/misc.rs; тест rand_stays_in_range_and_covers_it |  |
| `srv_conn` | 7.3.2 (стр. 25209) | done | crates/uniproxy-core/src/lb/counters.rs, crates/uniproxy-http/src/place.rs; тест rules_count_the_servers_of_any_backend_by_its_name (crates/uniproxy-http/tests/facts.rs) |  |
| `srv_conn_free` | 7.3.2 (стр. 25210) | done | crates/uniproxy-core/src/lb/counters.rs, crates/uniproxy-http/src/place.rs; тест rules_count_the_servers_of_any_backend_by_its_name (crates/uniproxy-http/tests/facts.rs) |  |
| `srv_is_up` | 7.3.2 (стр. 25211) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты backend_fetches_describe_the_server_that_answered, backend_source_is_absent_when_the_socket_has_no_local_address, backend_fetches_fail_before_a_backend_answers |  |
| `srv_iweight` | 7.3.2 (стр. 25212) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты backend_fetches_describe_the_server_that_answered, backend_source_is_absent_when_the_socket_has_no_local_address, backend_fetches_fail_before_a_backend_answers |  |
| `srv_queue` | 7.3.2 (стр. 25213) | done | crates/uniproxy-core/src/lb/counters.rs, crates/uniproxy-http/src/place.rs; тест rules_count_the_servers_of_any_backend_by_its_name (crates/uniproxy-http/tests/facts.rs) |  |
| `srv_sess_rate` | 7.3.2 (стр. 25214) | done | crates/uniproxy-core/src/lb/counters.rs, crates/uniproxy-http/src/place.rs, crates/uniproxy-stats/src/snapshot.rs; тест the_rates_are_those_of_the_last_second (crates/uniproxy-http/tests/facts.rs) |  |
| `srv_uweight` | 7.3.2 (стр. 25215) | done | crates/uniproxy-core/src/lb/counters.rs, crates/uniproxy-http/src/place.rs; тест rules_count_the_servers_of_any_backend_by_its_name (crates/uniproxy-http/tests/facts.rs) |  |
| `srv_weight` | 7.3.2 (стр. 25216) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты backend_fetches_describe_the_server_that_answered, backend_source_is_absent_when_the_socket_has_no_local_address, backend_fetches_fail_before_a_backend_answers |  |
| `stopping` | 7.3.2 (стр. 25217) | done | crates/uniproxy-acl/src/fetch/process.rs; тест what_the_program_says_of_itself |  |
| `str` | 7.3.2 (стр. 25218) | done | crates/uniproxy-acl/src/fetch/misc.rs; тест constants_produce_their_declared_types |  |
| `table_avl` | 7.3.2 (стр. 25219) | done | crates/uniproxy-acl/src/fetch/stick.rs; тест table_cnt_and_avl_count_entries |  |
| `table_cnt` | 7.3.2 (стр. 25220) | done | crates/uniproxy-acl/src/fetch/stick.rs; тест table_cnt_and_avl_count_entries |  |
| `term_events` | 7.3.2 (стр. 25221) | todo |  |  |
| `thread` | 7.3.2 (стр. 25222) | done | crates/uniproxy-core/src/lb/counters.rs, crates/uniproxy-http/src/place.rs, crates/uniproxy-stats/src/snapshot.rs; тест the_rates_are_those_of_the_last_second (crates/uniproxy-http/tests/facts.rs) |  |
| `txn.id32` | 7.3.2 (стр. 25223) | done | crates/uniproxy-acl/src/fetch/timer.rs; тесты every_request_has_a_number_of_its_own, each_timer_has_its_fetch |  |
| `txn.sess_term_state` | 7.3.2 (стр. 25224) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест the_log_knows_how_a_request_went (crates/uniproxy-http/tests/facts.rs) |  |
| `uptime` | 7.3.2 (стр. 25225) | done | crates/uniproxy-acl/src/fetch/process.rs; тест what_the_program_says_of_itself |  |
| `uuid` | 7.3.2 (стр. 25226) | done | crates/uniproxy-acl/src/fetch/misc.rs; тест uuid_v4_and_v7_layout |  |
| `var` | 7.3.2 (стр. 25227) | done | crates/uniproxy-http/src/txn.rs (proc, sess, txn, req, res); тесты the_response_rules_see_what_the_request_rules_set, a_session_variable_lasts_as_long_as_the_connection |  |
| `wait_end` | 7.3.2 (стр. 25228) | done | crates/uniproxy-acl/src/fetch/misc.rs; тест wait_end_holds_a_client_until_the_delay_is_over (crates/uniproxy-core/tests/tcp.rs) |  |
| `waiting_entity` | 7.3.2 (стр. 25229) | todo |  |  |
| `worker_id` | 7.3.2 (стр. 25230) | todo |  |  |

## Выборки: уровень 4 (7.3.3)

Раздел HAProxy: 7.3.3. Ключ категории: `fetch-l4`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `accept_date` | 7.3.3 (стр. 25956) | done | crates/uniproxy-acl/src/fetch/timer.rs; тест the_dates_come_in_three_units |  |
| `bc.timer.connect` | 7.3.3 (стр. 25957) | done | crates/uniproxy-acl/src/fetch/timer.rs; тесты each_timer_has_its_fetch, the_rules_see_the_times_so_far |  |
| `bc_be_queue` | 7.3.3 (стр. 25958) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест the_log_knows_how_a_request_went (crates/uniproxy-http/tests/facts.rs) |  |
| `bc_dst` | 7.3.3 (стр. 25959) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты backend_fetches_describe_the_server_that_answered, backend_source_is_absent_when_the_socket_has_no_local_address, backend_fetches_fail_before_a_backend_answers |  |
| `bc_dst_port` | 7.3.3 (стр. 25960) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты backend_fetches_describe_the_server_that_answered, backend_source_is_absent_when_the_socket_has_no_local_address, backend_fetches_fail_before_a_backend_answers |  |
| `bc_err` | 7.3.3 (стр. 25961) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты backend_fetches_describe_the_server_that_answered, backend_source_is_absent_when_the_socket_has_no_local_address, backend_fetches_fail_before_a_backend_answers |  |
| `bc_err_name` | 7.3.3 (стр. 25962) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты backend_fetches_describe_the_server_that_answered, backend_source_is_absent_when_the_socket_has_no_local_address, backend_fetches_fail_before_a_backend_answers |  |
| `bc_err_str` | 7.3.3 (стр. 25963) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты backend_fetches_describe_the_server_that_answered, backend_source_is_absent_when_the_socket_has_no_local_address, backend_fetches_fail_before_a_backend_answers |  |
| `bc_glitches` | 7.3.3 (стр. 25964) | done | crates/uniproxy-acl/src/fetch/conn.rs, crates/uniproxy-core/src/sessions.rs (Manners); тесты uniproxy-http/tests/glitches.rs, uniproxy/tests/tcp_log.rs | кадры, разминувшиеся с концом потока, не считаются |
| `bc_http_major` | 7.3.3 (стр. 25965) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты backend_fetches_describe_the_server_that_answered, backend_source_is_absent_when_the_socket_has_no_local_address, backend_fetches_fail_before_a_backend_answers; тест an_http1_request_goes_out_as_http2_and_its_answer_comes_back (crates/uniproxy-http/tests/h2_backend.rs) |  |
| `bc_nb_streams` | 7.3.3 (стр. 25966) | done | crates/uniproxy-acl/src/fetch/conn.rs, crates/uniproxy-core/src/sessions.rs (Manners); тесты uniproxy-http/tests/glitches.rs, uniproxy/tests/tcp_log.rs |  |
| `bc_reused` | 7.3.3 (стр. 25967) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты backend_fetches_describe_the_server_that_answered, backend_source_is_absent_when_the_socket_has_no_local_address, backend_fetches_fail_before_a_backend_answers |  |
| `bc_rtt` | 7.3.3 (стр. 25968) | done | crates/uniproxy-io/src/path.rs, crates/uniproxy-acl/src/fetch/path.rs; тесты uniproxy-acl/tests/path.rs, rules_know_the_way_to_the_client_and_to_the_server (uniproxy-http/tests/facts.rs) |  |
| `bc_rttvar` | 7.3.3 (стр. 25969) | done | crates/uniproxy-io/src/path.rs, crates/uniproxy-acl/src/fetch/path.rs; тесты uniproxy-acl/tests/path.rs, rules_know_the_way_to_the_client_and_to_the_server (uniproxy-http/tests/facts.rs) |  |
| `bc_settings_streams_limit` | 7.3.3 (стр. 25970) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты backend_fetches_describe_the_server_that_answered, backend_source_is_absent_when_the_socket_has_no_local_address, backend_fetches_fail_before_a_backend_answers; тест an_http1_request_goes_out_as_http2_and_its_answer_comes_back (crates/uniproxy-http/tests/h2_backend.rs) |  |
| `bc_src` | 7.3.3 (стр. 25971) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты backend_fetches_describe_the_server_that_answered, backend_source_is_absent_when_the_socket_has_no_local_address, backend_fetches_fail_before_a_backend_answers |  |
| `bc_src_port` | 7.3.3 (стр. 25972) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты backend_fetches_describe_the_server_that_answered, backend_source_is_absent_when_the_socket_has_no_local_address, backend_fetches_fail_before_a_backend_answers |  |
| `bc_srv_queue` | 7.3.3 (стр. 25973) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест the_log_knows_how_a_request_went (crates/uniproxy-http/tests/facts.rs) |  |
| `be_id` | 7.3.3 (стр. 25974) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест rules_know_the_names_and_the_limits_of_their_route (crates/uniproxy-http/tests/facts.rs) |  |
| `be_name` | 7.3.3 (стр. 25975) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест rules_know_the_names_and_the_limits_of_their_route (crates/uniproxy-http/tests/facts.rs) |  |
| `be_connect_timeout` | 7.3.3 (стр. 25976) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест rules_know_the_names_and_the_limits_of_their_route (crates/uniproxy-http/tests/facts.rs) |  |
| `be_max_retries` | 7.3.3 (стр. 25977) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест rules_know_the_names_and_the_limits_of_their_route (crates/uniproxy-http/tests/facts.rs) |  |
| `be_queue_timeout` | 7.3.3 (стр. 25978) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест rules_know_the_names_and_the_limits_of_their_route (crates/uniproxy-http/tests/facts.rs) |  |
| `be_server_timeout` | 7.3.3 (стр. 25979) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест rules_know_the_names_and_the_limits_of_their_route (crates/uniproxy-http/tests/facts.rs) |  |
| `be_tarpit_timeout` | 7.3.3 (стр. 25980) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест the_tarpit_of_the_site_and_that_of_the_request (crates/uniproxy-http/tests/facts.rs) |  |
| `be_tunnel_timeout` | 7.3.3 (стр. 25981) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест rules_know_the_names_and_the_limits_of_their_route (crates/uniproxy-http/tests/facts.rs) |  |
| `bytes_in` | 7.3.3 (стр. 25982) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест bytes_are_counted_on_both_sides (crates/uniproxy-http/tests/facts.rs) |  |
| `bytes_out` | 7.3.3 (стр. 25983) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест bytes_are_counted_on_both_sides (crates/uniproxy-http/tests/facts.rs) |  |
| `cur_connect_timeout` | 7.3.3 (стр. 25984) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест a_rule_sees_the_limits_as_the_rules_before_it_left_them (crates/uniproxy-http/tests/facts.rs) |  |
| `cur_client_timeout` | 7.3.3 (стр. 25985) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест rules_know_the_limit (crates/uniproxy-http/tests/client_timeouts.rs) |  |
| `cur_max_retries` | 7.3.3 (стр. 25986) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест a_rule_sees_the_limits_as_the_rules_before_it_left_them (crates/uniproxy-http/tests/facts.rs) |  |
| `cur_queue_timeout` | 7.3.3 (стр. 25987) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест a_rule_sees_the_limits_as_the_rules_before_it_left_them (crates/uniproxy-http/tests/facts.rs) |  |
| `cur_server_timeout` | 7.3.3 (стр. 25988) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест a_rule_sees_the_limits_as_the_rules_before_it_left_them (crates/uniproxy-http/tests/facts.rs) |  |
| `cur_tarpit_timeout` | 7.3.3 (стр. 25989) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест the_tarpit_of_the_site_and_that_of_the_request (crates/uniproxy-http/tests/facts.rs) |  |
| `cur_tunnel_timeout` | 7.3.3 (стр. 25990) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест a_rule_sees_the_limits_as_the_rules_before_it_left_them (crates/uniproxy-http/tests/facts.rs) |  |
| `dst` | 7.3.3 (стр. 25991) | done | crates/uniproxy-acl/src/fetch/conn.rs; тест src_and_dst_addresses_and_ports |  |
| `dst_conn` | 7.3.3 (стр. 25992) | partial | crates/uniproxy-acl/src/fetch/conn.rs | счётчик не передаётся в ctx: Ctx::counter не реализован ни в ReqCtx, ни в ResCtx (crates/uniproxy-http/src/ctx.rs), значение всегда отсутствует; тест только на TestCtx |
| `dst_is_local` | 7.3.3 (стр. 25993) | partial | crates/uniproxy-acl/src/fetch/conn.rs; тест dst_is_local_uses_the_same_rule_on_destination | локальным считается только loopback, адреса интерфейсов не проверяются (fetch/conn.rs) |
| `dst_port` | 7.3.3 (стр. 25994) | done | crates/uniproxy-acl/src/fetch/conn.rs; тест src_and_dst_addresses_and_ports |  |
| `fc.timer.handshake` | 7.3.3 (стр. 25995) | done | crates/uniproxy-acl/src/fetch/timer.rs; тесты each_timer_has_its_fetch, the_rules_see_the_times_so_far |  |
| `fc.timer.total` | 7.3.3 (стр. 25996) | done | crates/uniproxy-acl/src/fetch/timer.rs; тесты each_timer_has_its_fetch, the_rules_see_the_times_so_far | в правилах показывает время к этому моменту |
| `fc_dst` | 7.3.3 (стр. 25997) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты front_addresses_are_the_accepted_ones, front_addresses_come_from_the_accepted_pair_not_from_src_and_dst |  |
| `fc_dst_is_local` | 7.3.3 (стр. 25998) | partial | crates/uniproxy-acl/src/fetch/conn.rs; тесты front_addresses_are_the_accepted_ones | локальным считается только loopback, как у src_is_local (fetch/conn.rs) |
| `fc_dst_port` | 7.3.3 (стр. 25999) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты front_addresses_are_the_accepted_ones, front_addresses_come_from_the_accepted_pair_not_from_src_and_dst |  |
| `fc_err` | 7.3.3 (стр. 26000) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты front_http_version_and_error_fields |  |
| `fc_err_name` | 7.3.3 (стр. 26001) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты front_http_version_and_error_fields |  |
| `fc_err_str` | 7.3.3 (стр. 26002) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты front_http_version_and_error_fields |  |
| `fc_fackets` | 7.3.3 (стр. 26003) | done | crates/uniproxy-io/src/path.rs, crates/uniproxy-acl/src/fetch/path.rs; тесты uniproxy-acl/tests/path.rs, rules_know_the_way_to_the_client_and_to_the_server (uniproxy-http/tests/facts.rs) | только Linux, как в HAProxy; на других системах выборки нет |
| `fc_glitches` | 7.3.3 (стр. 26004) | done | crates/uniproxy-acl/src/fetch/conn.rs, crates/uniproxy-core/src/sessions.rs (Manners); тесты uniproxy-http/tests/glitches.rs, uniproxy/tests/tcp_log.rs | кадры, разминувшиеся с концом потока, не считаются |
| `fc_http_major` | 7.3.3 (стр. 26005) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты front_http_version_and_error_fields, h2c_front_connection_reports_http_major_2_and_a_stream_limit_is_unknown |  |
| `fc_lost` | 7.3.3 (стр. 26006) | done | crates/uniproxy-io/src/path.rs, crates/uniproxy-acl/src/fetch/path.rs; тесты uniproxy-acl/tests/path.rs, rules_know_the_way_to_the_client_and_to_the_server (uniproxy-http/tests/facts.rs) | только Linux, как в HAProxy; на других системах выборки нет |
| `fc_nb_streams` | 7.3.3 (стр. 26007) | done | crates/uniproxy-acl/src/fetch/conn.rs, crates/uniproxy-core/src/sessions.rs (Manners); тесты uniproxy-http/tests/glitches.rs, uniproxy/tests/tcp_log.rs |  |
| `fc_pp_authority` | 7.3.3 (стр. 26008) | done | crates/uniproxy-acl/src/fetch/facts.rs; тест a_header_and_the_client_hello_in_one_packet | как purge server, для всех серверов бэкенда |
| `fc_pp_tlv` | 7.3.3 (стр. 26009) | done | crates/uniproxy-acl/src/fetch/announced.rs; тесты a_header_and_the_client_hello_in_one_packet, fields_are_found_by_their_type | из нескольких полей одного типа — первое; HAProxy перебирает все |
| `fc_pp_unique_id` | 7.3.3 (стр. 26010) | partial | crates/uniproxy-acl/src/fetch/facts.rs | общий путь с fc_pp_authority; своего теста нет |
| `fc_rcvd_proxy` | 7.3.3 (стр. 26011) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты front_http_version_and_error_fields, the_log_line_of_a_tls_request_has_the_facts_of_its_connection |  |
| `fc_reordering` | 7.3.3 (стр. 26012) | done | crates/uniproxy-io/src/path.rs, crates/uniproxy-acl/src/fetch/path.rs; тесты uniproxy-acl/tests/path.rs, rules_know_the_way_to_the_client_and_to_the_server (uniproxy-http/tests/facts.rs) | только Linux, как в HAProxy; на других системах выборки нет |
| `fc_retrans` | 7.3.3 (стр. 26013) | done | crates/uniproxy-io/src/path.rs, crates/uniproxy-acl/src/fetch/path.rs; тесты uniproxy-acl/tests/path.rs, rules_know_the_way_to_the_client_and_to_the_server (uniproxy-http/tests/facts.rs) | только Linux, как в HAProxy; на других системах выборки нет |
| `fc_rtt` | 7.3.3 (стр. 26014) | done | crates/uniproxy-io/src/path.rs, crates/uniproxy-acl/src/fetch/path.rs; тесты uniproxy-acl/tests/path.rs, rules_know_the_way_to_the_client_and_to_the_server (uniproxy-http/tests/facts.rs) |  |
| `fc_rttvar` | 7.3.3 (стр. 26015) | done | crates/uniproxy-io/src/path.rs, crates/uniproxy-acl/src/fetch/path.rs; тесты uniproxy-acl/tests/path.rs, rules_know_the_way_to_the_client_and_to_the_server (uniproxy-http/tests/facts.rs) |  |
| `fc_sacked` | 7.3.3 (стр. 26016) | done | crates/uniproxy-io/src/path.rs, crates/uniproxy-acl/src/fetch/path.rs; тесты uniproxy-acl/tests/path.rs, rules_know_the_way_to_the_client_and_to_the_server (uniproxy-http/tests/facts.rs) | только Linux, как в HAProxy; на других системах выборки нет |
| `fc_saved_syn` | 7.3.3 (стр. 26017) | done | crates/uniproxy-io/src/path.rs, crates/uniproxy-acl/src/fetch/path.rs; тест the_first_packet_is_given_once_if_it_was_saved (uniproxy-io) | только Linux; ядро отдаёт заголовки один раз |
| `fc_settings_streams_limit` | 7.3.3 (стр. 26018) | partial | crates/uniproxy-acl/src/fetch/conn.rs; тесты http2_front_connection_has_no_known_stream_limit | HTTP/1.x: 1. Для HTTP/2 лимит согласован с клиентом и не сохраняется, выборка отсутствует |
| `fc_src` | 7.3.3 (стр. 26019) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты front_addresses_are_the_accepted_ones, front_addresses_come_from_the_accepted_pair_not_from_src_and_dst |  |
| `fc_src_is_local` | 7.3.3 (стр. 26020) | partial | crates/uniproxy-acl/src/fetch/conn.rs; тесты front_addresses_are_the_accepted_ones | локальным считается только loopback, как у src_is_local (fetch/conn.rs) |
| `fc_src_port` | 7.3.3 (стр. 26021) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты front_addresses_are_the_accepted_ones, front_addresses_come_from_the_accepted_pair_not_from_src_and_dst |  |
| `fc_unacked` | 7.3.3 (стр. 26022) | done | crates/uniproxy-io/src/path.rs, crates/uniproxy-acl/src/fetch/path.rs; тесты uniproxy-acl/tests/path.rs, rules_know_the_way_to_the_client_and_to_the_server (uniproxy-http/tests/facts.rs) | только Linux, как в HAProxy; на других системах выборки нет |
| `fe_tarpit_timeout` | 7.3.3 (стр. 26023) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест the_tarpit_of_the_site_and_that_of_the_request (crates/uniproxy-http/tests/facts.rs) |  |
| `fe_client_timeout` | 7.3.3 (стр. 26024) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест rules_know_the_limit (crates/uniproxy-http/tests/client_timeouts.rs) |  |
| `fe_defbe` | 7.3.3 (стр. 26025) | n/a |  | У сайта нет бэкенда по умолчанию: маршрут выбирается по пути, методу и заголовкам. Имя выбранного — be_name |
| `fe_id` | 7.3.3 (стр. 26026) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест rules_know_the_names_and_the_limits_of_their_route (crates/uniproxy-http/tests/facts.rs) |  |
| `fe_name` | 7.3.3 (стр. 26027) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест rules_know_the_names_and_the_limits_of_their_route (crates/uniproxy-http/tests/facts.rs) |  |
| `req.bytes_in` | 7.3.3 (стр. 26028) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест bytes_are_counted_on_both_sides (crates/uniproxy-http/tests/facts.rs) |  |
| `req.bytes_out` | 7.3.3 (стр. 26029) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест bytes_are_counted_on_both_sides (crates/uniproxy-http/tests/facts.rs) |  |
| `res.bytes_in` | 7.3.3 (стр. 26030) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест bytes_are_counted_on_both_sides (crates/uniproxy-http/tests/facts.rs) |  |
| `res.bytes_out` | 7.3.3 (стр. 26031) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест bytes_are_counted_on_both_sides (crates/uniproxy-http/tests/facts.rs) |  |
| `res.timer.data` | 7.3.3 (стр. 26032) | done | crates/uniproxy-acl/src/fetch/timer.rs; тесты each_timer_has_its_fetch, the_rules_see_the_times_so_far | в правилах показывает время к этому моменту |
| `sc0_bytes_in_rate` | 7.3.3 (стр. 26033) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc0_bytes_out_rate` | 7.3.3 (стр. 26034) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc0_clr_gpc0` | 7.3.3 (стр. 26035) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест inc_and_clr_return_the_counter_and_reset_it |  |
| `sc0_clr_gpc1` | 7.3.3 (стр. 26036) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест inc_and_clr_return_the_counter_and_reset_it |  |
| `sc0_conn_cnt` | 7.3.3 (стр. 26037) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc0_conn_cur` | 7.3.3 (стр. 26038) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc0_conn_rate` | 7.3.3 (стр. 26039) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc0_get_gpc0` | 7.3.3 (стр. 26040) | done | crates/uniproxy-acl/src/fetch/stick.rs; тест stick_tables_track_and_limit_like_haproxy |  |
| `sc0_get_gpc1` | 7.3.3 (стр. 26041) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc0_get_gpt0` | 7.3.3 (стр. 26042) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc0_glitch_cnt` | 7.3.3 (стр. 26043) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc0_glitch_rate` | 7.3.3 (стр. 26044) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc0_gpc0_rate` | 7.3.3 (стр. 26045) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc0_gpc1_rate` | 7.3.3 (стр. 26046) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc0_http_err_cnt` | 7.3.3 (стр. 26047) | done | crates/uniproxy-acl/src/fetch/stick.rs; тест stick_tables_track_and_limit_like_haproxy |  |
| `sc0_http_err_rate` | 7.3.3 (стр. 26048) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc0_http_fail_cnt` | 7.3.3 (стр. 26049) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc0_http_fail_rate` | 7.3.3 (стр. 26050) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc0_http_req_cnt` | 7.3.3 (стр. 26051) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc0_http_req_rate` | 7.3.3 (стр. 26052) | done | crates/uniproxy-acl/src/fetch/stick.rs; тест stick_tables_track_and_limit_like_haproxy |  |
| `sc0_inc_gpc0` | 7.3.3 (стр. 26053) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест inc_and_clr_return_the_counter_and_reset_it; тест inc_gpc_on_a_table_without_the_counter_gives_zero |  |
| `sc0_inc_gpc1` | 7.3.3 (стр. 26054) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест inc_and_clr_return_the_counter_and_reset_it; тест inc_gpc_on_a_table_without_the_counter_gives_zero |  |
| `sc0_kbytes_in` | 7.3.3 (стр. 26055) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc0_kbytes_out` | 7.3.3 (стр. 26056) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc0_key` | 7.3.3 (стр. 26057) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест key_and_tracked_describe_the_tracked_entry |  |
| `sc0_sess_cnt` | 7.3.3 (стр. 26058) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc0_sess_rate` | 7.3.3 (стр. 26059) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc0_tracked` | 7.3.3 (стр. 26060) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест key_and_tracked_describe_the_tracked_entry |  |
| `sc0_trackers` | 7.3.3 (стр. 26061) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc1_bytes_in_rate` | 7.3.3 (стр. 26062) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc1_bytes_out_rate` | 7.3.3 (стр. 26063) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc1_clr_gpc0` | 7.3.3 (стр. 26064) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест inc_and_clr_return_the_counter_and_reset_it |  |
| `sc1_clr_gpc1` | 7.3.3 (стр. 26065) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест inc_and_clr_return_the_counter_and_reset_it |  |
| `sc1_conn_cnt` | 7.3.3 (стр. 26066) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc1_conn_cur` | 7.3.3 (стр. 26067) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc1_conn_rate` | 7.3.3 (стр. 26068) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc1_get_gpc0` | 7.3.3 (стр. 26069) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc1_get_gpc1` | 7.3.3 (стр. 26070) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc1_get_gpt0` | 7.3.3 (стр. 26071) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc1_glitch_cnt` | 7.3.3 (стр. 26072) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc1_glitch_rate` | 7.3.3 (стр. 26073) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc1_gpc0_rate` | 7.3.3 (стр. 26074) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc1_gpc1_rate` | 7.3.3 (стр. 26075) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc1_http_err_cnt` | 7.3.3 (стр. 26076) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc1_http_err_rate` | 7.3.3 (стр. 26077) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc1_http_fail_cnt` | 7.3.3 (стр. 26078) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc1_http_fail_rate` | 7.3.3 (стр. 26079) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc1_http_req_cnt` | 7.3.3 (стр. 26080) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc1_http_req_rate` | 7.3.3 (стр. 26081) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc1_inc_gpc0` | 7.3.3 (стр. 26082) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест inc_and_clr_return_the_counter_and_reset_it; тест inc_gpc_on_a_table_without_the_counter_gives_zero |  |
| `sc1_inc_gpc1` | 7.3.3 (стр. 26083) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест inc_and_clr_return_the_counter_and_reset_it; тест inc_gpc_on_a_table_without_the_counter_gives_zero |  |
| `sc1_kbytes_in` | 7.3.3 (стр. 26084) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc1_kbytes_out` | 7.3.3 (стр. 26085) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc1_key` | 7.3.3 (стр. 26086) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест key_and_tracked_describe_the_tracked_entry |  |
| `sc1_sess_cnt` | 7.3.3 (стр. 26087) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc1_sess_rate` | 7.3.3 (стр. 26088) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc1_tracked` | 7.3.3 (стр. 26089) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест key_and_tracked_describe_the_tracked_entry |  |
| `sc1_trackers` | 7.3.3 (стр. 26090) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc2_bytes_in_rate` | 7.3.3 (стр. 26091) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc2_bytes_out_rate` | 7.3.3 (стр. 26092) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc2_clr_gpc0` | 7.3.3 (стр. 26093) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест inc_and_clr_return_the_counter_and_reset_it |  |
| `sc2_clr_gpc1` | 7.3.3 (стр. 26094) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест inc_and_clr_return_the_counter_and_reset_it |  |
| `sc2_conn_cnt` | 7.3.3 (стр. 26095) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc2_conn_cur` | 7.3.3 (стр. 26096) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc2_conn_rate` | 7.3.3 (стр. 26097) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc2_get_gpc0` | 7.3.3 (стр. 26098) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc2_get_gpc1` | 7.3.3 (стр. 26099) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc2_get_gpt0` | 7.3.3 (стр. 26100) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc2_glitch_cnt` | 7.3.3 (стр. 26101) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc2_glitch_rate` | 7.3.3 (стр. 26102) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc2_gpc0_rate` | 7.3.3 (стр. 26103) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc2_gpc1_rate` | 7.3.3 (стр. 26104) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc2_http_err_cnt` | 7.3.3 (стр. 26105) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc2_http_err_rate` | 7.3.3 (стр. 26106) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc2_http_fail_cnt` | 7.3.3 (стр. 26107) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc2_http_fail_rate` | 7.3.3 (стр. 26108) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc2_http_req_cnt` | 7.3.3 (стр. 26109) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc2_http_req_rate` | 7.3.3 (стр. 26110) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc2_inc_gpc0` | 7.3.3 (стр. 26111) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест inc_and_clr_return_the_counter_and_reset_it; тест inc_gpc_on_a_table_without_the_counter_gives_zero |  |
| `sc2_inc_gpc1` | 7.3.3 (стр. 26112) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест inc_and_clr_return_the_counter_and_reset_it; тест inc_gpc_on_a_table_without_the_counter_gives_zero |  |
| `sc2_kbytes_in` | 7.3.3 (стр. 26113) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc2_kbytes_out` | 7.3.3 (стр. 26114) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc2_key` | 7.3.3 (стр. 26115) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест key_and_tracked_describe_the_tracked_entry |  |
| `sc2_sess_cnt` | 7.3.3 (стр. 26116) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc2_sess_rate` | 7.3.3 (стр. 26117) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc2_tracked` | 7.3.3 (стр. 26118) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест key_and_tracked_describe_the_tracked_entry |  |
| `sc2_trackers` | 7.3.3 (стр. 26119) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc_bytes_in_rate` | 7.3.3 (стр. 26120) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc_bytes_out_rate` | 7.3.3 (стр. 26121) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc_clr_gpc` | 7.3.3 (стр. 26122) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест indexed_gpc_checks_the_index; тест stored_values_read_through_every_spelling |  |
| `sc_clr_gpc0` | 7.3.3 (стр. 26123) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест inc_and_clr_return_the_counter_and_reset_it |  |
| `sc_clr_gpc1` | 7.3.3 (стр. 26124) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест inc_and_clr_return_the_counter_and_reset_it |  |
| `sc_conn_cnt` | 7.3.3 (стр. 26125) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc_conn_cur` | 7.3.3 (стр. 26126) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc_conn_rate` | 7.3.3 (стр. 26127) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc_get_gpc` | 7.3.3 (стр. 26128) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест indexed_gpc_checks_the_index; тест stored_values_read_through_every_spelling |  |
| `sc_get_gpc0` | 7.3.3 (стр. 26129) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc_get_gpc1` | 7.3.3 (стр. 26130) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc_get_gpt` | 7.3.3 (стр. 26131) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест indexed_gpc_checks_the_index; тест stored_values_read_through_every_spelling |  |
| `sc_get_gpt0` | 7.3.3 (стр. 26132) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc_glitch_cnt` | 7.3.3 (стр. 26133) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc_glitch_rate` | 7.3.3 (стр. 26134) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc_gpc0_rate` | 7.3.3 (стр. 26135) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc_gpc1_rate` | 7.3.3 (стр. 26136) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc_gpc_rate` | 7.3.3 (стр. 26137) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест indexed_gpc_checks_the_index; тест stored_values_read_through_every_spelling |  |
| `sc_http_err_cnt` | 7.3.3 (стр. 26138) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc_http_err_rate` | 7.3.3 (стр. 26139) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc_http_fail_cnt` | 7.3.3 (стр. 26140) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc_http_fail_rate` | 7.3.3 (стр. 26141) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc_http_req_cnt` | 7.3.3 (стр. 26142) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc_http_req_rate` | 7.3.3 (стр. 26143) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc_inc_gpc` | 7.3.3 (стр. 26144) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест indexed_gpc_checks_the_index; тест stored_values_read_through_every_spelling |  |
| `sc_inc_gpc0` | 7.3.3 (стр. 26145) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест inc_and_clr_return_the_counter_and_reset_it; тест inc_gpc_on_a_table_without_the_counter_gives_zero |  |
| `sc_inc_gpc1` | 7.3.3 (стр. 26146) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест inc_and_clr_return_the_counter_and_reset_it; тест inc_gpc_on_a_table_without_the_counter_gives_zero |  |
| `sc_kbytes_in` | 7.3.3 (стр. 26147) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc_kbytes_out` | 7.3.3 (стр. 26148) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `sc_key` | 7.3.3 (стр. 26149) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест key_and_tracked_describe_the_tracked_entry |  |
| `sc_sess_cnt` | 7.3.3 (стр. 26150) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc_sess_rate` | 7.3.3 (стр. 26151) | partial | crates/uniproxy-acl/src/fetch/stick.rs (сгенерированные sc*_*); тест stick_tables_track_and_limit_like_haproxy | реализовано; сквозной тест только для sc0_http_req_rate, sc0_http_err_cnt, sc0_get_gpc0 |
| `sc_tracked` | 7.3.3 (стр. 26152) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест key_and_tracked_describe_the_tracked_entry |  |
| `sc_trackers` | 7.3.3 (стр. 26153) | done | crates/uniproxy-acl/src/fetch/stick/sc.rs; тест tracked_counter_reads_its_value; тест stored_values_read_through_every_spelling |  |
| `so_id` | 7.3.3 (стр. 26154) | todo |  |  |
| `so_name` | 7.3.3 (стр. 26155) | todo |  |  |
| `src` | 7.3.3 (стр. 26156) | done | crates/uniproxy-acl/src/fetch/conn.rs; тест src_and_dst_addresses_and_ports |  |
| `src_bytes_in_rate` | 7.3.3 (стр. 26157) | done | crates/uniproxy-acl/src/fetch/stick/src.rs; тест src_reads_the_client_entry_and_absent_reads_zero; тест stored_values_read_through_every_spelling |  |
| `src_bytes_out_rate` | 7.3.3 (стр. 26158) | done | crates/uniproxy-acl/src/fetch/stick/src.rs; тест src_reads_the_client_entry_and_absent_reads_zero; тест stored_values_read_through_every_spelling |  |
| `src_clr_gpc` | 7.3.3 (стр. 26159) | done | crates/uniproxy-acl/src/fetch/stick/src.rs; тест src_inc_creates_the_entry_and_fails_nothing_when_full |  |
| `src_clr_gpc0` | 7.3.3 (стр. 26160) | done | crates/uniproxy-acl/src/fetch/stick/src.rs; тест src_inc_creates_the_entry_and_fails_nothing_when_full |  |
| `src_clr_gpc1` | 7.3.3 (стр. 26161) | done | crates/uniproxy-acl/src/fetch/stick/src.rs; тест src_inc_creates_the_entry_and_fails_nothing_when_full |  |
| `src_conn_cnt` | 7.3.3 (стр. 26162) | done | crates/uniproxy-acl/src/fetch/stick/src.rs; тест src_reads_the_client_entry_and_absent_reads_zero; тест stored_values_read_through_every_spelling |  |
| `src_conn_cur` | 7.3.3 (стр. 26163) | done | crates/uniproxy-acl/src/fetch/stick/src.rs; тест src_reads_the_client_entry_and_absent_reads_zero; тест stored_values_read_through_every_spelling |  |
| `src_conn_rate` | 7.3.3 (стр. 26164) | done | crates/uniproxy-acl/src/fetch/stick/src.rs; тест src_reads_the_client_entry_and_absent_reads_zero; тест stored_values_read_through_every_spelling |  |
| `src_get_gpc` | 7.3.3 (стр. 26165) | done | crates/uniproxy-acl/src/fetch/stick/src.rs; тест stored_values_read_through_every_spelling |  |
| `src_get_gpc0` | 7.3.3 (стр. 26166) | done | crates/uniproxy-acl/src/fetch/stick/src.rs; тест src_reads_the_client_entry_and_absent_reads_zero; тест stored_values_read_through_every_spelling |  |
| `src_get_gpc1` | 7.3.3 (стр. 26167) | done | crates/uniproxy-acl/src/fetch/stick/src.rs; тест src_reads_the_client_entry_and_absent_reads_zero; тест stored_values_read_through_every_spelling |  |
| `src_get_gpt` | 7.3.3 (стр. 26168) | done | crates/uniproxy-acl/src/fetch/stick/src.rs; тест stored_values_read_through_every_spelling |  |
| `src_get_gpt0` | 7.3.3 (стр. 26169) | done | crates/uniproxy-acl/src/fetch/stick/src.rs; тест src_reads_the_client_entry_and_absent_reads_zero; тест stored_values_read_through_every_spelling |  |
| `src_glitch_cnt` | 7.3.3 (стр. 26170) | done | crates/uniproxy-acl/src/fetch/stick/src.rs; тест src_reads_the_client_entry_and_absent_reads_zero; тест stored_values_read_through_every_spelling |  |
| `src_glitch_rate` | 7.3.3 (стр. 26171) | done | crates/uniproxy-acl/src/fetch/stick/src.rs; тест src_reads_the_client_entry_and_absent_reads_zero; тест stored_values_read_through_every_spelling |  |
| `src_gpc0_rate` | 7.3.3 (стр. 26172) | done | crates/uniproxy-acl/src/fetch/stick/src.rs; тест src_reads_the_client_entry_and_absent_reads_zero; тест stored_values_read_through_every_spelling |  |
| `src_gpc1_rate` | 7.3.3 (стр. 26173) | done | crates/uniproxy-acl/src/fetch/stick/src.rs; тест src_reads_the_client_entry_and_absent_reads_zero; тест stored_values_read_through_every_spelling |  |
| `src_gpc_rate` | 7.3.3 (стр. 26174) | done | crates/uniproxy-acl/src/fetch/stick/src.rs; тест stored_values_read_through_every_spelling |  |
| `src_http_err_cnt` | 7.3.3 (стр. 26175) | done | crates/uniproxy-acl/src/fetch/stick/src.rs; тест src_reads_the_client_entry_and_absent_reads_zero; тест stored_values_read_through_every_spelling |  |
| `src_http_err_rate` | 7.3.3 (стр. 26176) | done | crates/uniproxy-acl/src/fetch/stick/src.rs; тест src_reads_the_client_entry_and_absent_reads_zero; тест stored_values_read_through_every_spelling |  |
| `src_http_fail_cnt` | 7.3.3 (стр. 26177) | done | crates/uniproxy-acl/src/fetch/stick/src.rs; тест src_reads_the_client_entry_and_absent_reads_zero; тест stored_values_read_through_every_spelling |  |
| `src_http_fail_rate` | 7.3.3 (стр. 26178) | done | crates/uniproxy-acl/src/fetch/stick/src.rs; тест src_reads_the_client_entry_and_absent_reads_zero; тест stored_values_read_through_every_spelling |  |
| `src_http_req_cnt` | 7.3.3 (стр. 26179) | done | crates/uniproxy-acl/src/fetch/stick/src.rs; тест src_reads_the_client_entry_and_absent_reads_zero; тест stored_values_read_through_every_spelling |  |
| `src_http_req_rate` | 7.3.3 (стр. 26180) | done | crates/uniproxy-acl/src/fetch/stick/src.rs; тест src_reads_the_client_entry_and_absent_reads_zero; тест stored_values_read_through_every_spelling |  |
| `src_inc_gpc` | 7.3.3 (стр. 26181) | done | crates/uniproxy-acl/src/fetch/stick/src.rs; тест src_inc_creates_the_entry_and_fails_nothing_when_full |  |
| `src_inc_gpc0` | 7.3.3 (стр. 26182) | done | crates/uniproxy-acl/src/fetch/stick/src.rs; тест src_inc_creates_the_entry_and_fails_nothing_when_full |  |
| `src_inc_gpc1` | 7.3.3 (стр. 26183) | done | crates/uniproxy-acl/src/fetch/stick/src.rs; тест src_inc_creates_the_entry_and_fails_nothing_when_full |  |
| `src_is_local` | 7.3.3 (стр. 26184) | partial | crates/uniproxy-acl/src/fetch/conn.rs; тест layer4_fetches_fail_without_connection_info | локальным считается только loopback, адреса интерфейсов не проверяются (fetch/conn.rs) |
| `src_kbytes_in` | 7.3.3 (стр. 26185) | done | crates/uniproxy-acl/src/fetch/stick/src.rs; тест src_reads_the_client_entry_and_absent_reads_zero; тест stored_values_read_through_every_spelling |  |
| `src_kbytes_out` | 7.3.3 (стр. 26186) | done | crates/uniproxy-acl/src/fetch/stick/src.rs; тест src_reads_the_client_entry_and_absent_reads_zero; тест stored_values_read_through_every_spelling |  |
| `src_port` | 7.3.3 (стр. 26187) | done | crates/uniproxy-acl/src/fetch/conn.rs; тест src_and_dst_addresses_and_ports |  |
| `src_sess_cnt` | 7.3.3 (стр. 26188) | done | crates/uniproxy-acl/src/fetch/stick/src.rs; тест src_reads_the_client_entry_and_absent_reads_zero; тест stored_values_read_through_every_spelling |  |
| `src_sess_rate` | 7.3.3 (стр. 26189) | done | crates/uniproxy-acl/src/fetch/stick/src.rs; тест src_reads_the_client_entry_and_absent_reads_zero; тест stored_values_read_through_every_spelling |  |
| `src_updt_conn_cnt` | 7.3.3 (стр. 26190) | done | crates/uniproxy-acl/src/fetch/stick/src.rs; тест src_updt_conn_cnt_fails_when_the_entry_cannot_be_made_or_stored |  |
| `srv_id` | 7.3.3 (стр. 26191) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты backend_fetches_describe_the_server_that_answered, backend_source_is_absent_when_the_socket_has_no_local_address, backend_fetches_fail_before_a_backend_answers |  |
| `srv_name` | 7.3.3 (стр. 26192) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест the_log_knows_how_a_request_went (crates/uniproxy-http/tests/facts.rs) |  |
| `txn.conn_retries` | 7.3.3 (стр. 26193) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест the_log_knows_how_a_request_went (crates/uniproxy-http/tests/facts.rs) |  |
| `txn.redispatched` | 7.3.3 (стр. 26194) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест the_log_knows_how_a_request_went (crates/uniproxy-http/tests/facts.rs) |  |

## Выборки: уровень 5 (7.3.4)

Раздел HAProxy: 7.3.4. Ключ категории: `fetch-l5`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `51d.all` | 7.3.4 (стр. 27433) | todo |  |  |
| `bs.aborted` | 7.3.4 (стр. 27434) | todo |  |  |
| `bs.debug_str` | 7.3.4 (стр. 27435) | todo |  |  |
| `bs.hdng.fixed` | 7.3.4 (стр. 27436) | todo |  |  |
| `bs.hdng.found` | 7.3.4 (стр. 27437) | todo |  |  |
| `bs.id` | 7.3.4 (стр. 27438) | todo |  |  |
| `bs.rst_code` | 7.3.4 (стр. 27439) | todo |  |  |
| `fs.aborted` | 7.3.4 (стр. 27440) | todo |  |  |
| `fs.debug_str` | 7.3.4 (стр. 27441) | todo |  |  |
| `fs.hdng.fixed` | 7.3.4 (стр. 27442) | todo |  |  |
| `fs.hdng.found` | 7.3.4 (стр. 27443) | todo |  |  |
| `fs.id` | 7.3.4 (стр. 27444) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест the_log_knows_how_a_request_went (crates/uniproxy-http/tests/facts.rs) |  |
| `fs.rst_code` | 7.3.4 (стр. 27445) | todo |  |  |
| `ssl_bc` | 7.3.4 (стр. 27446) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты ssl_bc_follows_the_backend_tls_session, plain_backend_is_not_ssl_bc, backend_tls_session_reaches_response_rules |  |
| `ssl_bc_alg_keysize` | 7.3.4 (стр. 27447) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты ssl_bc_follows_the_backend_tls_session |  |
| `ssl_bc_alpn` | 7.3.4 (стр. 27448) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты ssl_bc_follows_the_backend_tls_session |  |
| `ssl_bc_cipher` | 7.3.4 (стр. 27449) | partial | crates/uniproxy-acl/src/fetch/conn.rs; тесты ssl_bc_follows_the_backend_tls_session | OpenSSL-имена только для наборов шифров rustls; другие наборы дают отсутствие значения |
| `ssl_bc_client_early_traffic_secret` | 7.3.4 (стр. 27450) | n/a | нет | rustls does not hand them out, and a proxy must not put them in a log |
| `ssl_bc_client_handshake_traffic_secret` | 7.3.4 (стр. 27451) | n/a | нет | rustls does not hand them out, and a proxy must not put them in a log |
| `ssl_bc_client_random` | 7.3.4 (стр. 27452) | n/a | нет | rustls does not hand them out, and a proxy must not put them in a log |
| `ssl_bc_client_traffic_secret_0` | 7.3.4 (стр. 27453) | n/a | нет | rustls does not hand them out, and a proxy must not put them in a log |
| `ssl_bc_curve` | 7.3.4 (стр. 27454) | done | crates/uniproxy-acl/src/fetch/conn.rs; тест backend_curve_needs_a_backend_tls_session | как ssl_fc_curve |
| `ssl_bc_early_exporter_secret` | 7.3.4 (стр. 27455) | n/a | нет | rustls does not hand them out, and a proxy must not put them in a log |
| `ssl_bc_err` | 7.3.4 (стр. 27456) | done | crates/uniproxy-acl/src/fetch/conn.rs (ssl_bc_err); тест backend_errors_follow_the_backend_tls_session | всегда 0 на TLS-бэкенде, как ssl_fc_err |
| `ssl_bc_err_str` | 7.3.4 (стр. 27457) | done | crates/uniproxy-acl/src/fetch/conn.rs (ssl_err_str); тест backend_errors_follow_the_backend_tls_session | HAProxy дает строку только для ненулевого кода: значения нет |
| `ssl_bc_exporter_secret` | 7.3.4 (стр. 27458) | n/a | нет | rustls does not hand them out, and a proxy must not put them in a log |
| `ssl_bc_is_resumed` | 7.3.4 (стр. 27459) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты ssl_bc_follows_the_backend_tls_session |  |
| `ssl_bc_npn` | 7.3.4 (стр. 27460) | n/a | нет | NPN не поддерживается: rustls реализует только ALPN |
| `ssl_bc_protocol` | 7.3.4 (стр. 27461) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты ssl_bc_follows_the_backend_tls_session, plain_backend_is_not_ssl_bc, backend_tls_session_reaches_response_rules |  |
| `ssl_bc_server_handshake_traffic_secret` | 7.3.4 (стр. 27462) | n/a | нет | rustls does not hand them out, and a proxy must not put them in a log |
| `ssl_bc_server_random` | 7.3.4 (стр. 27463) | n/a | нет | rustls does not hand them out, and a proxy must not put them in a log |
| `ssl_bc_server_traffic_secret_0` | 7.3.4 (стр. 27464) | n/a | нет | rustls does not hand them out, and a proxy must not put them in a log |
| `ssl_bc_session_id` | 7.3.4 (стр. 27465) | n/a | нет | rustls does not expose the TLS session ID |
| `ssl_bc_session_key` | 7.3.4 (стр. 27466) | n/a | нет | rustls does not hand them out, and a proxy must not put them in a log |
| `ssl_bc_sni` | 7.3.4 (стр. 27467) | done | crates/uniproxy-acl/src/fetch/conn.rs (ssl_bc_sni); тесты uniproxy-acl/tests/tls_facts.rs sni_to_the_backend_and_the_certificate_name, uniproxy-http/tests/tls_facts.rs the_rules_see_the_hello_the_chain_the_shown_certificate_and_the_backend | SNI, посланный TLS-бэкенду; у TCP-правил бэкенда нет |
| `ssl_bc_unique_id` | 7.3.4 (стр. 27468) | n/a | нет | rustls does not expose the TLS unique channel binding |
| `ssl_bc_use_keysize` | 7.3.4 (стр. 27469) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты ssl_bc_follows_the_backend_tls_session |  |
| `ssl_c_ca_err` | 7.3.4 (стр. 27470) | partial | crates/uniproxy-acl/src/fetch/cert.rs (zero); тест uniproxy-acl/tests/tls_facts.rs the_client_errors_are_zero_on_tls_and_absent_without_it | 0 на TLS, см. ssl_c_err; ca-ignore-err не переносится |
| `ssl_c_ca_err_depth` | 7.3.4 (стр. 27471) | partial | crates/uniproxy-acl/src/fetch/cert.rs (zero); тест uniproxy-acl/tests/tls_facts.rs the_client_errors_are_zero_on_tls_and_absent_without_it | 0 на TLS, см. ssl_c_err |
| `ssl_c_chain_der` | 7.3.4 (стр. 27472) | partial | crates/uniproxy-acl/src/fetch/cert/chain.rs; тесты uniproxy-acl/tests/tls_facts.rs the_client_chain_and_its_root, uniproxy-http/tests/tls_facts.rs the_rules_see_the_hello_the_chain_the_shown_certificate_and_the_backend | цепочка, которую клиент прислал, DER подряд, лист первым; на возобновлённой сессии не проверено; хранится только если правило читает цепочку |
| `ssl_c_der` | 7.3.4 (стр. 27473) | done | crates/uniproxy-acl/src/fetch/conn.rs (ssl_c_der); тест ssl_c_der_is_the_client_certificate_as_der_and_only_on_tls | DER клиентского сертификата из рукопожатия |
| `ssl_c_err` | 7.3.4 (стр. 27474) | partial | crates/uniproxy-acl/src/fetch/cert.rs (zero); тест uniproxy-acl/tests/tls_facts.rs the_client_errors_are_zero_on_tls_and_absent_without_it | 0 на TLS: неверный сертификат срывает рукопожатие до правил; crt-ignore-err не переносится |
| `ssl_c_i_dn` | 7.3.4 (стр. 27475) | done | crates/uniproxy-acl/src/fetch/cert.rs; тест haproxy_regtest_certificate_gives_the_regtest_values |  |
| `ssl_c_key_alg` | 7.3.4 (стр. 27476) | done | crates/uniproxy-acl/src/fetch/cert.rs; тест haproxy_regtest_certificate_gives_the_regtest_values |  |
| `ssl_c_notafter` | 7.3.4 (стр. 27477) | done | crates/uniproxy-acl/src/fetch/cert.rs; тест haproxy_regtest_certificate_gives_the_regtest_values |  |
| `ssl_c_notbefore` | 7.3.4 (стр. 27478) | done | crates/uniproxy-acl/src/fetch/cert.rs; тест haproxy_regtest_certificate_gives_the_regtest_values |  |
| `ssl_c_policies` | 7.3.4 (стр. 27479) | done | crates/uniproxy-acl/src/fetch/cert.rs (policies); тесты policies_list_every_oid_or_the_one_asked_for, a_certificate_without_policies_or_a_client_without_one_gives_no_sample | OID через запятую; с аргументом только совпавший OID; повторное расширение дает отсутствие значения |
| `ssl_c_r_dn` | 7.3.4 (стр. 27480) | done | crates/uniproxy-acl/src/fetch/cert/chain.rs (root_dn); тесты uniproxy-acl/tests/tls_facts.rs the_client_chain_and_its_root, uniproxy-http/tests/tls_facts.rs the_rules_see_the_hello_the_chain_the_shown_certificate_and_the_backend | корень: издатель последнего сертификата пути по присланной цепочке; корневой CA, посланный клиентом, даёт то же имя |
| `ssl_c_s_dn` | 7.3.4 (стр. 27481) | done | crates/uniproxy-acl/src/fetch/cert.rs; тест haproxy_regtest_certificate_gives_the_regtest_values |  |
| `ssl_c_san` | 7.3.4 (стр. 27482) | done | crates/uniproxy-acl/src/fetch/cert.rs (san), fetch/cert/san.rs; тесты san_of_the_openssl_certificate_is_openssl_text, san_kinds_that_rcgen_can_make | как GENERAL_NAME_print; повторное расширение SAN дает отсутствие значения (HAProxy берет первое) |
| `ssl_c_serial` | 7.3.4 (стр. 27483) | done | crates/uniproxy-acl/src/fetch/cert.rs; тест haproxy_regtest_certificate_gives_the_regtest_values |  |
| `ssl_c_sha1` | 7.3.4 (стр. 27484) | done | crates/uniproxy-acl/src/fetch/cert.rs; тест haproxy_regtest_certificate_gives_the_regtest_values |  |
| `ssl_c_sig_alg` | 7.3.4 (стр. 27485) | done | crates/uniproxy-acl/src/fetch/cert.rs; тест haproxy_regtest_certificate_gives_the_regtest_values |  |
| `ssl_c_used` | 7.3.4 (стр. 27486) | done | crates/uniproxy-acl/src/fetch/conn.rs (ssl_c_used); тест client_certificates_are_required_only_for_the_site_that_asks |  |
| `ssl_c_verify` | 7.3.4 (стр. 27487) | done | crates/uniproxy-acl/src/fetch/conn.rs (ssl_c_verify); тесты ssl_c_verify_is_zero_on_tls_because_a_failed_check_ends_the_handshake | всегда 0 на TLS: проверка строгая, неверный сертификат срывает рукопожатие до правил; crt-ignore-err не переносится (ошибка импорта), поэтому 0 — правда |
| `ssl_c_version` | 7.3.4 (стр. 27488) | done | crates/uniproxy-acl/src/fetch/cert.rs; тест haproxy_regtest_certificate_gives_the_regtest_values |  |
| `ssl_f_der` | 7.3.4 (стр. 27489) | done | crates/uniproxy-acl/src/fetch/cert.rs, crates/uniproxy-tls/src/presented.rs; тесты the_rules_see_the_session_and_the_certificate_that_the_client_is_shown, front_certificate_fields_are_those_of_the_client_fields_for_the_same_der |  |
| `ssl_f_i_dn` | 7.3.4 (стр. 27490) | done | crates/uniproxy-acl/src/fetch/cert.rs, crates/uniproxy-tls/src/presented.rs; тесты the_rules_see_the_session_and_the_certificate_that_the_client_is_shown, front_certificate_fields_are_those_of_the_client_fields_for_the_same_der |  |
| `ssl_f_key_alg` | 7.3.4 (стр. 27491) | done | crates/uniproxy-acl/src/fetch/cert.rs, crates/uniproxy-tls/src/presented.rs; тесты the_rules_see_the_session_and_the_certificate_that_the_client_is_shown, front_certificate_fields_are_those_of_the_client_fields_for_the_same_der |  |
| `ssl_f_notafter` | 7.3.4 (стр. 27492) | done | crates/uniproxy-acl/src/fetch/cert.rs, crates/uniproxy-tls/src/presented.rs; тесты the_rules_see_the_session_and_the_certificate_that_the_client_is_shown, front_certificate_fields_are_those_of_the_client_fields_for_the_same_der |  |
| `ssl_f_notbefore` | 7.3.4 (стр. 27493) | done | crates/uniproxy-acl/src/fetch/cert.rs, crates/uniproxy-tls/src/presented.rs; тесты the_rules_see_the_session_and_the_certificate_that_the_client_is_shown, front_certificate_fields_are_those_of_the_client_fields_for_the_same_der |  |
| `ssl_f_s_dn` | 7.3.4 (стр. 27494) | done | crates/uniproxy-acl/src/fetch/cert.rs, crates/uniproxy-tls/src/presented.rs; тесты the_rules_see_the_session_and_the_certificate_that_the_client_is_shown, front_certificate_fields_are_those_of_the_client_fields_for_the_same_der |  |
| `ssl_f_serial` | 7.3.4 (стр. 27495) | done | crates/uniproxy-acl/src/fetch/cert.rs, crates/uniproxy-tls/src/presented.rs; тесты the_rules_see_the_session_and_the_certificate_that_the_client_is_shown, front_certificate_fields_are_those_of_the_client_fields_for_the_same_der |  |
| `ssl_f_sha1` | 7.3.4 (стр. 27496) | done | crates/uniproxy-acl/src/fetch/cert.rs, crates/uniproxy-tls/src/presented.rs; тесты the_rules_see_the_session_and_the_certificate_that_the_client_is_shown, front_certificate_fields_are_those_of_the_client_fields_for_the_same_der |  |
| `ssl_f_sig_alg` | 7.3.4 (стр. 27497) | done | crates/uniproxy-acl/src/fetch/cert.rs, crates/uniproxy-tls/src/presented.rs; тесты the_rules_see_the_session_and_the_certificate_that_the_client_is_shown, front_certificate_fields_are_those_of_the_client_fields_for_the_same_der |  |
| `ssl_f_version` | 7.3.4 (стр. 27498) | done | crates/uniproxy-acl/src/fetch/cert.rs, crates/uniproxy-tls/src/presented.rs; тесты the_rules_see_the_session_and_the_certificate_that_the_client_is_shown, front_certificate_fields_are_those_of_the_client_fields_for_the_same_der |  |
| `ssl_fc` | 7.3.4 (стр. 27499) | done | crates/uniproxy-acl/src/fetch/conn.rs; тест ssl_fetches_follow_context |  |
| `ssl_fc_alg_keysize` | 7.3.4 (стр. 27500) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты ssl_fc_session_fields_describe_the_negotiated_session |  |
| `ssl_fc_alpn` | 7.3.4 (стр. 27501) | done | crates/uniproxy-acl/src/fetch/conn.rs; тест ssl_fetches_follow_context |  |
| `ssl_fc_cipher` | 7.3.4 (стр. 27502) | partial | crates/uniproxy-acl/src/fetch/conn.rs; тесты ssl_fc_session_fields_describe_the_negotiated_session, negotiated_session_reports_version_cipher_and_resumption_on_both_sides | OpenSSL-имена только для наборов шифров rustls; другие наборы дают отсутствие значения |
| `ssl_fc_cipherlist_bin` | 7.3.4 (стр. 27503) | done | crates/uniproxy-acl/src/fetch/hello.rs; тест uniproxy-acl/tests/tls_facts.rs ciphers_as_sent_and_without_grease, crates/uniproxy/tests/tcp_tls_facts.rs | ClientHello как прислан; нет tune.ssl.capture-buffer-size: значение есть, когда правило его читает, без обрезки |
| `ssl_fc_cipherlist_hex` | 7.3.4 (стр. 27504) | done | crates/uniproxy-acl/src/fetch/hello.rs; тесты uniproxy-acl/tests/tls_facts.rs ciphers_as_sent_and_without_grease, uniproxy-http/tests/tls_facts.rs the_rules_see_the_hello_the_chain_the_shown_certificate_and_the_backend | заглавные hex, как dump_binary |
| `ssl_fc_cipherlist_str` | 7.3.4 (стр. 27505) | partial | crates/uniproxy-acl/src/fetch/hello.rs, suite_names.rs; тест uniproxy-acl/tests/tls_facts.rs ciphers_as_sent_and_without_grease | имена OpenSSL из таблицы; id вне таблицы печатаются как UNKNOWN(xxxx), а HAProxy назвал бы их |
| `ssl_fc_cipherlist_xxh` | 7.3.4 (стр. 27506) | done | crates/uniproxy-acl/src/fetch/hello.rs; тест uniproxy-acl/tests/tls_facts.rs ciphers_as_sent_and_without_grease | XXH64 всего списка, с GREASE; без tune.ssl.capture-buffer-size |
| `ssl_fc_client_early_traffic_secret` | 7.3.4 (стр. 27507) | n/a | нет | rustls does not hand them out, and a proxy must not put them in a log |
| `ssl_fc_client_handshake_traffic_secret` | 7.3.4 (стр. 27508) | n/a | нет | rustls does not hand them out, and a proxy must not put them in a log |
| `ssl_fc_client_random` | 7.3.4 (стр. 27509) | n/a | нет | rustls does not hand them out, and a proxy must not put them in a log |
| `ssl_fc_client_traffic_secret_0` | 7.3.4 (стр. 27510) | n/a | нет | rustls does not hand them out, and a proxy must not put them in a log |
| `ssl_fc_crtname` | 7.3.4 (стр. 27511) | done | crates/uniproxy-acl/src/fetch/conn.rs (ssl_fc_crtname); тесты uniproxy-acl/tests/tls_facts.rs sni_to_the_backend_and_the_certificate_name, uniproxy-http/tests/tls_facts.rs the_rules_see_the_hello_the_chain_the_shown_certificate_and_the_backend | имя из конфигурации (файл или псевдоним); сертификат без имени (add_pem) — отсутствие значения |
| `ssl_fc_curve` | 7.3.4 (стр. 27512) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты the_rules_see_the_session_and_the_certificate_that_the_client_is_shown, front_curve_is_the_group_name_of_openssl_3_2 | имена групп OpenSSL 3.2 (x25519, secp256r1, secp384r1); при возобновлённой сессии значения нет |
| `ssl_fc_early_exporter_secret` | 7.3.4 (стр. 27513) | n/a | нет | rustls does not hand them out, and a proxy must not put them in a log |
| `ssl_fc_ecformats_bin` | 7.3.4 (стр. 27514) | done | crates/uniproxy-acl/src/fetch/hello.rs; тест uniproxy-acl/tests/tls_facts.rs lists_and_the_version_of_the_hello | список форматов точек без байта длины |
| `ssl_fc_eclist_bin` | 7.3.4 (стр. 27515) | done | crates/uniproxy-acl/src/fetch/hello.rs; тест uniproxy-acl/tests/tls_facts.rs lists_and_the_version_of_the_hello | список групп как прислан, фильтр убирает GREASE |
| `ssl_fc_err` | 7.3.4 (стр. 27516) | done | crates/uniproxy-acl/src/fetch/conn.rs (ssl_fc_err); тест tls_connections_report_no_error_and_no_early_data | всегда 0 на TLS: соединение с ошибкой рукопожатия до правил не доходит |
| `ssl_fc_err_str` | 7.3.4 (стр. 27517) | done | crates/uniproxy-acl/src/fetch/conn.rs (ssl_err_str); тест tls_connections_report_no_error_and_no_early_data | HAProxy дает строку только для ненулевого кода: значения нет |
| `ssl_fc_exporter_secret` | 7.3.4 (стр. 27518) | n/a | нет | rustls does not hand them out, and a proxy must not put them in a log |
| `ssl_fc_extlist_bin` | 7.3.4 (стр. 27519) | done | crates/uniproxy-acl/src/fetch/hello.rs; тест uniproxy-acl/tests/tls_facts.rs lists_and_the_version_of_the_hello | типы расширений по порядку, по 2 байта; HAProxy обрезает по capture-buffer-size |
| `ssl_fc_has_crt` | 7.3.4 (стр. 27520) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты ssl_fc_has_crt_is_the_presence_of_a_client_certificate |  |
| `ssl_fc_has_early` | 7.3.4 (стр. 27521) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты ssl_fc_session_fields_describe_the_negotiated_session |  |
| `ssl_fc_has_sni` | 7.3.4 (стр. 27522) | done | crates/uniproxy-acl/src/fetch/conn.rs; тест ssl_fetches_follow_context |  |
| `ssl_fc_is_resumed` | 7.3.4 (стр. 27523) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты ssl_fc_is_resumed_follows_the_session, negotiated_session_reports_version_cipher_and_resumption_on_both_sides |  |
| `ssl_fc_npn` | 7.3.4 (стр. 27524) | n/a | нет | NPN не поддерживается: rustls реализует только ALPN |
| `ssl_fc_protocol` | 7.3.4 (стр. 27525) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты ssl_fc_session_fields_describe_the_negotiated_session, ssl_fc_session_fetches_fail_on_a_plain_connection, negotiated_session_reports_version_cipher_and_resumption_on_both_sides, tls_facts_reach_request_rules_and_the_backend |  |
| `ssl_fc_protocol_hello_id` | 7.3.4 (стр. 27526) | done | crates/uniproxy-acl/src/fetch/hello.rs; тест uniproxy-acl/tests/tls_facts.rs lists_and_the_version_of_the_hello | legacy_version ClientHello (0x0303 для TLS 1.3 клиентов) |
| `ssl_fc_server_handshake_traffic_secret` | 7.3.4 (стр. 27527) | n/a | нет | rustls does not hand them out, and a proxy must not put them in a log |
| `ssl_fc_server_random` | 7.3.4 (стр. 27528) | n/a | нет | rustls does not hand them out, and a proxy must not put them in a log |
| `ssl_fc_server_traffic_secret_0` | 7.3.4 (стр. 27529) | n/a | нет | rustls does not hand them out, and a proxy must not put them in a log |
| `ssl_fc_session_id` | 7.3.4 (стр. 27530) | n/a | нет | rustls does not expose the TLS session ID |
| `ssl_fc_session_key` | 7.3.4 (стр. 27531) | n/a | нет | rustls does not hand them out, and a proxy must not put them in a log |
| `ssl_fc_sigalgs_bin` | 7.3.4 (стр. 27532) | done | crates/uniproxy-acl/src/fetch/hello.rs; тест uniproxy-acl/tests/tls_facts.rs lists_and_the_version_of_the_hello | список алгоритмов подписи как прислан |
| `ssl_fc_sni` | 7.3.4 (стр. 27533) | done | crates/uniproxy-acl/src/fetch/conn.rs; тест ssl_fetches_follow_context |  |
| `ssl_fc_supported_versions_bin` | 7.3.4 (стр. 27534) | done | crates/uniproxy-acl/src/fetch/hello.rs; тест uniproxy-acl/tests/tls_facts.rs lists_and_the_version_of_the_hello | список версий без байта длины |
| `ssl_fc_unique_id` | 7.3.4 (стр. 27535) | n/a | нет | rustls does not expose the TLS unique channel binding |
| `ssl_fc_use_keysize` | 7.3.4 (стр. 27536) | done | crates/uniproxy-acl/src/fetch/conn.rs; тесты ssl_fc_session_fields_describe_the_negotiated_session |  |
| `ssl_s_chain_der` | 7.3.4 (стр. 27537) | partial | crates/uniproxy-acl/src/fetch/cert/chain.rs; тесты uniproxy-acl/tests/tls_facts.rs the_backend_certificate_is_the_first_of_its_chain | цепочка бэкенда как он её прислал; на возобновлённой сессии не проверено; хранится только если правило читает цепочку |
| `ssl_s_der` | 7.3.4 (стр. 27538) | done | crates/uniproxy-acl/src/fetch/cert/server.rs; тесты uniproxy-acl/tests/tls_facts.rs the_backend_certificate_is_the_first_of_its_chain, uniproxy-http/tests/tls_facts.rs the_rules_see_the_hello_the_chain_the_shown_certificate_and_the_backend | сертификат бэкенда (TLS-бэкенд); у TCP-правил бэкенда нет |
| `ssl_s_i_dn` | 7.3.4 (стр. 27539) | done | crates/uniproxy-acl/src/fetch/cert/server.rs; тест uniproxy-acl/tests/tls_facts.rs the_backend_certificate_is_the_first_of_its_chain | сертификат бэкенда (TLS-бэкенд) |
| `ssl_s_key_alg` | 7.3.4 (стр. 27540) | done | crates/uniproxy-acl/src/fetch/cert/server.rs; тест uniproxy-acl/tests/tls_facts.rs the_backend_certificate_is_the_first_of_its_chain | сертификат бэкенда (TLS-бэкенд) |
| `ssl_s_notafter` | 7.3.4 (стр. 27541) | done | crates/uniproxy-acl/src/fetch/cert/server.rs; тест uniproxy-acl/tests/tls_facts.rs the_backend_certificate_is_the_first_of_its_chain | сертификат бэкенда (TLS-бэкенд) |
| `ssl_s_notbefore` | 7.3.4 (стр. 27542) | done | crates/uniproxy-acl/src/fetch/cert/server.rs; тест uniproxy-acl/tests/tls_facts.rs the_backend_certificate_is_the_first_of_its_chain | сертификат бэкенда (TLS-бэкенд) |
| `ssl_s_s_dn` | 7.3.4 (стр. 27543) | done | crates/uniproxy-acl/src/fetch/cert/server.rs; тесты uniproxy-acl/tests/tls_facts.rs the_backend_certificate_is_the_first_of_its_chain, uniproxy-http/tests/tls_facts.rs the_rules_see_the_hello_the_chain_the_shown_certificate_and_the_backend | сертификат бэкенда (TLS-бэкенд) |
| `ssl_s_serial` | 7.3.4 (стр. 27544) | done | crates/uniproxy-acl/src/fetch/cert/server.rs; тест uniproxy-acl/tests/tls_facts.rs the_backend_certificate_is_the_first_of_its_chain | сертификат бэкенда (TLS-бэкенд) |
| `ssl_s_sha1` | 7.3.4 (стр. 27545) | done | crates/uniproxy-acl/src/fetch/cert/server.rs; тест uniproxy-acl/tests/tls_facts.rs the_backend_certificate_is_the_first_of_its_chain | сертификат бэкенда (TLS-бэкенд) |
| `ssl_s_sig_alg` | 7.3.4 (стр. 27546) | done | crates/uniproxy-acl/src/fetch/cert/server.rs; тест uniproxy-acl/tests/tls_facts.rs the_backend_certificate_is_the_first_of_its_chain | сертификат бэкенда (TLS-бэкенд) |
| `ssl_s_version` | 7.3.4 (стр. 27547) | done | crates/uniproxy-acl/src/fetch/cert/server.rs; тест uniproxy-acl/tests/tls_facts.rs the_backend_certificate_is_the_first_of_its_chain | сертификат бэкенда (TLS-бэкенд) |
| `txn.timer.user` | 7.3.4 (стр. 27548) | done | crates/uniproxy-acl/src/fetch/timer.rs; тесты each_timer_has_its_fetch, the_rules_see_the_times_so_far | в правилах показывает время к этому моменту |

## Выборки: буфер, уровень 6 (7.3.5)

Раздел HAProxy: 7.3.5. Ключ категории: `fetch-l6`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `distcc_body` | 7.3.5 (стр. 28622) | todo |  |  |
| `distcc_param` | 7.3.5 (стр. 28623) | todo |  |  |
| `payload` | 7.3.5 (стр. 28624) | partial | crates/uniproxy-acl/src/fetch/buffer.rs (тот же обработчик, что req.payload) | псевдоним; тестом не покрыт отдельно |
| `payload_lv` | 7.3.5 (стр. 28625) | partial | crates/uniproxy-acl/src/fetch/buffer.rs (тот же обработчик, что req.payload_lv) | псевдоним; тестом не покрыт отдельно |
| `rdp_cookie` | 7.3.5 (стр. 28626) | done | crates/uniproxy-acl/src/rdp.rs, fetch/buffer.rs (req_rdp_cookie); тест fetch_with_a_name_matches_case_insensitively |  |
| `rdp_cookie_cnt` | 7.3.5 (стр. 28627) | todo |  |  |
| `rep_ssl_hello_type` | 7.3.5 (стр. 28628) | done | crates/uniproxy-acl/src/fetch/buffer.rs (res_ssl_hello_type); тест res_ssl_hello_type_reads_the_handshake_message_of_the_response | устаревший алиас res.ssl_hello_type, как в HAProxy |
| `req.len` | 7.3.5 (стр. 28629) | done | crates/uniproxy-acl/src/fetch/buffer.rs (req_len); тест req_len_is_the_buffered_byte_count |  |
| `req.payload` | 7.3.5 (стр. 28630) | done | crates/uniproxy-acl/src/fetch/buffer.rs (req_payload); тест payload_reads_a_window_at_an_offset |  |
| `req.payload_lv` | 7.3.5 (стр. 28631) | done | crates/uniproxy-acl/src/fetch/buffer.rs (req_payload_lv); тест payload_lv_reads_a_length_prefixed_block |  |
| `req.proto_http` | 7.3.5 (стр. 28632) | todo |  |  |
| `req.rdp_cookie` | 7.3.5 (стр. 28633) | done | crates/uniproxy-acl/src/rdp.rs, fetch/buffer.rs (req_rdp_cookie); тест mstshash_cookie_is_read_from_the_connection_request |  |
| `req.rdp_cookie_cnt` | 7.3.5 (стр. 28634) | todo |  |  |
| `req.ssl_alpn` | 7.3.5 (стр. 28635) | done | crates/uniproxy-acl/src/fetch/buffer.rs (req_ssl_alpn), crates/uniproxy-acl/src/tls.rs (alpn_names); тесты req_ssl_alpn_is_the_first_name_and_each_name_in_order, req_ssl_alpn_skips_names_with_a_zero_byte, req_ssl_alpn_is_absent_without_the_extension_or_with_a_bad_list | в ACL перебираются все имена; неполный или битый hello дает отсутствие значения (HAProxy разбирает частично) |
| `req.ssl_cipherlist` | 7.3.5 (стр. 28636) | done | crates/uniproxy-acl/src/fetch/buffer.rs (req_ssl_cipherlist), crates/uniproxy-acl/src/tls.rs (cipher_suites); тест cipherlist_is_the_bytes_of_the_offered_suites, the_list_fetches_need_the_whole_hello | байты списка наборов без двухбайтовой длины; неполный hello — отсутствие значения |
| `req.ssl_ec_ext` | 7.3.5 (стр. 28637) | done | crates/uniproxy-acl/src/fetch/buffer.rs (req_ssl_ec_ext), crates/uniproxy-acl/src/tls.rs; тест ec_and_session_ticket_extensions_are_read_from_the_hello | неполный или битый hello дает отсутствие значения (HAProxy разбирает частично) |
| `req.ssl_hello_type` | 7.3.5 (стр. 28638) | done | crates/uniproxy-acl/src/fetch/buffer.rs (req_ssl_hello_type); тест ssl_hello_type_needs_the_whole_handshake_message |  |
| `req.ssl_keyshare_groups` | 7.3.5 (стр. 28639) | done | crates/uniproxy-acl/src/fetch/buffer.rs (req_ssl_keyshare_groups), crates/uniproxy-acl/src/tls.rs (keyshare_groups); тесты keyshare_groups_are_the_group_of_each_share, a_key_share_entry_that_runs_past_the_list_gives_no_groups | группы записей key_share по два байта; запись, выходящая за список, — отсутствие значения (HAProxy берёт группы до неё) |
| `req.ssl_sigalgs` | 7.3.5 (стр. 28640) | done | crates/uniproxy-acl/src/fetch/buffer.rs (req_ssl_sigalgs), crates/uniproxy-acl/src/tls.rs (list16); тесты supported_groups_and_sigalgs_are_the_extension_lists_without_their_length, a_list_that_runs_past_its_extension_is_absent_and_the_rest_of_the_hello_still_reads | содержимое расширения 13 без длины |
| `req.ssl_sni` | 7.3.5 (стр. 28641) | done | crates/uniproxy-acl/src/fetch/buffer.rs (req_ssl_sni); тест ssl_fetches_read_the_first_client_hello |  |
| `req.ssl_st_ext` | 7.3.5 (стр. 28642) | done | crates/uniproxy-acl/src/fetch/buffer.rs (req_ssl_st_ext), crates/uniproxy-acl/src/tls.rs; тесты ec_and_session_ticket_extensions_are_read_from_the_hello, hello_fetches_need_the_whole_hello_and_a_hello_at_all | неполный или битый hello дает отсутствие значения (HAProxy разбирает частично) |
| `req.ssl_supported_groups` | 7.3.5 (стр. 28643) | done | crates/uniproxy-acl/src/fetch/buffer.rs (req_ssl_supported_groups), crates/uniproxy-acl/src/tls.rs (list16); тест supported_groups_and_sigalgs_are_the_extension_lists_without_their_length, a_list_that_runs_past_its_extension_is_absent_and_the_rest_of_the_hello_still_reads | содержимое расширения 10 без длины; список, не помещающийся в расширение, — отсутствие значения, как у HAProxy |
| `req.ssl_ver` | 7.3.5 (стр. 28644) | done | crates/uniproxy-acl/src/fetch/buffer.rs (req_ssl_ver); тест ssl_ver_is_the_hello_version_as_major_times_256_plus_minor |  |
| `req_len` | 7.3.5 (стр. 28645) | done | crates/uniproxy-acl/src/fetch/buffer.rs (req_len); тест req_len_is_the_buffered_byte_count |  |
| `req_proto_http` | 7.3.5 (стр. 28646) | todo |  |  |
| `req_ssl_hello_type` | 7.3.5 (стр. 28647) | done | crates/uniproxy-acl/src/fetch/buffer.rs (req_ssl_hello_type); тест deprecated_ssl_aliases_are_the_same_fetches |  |
| `req_ssl_sni` | 7.3.5 (стр. 28648) | done | crates/uniproxy-acl/src/fetch/buffer.rs (req_ssl_sni); тест deprecated_ssl_aliases_are_the_same_fetches |  |
| `req_ssl_ver` | 7.3.5 (стр. 28649) | done | crates/uniproxy-acl/src/fetch/buffer.rs (req_ssl_ver); тест req_ssl_ver_is_the_same_fetch_as_req_ssl_ver_dotted | псевдоним req.ssl_ver |
| `res.len` | 7.3.5 (стр. 28650) | done | crates/uniproxy-acl/src/fetch/buffer.rs (res_len); тест res_len_counts_the_response_buffer |  |
| `res.payload` | 7.3.5 (стр. 28651) | done | crates/uniproxy-acl/src/fetch/buffer.rs (res_payload); тест res_payload_reads_the_response_buffer |  |
| `res.payload_lv` | 7.3.5 (стр. 28652) | partial | crates/uniproxy-acl/src/fetch/buffer.rs (res_payload_lv) | тестов нет |
| `res.ssl_hello_type` | 7.3.5 (стр. 28653) | done | crates/uniproxy-acl/src/fetch/buffer.rs (res_ssl_hello_type); тест res_ssl_hello_type_reads_the_handshake_message_of_the_response | разбор как у req.ssl_hello_type: запись handshake (тип 22); HAProxy принимает еще записи 0x14-0x17 и 0xFF |

## Выборки: HTTP, уровень 7 (7.3.6)

Раздел HAProxy: 7.3.6. Ключ категории: `fetch-l7`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `base` | 7.3.6 (стр. 29051) | done | crates/uniproxy-acl/src/fetch/http.rs; тест base_is_host_header_then_path |  |
| `base32` | 7.3.6 (стр. 29052) | done | crates/uniproxy-acl/src/fetch/http.rs; тест base32_and_url32_are_sdbm_with_avalanche_of_base_and_url |  |
| `base32+src` | 7.3.6 (стр. 29053) | done | crates/uniproxy-acl/src/fetch/http_ip.rs; тест base32_src_is_the_hash_then_the_client_ipv4_address |  |
| `baseq` | 7.3.6 (стр. 29054) | done | crates/uniproxy-acl/src/fetch/http.rs; тест baseq_is_host_then_path_with_query |  |
| `capture.req.hdr` | 7.3.6 (стр. 29055) | done | crates/uniproxy-http/src/txn.rs (captured); тесты capture_req_hdr_fetch_reads_the_header_capture_cut_to_its_length, what_the_rules_capture_is_there_until_the_log_line |  |
| `capture.req.method` | 7.3.6 (стр. 29056) | done | crates/uniproxy-acl/src/fetch/http_capture.rs; тест capture_req_fields_are_the_request_line_as_received |  |
| `capture.req.uri` | 7.3.6 (стр. 29057) | done | crates/uniproxy-acl/src/fetch/http_capture.rs; тест capture_req_fields_are_the_request_line_as_received |  |
| `capture.req.ver` | 7.3.6 (стр. 29058) | partial | crates/uniproxy-acl/src/fetch/http_capture.rs; тест capture_req_fields_are_the_request_line_as_received | запросы HTTP/2 приходят как 1.1 (как и req.ver), HAProxy отдаёт HTTP/2.0 |
| `capture.res.hdr` | 7.3.6 (стр. 29059) | done | crates/uniproxy-http/src/txn.rs (captured); тест capture_res_hdr_fetch_reads_the_response_capture_in_response_rules |  |
| `capture.res.ver` | 7.3.6 (стр. 29060) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест the_log_knows_how_a_request_went (crates/uniproxy-http/tests/facts.rs) |  |
| `cook` | 7.3.6 (стр. 29061) | done | crates/uniproxy-acl/src/fetch/http.rs; тест unnamed_lookup_returns_first_cookie |  |
| `cook_cnt` | 7.3.6 (стр. 29062) | done | crates/uniproxy-acl/src/fetch/http.rs; тест cook_cnt_counts_matches_or_all_cookies |  |
| `cook_val` | 7.3.6 (стр. 29063) | done | crates/uniproxy-acl/src/fetch/http.rs; тест cook_val_converts_last_match_to_integer |  |
| `cookie` | 7.3.6 (стр. 29064) | done | crates/uniproxy-acl/src/fetch/http.rs (cookie, cookie_each); тесты cookie_reads_the_request_cookie_in_a_request, cookie_reads_the_response_cookie_once_there_is_a_status, cookie_acl_iteration_checks_every_cookie_of_the_name | сторону выбирает наличие статуса ответа (в правилах запроса статуса нет), а не правило; HAProxy выбирает по направлению правила |
| `hdr` | 7.3.6 (стр. 29065) | done | crates/uniproxy-acl/src/fetch/http.rs; тесты hdr_without_occurrence_returns_last_comma_part, hdr_in_a_value_is_of_the_response, hdr_in_a_condition_is_of_the_request |  |
| `hdr_cnt` | 7.3.6 (стр. 29066) | done | crates/uniproxy-acl/src/fetch/http.rs; тест hdr_keeps_empty_comma_parts |  |
| `hdr_ip` | 7.3.6 (стр. 29067) | partial | crates/uniproxy-acl/src/fetch/http_ip.rs; тесты plain_ipv4_and_ipv4_with_port_are_addresses, occurrence_selects_the_comma_part_like_hdr, acl_iteration_checks_every_address_of_the_header | без имени заголовка (в ACL все значения всех заголовков) не поддержано, как и у hdr; разбор адреса стандартной библиотекой Rust, на нестандартных записях возможны расхождения |
| `hdr_val` | 7.3.6 (стр. 29068) | done | crates/uniproxy-acl/src/fetch/http.rs; тест hdr_val_parses_last_or_selected_part_as_integer |  |
| `http_auth` | 7.3.6 (стр. 29069) | done | crates/uniproxy-acl/src/fetch/http.rs + conn.rs AuthCtx (хеш вне цикла событий); тест auth_rules_check_passwords_off_thread_and_groups |  |
| `http_auth_bearer` | 7.3.6 (стр. 29070) | done | crates/uniproxy-acl/src/fetch/http_bearer.rs; тесты bearer_token_follows_the_scheme_without_case_check_of_the_token, bearer_rejects_other_schemes_and_missing_parts | пустой токен считается отсутствующим; пробелы и табуляции после схемы срезаются целиком |
| `http_auth_group` | 7.3.6 (стр. 29071) | done | crates/uniproxy-acl/src/fetch/http.rs (each по группам); тест auth_rules_check_passwords_off_thread_and_groups |  |
| `http_auth_pass` | 7.3.6 (стр. 29072) | done | crates/uniproxy-acl/src/fetch/http.rs; тест basic_credentials_are_decoded |  |
| `http_auth_type` | 7.3.6 (стр. 29073) | done | crates/uniproxy-acl/src/fetch/http.rs; тест basic_credentials_are_decoded |  |
| `http_auth_user` | 7.3.6 (стр. 29074) | done | crates/uniproxy-acl/src/fetch/http.rs; тест basic_credentials_are_decoded |  |
| `http_first_req` | 7.3.6 (стр. 29075) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест the_log_knows_how_a_request_went (crates/uniproxy-http/tests/facts.rs) |  |
| `method` | 7.3.6 (стр. 29076) | done | crates/uniproxy-acl/src/fetch/http.rs; тест method_and_meth_are_strings |  |
| `path` | 7.3.6 (стр. 29077) | done | crates/uniproxy-acl/src/fetch/http.rs; тест path_stops_before_the_question_mark |  |
| `pathq` | 7.3.6 (стр. 29078) | done | crates/uniproxy-acl/src/fetch/http.rs; тест pathq_is_path_plus_query_in_origin_form |  |
| `query` | 7.3.6 (стр. 29079) | done | crates/uniproxy-acl/src/fetch/http.rs; тест query_is_after_first_question_mark |  |
| `req.body` | 7.3.6 (стр. 29080) | done | crates/uniproxy-acl/src/fetch/http.rs; тесты req_body_is_the_buffered_bytes, rules_see_the_request_body_on_both_protocols |  |
| `req.body_len` | 7.3.6 (стр. 29081) | done | crates/uniproxy-acl/src/fetch/http.rs; тесты req_body_is_the_buffered_bytes, rules_see_the_request_body_on_both_protocols |  |
| `req.body_param` | 7.3.6 (стр. 29082) | done | crates/uniproxy-acl/src/fetch/http.rs; тесты body_param_is_first_or_named_and_not_decoded, rules_see_the_request_body_on_both_protocols |  |
| `req.body_size` | 7.3.6 (стр. 29083) | done | crates/uniproxy-acl/src/fetch/http.rs; тесты body_size_is_advertised_content_length, rules_see_the_request_body_on_both_protocols |  |
| `req.cook` | 7.3.6 (стр. 29084) | done | crates/uniproxy-acl/src/fetch/http.rs; тест named_lookup_returns_last_match |  |
| `req.cook_cnt` | 7.3.6 (стр. 29085) | done | crates/uniproxy-acl/src/fetch/http.rs; тест pairs_without_equals_and_with_empty_name_are_not_cookies |  |
| `req.cook_names` | 7.3.6 (стр. 29086) | done | crates/uniproxy-acl/src/fetch/http.rs; тест cook_names_lists_names_with_delimiter |  |
| `req.cook_val` | 7.3.6 (стр. 29087) | done | crates/uniproxy-acl/src/fetch/http.rs; тест cook_val_converts_last_match_to_integer |  |
| `req.fhdr` | 7.3.6 (стр. 29088) | done | crates/uniproxy-acl/src/fetch/http.rs; тест fhdr_never_splits_on_commas |  |
| `req.fhdr_cnt` | 7.3.6 (стр. 29089) | done | crates/uniproxy-acl/src/fetch/http.rs; тест fhdr_cnt_counts_header_lines_and_no_name_counts_fields |  |
| `req.hdr` | 7.3.6 (стр. 29090) | done | crates/uniproxy-acl/src/fetch/http.rs; тест hdr_without_occurrence_returns_last_comma_part |  |
| `req.hdr_cnt` | 7.3.6 (стр. 29091) | done | crates/uniproxy-acl/src/fetch/http.rs; тест hdr_cnt_counts_comma_parts_and_no_name_counts_all_parts |  |
| `req.hdr_ip` | 7.3.6 (стр. 29092) | partial | crates/uniproxy-acl/src/fetch/http_ip.rs; тесты plain_ipv4_and_ipv4_with_port_are_addresses, occurrence_selects_the_comma_part_like_hdr | без имени заголовка не поддержано; разбор адреса см. hdr_ip |
| `req.hdr_names` | 7.3.6 (стр. 29093) | done | crates/uniproxy-acl/src/fetch/http.rs; тест hdr_names_lists_names_in_order_with_delimiter |  |
| `req.hdr_val` | 7.3.6 (стр. 29094) | done | crates/uniproxy-acl/src/fetch/http.rs; тест hdr_val_parses_last_or_selected_part_as_integer |  |
| `req.hdrs` | 7.3.6 (стр. 29095) | done | crates/uniproxy-acl/src/fetch/http_dump.rs; тест req_hdrs_is_each_header_line_then_the_empty_line | строки собираются из разобранных полей: `имя: значение`, пробелы вокруг значения срезаются, исходная разметка не сохраняется |
| `req.hdrs_bin` | 7.3.6 (стр. 29096) | done | crates/uniproxy-acl/src/fetch/http_dump.rs; тест req_hdrs_bin_is_length_prefixed_pairs_then_two_zero_lengths, hdrs_bin_lengths_use_the_spoe_varint_above_239 |  |
| `req.timer.hdr` | 7.3.6 (стр. 29097) | done | crates/uniproxy-acl/src/fetch/timer.rs; тесты each_timer_has_its_fetch, the_rules_see_the_times_so_far |  |
| `req.timer.idle` | 7.3.6 (стр. 29098) | done | crates/uniproxy-acl/src/fetch/timer.rs; тесты each_timer_has_its_fetch, the_rules_see_the_times_so_far |  |
| `req.timer.queue` | 7.3.6 (стр. 29099) | done | crates/uniproxy-acl/src/fetch/timer.rs; тесты each_timer_has_its_fetch, the_rules_see_the_times_so_far |  |
| `req.timer.tq` | 7.3.6 (стр. 29100) | done | crates/uniproxy-acl/src/fetch/timer.rs; тесты each_timer_has_its_fetch, the_rules_see_the_times_so_far |  |
| `req.ver` | 7.3.6 (стр. 29101) | done | crates/uniproxy-acl/src/fetch/http.rs, crates/uniproxy-http/src/ctx.rs; тесты req_ver_is_major_dot_minor_or_fails, h2c_requests_report_http_version_2, rules_and_the_log_know_the_version |  |
| `req_ver` | 7.3.6 (стр. 29102) | done | crates/uniproxy-acl/src/fetch/http.rs, crates/uniproxy-http/src/ctx.rs; тесты req_ver_is_major_dot_minor_or_fails, h2c_requests_report_http_version_2, rules_and_the_log_know_the_version |  |
| `request_date` | 7.3.6 (стр. 29103) | done | crates/uniproxy-acl/src/fetch/timer.rs; тест the_dates_come_in_three_units |  |
| `res.body` | 7.3.6 (стр. 29104) | todo |  |  |
| `res.body_len` | 7.3.6 (стр. 29105) | todo |  |  |
| `res.body_size` | 7.3.6 (стр. 29106) | todo |  |  |
| `res.cache_hit` | 7.3.6 (стр. 29107) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест the_log_names_the_last_rule_and_the_cache (crates/uniproxy-http/tests/facts.rs) |  |
| `res.cache_name` | 7.3.6 (стр. 29108) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест the_log_names_the_last_rule_and_the_cache (crates/uniproxy-http/tests/facts.rs) |  |
| `res.comp` | 7.3.6 (стр. 29109) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест the_log_says_how_a_response_was_compressed (crates/uniproxy-http/tests/facts.rs) |  |
| `res.comp_algo` | 7.3.6 (стр. 29110) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест the_log_says_how_a_response_was_compressed (crates/uniproxy-http/tests/facts.rs) |  |
| `res.cook` | 7.3.6 (стр. 29111) | done | crates/uniproxy-acl/src/fetch/http.rs; тест response_cookie_is_first_segment_of_set_cookie |  |
| `res.cook_cnt` | 7.3.6 (стр. 29112) | done | crates/uniproxy-acl/src/fetch/http.rs; тест response_attributes_are_not_cookies |  |
| `res.cook_names` | 7.3.6 (стр. 29113) | done | crates/uniproxy-acl/src/fetch/http.rs; тест response_cook_val_and_names |  |
| `res.cook_val` | 7.3.6 (стр. 29114) | done | crates/uniproxy-acl/src/fetch/http.rs; тест response_cook_val_and_names |  |
| `res.fhdr` | 7.3.6 (стр. 29115) | done | crates/uniproxy-acl/src/fetch/http.rs; тест response_headers_use_the_same_rules |  |
| `res.fhdr_cnt` | 7.3.6 (стр. 29116) | done | crates/uniproxy-acl/src/fetch/http.rs; тест response_headers_use_the_same_rules |  |
| `res.hdr` | 7.3.6 (стр. 29117) | done | crates/uniproxy-acl/src/fetch/http.rs; тест response_headers_use_the_same_rules |  |
| `res.hdr_cnt` | 7.3.6 (стр. 29118) | done | crates/uniproxy-acl/src/fetch/http.rs; тест response_headers_use_the_same_rules |  |
| `res.hdr_ip` | 7.3.6 (стр. 29119) | partial | crates/uniproxy-acl/src/fetch/http_ip.rs; тест response_and_shdr_read_the_response_headers | без имени заголовка не поддержано; разбор адреса см. hdr_ip |
| `res.hdr_names` | 7.3.6 (стр. 29120) | done | crates/uniproxy-acl/src/fetch/http.rs; тест response_headers_use_the_same_rules |  |
| `res.hdr_val` | 7.3.6 (стр. 29121) | done | crates/uniproxy-acl/src/fetch/http.rs; тест response_headers_use_the_same_rules |  |
| `res.hdrs` | 7.3.6 (стр. 29122) | done | crates/uniproxy-acl/src/fetch/http_dump.rs; тест res_hdrs_and_res_hdrs_bin_read_the_response_headers | то же, что req.hdrs |
| `res.hdrs_bin` | 7.3.6 (стр. 29123) | done | crates/uniproxy-acl/src/fetch/http_dump.rs; тест res_hdrs_and_res_hdrs_bin_read_the_response_headers | то же, что req.hdrs_bin |
| `res.timer.hdr` | 7.3.6 (стр. 29124) | done | crates/uniproxy-acl/src/fetch/timer.rs; тесты each_timer_has_its_fetch, the_rules_see_the_times_so_far |  |
| `res.ver` | 7.3.6 (стр. 29125) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест the_log_knows_how_a_request_went (crates/uniproxy-http/tests/facts.rs) |  |
| `resp_ver` | 7.3.6 (стр. 29126) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест the_log_knows_how_a_request_went (crates/uniproxy-http/tests/facts.rs) |  |
| `scook` | 7.3.6 (стр. 29127) | done | crates/uniproxy-acl/src/fetch/http.rs; тест response_unnamed_cookie_is_first_and_scook_is_an_alias |  |
| `scook_cnt` | 7.3.6 (стр. 29128) | done | crates/uniproxy-acl/src/fetch/http.rs; тест scook_cnt_counts_set_cookie_names_and_not_attributes |  |
| `scook_val` | 7.3.6 (стр. 29129) | done | crates/uniproxy-acl/src/fetch/http.rs; тест response_cook_val_and_names |  |
| `server_status` | 7.3.6 (стр. 29130) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест the_log_knows_how_a_request_went (crates/uniproxy-http/tests/facts.rs) |  |
| `set-cookie` | 7.3.6 (стр. 29131) | done | crates/uniproxy-acl/src/fetch/http.rs; тест response_unnamed_cookie_is_first_and_scook_is_an_alias |  |
| `shdr` | 7.3.6 (стр. 29132) | done | crates/uniproxy-acl/src/fetch/http.rs; тест shdr_is_the_response_side_of_hdr |  |
| `shdr_cnt` | 7.3.6 (стр. 29133) | done | crates/uniproxy-acl/src/fetch/http.rs; тест shdr_cnt_counts_response_comma_parts |  |
| `shdr_ip` | 7.3.6 (стр. 29134) | partial | crates/uniproxy-acl/src/fetch/http_ip.rs; тест response_and_shdr_read_the_response_headers | без имени заголовка не поддержано; разбор адреса см. hdr_ip |
| `shdr_val` | 7.3.6 (стр. 29135) | done | crates/uniproxy-acl/src/fetch/http.rs; тест shdr_val_parses_the_selected_response_part_as_integer |  |
| `status` | 7.3.6 (стр. 29136) | done | crates/uniproxy-acl/src/fetch/http.rs; тест status_is_the_response_status_code |  |
| `txn.status` | 7.3.6 (стр. 29137) | done | crates/uniproxy-acl/src/fetch/facts.rs, crates/uniproxy-http/src/place.rs; тест the_log_knows_how_a_request_went (crates/uniproxy-http/tests/facts.rs) |  |
| `txn.timer.total` | 7.3.6 (стр. 29138) | done | crates/uniproxy-acl/src/fetch/timer.rs; тесты each_timer_has_its_fetch, the_rules_see_the_times_so_far | в правилах показывает время к этому моменту |
| `unique-id` | 7.3.6 (стр. 29139) | partial | crates/uniproxy-rules/src/logfmt/alias.rs (%ID); crates/uniproxy-http/src/access_log.rs (AccessInfo::unique_id); тест unique_id_is_sent_to_the_backend_and_logged | %ID в журнале есть; выборка unique-id есть (crates/uniproxy-acl/src/fetch/http.rs), теста нет: TestCtx не задаёт id |
| `url` | 7.3.6 (стр. 29140) | done | crates/uniproxy-acl/src/fetch/http.rs; тест url_is_the_request_target_as_received |  |
| `url32` | 7.3.6 (стр. 29141) | done | crates/uniproxy-acl/src/fetch/http.rs; тест base32_and_url32_are_sdbm_with_avalanche_of_base_and_url |  |
| `url32+src` | 7.3.6 (стр. 29142) | done | crates/uniproxy-acl/src/fetch/http_ip.rs; тест url32_src_is_the_hash_then_the_client_ipv6_address |  |
| `url_ip` | 7.3.6 (стр. 29143) | done | crates/uniproxy-acl/src/fetch/http.rs; тест url_ip_only_for_address_hosts |  |
| `url_param` | 7.3.6 (стр. 29144) | done | crates/uniproxy-acl/src/fetch/http.rs; тест url_param_returns_first_occurrence_borrowed_and_undecoded |  |
| `url_port` | 7.3.6 (стр. 29145) | done | crates/uniproxy-acl/src/fetch/http.rs; тест url_port_defaults_to_80_and_requires_address_host |  |
| `urlp` | 7.3.6 (стр. 29146) | done | crates/uniproxy-acl/src/fetch/http.rs; тест url_param_custom_delimiter_starts_and_ends_a_parameter |  |
| `urlp_val` | 7.3.6 (стр. 29147) | done | crates/uniproxy-acl/src/fetch/http.rs; тест urlp_val_converts_integer_value |  |

## Выборки: для разработчиков (7.3.7)

Раздел HAProxy: 7.3.7. Ключ категории: `fetch-dev`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `internal.htx.data` | 7.3.7 (стр. 29945) | todo |  |  |
| `internal.htx.free` | 7.3.7 (стр. 29946) | todo |  |  |
| `internal.htx.free_data` | 7.3.7 (стр. 29947) | todo |  |  |
| `internal.htx.has_eom` | 7.3.7 (стр. 29948) | todo |  |  |
| `internal.htx.nbblks` | 7.3.7 (стр. 29949) | todo |  |  |
| `internal.htx.size` | 7.3.7 (стр. 29950) | todo |  |  |
| `internal.htx.used` | 7.3.7 (стр. 29951) | todo |  |  |
| `internal.htx_blk.size` | 7.3.7 (стр. 29952) | todo |  |  |
| `internal.htx_blk.type` | 7.3.7 (стр. 29953) | todo |  |  |
| `internal.htx_blk.data` | 7.3.7 (стр. 29954) | todo |  |  |
| `internal.htx_blk.hdrname` | 7.3.7 (стр. 29955) | todo |  |  |
| `internal.htx_blk.hdrval` | 7.3.7 (стр. 29956) | todo |  |  |
| `internal.htx_blk.start_line` | 7.3.7 (стр. 29957) | todo |  |  |
| `internal.strm.is_htx` | 7.3.7 (стр. 29958) | todo |  |  |

## Предопределённые ACL (7.4)

Раздел HAProxy: 7.4. Ключ категории: `predef-acl`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `FALSE` | 7.4 (стр. 30068) | done | crates/uniproxy-acl/src/cond.rs (PREDEFINED); тест predefined_acls |  |
| `HTTP` | 7.4 (стр. 30069) | done | crates/uniproxy-acl/src/cond/predefined.rs (req.ver -m reg .); тест predefined_http_is_true_for_a_request_with_a_version_only (crates/uniproxy-acl/tests/cond.rs) | HTTP/1.x и HTTP/2 разобранный запрос; в режиме TCP ложь. req.proto_http не реализован: разбор буфера не нужен |
| `HTTP_1.0` | 7.4 (стр. 30070) | done | crates/uniproxy-acl/src/cond.rs (PREDEFINED); тест predefined_acls; тест req_ver_is_major_dot_minor_or_fails | тест с заглушками fetch (cond.rs set()), реальные fetch покрыты отдельно |
| `HTTP_1.1` | 7.4 (стр. 30071) | done | crates/uniproxy-acl/src/cond.rs (PREDEFINED); тест predefined_acls; тест req_ver_is_major_dot_minor_or_fails | тест с заглушками fetch (cond.rs set()), реальные fetch покрыты отдельно |
| `HTTP_2.0` | 7.4 (стр. 30072) | done | crates/uniproxy-acl/src/cond/predefined.rs, crates/uniproxy-http/src/ctx.rs (http_version); тест h2c_requests_report_http_version_2 |  |
| `HTTP_3.0` | 7.4 (стр. 30073) | done | crates/uniproxy-acl/src/cond/predefined.rs (PREDEFINED: req.ver -m str 3.0); crates/uniproxy-http/src/ctx.rs (http_version: Speaks::Http3 -> 3.0); тест rules_and_the_log_know_the_version (crates/uniproxy-http/tests/http3.rs) |  |
| `HTTP_CONTENT` | 7.4 (стр. 30074) | done | crates/uniproxy-acl/src/cond/predefined.rs (PREDEFINED); тест predefined_http_content_needs_a_content_length_above_zero (crates/uniproxy-acl/tests/cond.rs) |  |
| `HTTP_URL_ABS` | 7.4 (стр. 30075) | done | crates/uniproxy-acl/src/cond.rs (PREDEFINED); тест predefined_acls | тест с заглушками fetch (cond.rs set()), реальные fetch покрыты отдельно |
| `HTTP_URL_SLASH` | 7.4 (стр. 30076) | done | crates/uniproxy-acl/src/cond.rs (PREDEFINED); тест predefined_acls | тест с заглушками fetch (cond.rs set()), реальные fetch покрыты отдельно |
| `HTTP_URL_STAR` | 7.4 (стр. 30077) | done | crates/uniproxy-acl/src/cond.rs (PREDEFINED); тест predefined_acls | тест с заглушками fetch (cond.rs set()), реальные fetch покрыты отдельно |
| `LOCALHOST` | 7.4 (стр. 30078) | done | crates/uniproxy-acl/src/cond.rs (PREDEFINED); тест predefined_acls | тест с заглушками fetch (cond.rs set()), реальные fetch покрыты отдельно |
| `METH_CONNECT` | 7.4 (стр. 30079) | done | crates/uniproxy-acl/src/cond/predefined.rs (PREDEFINED); тест predefined_method_acls_match_only_their_method (crates/uniproxy-acl/tests/cond.rs) |  |
| `METH_DELETE` | 7.4 (стр. 30080) | done | crates/uniproxy-acl/src/cond/predefined.rs (PREDEFINED); тест predefined_method_acls_match_only_their_method (crates/uniproxy-acl/tests/cond.rs) |  |
| `METH_GET` | 7.4 (стр. 30081) | done | crates/uniproxy-acl/src/cond.rs (PREDEFINED); тест predefined_acls | тест с заглушками fetch (cond.rs set()), реальные fetch покрыты отдельно |
| `METH_HEAD` | 7.4 (стр. 30082) | done | crates/uniproxy-acl/src/cond/predefined.rs (PREDEFINED); тест predefined_method_acls_match_only_their_method (crates/uniproxy-acl/tests/cond.rs) |  |
| `METH_OPTIONS` | 7.4 (стр. 30083) | done | crates/uniproxy-acl/src/cond.rs (PREDEFINED); тест doc_example_block_request_rules | тест с заглушками fetch (cond.rs set()), реальные fetch покрыты отдельно |
| `METH_POST` | 7.4 (стр. 30084) | done | crates/uniproxy-acl/src/cond.rs (PREDEFINED); тест predefined_acls; тест doc_example_block_request_rules | тест с заглушками fetch (cond.rs set()), реальные fetch покрыты отдельно |
| `METH_PUT` | 7.4 (стр. 30085) | done | crates/uniproxy-acl/src/cond/predefined.rs (PREDEFINED); тест predefined_method_acls_match_only_their_method (crates/uniproxy-acl/tests/cond.rs) |  |
| `METH_TRACE` | 7.4 (стр. 30086) | done | crates/uniproxy-acl/src/cond/predefined.rs (PREDEFINED); тест predefined_method_acls_match_only_their_method (crates/uniproxy-acl/tests/cond.rs) |  |
| `RDP_COOKIE` | 7.4 (стр. 30087) | todo |  |  |
| `REQ_CONTENT` | 7.4 (стр. 30088) | done | crates/uniproxy-acl/src/cond.rs (PREDEFINED); тест predefined_acls |  |
| `TRUE` | 7.4 (стр. 30089) | done | crates/uniproxy-acl/src/cond.rs (PREDEFINED); тест predefined_acls |  |
| `WAIT_END` | 7.4 (стр. 30090) | done | crates/uniproxy-acl/src/cond/predefined.rs; тест wait_end_holds_a_client_until_the_delay_is_over (crates/uniproxy-core/tests/tcp.rs) |  |

## Псевдонимы log-format, % (8.2.6)

Раздел HAProxy: 8.2.6. Ключ категории: `log-alias`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `%o` | 8.2.6 (стр. 31167) | done | crates/uniproxy-rules/src/logfmt/alias.rs (item: %o); тест o_sets_the_flags_of_the_items_after_it (crates/uniproxy-rules/tests/logfmt_alias.rs) |  |
| `%T` | 8.2.6 (стр. 31171) | done | crates/uniproxy-http/src/access_log.rs (AccessInfo::accept_date (дата GMT); тест accept_and_request_dates_in_gmt_and_local_time) |  |
| `%Tl` | 8.2.6 (стр. 31174) | done | crates/uniproxy-http/src/timeline.rs, сдвиг часового пояса из uniproxy_io::utc_offset_secs; тест local_time_uses_the_offset_from_log_info |  |
| `%Ts` | 8.2.6 (стр. 31177) | done | crates/uniproxy-http/src/access_log.rs (AccessInfo::accept_date (секунды); тест accept_and_request_dates_in_gmt_and_local_time) |  |
| `%t` | 8.2.6 (стр. 31180) | done | crates/uniproxy-http/src/timeline.rs, сдвиг часового пояса из uniproxy_io::utc_offset_secs; тест local_time_uses_the_offset_from_log_info |  |
| `%ms` | 8.2.6 (стр. 31183) | done | crates/uniproxy-http/src/access_log.rs (AccessInfo::accept_date (миллисекунды); тест accept_and_request_dates_in_gmt_and_local_time) |  |
| `%tr` | 8.2.6 (стр. 31186) | done | crates/uniproxy-acl/src/ctx.rs (Timers::requested); тесты accept_and_request_dates_in_gmt_and_local_time, the_dates_come_in_three_units |  |
| `%trg` | 8.2.6 (стр. 31189) | done | crates/uniproxy-acl/src/ctx.rs (Timers::requested); тесты accept_and_request_dates_in_gmt_and_local_time, the_dates_come_in_three_units |  |
| `%trl` | 8.2.6 (стр. 31192) | done | crates/uniproxy-acl/src/ctx.rs (Timers::requested); тесты accept_and_request_dates_in_gmt_and_local_time, the_dates_come_in_three_units |  |
| `%Ta` | 8.2.6 (стр. 31197) | done | crates/uniproxy-http/src/timeline.rs, crates/uniproxy/src/tcp_log.rs (times); тесты every_stage_of_a_request_has_its_time, the_times_of_a_connection, the_parts_add_up_to_the_total |  |
| `%Tc` | 8.2.6 (стр. 31200) | done | crates/uniproxy-http/src/timeline.rs, crates/uniproxy/src/tcp_log.rs (times); тесты every_stage_of_a_request_has_its_time, the_times_of_a_connection, the_parts_add_up_to_the_total | повторы на том же сервере входят в Tc, смена сервера начинает отсчёт заново, как в HAProxy |
| `%Td` | 8.2.6 (стр. 31203) | done | crates/uniproxy-http/src/timeline.rs, crates/uniproxy/src/tcp_log.rs (times); тесты every_stage_of_a_request_has_its_time, the_times_of_a_connection, the_parts_add_up_to_the_total |  |
| `%Th` | 8.2.6 (стр. 31206) | done | crates/uniproxy-http/src/timeline.rs, crates/uniproxy/src/tcp_log.rs (times); тесты every_stage_of_a_request_has_its_time, the_times_of_a_connection, the_parts_add_up_to_the_total |  |
| `%Ti` | 8.2.6 (стр. 31209) | done | crates/uniproxy-http/src/timeline.rs, crates/uniproxy/src/tcp_log.rs (times); тесты every_stage_of_a_request_has_its_time, the_times_of_a_connection, the_parts_add_up_to_the_total |  |
| `%Tq` | 8.2.6 (стр. 31212) | done | crates/uniproxy-http/src/timeline.rs, crates/uniproxy/src/tcp_log.rs (times); тесты every_stage_of_a_request_has_its_time, the_times_of_a_connection, the_parts_add_up_to_the_total |  |
| `%TR` | 8.2.6 (стр. 31215) | done | crates/uniproxy-http/src/timeline.rs, crates/uniproxy/src/tcp_log.rs (times); тесты every_stage_of_a_request_has_its_time, the_times_of_a_connection, the_parts_add_up_to_the_total | в HTTP/2 заголовки приходят сразу целиком: 0 |
| `%Tr` | 8.2.6 (стр. 31218) | done | crates/uniproxy-http/src/timeline.rs, crates/uniproxy/src/tcp_log.rs (times); тесты every_stage_of_a_request_has_its_time, the_times_of_a_connection, the_parts_add_up_to_the_total |  |
| `%Tt` | 8.2.6 (стр. 31221) | done | crates/uniproxy-http/src/timeline.rs, crates/uniproxy/src/tcp_log.rs (times); тесты every_stage_of_a_request_has_its_time, the_times_of_a_connection, the_parts_add_up_to_the_total |  |
| `%Tu` | 8.2.6 (стр. 31224) | done | crates/uniproxy-http/src/timeline.rs, crates/uniproxy/src/tcp_log.rs (times); тесты every_stage_of_a_request_has_its_time, the_times_of_a_connection, the_parts_add_up_to_the_total |  |
| `%Tw` | 8.2.6 (стр. 31227) | done | crates/uniproxy-http/src/timeline.rs, crates/uniproxy/src/tcp_log.rs (times); тесты a_request_that_waits_in_the_queue_says_how_long_and_behind_how_many, the_times_of_a_connection |  |
| `%B` | 8.2.6 (стр. 31232) | done | crates/uniproxy-http/src/access_log.rs (AccessInfo::bytes_read (байты, отданные клиенту); тест names_ids_and_counters) |  |
| `%CC` | 8.2.6 (стр. 31235) | partial | crates/uniproxy-rules/src/logfmt/alias.rs (ReqCookie); тест cookies_are_captured_strings_or_nothing (crates/uniproxy-rules/tests/logfmt_alias.rs) | захват cookie в конфигурации не реализован: журнал пишет - |
| `%CS` | 8.2.6 (стр. 31237) | partial | crates/uniproxy-rules/src/logfmt/alias.rs (RespCookie); тест cookies_are_captured_strings_or_nothing (crates/uniproxy-rules/tests/logfmt_alias.rs) | захват cookie в конфигурации не реализован: журнал пишет - |
| `%H` | 8.2.6 (стр. 31239) | done | crates/uniproxy-http/src/access_log.rs; тест the_log_line_of_a_tls_request_has_the_facts_of_its_connection |  |
| `%HM` | 8.2.6 (стр. 31242) | done | crates/uniproxy-http/src/access_log.rs (AccessInfo::method; тест request_aliases_split_the_request_target) |  |
| `%HP` | 8.2.6 (стр. 31245) | done | crates/uniproxy-http/src/access_log.rs (AccessInfo::uri (путь); тест request_aliases_split_the_request_target) |  |
| `%HPO` | 8.2.6 (стр. 31247) | done | crates/uniproxy-http/src/access_log.rs (AccessInfo::uri (путь без префикса); тест request_aliases_split_the_request_target) |  |
| `%HQ` | 8.2.6 (стр. 31249) | done | crates/uniproxy-http/src/access_log.rs (AccessInfo::uri (запрос); тест request_query_without_question_mark_is_empty) |  |
| `%HU` | 8.2.6 (стр. 31252) | done | crates/uniproxy-http/src/access_log.rs (AccessInfo::uri; тест request_aliases_split_the_request_target) |  |
| `%HV` | 8.2.6 (стр. 31254) | done | crates/uniproxy-http/src/access_log.rs (AccessInfo::http_version; тест request_aliases_split_the_request_target) |  |
| `%ID` | 8.2.6 (стр. 31257) | done | crates/uniproxy-rules/src/logfmt/alias.rs (%ID); crates/uniproxy-http/src/access_log.rs (AccessInfo::unique_id); тест unique_id_is_the_id_of_the_request_or_nothing (crates/uniproxy-rules/tests/logfmt_alias.rs) |  |
| `%ST` | 8.2.6 (стр. 31260) | done | crates/uniproxy-http/src/access_log.rs (AccessInfo::status (код ответа); тест names_ids_and_counters) |  |
| `%U` | 8.2.6 (стр. 31263) | done | crates/uniproxy-http/src/access_log.rs; тест the_log_has_the_bytes_received_the_variables_and_the_stick_counters |  |
| `%ac` | 8.2.6 (стр. 31266) | done | crates/uniproxy-http/src/access_log.rs (AccessInfo::actconn (HTTP и TCP); тест names_ids_and_counters) |  |
| `%b` | 8.2.6 (стр. 31269) | done | crates/uniproxy-http/src/access_log.rs (AccessInfo::backend_name; тест names_ids_and_counters) |  |
| `%bc` | 8.2.6 (стр. 31272) | done | crates/uniproxy-http/src/access_log.rs; тесты a_request_that_waits_in_the_queue_says_how_long_and_behind_how_many, the_times_of_a_connection |  |
| `%bi` | 8.2.6 (стр. 31275) | done | crates/uniproxy-http/src/access_log.rs (backend_addr); тест a_line_knows_the_connection_to_the_server |  |
| `%bp` | 8.2.6 (стр. 31278) | done | crates/uniproxy-http/src/access_log.rs (backend_addr); тест a_line_knows_the_connection_to_the_server |  |
| `%bq` | 8.2.6 (стр. 31281) | done | crates/uniproxy-core/src/lb/queue.rs (in_line); тесты a_request_that_waits_in_the_queue_says_how_long_and_behind_how_many, the_times_of_a_connection |  |
| `%ci` | 8.2.6 (стр. 31284) | done | crates/uniproxy-http/src/access_log.rs (AccessInfo::client_addr; тест connection_aliases_print_addresses_and_ports) |  |
| `%cp` | 8.2.6 (стр. 31287) | done | crates/uniproxy-http/src/access_log.rs (AccessInfo::client_addr; тест connection_aliases_print_addresses_and_ports) |  |
| `%f` | 8.2.6 (стр. 31290) | partial | crates/uniproxy-http/src/access_log.rs (AccessInfo::frontend_name (подставляется http или https); тест names_ids_and_counters) | имя listener не выводится: вместо него http или https |
| `%fc` | 8.2.6 (стр. 31293) | done | crates/uniproxy-http/src/access_log.rs (AccessInfo::feconn (HTTP); тест names_ids_and_counters) |  |
| `%fi` | 8.2.6 (стр. 31296) | done | crates/uniproxy-http/src/access_log.rs (AccessInfo::frontend_addr (адрес listener); тест client_and_frontend_aliases) |  |
| `%fp` | 8.2.6 (стр. 31299) | done | crates/uniproxy-http/src/access_log.rs (AccessInfo::frontend_addr (адрес listener); тест client_and_frontend_aliases) |  |
| `%ft` | 8.2.6 (стр. 31302) | partial | crates/uniproxy-http/src/access_log.rs (AccessInfo::frontend_name и frontend_ssl; тест tls_aliases_and_the_tls_frontend_suffix) | зависит от %f: имя фронтенда не настоящее |
| `%lc` | 8.2.6 (стр. 31304) | todo |  |  |
| `%hr` | 8.2.6 (стр. 31306) | done | crates/uniproxy-rules/src/logfmt/alias.rs (captures); тесты request_and_response_header_captures_are_cut_to_their_length, what_the_rules_capture_is_there_until_the_log_line |  |
| `%hrl` | 8.2.6 (стр. 31308) | done | crates/uniproxy-rules/src/logfmt/alias.rs (captures); тесты request_and_response_header_captures_are_cut_to_their_length, what_the_rules_capture_is_there_until_the_log_line |  |
| `%hs` | 8.2.6 (стр. 31311) | done | crates/uniproxy-rules/src/logfmt/alias.rs (captures); тесты request_and_response_header_captures_are_cut_to_their_length, what_the_rules_capture_is_there_until_the_log_line |  |
| `%hsl` | 8.2.6 (стр. 31313) | done | crates/uniproxy-rules/src/logfmt/alias.rs (captures); тесты request_and_response_header_captures_are_cut_to_their_length, what_the_rules_capture_is_there_until_the_log_line |  |
| `%OG` | 8.2.6 (стр. 31316) | partial | crates/uniproxy-http/src/access_log.rs (AccessInfo::log_origin); тест log_origin_and_hostname (crates/uniproxy-rules/tests/logfmt_alias.rs) | всегда txn_close; HAProxy пишет место: sess_error, txn_request, txn_response и др. |
| `%pid` | 8.2.6 (стр. 31318) | done | crates/uniproxy-http/src/access_log.rs (AccessInfo::pid; тест names_ids_and_counters) |  |
| `%r` | 8.2.6 (стр. 31321) | done | crates/uniproxy-http/src/access_log.rs (AccessInfo::method, uri и http_version; тест request_aliases_split_the_request_target) |  |
| `%rc` | 8.2.6 (стр. 31323) | done | crates/uniproxy-http/src/access_log.rs (AccessInfo::retries; тест redispatch_prefixes_retries_with_plus) |  |
| `%rt` | 8.2.6 (стр. 31326) | done | crates/uniproxy-http/src/service.rs (Worker::number); тест every_request_has_a_number_of_its_own | номер свой у каждого запроса процесса, но не подряд: потоки считают отдельно, чтобы не делить счётчик; в журнале TCP его нет |
| `%s` | 8.2.6 (стр. 31329) | done | crates/uniproxy-http/src/access_log.rs (AccessInfo::server_name; тест names_ids_and_counters) |  |
| `%sc` | 8.2.6 (стр. 31332) | done | crates/uniproxy-http/src/access_log.rs; тесты a_request_that_waits_in_the_queue_says_how_long_and_behind_how_many, the_times_of_a_connection |  |
| `%si` | 8.2.6 (стр. 31334) | done | crates/uniproxy-http/src/access_log.rs (AccessInfo::server_addr; тест connection_aliases_print_addresses_and_ports) |  |
| `%sp` | 8.2.6 (стр. 31337) | done | crates/uniproxy-http/src/access_log.rs (AccessInfo::server_addr; тест connection_aliases_print_addresses_and_ports) |  |
| `%sq` | 8.2.6 (стр. 31340) | done | crates/uniproxy-core/src/lb/queue.rs (in_line); тесты a_request_that_waits_in_the_queue_says_how_long_and_behind_how_many, the_times_of_a_connection |  |
| `%sslc` | 8.2.6 (стр. 31343) | done | crates/uniproxy-rules/src/logfmt/alias.rs (sslc); crates/uniproxy-http/src/access_log.rs (AccessInfo::ssl_cipher из ClientConn::session); тест ssl_cipher_and_version_of_the_client_connection (crates/uniproxy-rules/tests/logfmt_alias.rs) | тест только формата логфмта |
| `%sslv` | 8.2.6 (стр. 31346) | done | crates/uniproxy-rules/src/logfmt/alias.rs (sslv); crates/uniproxy-http/src/access_log.rs (AccessInfo::ssl_version из ClientConn::session); тест ssl_cipher_and_version_of_the_client_connection (crates/uniproxy-rules/tests/logfmt_alias.rs) | тест только формата логфмта |
| `%ts` | 8.2.6 (стр. 31349) | partial | crates/uniproxy-http/src/access_log.rs (AccessInfo::term_state (ex.term); тест termination_states_and_cookies) | выставляются часть кодов завершения (PR, sQ, SC, CD, --); остальные коды HAProxy не выставляются |
| `%tsc` | 8.2.6 (стр. 31352) | partial | crates/uniproxy-http/src/access_log.rs (AccessInfo::term_state; тест termination_states_and_cookies) | вторая пара (cookie) всегда -- |

## Фильтры (9.x)

Раздел HAProxy: 9.x. Ключ категории: `filter`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `filter trace` | 9.x (стр. 32472) | todo |  |  |
| `filter-config trace` | 9.x (стр. 32474) | todo |  |  |
| `filter comp-req` | 9.x (стр. 32518) | todo |  |  |
| `filter comp-res` | 9.x (стр. 32522) | todo |  |  |
| `filter compression` | 9.x (стр. 32526) | todo |  |  |
| `filter-config http-comp-req` | 9.x (стр. 32531) | todo |  |  |
| `filter-config http-comp-res` | 9.x (стр. 32532) | todo |  |  |
| `filter decomp-req` | 9.x (стр. 32563) | todo |  |  |
| `filter decomp-res` | 9.x (стр. 32571) | todo |  |  |
| `filter-config decomp-req` | 9.x (стр. 32579) | todo |  |  |
| `filter-config decomp-res` | 9.x (стр. 32584) | todo |  |  |
| `filter spoe` | 9.x (стр. 32593) | todo |  |  |
| `filter-config spoe` | 9.x (стр. 32606) | todo |  |  |
| `filter cache` | 9.x (стр. 32635) | todo |  |  |
| `filter-config cache-store` | 9.x (стр. 32652) | todo |  |  |
| `filter fcgi-app` | 9.x (стр. 32667) | todo |  |  |
| `filter-config fcgi` | 9.x (стр. 32683) | todo |  |  |
| `filter bwlim-in` | 9.x (стр. 32708) | done | блок bandwidth (upload): crates/uniproxy-config/src/decode/bandwidth.rs; импорт crates/uniproxy-import/src/interp/bandwidth.rs, routes/bandwidth.rs; тесты: uniproxy-import/tests/bandwidth.rs, an_upload_takes_its_time_and_so_do_many_small_ones | table задаёт только период; счётчик лимита свой, в stick-таблице он не виден. Порядок фильтров не важен: сжатый ответ считается сжатым |
| `filter bwlim-out` | 9.x (стр. 32709) | done | блок bandwidth (download): те же файлы; тесты: a_download_takes_its_time_and_its_head_does_not, clients_with_one_key_share_what_there_is, the_cache_is_not_a_way_around | как у filter bwlim-in |
| `filter-config bwlim-in` | 9.x (стр. 32712) | done | crates/uniproxy-import/src/interp/bandwidth.rs; тест the_new_syntax_is_off_until_it_is_enabled | без enabled не переносится, с предупреждением; filter-enable и filter-sequence не поддержаны |
| `filter-config bwlim-out` | 9.x (стр. 32713) | done | то же, что filter-config bwlim-in | как purge server, для всех серверов бэкенда |

## FastCGI-приложения (10.x)

Раздел HAProxy: 10.x. Ключ категории: `fcgi`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `fcgi-app` | 10.x (стр. 32857) | done | fastcgi_apps -> crates/uniproxy-http/src/fastcgi/, crates/uniproxy-fcgi; импорт: crates/uniproxy-import/src/fcgi.rs; тест a_request_becomes_parameters_and_the_answer_http (crates/uniproxy-http/tests/fastcgi.rs) |  |
| `acl` | 10.x (стр. 32861) | done | fastcgi_apps.<имя>.acls; тест parameters_and_headers_of_the_configuration (crates/uniproxy-http/tests/fastcgi.rs) |  |
| `docroot` | 10.x (стр. 32870) | done | fastcgi_apps.<имя>.docroot; тест a_request_becomes_parameters_and_the_answer_http (crates/uniproxy-http/tests/fastcgi.rs) |  |
| `index` | 10.x (стр. 32875) | done | fastcgi_apps.<имя>.index; тест the_script_the_path_info_and_the_index (crates/uniproxy-http/tests/fastcgi.rs) |  |
| `log-stderr` | 10.x (стр. 32883) | partial | fastcgi_apps.<имя>.log_stderr; тест stderr_goes_to_the_operator_when_asked (crates/uniproxy-http/tests/fastcgi.rs) | строки идут в сообщения прокси; своей цели (адрес, формат, уровень) у них нет |
| `pass-header` | 10.x (стр. 32891) | done | fastcgi_apps.<имя>.pass_header; тест parameters_and_headers_of_the_configuration (crates/uniproxy-http/tests/fastcgi.rs) | Proxy не передаётся никогда (httpoxy) |
| `path-info` | 10.x (стр. 32904) | done | fastcgi_apps.<имя>.path_info; тест the_script_the_path_info_and_the_index (crates/uniproxy-http/tests/fastcgi.rs) |  |
| `option get-values` | 10.x (стр. 32925) | replaced | пул соединений на поток, один запрос на соединение -> crates/uniproxy-http/src/fastcgi/call.rs | спрашивать приложение о мультиплексировании незачем: оно не используется |
| `option keep-conn` | 10.x (стр. 32949) | done | fastcgi_apps.<имя>.keep_conn; тесты connections_carry_one_request_after_another, without_keep_conn_every_request_has_its_own_connection (crates/uniproxy-http/tests/fastcgi.rs) |  |
| `option max-reqs` | 10.x (стр. 32957) | replaced | пул соединений на поток, один запрос на соединение; max_connections у сервера | как значение HAProxy по умолчанию (1); PHP-FPM больше не умеет |
| `option mpxs-conns` | 10.x (стр. 32966) | replaced | пул соединений на поток, один запрос на соединение | по умолчанию выключено и в HAProxy |
| `set-param` | 10.x (стр. 32973) | done | fastcgi_apps.<имя>.set_param; тест parameters_and_headers_of_the_configuration (crates/uniproxy-http/tests/fastcgi.rs) |  |
| `use-fcgi-app` | 10.x (стр. 32993) | done | fastcgi: <имя> на маршруте или сайте; тесты applications_are_named_once_and_their_mistakes_are_told (crates/uniproxy-http/tests/fastcgi.rs), a_php_backend_becomes_a_route_that_names_the_application (crates/uniproxy-import/tests/fcgi.rs) |  |

## Параметры FastCGI по умолчанию (10.2)

Раздел HAProxy: 10.2. Ключ категории: `fcgi-param`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `AUTH_TYPE` | 10.2 (стр. 33049) | done | crates/uniproxy-fcgi/src/params.rs (write_defaults); тест the_user_is_one_whose_password_was_checked (crates/uniproxy-http/tests/fastcgi.rs) | только когда прокси проверил пароль |
| `CONTENT_LENGTH` | 10.2 (стр. 33054) | done | crates/uniproxy-fcgi/src/params.rs (write_defaults); тест a_body_arrives_with_its_length (crates/uniproxy-http/tests/fastcgi.rs) |  |
| `CONTENT_TYPE` | 10.2 (стр. 33060) | done | crates/uniproxy-fcgi/src/params.rs (write_defaults); тест a_body_arrives_with_its_length (crates/uniproxy-http/tests/fastcgi.rs) |  |
| `DOCUMENT_ROOT` | 10.2 (стр. 33064) | done | crates/uniproxy-fcgi/src/params.rs (write_defaults); тест a_request_becomes_parameters_and_the_answer_http (crates/uniproxy-http/tests/fastcgi.rs) |  |
| `GATEWAY_INTERFACE` | 10.2 (стр. 33069) | done | crates/uniproxy-fcgi/src/params.rs (write_defaults); тест a_request_becomes_parameters_and_the_answer_http (crates/uniproxy-http/tests/fastcgi.rs) |  |
| `PATH_INFO` | 10.2 (стр. 33074) | done | crates/uniproxy-fcgi/src/params.rs (write_defaults); тест the_script_the_path_info_and_the_index (crates/uniproxy-http/tests/fastcgi.rs) |  |
| `PATH_TRANSLATED` | 10.2 (стр. 33080) | done | crates/uniproxy-fcgi/src/params.rs (write_defaults); тест the_script_the_path_info_and_the_index (crates/uniproxy-http/tests/fastcgi.rs) |  |
| `QUERY_STRING` | 10.2 (стр. 33086) | done | crates/uniproxy-fcgi/src/params.rs (write_defaults); тест a_request_becomes_parameters_and_the_answer_http (crates/uniproxy-http/tests/fastcgi.rs) |  |
| `REMOTE_ADDR` | 10.2 (стр. 33090) | done | crates/uniproxy-fcgi/src/params.rs (write_defaults); тест a_request_becomes_parameters_and_the_answer_http (crates/uniproxy-http/tests/fastcgi.rs) |  |
| `REMOTE_USER` | 10.2 (стр. 33094) | done | crates/uniproxy-fcgi/src/params.rs (write_defaults); тест the_user_is_one_whose_password_was_checked (crates/uniproxy-http/tests/fastcgi.rs) | только когда прокси проверил пароль; HAProxy передаёт имя без проверки |
| `REQUEST_METHOD` | 10.2 (стр. 33098) | done | crates/uniproxy-fcgi/src/params.rs (write_defaults); тест a_request_becomes_parameters_and_the_answer_http (crates/uniproxy-http/tests/fastcgi.rs) |  |
| `REQUEST_URI` | 10.2 (стр. 33102) | done | crates/uniproxy-fcgi/src/params.rs (write_defaults); тест a_request_becomes_parameters_and_the_answer_http (crates/uniproxy-http/tests/fastcgi.rs) |  |
| `SCRIPT_FILENAME` | 10.2 (стр. 33105) | done | crates/uniproxy-fcgi/src/params.rs (write_defaults); тест a_request_becomes_parameters_and_the_answer_http (crates/uniproxy-http/tests/fastcgi.rs) |  |
| `SCRIPT_NAME` | 10.2 (стр. 33109) | done | crates/uniproxy-fcgi/src/params.rs (write_defaults); тест a_request_becomes_parameters_and_the_answer_http (crates/uniproxy-http/tests/fastcgi.rs) |  |
| `SERVER_NAME` | 10.2 (стр. 33115) | done | crates/uniproxy-fcgi/src/params.rs (write_defaults); тест a_request_becomes_parameters_and_the_answer_http (crates/uniproxy-http/tests/fastcgi.rs) | без порта (RFC 3875); HAProxy передаёт Host целиком |
| `SERVER_PORT` | 10.2 (стр. 33122) | done | crates/uniproxy-fcgi/src/params.rs (write_defaults); тест the_cgi_variables_of_a_php_request_are_all_there (crates/uniproxy-fcgi/tests/params.rs) |  |
| `SERVER_PROTOCOL` | 10.2 (стр. 33127) | done | crates/uniproxy-fcgi/src/params.rs (write_defaults); тест a_request_becomes_parameters_and_the_answer_http (crates/uniproxy-http/tests/fastcgi.rs) |  |
| `SERVER_SOFTWARE` | 10.2 (стр. 33130) | done | crates/uniproxy-fcgi/src/params.rs (write_defaults); тест the_cgi_variables_of_a_php_request_are_all_there (crates/uniproxy-fcgi/tests/params.rs) |  |
| `HTTPS` | 10.2 (стр. 33134) | done | crates/uniproxy-fcgi/src/params.rs (write_defaults); тест the_cgi_variables_of_a_php_request_are_all_there (crates/uniproxy-fcgi/tests/params.rs) |  |

## Stick-таблицы (11.1)

Раздел HAProxy: 11.1. Ключ категории: `stick-table`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `stick-table` | 11.1 (стр. 33231) | done | stick_tables: -> crates/uniproxy-core/src/stick/state.rs; тест stick_tables_track_and_limit_like_haproxy |  |
| `table` | 11.1 (стр. 33237) | replaced | stick_tables: -> crates/uniproxy-core/src/stick/state.rs; тест stick_tables_track_and_limit_like_haproxy | таблицы задаются в stick_tables, а не секцией backend |
| `type` | 11.1 (стр. 33242) | done | stick_tables: -> crates/uniproxy-core/src/stick/state.rs; тест stick_tables_track_and_limit_like_haproxy |  |
| `ip` | 11.1 (стр. 33246) | done | stick_tables, crates/uniproxy-stick; тест stick_tables_track_and_limit_like_haproxy |  |
| `ipv4` | 11.1 (стр. 33253) | partial | crates/uniproxy-stick/src/key.rs (ключ IPv4); тест ipv4_key_is_four_bytes_and_ipv6_table_maps_it | модель и тесты; правила используют её (sc*_*, src_*, table_*), сквозного теста нет |
| `ipv6` | 11.1 (стр. 33258) | partial | crates/uniproxy-stick/src/key.rs (ключ IPv6); тест ipv4_key_is_four_bytes_and_ipv6_table_maps_it | модель и тесты; правила используют её (sc*_*, src_*, table_*), сквозного теста нет |
| `integer` | 11.1 (стр. 33263) | partial | crates/uniproxy-stick/src/key.rs (целый ключ); тест integer_keys_are_exact | модель и тесты; правила используют её (sc*_*, src_*, table_*), сквозного теста нет |
| `string` | 11.1 (стр. 33267) | partial | crates/uniproxy-stick/src/key.rs (строковый ключ); тест string_keys_stop_at_nul_and_truncate_to_len_minus_one | модель и тесты; правила используют её (sc*_*, src_*, table_*), сквозного теста нет |
| `binary` | 11.1 (стр. 33277) | partial | crates/uniproxy-stick/src/key.rs (двоичный ключ); тест binary_keys_pad_short_input_and_cut_long_input | модель и тесты; правила используют её (sc*_*, src_*, table_*), сквозного теста нет |
| `size` | 11.1 (стр. 33287) | done | stick_tables, crates/uniproxy-stick; тест stick_tables_track_and_limit_like_haproxy |  |
| `expire` | 11.1 (стр. 33295) | done | stick_tables, crates/uniproxy-stick; тест stick_tables_track_and_limit_like_haproxy |  |
| `brates-factor` | 11.1 (стр. 33308) | partial | загрузка: неизвестный ключ; импорт: interp/stick_table.rs — ошибка | не переносится |
| `nopurge` | 11.1 (стр. 33316) | partial | crates/uniproxy-stick/src/schema.rs (nopurge); тестов поведения нет | модель и тесты; правила используют её (sc*_*, src_*, table_*), сквозного теста нет |
| `recv-only` | 11.1 (стр. 33328) | partial | crates/uniproxy-config/src/decode/stick.rs (recv_only); crates/uniproxy/src/peers/mirror.rs (push_local); тесты recv_only_is_a_stick_table_option_that_needs_peers, recv_only_on_a_table_with_peers_is_kept | локальные изменения не отправляются; conn_cur от других не принимается (в HAProxy с recv-only принимается) |
| `peers` | 11.1 (стр. 33340) | partial | crates/uniproxy-config/src/decode/stick.rs (PeersRef); crates/uniproxy/src/peers/mirror.rs; тесты a_stick_table_takes_the_peers_section_it_syncs_with, a_reference_to_an_undeclared_section_is_an_error_at_its_place; импорт: routes/stick.rs; тест a_stick_table_with_peers_keeps_its_section | ссылка на секцию; имена таблиц общие, без пространства имён секции как в HAProxy |
| `srvkey` | 11.1 (стр. 33348) | partial | импорт: interp/stick_table.rs — ошибка; загрузка: неизвестный ключ | server_key не поддержан |
| `store` | 11.1 (стр. 33359) | done | stick_tables: -> crates/uniproxy-core/src/stick/state.rs; тест stick_tables_track_and_limit_like_haproxy |  |
| `write-to` | 11.1 (стр. 33376) | partial | импорт: interp/stick_table.rs — ошибка; загрузка: неизвестный ключ | не переносится: нужна вторая таблица для записи |
| `bytes_in_cnt` | 11.1 (стр. 33402) | done | crates/uniproxy-core/src/tcp.rs (байты по мере движения); тесты crates/uniproxy-core/tests/tcp_stick.rs: bytes_both_ways_are_counted_while_the_connection_runs; crates/uniproxy-http/tests/stick_counters.rs: http_counters_match_the_traffic_on_the_wire | для TCP байты видны по мере движения, как в HAProxy; для HTTP они попадают в запись по завершении запроса, а не на каждом куске |
| `bytes_in_rate` | 11.1 (стр. 33410) | partial | crates/uniproxy-stick/src/table.rs (bytes_in_rate); тест steady_100_per_second_reads_100 | модель и тесты; правила используют её (sc*_*, src_*, table_*), сквозного теста нет |
| `bytes_out_cnt` | 11.1 (стр. 33423) | done | crates/uniproxy-core/src/tcp.rs (байты по мере движения); тесты crates/uniproxy-core/tests/tcp_stick.rs: bytes_both_ways_are_counted_while_the_connection_runs; crates/uniproxy-http/tests/stick_counters.rs: http_counters_match_the_traffic_on_the_wire | для TCP байты видны по мере движения, как в HAProxy; для HTTP они попадают в запись по завершении запроса, а не на каждом куске |
| `bytes_out_rate` | 11.1 (стр. 33431) | partial | crates/uniproxy-stick/src/table.rs (bytes_out_rate); тест steady_100_per_second_reads_100 | модель и тесты; правила используют её (sc*_*, src_*, table_*), сквозного теста нет |
| `conn_cnt` | 11.1 (стр. 33444) | done | stick_tables, crates/uniproxy-core/src/stick/state.rs; тесты crates/uniproxy-core/tests/tcp_stick.rs: a_limit_of_open_connections_per_source_lets_the_third_in_after_one_leaves, many_connections_at_once_from_several_threads_give_back_every_count; crates/uniproxy-http/tests/stick_counters.rs: http_counters_match_the_traffic_on_the_wire; crates/uniproxy/tests/tcp_stick.rs: a_tcp_listener_and_a_site_share_one_table |  |
| `conn_cur` | 11.1 (стр. 33450) | done | crates/uniproxy-core/src/stick/state.rs; тесты crates/uniproxy-core/tests/tcp_stick.rs: a_limit_of_open_connections_per_source_lets_the_third_in_after_one_leaves, bytes_both_ways_are_counted_while_the_connection_runs; crates/uniproxy-http/tests/stick_counters.rs: http_counters_match_the_traffic_on_the_wire |  |
| `conn_rate` | 11.1 (стр. 33462) | done | crates/uniproxy-core/src/stick/state.rs; тест crates/uniproxy-core/tests/tcp_stick.rs: a_rate_limit_refuses_the_connection_that_goes_over_it |  |
| `glitch_cnt` | 11.1 (стр. 33471) | done | crates/uniproxy-http/src/mux/client.rs (heard_glitches), crates/uniproxy-stick/src/data.rs; тест crates/uniproxy-http/tests/front_rules.rs: a_client_that_goes_against_the_protocol_is_known_when_it_comes_again | ошибки клиентов HTTP/2 и HTTP/3; ошибочное сообщение HTTP/1.1 сразу закрывает соединение и считается в http_err_cnt |
| `glitch_rate` | 11.1 (стр. 33480) | done | crates/uniproxy-http/src/mux/client.rs (heard_glitches), crates/uniproxy-stick/src/data.rs; тест crates/uniproxy-http/tests/front_rules.rs: a_client_that_goes_against_the_protocol_is_known_when_it_comes_again | ошибки клиентов HTTP/2 и HTTP/3; ошибочное сообщение HTTP/1.1 сразу закрывает соединение и считается в http_err_cnt |
| `gpc` | 11.1 (стр. 33489) | partial | crates/uniproxy-stick/src/data.rs (Gpc1, Gpc1Rate, Gpc, GpcRate); тест gpc_actions_increment_counter_and_rate_then_clear_counter | модель и тесты; правила используют её (sc*_*, src_*, table_*), сквозного теста нет |
| `gpc_rate` | 11.1 (стр. 33506) | partial | crates/uniproxy-stick/src/data.rs (Gpc1, Gpc1Rate, Gpc, GpcRate); тест gpc_actions_increment_counter_and_rate_then_clear_counter | модель и тесты; правила используют её (sc*_*, src_*, table_*), сквозного теста нет |
| `gpc0` | 11.1 (стр. 33527) | done | stick_tables, crates/uniproxy-core/src/stick/state.rs; тест crates/uniproxy-core/tests/tcp_stick.rs: a_counter_set_in_session_is_read_in_content |  |
| `gpc0_rate` | 11.1 (стр. 33534) | partial | crates/uniproxy-stick/src/freq.rs; тест steady_100_per_second_reads_100 | модель и тесты; правила используют её (sc*_*, src_*, table_*), сквозного теста нет |
| `gpc1` | 11.1 (стр. 33543) | partial | crates/uniproxy-stick/src/data.rs (Gpc1, Gpc1Rate, Gpc, GpcRate); тест gpc_actions_increment_counter_and_rate_then_clear_counter | модель и тесты; правила используют её (sc*_*, src_*, table_*), сквозного теста нет |
| `gpc1_rate` | 11.1 (стр. 33550) | partial | crates/uniproxy-stick/src/data.rs (Gpc1, Gpc1Rate, Gpc, GpcRate); тест gpc_actions_increment_counter_and_rate_then_clear_counter | модель и тесты; правила используют её (sc*_*, src_*, table_*), сквозного теста нет |
| `gpt` | 11.1 (стр. 33559) | partial | crates/uniproxy-stick/src/data.rs (Gpt, Gpt0); тест gpt0_is_set_and_read | модель и тесты; правила используют её (sc*_*, src_*, table_*), сквозного теста нет |
| `gpt0` | 11.1 (стр. 33577) | partial | crates/uniproxy-stick/src/data.rs (Gpt, Gpt0); тест gpt0_is_set_and_read | модель и тесты; правила используют её (sc*_*, src_*, table_*), сквозного теста нет |
| `http_req_cnt` | 11.1 (стр. 33584) | done | crates/uniproxy-core/src/stick/state.rs; тест crates/uniproxy-http/tests/stick_counters.rs: http_counters_match_the_traffic_on_the_wire; crates/uniproxy/tests/tcp_stick.rs: a_tcp_listener_and_a_site_share_one_table |  |
| `http_req_rate` | 11.1 (стр. 33591) | done | stick_tables, crates/uniproxy-stick; тест stick_tables_track_and_limit_like_haproxy |  |
| `http_err_cnt` | 11.1 (стр. 33601) | done | stick_tables, crates/uniproxy-stick; тест stick_tables_track_and_limit_like_haproxy |  |
| `http_err_rate` | 11.1 (стр. 33610) | partial | crates/uniproxy-stick/src/data.rs; тест session_http_glitch_counters_bump_count_and_rate_together | модель и тесты; правила используют её (sc*_*, src_*, table_*), сквозного теста нет |
| `http_fail_cnt` | 11.1 (стр. 33618) | done | crates/uniproxy-core/src/stick/count.rs; тест crates/uniproxy-http/tests/stick_counters.rs: http_counters_match_the_traffic_on_the_wire |  |
| `http_fail_rate` | 11.1 (стр. 33626) | partial | crates/uniproxy-stick/src/data.rs; тест session_http_glitch_counters_bump_count_and_rate_together | модель и тесты; правила используют её (sc*_*, src_*, table_*), сквозного теста нет |
| `server_id` | 11.1 (стр. 33635) | partial | crates/uniproxy-stick/src/data.rs (ServerId); тест server_id_is_signed_and_set_by_name | модель и тесты; правила используют её (sc*_*, src_*, table_*), сквозного теста нет |
| `sess_cnt` | 11.1 (стр. 33646) | done | crates/uniproxy-core/src/stick/state.rs (session_started); тесты crates/uniproxy-core/tests/tcp_stick.rs: many_connections_at_once_from_several_threads_give_back_every_count; crates/uniproxy-http/tests/front_rules.rs: the_entry_of_a_connection_counts_its_requests | считается для записей, поставленных в connection и session, как HAProxy (session_count_new) |
| `sess_rate` | 11.1 (стр. 33652) | done | crates/uniproxy-core/src/stick/state.rs (session_started); тест crates/uniproxy-http/tests/front_rules.rs: the_entry_of_a_connection_counts_its_requests |  |

## Секция peers (11.2)

Раздел HAProxy: 11.2. Ключ категории: `peers`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `peers` | 11.2 (стр. 33701) | partial | config: crates/uniproxy-config/src/decode/peers.rs, model/peers.rs; запуск: crates/uniproxy/src/peers/ (mod, hub, link, mirror, tls); импорт: crates/uniproxy-import/src/peers.rs; тесты: uniproxy-config tests/peers.rs (a_peers_section_takes_its_members_in_order), uniproxy tests/peers.rs (counters_are_seen_on_the_other_proxy_and_come_back_after_a_restart, counters_survive_a_reload_without_the_other_proxy, over_tls_the_counters_replicate_and_a_plain_stranger_gets_no_session, garbage_and_strangers_on_the_peers_port_do_not_harm_the_table), uniproxy-import tests/peers.rs (a_peers_section_becomes_peers_with_its_local_member) | секция, члены, TLS со взаимной проверкой, reload-передача таблицы, одна сессия на пару машин; shards, table, disabled, default-bind, default-server, log и show peers не сделаны (ошибка загрузки или импорта); адрес только IP |
| `bind` | 11.2 (стр. 33705) | done | crates/uniproxy-import/src/peers.rs (directive bind); локальный член слушает на адресе bind или своей строки: crates/uniproxy/src/peers/mod.rs (Peers::build); тест the_local_member_can_take_the_bind_address | одна строка bind на секцию |
| `disabled` | 11.2 (стр. 33710) | partial | импорт: crates/uniproxy-import/src/peers.rs — ошибка | отключить секцию нельзя: уберите её и ссылки из stick-table |
| `default-bind` | 11.2 (стр. 33715) | partial | импорт: crates/uniproxy-import/src/peers.rs — ошибка | не переносится; задайте адрес в bind |
| `default-server` | 11.2 (стр. 33718) | partial | импорт: crates/uniproxy-import/src/peers.rs — ошибка | не переносится; задайте адрес в peer |
| `enabled` | 11.2 (стр. 33731) | partial | crates/uniproxy-import/src/peers.rs (enabled принимается) | секции включены по умолчанию; строки нет тестов |
| `log` | 11.2 (стр. 33735) | partial | импорт: crates/uniproxy-import/src/peers.rs — ошибка | журнала секции peers нет |
| `peer` | 11.2 (стр. 33741) | partial | crates/uniproxy-config/src/decode/peers.rs (decode_members); импорт: crates/uniproxy-import/src/peers.rs; тесты a_peers_section_takes_its_members_in_order, a_member_given_by_a_host_name_is_followed (uniproxy tests/peers_bulk.rs) | адрес IP:порт или имя:порт (имя ищется при старте и при каждом переподключении, все адреса по очереди); параметры строки (ssl, shard, check) — ошибка |
| `server` | 11.2 (стр. 33765) | partial | импорт: crates/uniproxy-import/src/peers.rs (server = peer); тест the_local_member_can_take_the_bind_address | как peer; параметры строки — ошибка |
| `shards` | 11.2 (стр. 33803) | done | crates/uniproxy-peers/src/shard.rs (xxh64, shard_of; тест matches_haproxy_xxhash — значения из xxhash.h HAProxy), store.rs (shard_of), session/send.rs (update_frame), session/receive.rs (shard по hello); config decode/peers.rs; импорт peers.rs; тест an_entry_goes_only_to_the_members_of_its_shard (crates/uniproxy/tests/peers_shards.rs); тест shards_and_a_member_shard_become_the_shards_of_the_output (crates/uniproxy-import/tests/peers.rs) | хеш и распределение как в HAProxy (stktable_get_key_shard, seed = XXH64(имя таблицы)); сверка с C — тест matches_haproxy_xxhash |
| `table` | 11.2 (стр. 33811) | partial | импорт: crates/uniproxy-import/src/peers.rs — ошибка | таблица объявляется stick-table с peers: <секция> |

## Секция traces (12.1)

Раздел HAProxy: 12.1. Ключ категории: `traces`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `traces` | 12.1 (стр. 33884) | todo |  |  |
| `trace` | 12.1 (стр. 33889) | todo |  |  |

## Секция userlist (12.2)

Раздел HAProxy: 12.2. Ключ категории: `userlist`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `userlist` | 12.2 (стр. 33922) | done | userlists: -> crates/uniproxy-auth; тест auth_rules_check_passwords_off_thread_and_groups |  |
| `group` | 12.2 (стр. 33926) | replaced | группы задаются у пользователя (groups: [...]); тест auth_rules_check_passwords_off_thread_and_groups | нет отдельной строки group: членство описывается у пользователя |
| `user` | 12.2 (стр. 33931) | done | userlists.<список>.<пользователь>: хеш или {password\|insecure_password, groups}; тест auth_rules_check_passwords_off_thread_and_groups | $6$/$5$/bcrypt; MD5 и DES отвергаются |

## Секция mailers (12.3)

Раздел HAProxy: 12.3. Ключ категории: `mailers`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `mailers` | 12.3 (стр. 33990) | done | mailers: -> crates/uniproxy-config/src/decode/mail.rs, model/mail.rs; очередь и отправка: crates/uniproxy-core/src/mail/ (mod.rs, queue.rs, smtp.rs, deliver.rs, message.rs); импорт: crates/uniproxy-import/src/mailers.rs; тесты mail.rs (config), tests/mail.rs (smtp и текст письма, uniproxy-core), mail_alerts.rs (процесс, uniproxy), mailers.rs (импорт) | имя секции — ключ mailers. Отличия от HAProxy: без STARTTLS и AUTH; без повторов отправки; не больше 20 писем в минуту на секцию и очередь 100 писем (старые отбрасываются), в HAProxy этого нет; письмо на каждый сервер по очереди |
| `mailer` | 12.3 (стр. 33994) | partial | mailers.servers -> crates/uniproxy-config/src/decode/mail.rs (decode_servers); импорт: crates/uniproxy-import/src/mailers.rs (directive); тесты a_mailers_section_takes_servers_and_timeout, a_mail_server_must_be_a_host_and_port, a_mailers_section_becomes_the_mailers_of_the_output_with_its_timeout | адрес host:port или [ipv6]:port, имена резолвятся; имя `mailer NAME` не переносится (в UniProxy адрес служит именем сервера в логах и письмах); unix-сокеты не поддержаны |
| `timeout mail` | 12.3 (стр. 34018) | done | mailers.timeout -> crates/uniproxy-config/src/decode/mail.rs; тесты the_timeout_of_a_mailers_section_is_ten_seconds_by_default, a_zero_timeout_is_an_error; импорт: crates/uniproxy-import/src/mailers.rs | весь диалог с одним сервером почты, по умолчанию 10s; дольше — сервер считается не ответившим, письмо не повторяется |

## Секция http-errors (12.4)

Раздел HAProxy: 12.4. Ключ категории: `http-errors`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `http-errors` | 12.4 (стр. 34036) | done | crates/uniproxy-config/src/decode.rs (http_errors); тест inline_errors_override_the_imported_section | секции задаются ключом `http_errors` в корне конфига |
| `errorfile` | 12.4 (стр. 34040) | done | crates/uniproxy-http/src/errors.rs; тест errorfile_answers_a_deny_of_the_site |  |

## Секция ring (12.5)

Раздел HAProxy: 12.5. Ключ категории: `rings`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `ring` | 12.5 (стр. 34073) | done | rings: -> crates/uniproxy-config/src/decode/rings.rs, model/ring.rs; crates/uniproxy/src/rings.rs (create, forward); crates/uniproxy-syslog/src/ring.rs; импорт: crates/uniproxy-import/src/rings.rs; тесты rings.rs (config и import), a_ring_takes_every_key_it_has_in_haproxy, a_ring_target_of_the_global_section_is_kept_and_takes_the_access_output, a_ring_target_that_names_no_ring_is_an_error_on_its_line | буфер в памяти процесса, заданного размера; имя — ключ блока rings. Несколько строк `ring NAME` с одним именем — ошибка импорта |
| `backing-file` | 12.5 (стр. 34076) | partial | crates/uniproxy-import/src/rings.rs (ошибка с причиной); тест backing_file_is_an_error_that_says_why | файл, отображённый в память, не переносится: нужен unsafe вне uniproxy-io. Буфер живёт в памяти процесса |
| `description` | 12.5 (стр. 34114) | done | crates/uniproxy-config/src/decode/rings.rs; тест a_ring_takes_every_key_it_has_in_haproxy | по умолчанию имя буфера |
| `format` | 12.5 (стр. 34118) | done | crates/uniproxy-config/src/decode/rings.rs (parse_format), crates/uniproxy-syslog/src/targets.rs (формат буфера заменяет формат директивы); тесты a_ring_format_replaces_the_format_of_the_directive, a_format_that_is_not_a_ring_format_is_an_error | iso, local, raw, rfc3164, rfc5424, short, priority, timed; без format строки идут в формате директивы log, как у HAProxy |
| `maxlen` | 12.5 (стр. 34162) | done | crates/uniproxy-syslog/src/ring.rs (push cuts to maxlen); тест a_ring_cuts_its_lines_to_maxlen; импорт: maxlen 10 -> 80 с предупреждением (тест a_maxlen_below_the_line_bound_is_raised_with_a_warning) | от 80 байт до 64k; меньше — предупреждение импорта и поднятие, как у директивы len |
| `server` | 12.5 (стр. 34167) | partial | crates/uniproxy-syslog/src/forward.rs (ForwardSpec, forward); crates/uniproxy/src/rings.rs; тесты lines_reach_the_server_in_octet_count_framing, lines_reach_the_server_with_legacy_framing_as_lf_lines, a_server_that_is_down_is_tried_again_after_a_pause; импорт: crates/uniproxy-import/src/rings.rs | TCP с log-proto legacy и octet-count, переподключение через 1s, после него досылаются строки, которые ещё есть в буфере (тест lines_written_while_the_server_was_away_are_sent_to_it_later). Другие параметры server (weight, check и др.) — ошибка импорта |
| `size` | 12.5 (стр. 34180) | done | crates/uniproxy-config/src/decode/rings.rs; импорт: crates/uniproxy-import/src/rings.rs (size_bytes); тест a_size_with_a_unit_and_a_zero_size | в байтах, с суффиксами k, m, g при импорте; по умолчанию 16k (BUFSIZE); вне 1k..1g — предупреждение и ближайший предел; строка занимает свою длину и 48 байт |
| `timeout connect` | 12.5 (стр. 34184) | done | crates/uniproxy-syslog/src/forward.rs (connect_timeout); crates/uniproxy/src/rings.rs; тест a_server_that_is_down_is_tried_again_after_a_pause | по умолчанию 1s, как у HAProxy; соединения к серверу |
| `timeout server` | 12.5 (стр. 34192) | done | crates/uniproxy-syslog/src/forward.rs (write_timeout); тест a_server_that_stops_reading_is_dropped_and_reconnected | запись дольше срока рвёт соединение; по умолчанию 5s |

## Секция log-forward (12.6)

Раздел HAProxy: 12.6. Ключ категории: `log-forward`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `log-forward` | 12.6 (стр. 34219) | done | log_forwards: -> crates/uniproxy-config/src/decode/log_forward.rs, model/log_forward.rs; crates/uniproxy-syslog/src/framer.rs, message.rs, targets.rs (relay); crates/uniproxy/src/log_forward.rs; импорт: crates/uniproxy-import/src/log_forwards.rs; тесты log_forward.rs (config, uniproxy), framer.rs, message.rs (syslog), log_forwards.rs (import) | секция с именем; ключи — как в docs/config.md. Приём идёт в цикле событий, порты держит главный процесс: перезагрузка сообщений не теряет |
| `backlog` | 12.6 (стр. 34222) | n/a | импорт: crates/uniproxy-import/src/log_forwards.rs (предупреждение) | очередь принятия задаёт система; предупреждение при импорте |
| `bind` | 12.6 (стр. 34226) | partial | crates/uniproxy/src/log_forward.rs (accept, listen_to), crates/uniproxy-syslog/src/framer.rs; тесты messages_go_on_with_the_header_they_came_with, a_reload_loses_no_message, addresses_are_read_as_those_of_a_frontend | адреса как у frontend: :порт, ip:порт, IPv6, unix, список через запятую. Кадры RFC 6587 обоих видов. Параметры строки (ssl, interface и др.) — ошибка импорта |
| `dgram-bind` | 12.6 (стр. 34234) | partial | crates/uniproxy/src/log_forward.rs (datagrams), crates/uniproxy-io/src/driver.rs (recv_datagrams), inherit.rs (Place::Udp); тесты datagrams_come_in_one_go_with_their_senders, a_reload_loses_no_message | UDP: :порт, ip:порт, udp4@, udp6@. Датаграммы через unix-сокет и параметры (interface, namespace, transparent) — ошибка импорта |
| `log` | 12.6 (стр. 34241) | partial | crates/uniproxy/src/log_forward.rs (open), crates/uniproxy-syslog/src/format.rs (render_received); тесты log_global_adds_the_global_targets, a_target_without_a_format_gets_the_message_as_it_came, the_header_is_kept_in_the_format_of_the_target | цели журнала как у log.targets, включая ring@; log global -> global: true; без format — в том виде, в каком пришло. backend@ (mode log) нет |
| `maxconn` | 12.6 (стр. 34279) | done | crates/uniproxy/src/log_forward.rs (Seat); тест maxconn_is_for_all_ports_together_and_the_others_wait | по умолчанию 10, на все адреса вместе, остальные ждут; импорт поджимает к 1..100000 с предупреждением |
| `timeout client` | 12.6 (стр. 34283) | done | crates/uniproxy/src/log_forward.rs (listen_to); тест a_sender_that_is_silent_or_sends_no_syslog_is_let_go | по умолчанию 1h (в HAProxy без срока); пропавшего отправителя раньше находит keep-alive |
| `option assume-rfc6587-ntf` | 12.6 (стр. 34286) | done | crates/uniproxy-syslog/src/framer.rs (Framer::new); тест with_lines_only_a_length_is_a_part_of_the_line | кадры TCP — строки на LF без проверки длины |
| `option dont-parse-log` | 12.6 (стр. 34292) | done | crates/uniproxy-syslog/src/message.rs (Received::unread); тест the_host_name_and_the_parsing_are_as_configured | сообщение уходит как пришло; без неё заголовок RFC 5424 и RFC 3164 разбирается целиком |
| `option host` | 12.6 (стр. 34298) | done | host: -> crates/uniproxy-syslog/src/message.rs (HostPolicy); тесты the_name_of_the_sender_is_kept_filled_in_replaced_or_joined, option_host_is_carried | replace, fill (по умолчанию), keep, append; через unix-сокет имя не меняется |

## Хранилище сертификатов (12.7)

Раздел HAProxy: 12.7. Ключ категории: `crt-store`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `crt-store` | 12.7 (стр. 34342) | partial | crates/uniproxy-import/src/certstore.rs (build, apply); тест crt_store_entries_are_referenced_by_alias_and_start_from_their_base (crates/uniproxy-import/tests/store_acme.rs) | записи переносятся в tls.certs или в сертификат сайта; без ocsp, issuer, sctl, ocsp-update, jwt, generate-dummy, domains, ips, acme по сертификату |
| `crt-base` | 12.7 (стр. 34357) | partial | crates/uniproxy-import/src/certstore.rs (store_line); тест the_store_crt_base_replaces_the_global_one_for_its_entries | отменяет глобальный crt-base для своих записей, как в HAProxy; относительный путь — от каталога конфига UniProxy |
| `key-base` | 12.7 (стр. 34363) | done | crates/uniproxy-import/src/certstore.rs (store_line, load); тесты uniproxy-import tests/store_acme.rs a_store_key_base_is_the_directory_of_a_relative_key, tests/cert_files.rs | каталог относительного ключа load; у crt-store свой key-base заменяет глобальный для своих записей |
| `load` | 12.7 (стр. 34369) | partial | crates/uniproxy-import/src/certstore.rs (load); тесты a_store_load_option_that_is_not_supported_is_an_error, a_store_key_named_file_key_is_the_convention_and_is_accepted, tests/cert_files.rs | load crt FILE с alias и key; ошибка с номером строки и причиной: domains, ips (имена ACME по сертификату), generate-dummy, keytype, bits, curves (самоподписанный сертификат при загрузке), acme по сертификату, ocsp, ocsp-update, issuer, sctl, jwt |
| `crt` | 12.7 (стр. 34398) | partial | crates/uniproxy-import/src/certstore.rs (load); тест crt_store_entries_are_referenced_by_alias_and_start_from_their_base | файл PEM с цепочкой и ключом, или ключ в FILE.key; другой файл ключа — ошибка |
| `acme` | 12.7 (стр. 34404) | todo |  |  |
| `alias` | 12.7 (стр. 34417) | done | crates/uniproxy-import/src/certstore.rs (load, lookup); тест crt_store_entries_are_referenced_by_alias_and_start_from_their_base | ссылка crt "@NAME/ALIAS" или "@/ALIAS" для безымянного хранилища; повтор alias в хранилище — ошибка |
| `domains` | 12.7 (стр. 34422) | todo |  |  |
| `ips` | 12.7 (стр. 34432) | todo |  |  |
| `key` | 12.7 (стр. 34445) | done | crates/uniproxy-import/src/certstore.rs (load, apply) -> crates/uniproxy/src/certs/files.rs (pair); тесты tests/cert_files.rs a_crt_store_key_elsewhere_becomes_a_site_certificate_with_its_key, the_convention_key_next_to_the_file_is_not_a_pair; uniproxy/tests/cert_pairs.rs | key FILE: отдельный ключ — пара {cert, key}; key, равный FILE.key, — обычный файл |
| `ocsp` | 12.7 (стр. 34449) | todo |  |  |
| `issuer` | 12.7 (стр. 34453) | todo |  |  |
| `sctl` | 12.7 (стр. 34459) | todo |  |  |
| `ocsp-update` | 12.7 (стр. 34465) | todo |  |  |
| `jwt` | 12.7 (стр. 34563) | todo |  |  |
| `generate-dummy` | 12.7 (стр. 34575) | todo |  |  |
| `keytype` | 12.7 (стр. 34583) | todo |  |  |
| `bits` | 12.7 (стр. 34589) | todo |  |  |
| `curves` | 12.7 (стр. 34595) | todo |  |  |

## Секция acme (12.8)

Раздел HAProxy: 12.8. Ключ категории: `acme`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `acme` | 12.8 (стр. 34602) | partial | crates/uniproxy-import/src/acme.rs (build); тест acme_directory_and_contact_become_the_tls_block (crates/uniproxy-import/tests/store_acme.rs) | секция даёт глобальные acme_ca и acme_email для всех tls: auto сайтов; одна секция на конфиг; crt-store acme, 'acme NAME' по сертификату и expose-experimental-directives не переносятся |
| `account-key` | 12.8 (стр. 34641) | todo |  |  |
| `acme-vars` | 12.8 (стр. 34656) | todo |  |  |
| `bits` | 12.8 (стр. 34666) | todo |  |  |
| `challenge` | 12.8 (стр. 34672) | partial | crates/uniproxy-import/src/acme.rs (keyword); тест acme_keywords_that_uniproxy_does_not_do_are_errors_with_their_line | только http-01; dns-01 и dns-persist-01 — ошибка |
| `challenge-ready` | 12.8 (стр. 34682) | todo |  |  |
| `contact` | 12.8 (стр. 34743) | done | crates/uniproxy-import/src/acme.rs (keyword); тест acme_directory_and_contact_become_the_tls_block | почта (mailto: снимается) становится tls.acme_email; вторая почта — ошибка |
| `curves` | 12.8 (стр. 34746) | partial | crates/uniproxy-import/src/acme.rs (keyword); тест acme_keywords_that_uniproxy_does_not_do_are_errors_with_their_line | P-256, prime256v1 и secp256r1 принимаются; другие кривые — ошибка |
| `directory` | 12.8 (стр. 34749) | done | crates/uniproxy-import/src/acme.rs (keyword); тест acme_directory_and_contact_become_the_tls_block | https-адрес становится tls.acme_ca |
| `dns-delay` | 12.8 (стр. 34756) | todo |  |  |
| `dns-timeout` | 12.8 (стр. 34776) | todo |  |  |
| `keytype` | 12.8 (стр. 34790) | partial | crates/uniproxy-import/src/acme.rs (keyword); тесты acme_keywords_that_uniproxy_does_not_do_are_errors_with_their_line, an_acme_section_without_a_key_type_warns_that_the_key_is_p256 | только ECDSA, и ключ P-256; по умолчанию HAProxy берёт P-384 — предупреждение; RSA — ошибка |
| `map` | 12.8 (стр. 34795) | todo |  |  |
| `profile` | 12.8 (стр. 34801) | todo |  |  |
| `provider-name` | 12.8 (стр. 34817) | todo |  |  |
| `reuse-key` | 12.8 (стр. 34827) | partial | crates/uniproxy-import/src/acme.rs (keyword); тест acme_keywords_that_uniproxy_does_not_do_are_errors_with_their_line | off (новый ключ при каждом выпуске) принимается; on — ошибка |
| `eab-key-id` | 12.8 (стр. 34871) | todo |  |  |
| `eab-mac-key` | 12.8 (стр. 34885) | todo |  |  |
| `eab-mac-alg` | 12.8 (стр. 34899) | todo |  |  |

## Секция healthcheck (12.9)

Раздел HAProxy: 12.9. Ключ категории: `healthcheck`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `healthcheck` | 12.9 (стр. 34912) | partial | раздел healthcheck NAME -> crates/uniproxy-import/src/routes/health_named.rs (build), crates/uniproxy-import/src/interp/healthcheck_section.rs (type, http-check, tcp-check); тесты crates/uniproxy-import/tests/healthcheck_section.rs (a_redis_section_is_a_redis_check, tcp_check_rules_of_a_section_are_steps_of_a_connection_check, a_section_without_type_is_an_error_at_its_line, a_rule_of_another_kind_than_the_type_is_an_error, a_name_the_configuration_does_not_take_is_renamed_with_a_warning); в UniProxy: checks верхнего уровня (decode_named_checks) | имя с символами вне букв, цифр, _ - . заменяется на _ (с предупреждением); директивы кроме type, http-check и tcp-check — ошибка. Не переносится: type spop-check; httpchk с Host из выражения (%[srv_name]) |
| `type` | 12.9 (стр. 34916) | partial | crates/uniproxy-import/src/interp/healthcheck_section.rs (type_of); тесты crates/uniproxy-import/tests/healthcheck_section.rs (a_redis_section_is_a_redis_check, a_section_without_type_is_an_error_at_its_line); виды проверки в рантайме: crates/uniproxy-core/tests/health_protocols.rs (mysql, pgsql, ldap, ssl-hello) | type spop-check не переносится: ошибка при импорте с номером строки |
| `http-check comment` | 12.9 (стр. 34942) | done | crates/uniproxy-import/src/interp/check_more.rs (http_check); тесты crates/uniproxy-import/tests/health_more.rs (http_check_comment_goes_to_the_next_expect_rule), crates/uniproxy-core/tests/health_comments.rs (the_comment_of_a_failed_expect_is_in_the_reason) |  |
| `http-check connect` | 12.9 (стр. 34943) | partial | crates/uniproxy-import/src/interp/check_connect.rs (connect), crates/uniproxy-import/src/interp/check_list.rs; тесты crates/uniproxy-import/tests/check_links.rs (a_later_connect_is_a_link_with_its_options, a_connect_without_ssl_is_plain_text_as_in_haproxy, proto_is_an_error_in_a_tcp_list_and_linger_is_what_we_do_anyway, connect_port_as_a_sample_expression_is_an_error), crates/uniproxy-import/tests/check_links_order.rs (a_send_before_the_first_connect_is_refused_at_the_connect); рантайм: crates/uniproxy-core/src/health/connect.rs, crates/uniproxy-core/tests/health_links.rs (both_connections_are_made_and_the_check_passes_when_both_pass, a_variable_set_on_one_connection_is_read_by_the_next, a_failing_second_connection_takes_the_server_down_with_its_own_reason) | port-выражение и proto (для tcp) — ошибка при импорте; linger ничего не меняет: проверка и так закрывает соединение без сброса; proto h2/h1 переносится как вид HTTP-запроса |
| `http-check disable-on-404` | 12.9 (стр. 34946) | done | crates/uniproxy-import/src/interp/check_more.rs (http_check); тесты crates/uniproxy-import/tests/health_more.rs (disable_on_404_and_log_health_checks_map), crates/uniproxy-core/tests/health_checks.rs (disable_on_404_drains_the_server_and_recovers_when_the_check_passes_again) |  |
| `http-check expect` | 12.9 (стр. 34947) | done | crates/uniproxy-import/src/interp/check_expect.rs (http); тесты crates/uniproxy-import/tests/health_more.rs (http_check_expect_status_string_and_negation_map), crates/uniproxy-core/tests/health_checks.rs (http_expect_status_list_and_rstatus, http_expect_string_and_negation_on_the_body), порядок правил: crates/uniproxy-import/tests/check_links_order.rs (expect_right_after_connect_is_missing_its_send, send_after_an_expect_is_missing_its_connect) |  |
| `http-check send` | 12.9 (стр. 34951) | partial | crates/uniproxy-import/src/interp/check_more.rs (http_send), crates/uniproxy-import/src/interp/check_list.rs (слияние с option httpchk); тесты crates/uniproxy-import/tests/health_more.rs (http_check_send_maps_method_uri_host_and_headers), crates/uniproxy-core/tests/health_checks.rs (http_check_sends_its_method_host_and_headers), crates/uniproxy-import/tests/check_links.rs (option_httpchk_is_merged_with_the_first_explicit_send, an_explicit_send_replaces_the_implicit_uri_and_method, send_expect_connect_send_expect_gives_two_links_in_order) | meth, uri, hdr, body, body-lf, uri-lf переносятся; параметр ver не переносится, выдаётся только предупреждение (версия HTTP та же, что у UniProxy); каждое соединение несёт один запрос |
| `http-check send-state` | 12.9 (стр. 34954) | done | crates/uniproxy-import/tests/health_expect.rs (http_check_send_state_sets_the_flag); crates/uniproxy-core/tests/health_expect.rs (send_state_puts_the_server_state_into_the_request) |  |
| `http-check set-var` | 12.9 (стр. 34955) | partial | crates/uniproxy-import/src/interp/check_vars.rs (var_rule), crates/uniproxy-import/src/routes/health_chain.rs (место переменной); тесты crates/uniproxy-core/tests/health_vars.rs (an_http_check_builds_its_request_from_formats_and_variables), crates/uniproxy-import/tests/health_vars.rs (http_check_variables_come_before_the_request_and_map_to_vars, http_check_set_var_after_send_or_expect_is_an_error), crates/uniproxy-import/tests/check_links.rs (set_var_before_a_send_goes_to_the_link_of_that_send, set_var_between_expects_and_the_next_connect_goes_to_the_next_link, set_var_after_the_last_expect_is_a_warning_at_its_line) | переменная перед запросом своего соединения — его vars; между expect и следующим connect — vars следующего соединения; после последнего expect предупреждение (нет запроса); между send и его expect — ошибка при импорте (HAProxy читает её после запроса, UniProxy задаёт до него); условия (ifnotempty, ifgt и др.) разбираются, но тестом в проверке не покрыты |
| `http-check set-var-fmt` | 12.9 (стр. 34956) | todo |  |  |
| `http-check unset-var` | 12.9 (стр. 34957) | todo |  |  |
| `tcp-check comment` | 12.9 (стр. 34962) | done | crates/uniproxy-import/tests/health_more.rs (a_tcp_check_comment_is_for_the_expects_up_to_the_next_send); crates/uniproxy-core/tests/health_comments.rs (a_rule_that_held_says_nothing_of_the_one_that_did_not) |  |
| `tcp-check connect` | 12.9 (стр. 34963) | partial | crates/uniproxy-import/src/interp/check_connect.rs (connect), crates/uniproxy-import/src/interp/check_list.rs, crates/uniproxy-import/src/routes/health_chain.rs (связка then); тесты crates/uniproxy-import/tests/check_links.rs (the_first_connect_is_the_checks_own_connection, a_later_connect_is_a_link_with_its_options, a_connect_without_ssl_is_plain_text_as_in_haproxy, tcp_connects_after_a_connect_are_links_with_their_steps, proto_is_an_error_in_a_tcp_list_and_linger_is_what_we_do_anyway, connect_port_as_a_sample_expression_is_an_error), crates/uniproxy-import/tests/check_links_order.rs (a_send_before_the_first_connect_is_refused_at_the_connect) | default, port (число), addr, ssl, sni, alpn, send-proxy, via-socks4, comment переносятся; port-выражение и proto — ошибка при импорте (в HAProxy есть, в UniProxy проверка соединения не умеет); linger ничего не меняет: проверка и так закрывает соединение без сброса; без ssl соединение открытым текстом, как в HAProxy |
| `tcp-check expect` | 12.9 (стр. 34966) | done | crates/uniproxy-import/src/interp/check_expect.rs (tcp); тесты crates/uniproxy-import/tests/health_expect.rs (a_tcp_expect_has_the_same_options_and_the_same_mark), crates/uniproxy-core/tests/health_checks.rs (tcp_sequence_expect_is_bounded_by_the_read_limit), crates/uniproxy-core/tests/health_expect.rs (a_rule_that_does_not_hold_drains_the_server_when_told_so) |  |
| `tcp-check send` | 12.9 (стр. 34970) | done | crates/uniproxy-import/src/interp/check_more.rs (tcp_check); тесты crates/uniproxy-import/tests/health_more.rs (tcp_check_steps_map_to_health_tcp), crates/uniproxy-core/tests/health_checks.rs (redis_check_passes_on_pong_and_fails_on_error) |  |
| `tcp-check send-lf` | 12.9 (стр. 34971) | done | crates/uniproxy-import/tests/health_vars.rs (tcp_check_send_lf_and_send_binary_lf_are_format_steps); crates/uniproxy-core/tests/health_vars.rs (a_reply_that_does_not_match_takes_the_server_down) |  |
| `tcp-check send-binary` | 12.9 (стр. 34972) | done | crates/uniproxy-import/tests/health_more.rs (tcp_check_steps_map_to_health_tcp: send-binary 0a0d); crates/uniproxy-core/tests/health_checks.rs (redis_check_passes_on_pong_and_fails_on_error) |  |
| `tcp-check send-binary-lf` | 12.9 (стр. 34973) | done | crates/uniproxy-import/tests/health_vars.rs (tcp_check_send_lf_and_send_binary_lf_are_format_steps); crates/uniproxy-core/tests/health_vars.rs (a_send_binary_format_sends_its_bytes) |  |
| `tcp-check set-var` | 12.9 (стр. 34974) | done | crates/uniproxy-import/src/interp/check_vars.rs (var_rule); тесты crates/uniproxy-import/tests/health_vars.rs (tcp_check_set_var_takes_its_scope_conditions_and_expression), crates/uniproxy-core/tests/health_vars.rs (a_send_format_sends_the_variable_and_the_server_gets_it, a_condition_decides_whether_the_variable_is_set) |  |
| `tcp-check set-var-fmt` | 12.9 (стр. 34975) | done | crates/uniproxy-import/tests/health_vars.rs (tcp_check_set_var_takes_its_scope_conditions_and_expression: set-var-fmt); crates/uniproxy-core/tests/health_vars.rs (a_set_var_fmt_stores_a_format_for_the_next_send) |  |
| `tcp-check unset-var` | 12.9 (стр. 34976) | done | crates/uniproxy-import/tests/health_vars.rs (tcp_check_set_var_takes_its_scope_conditions_and_expression: unset-var); crates/uniproxy-core/tests/health_vars.rs (an_unset_var_removes_the_variable_before_the_next_send) |  |

## HTTP hardening (12.10)

Раздел HAProxy: 12.10. Ключ категории: `http-hardening`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `http-hardening` | 12.10 (стр. 35014) | replaced | crates/uniproxy-h1: строгий парсер всегда включён | секции http-hardening нет, строгость по умолчанию |

## Команды runtime API (management 9.3)

Раздел HAProxy: mgmt 9.3. Ключ категории: `cli`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `abort ssl ca-file` | 9.3 (стр. 1729) | partial | crates/uniproxy-api/src/trust.rs, crates/uniproxy-api/src/exec/trust.rs, crates/uniproxy-api/src/parse/trust.rs, crates/uniproxy-tls/src/trust.rs, crates/uniproxy-tls/src/live.rs, crates/uniproxy-tls/src/crl_info.rs, crates/uniproxy-admin/src/api/trust.rs; тест a_commit_of_the_ca_file_changes_what_new_handshakes_trust_and_not_what_is_open, a_session_resumes_between_commits_and_not_after_one, the_request_names_the_ca_of_the_file_and_the_new_one_after_a_commit, without_ca_names_the_request_names_no_ca_and_the_certificate_is_still_checked, a_revoked_certificate_is_refused_once_the_crl_file_is_committed (crates/uniproxy/tests/client_ca.rs) | новые рукопожатия получают новый CA сразу после commit, открытые соединения продолжают; неверный payload ничего не меняет; новый файл подключается строкой crt-list (ca-file, crl-file); имена CA в запросе как у HAProxy (ca_names); сессии возобновляются между commit и не возобновляются после него |
| `abort ssl cert` | 9.3 (стр. 1734) | partial | crates/uniproxy-api/src/certs.rs, crates/uniproxy-api/src/exec/ssl.rs, crates/uniproxy-tls/src/served.rs, crates/uniproxy-tls/src/book.rs, crates/uniproxy-admin/src/api/certs.rs; тест a_transaction_changes_what_clients_see_only_when_committed (uniproxy/tests/certs.rs); тест commit_changes_what_clients_get_and_abort_does_not; тест one_transaction_at_a_time_and_only_for_existing_files; тест a_broken_or_mismatched_payload_is_refused_and_changes_nothing; тест a_new_file_is_listed_and_not_served_until_it_is_used; тест a_served_file_cannot_be_deleted | только файлы, которые отдаёт слушатель (tls: {cert, key} и ACME), и новые файлы (crt-list читает их из памяти для ca-file и crl-file); .ocsp, .issuer, .sctl, JWT не поддержаны; имя, начинающееся со звёздочки, адресуется только как транзакция (экранирование не сохраняется); изменения только в памяти, перезагрузка читает файлы заново |
| `abort ssl crl-file` | 9.3 (стр. 1739) | partial | crates/uniproxy-api/src/trust.rs, crates/uniproxy-api/src/exec/trust.rs, crates/uniproxy-api/src/parse/trust.rs, crates/uniproxy-tls/src/trust.rs, crates/uniproxy-tls/src/live.rs, crates/uniproxy-tls/src/crl_info.rs, crates/uniproxy-admin/src/api/trust.rs; тест a_commit_of_the_ca_file_changes_what_new_handshakes_trust_and_not_what_is_open, a_session_resumes_between_commits_and_not_after_one, the_request_names_the_ca_of_the_file_and_the_new_one_after_a_commit, without_ca_names_the_request_names_no_ca_and_the_certificate_is_still_checked, a_revoked_certificate_is_refused_once_the_crl_file_is_committed (crates/uniproxy/tests/client_ca.rs) | show выводит версию, подпись, издателя, даты и число отозванных, а не полный текст openssl; сессии возобновляются между commit и не возобновляются после него; новый файл подключается строкой crt-list (ca-file, crl-file) |
| `acme challenge_ready` | 9.3 (стр. 1744) | todo |  |  |
| `acme renew` | 9.3 (стр. 1759) | todo |  |  |
| `acme status` | 9.3 (стр. 1764) | todo |  |  |
| `add acl` | 9.3 (стр. 1782) | done | crates/uniproxy-api/src/exec/maps.rs, crates/uniproxy-admin/src/api/lists.rs; crates/uniproxy-acl/src/lists/list.rs; тест a_rule_puts_a_client_on_the_list_that_another_rule_reads; crates/uniproxy-api/tests/maps.rs |  |
| `add backend` | 9.3 (стр. 1795) | todo |  |  |
| `add map` | 9.3 (стр. 1817) | done | crates/uniproxy-api/src/exec/maps.rs, crates/uniproxy-admin/src/api/lists.rs; crates/uniproxy-acl/src/lists/list.rs; тест a_map_is_changed_by_responses_and_by_the_api; crates/uniproxy-api/tests/maps.rs |  |
| `add server` | 9.3 (стр. 1848) | partial | add server <backend>/<name> <addr> [слова] -> crates/uniproxy-admin/src/api/roster.rs, crates/uniproxy-core/src/lb/pool.rs, crates/uniproxy-import/src/server_line.rs, crates/uniproxy/src/newcomers.rs; тесты a_server_comes_and_goes_while_requests_are_served, a_new_server_is_checked_as_its_route_says, every_keyword_of_the_list_works | в HTTP-маршрутах и TCP-листенерах; сервер появляется в maintenance, проверки выключены, как в HAProxy; нет from, id и имён DNS вместо адреса |
| `add server help` | 9.3 (стр. 1890) | done | crates/uniproxy-api/src/roster.rs; тесты add_server_help_names_the_keywords_after_its_header (uniproxy-api/tests/roster.rs), what_cannot_be_added_is_told_and_changes_nothing (uniproxy/tests/add_server.rs) | заголовок как в HAProxy и по одному ключевому слову на строку; список - ключевые слова, которые принимает add server здесь, он может отличаться от списка HAProxy |
| `add ssl ca-file` | 9.3 (стр. 1895) | partial | crates/uniproxy-api/src/trust.rs, crates/uniproxy-api/src/exec/trust.rs, crates/uniproxy-api/src/parse/trust.rs, crates/uniproxy-tls/src/trust.rs, crates/uniproxy-tls/src/live.rs, crates/uniproxy-tls/src/crl_info.rs, crates/uniproxy-admin/src/api/trust.rs; тест a_commit_of_the_ca_file_changes_what_new_handshakes_trust_and_not_what_is_open, a_session_resumes_between_commits_and_not_after_one, the_request_names_the_ca_of_the_file_and_the_new_one_after_a_commit, without_ca_names_the_request_names_no_ca_and_the_certificate_is_still_checked, a_revoked_certificate_is_refused_once_the_crl_file_is_committed (crates/uniproxy/tests/client_ca.rs) | новые рукопожатия получают новый CA сразу после commit, открытые соединения продолжают; неверный payload ничего не меняет; новый файл подключается строкой crt-list (ca-file, crl-file); имена CA в запросе как у HAProxy (ca_names); сессии возобновляются между commit и не возобновляются после него |
| `add ssl crt-list` | 9.3 (стр. 1910) | partial | uniproxy/src/certs/crt_lists/control.rs (add), uniproxy-admin/src/api/crt_lists.rs (по всем листенерам, откат); тесты: uniproxy/src/certs/crt_lists.rs (runtime_lines_are_added_shown_and_deleted_and_a_refused_one_changes_nothing, add_takes_no_file_from_the_disk), uniproxy/tests/tcp_crt_lists.rs (a_runtime_line_reaches_every_tcp_listener_that_uses_the_file) | берёт только то, что процесс держит (сертификат, CA, CRL в памяти; key не принимается); номер строки возвращается; ответы как HAProxy; проверка имён сайтов с client_auth; изменения только в памяти; payload — одна строка; разбор строки при ошибке — русские сообщения парсера |
| `add ssl ech` | 9.3 (стр. 1930) | todo |  |  |
| `add ssl jwt` | 9.3 (стр. 1953) | todo |  |  |
| `clear counters` | 9.3 (стр. 1960) | partial | crates/uniproxy-admin/src/api/mod.rs (clear_counters); тест clear_counters_all_needs_admin_and_resets_the_totals (uniproxy-http/tests/api_runtime.rs) | сбрасывает максимумы: smax, rate_max и qmax (пула и сервера), как в HAProxy. Счётчики не трогаются. Максимумы сбрасываются эпохой: потоки ничего не пишут, их максимум читается как текущее значение, пока поток не поднимет его заново. |
| `clear counters all` | 9.3 (стр. 1968) | partial | crates/uniproxy-stats/src/clear.rs (Registry::clear_all), crates/uniproxy-stats/src/snapshot.rs (Reader::sum); тест clear_counters_all_needs_admin_and_resets_the_totals (uniproxy-http/tests/api_runtime.rs) | сбрасывает все счётчики, как перезапуск: накопленные (через базу) и максимумы (smax, rate_max, qmax). Счётчики активности show activity не сбрасываются (их нет). Пользователю и оператору не доступно. |
| `clear counters server` | 9.3 (стр. 1973) | partial | crates/uniproxy-stats/src/clear.rs (Registry::clear_server); тест clear_counters_server_resets_one_server_and_names_it_or_refuses; тест clear_counters_server_with_force_is_accepted (uniproxy-http/tests/api_runtime.rs) | сбрасывает счётчики одного сервера, ответ 'Server counters cleared.'. Счётчики у нас всегда локальные, поэтому force не нужен и ничего не меняет. Проверки сервера - как в 'clear counters all'. |
| `clear acl` | 9.3 (стр. 1997) | done | crates/uniproxy-api/src/exec/maps.rs, crates/uniproxy-admin/src/api/lists.rs; crates/uniproxy-acl/src/lists/list.rs; тест a_rule_puts_a_client_on_the_list_that_another_rule_reads; crates/uniproxy-api/tests/maps.rs |  |
| `clear map` | 9.3 (стр. 2004) | done | crates/uniproxy-api/src/exec/maps.rs, crates/uniproxy-admin/src/api/lists.rs; crates/uniproxy-acl/src/lists/list.rs; тест a_map_is_changed_by_responses_and_by_the_api; crates/uniproxy-api/tests/maps.rs |  |
| `clear table` | 9.3 (стр. 2011) | partial | crates/uniproxy-api/src/exec.rs (clear_table); crates/uniproxy-admin/src/api/tables.rs (TableCtl::remove, clear); тест clear_table_needs_operator_and_removes_by_key_filter_or_all; тест clear_without_arguments_clears_all_and_keys_and_filters_are_selective | без аргументов, key и data.<тип> <оп> <значение>. Форма ptr не поддержана. Записи, которые держит соединение, удаляются сразу (HAProxy отказывает: Entry currently in use). |
| `commit acl` | 9.3 (стр. 2079) | done | crates/uniproxy-api/src/exec/maps.rs, crates/uniproxy-admin/src/api/lists.rs; crates/uniproxy-acl/src/lists/list.rs; тест a_rule_puts_a_client_on_the_list_that_another_rule_reads; crates/uniproxy-api/tests/maps.rs |  |
| `commit map` | 9.3 (стр. 2094) | done | crates/uniproxy-api/src/exec/maps.rs, crates/uniproxy-admin/src/api/lists.rs; crates/uniproxy-acl/src/lists/list.rs; тест a_map_is_changed_by_responses_and_by_the_api; crates/uniproxy-api/tests/maps.rs |  |
| `commit ssl ca-file` | 9.3 (стр. 2108) | partial | crates/uniproxy-api/src/trust.rs, crates/uniproxy-api/src/exec/trust.rs, crates/uniproxy-api/src/parse/trust.rs, crates/uniproxy-tls/src/trust.rs, crates/uniproxy-tls/src/live.rs, crates/uniproxy-tls/src/crl_info.rs, crates/uniproxy-admin/src/api/trust.rs; тест a_commit_of_the_ca_file_changes_what_new_handshakes_trust_and_not_what_is_open, a_session_resumes_between_commits_and_not_after_one, the_request_names_the_ca_of_the_file_and_the_new_one_after_a_commit, without_ca_names_the_request_names_no_ca_and_the_certificate_is_still_checked, a_revoked_certificate_is_refused_once_the_crl_file_is_committed (crates/uniproxy/tests/client_ca.rs) | новые рукопожатия получают новый CA сразу после commit, открытые соединения продолжают; неверный payload ничего не меняет; новый файл подключается строкой crt-list (ca-file, crl-file); имена CA в запросе как у HAProxy (ca_names); сессии возобновляются между commit и не возобновляются после него |
| `commit ssl cert` | 9.3 (стр. 2129) | partial | crates/uniproxy-api/src/certs.rs, crates/uniproxy-api/src/exec/ssl.rs, crates/uniproxy-tls/src/served.rs, crates/uniproxy-tls/src/book.rs, crates/uniproxy-admin/src/api/certs.rs; тест a_transaction_changes_what_clients_see_only_when_committed (uniproxy/tests/certs.rs); тест commit_changes_what_clients_get_and_abort_does_not; тест one_transaction_at_a_time_and_only_for_existing_files; тест a_broken_or_mismatched_payload_is_refused_and_changes_nothing; тест a_new_file_is_listed_and_not_served_until_it_is_used; тест a_served_file_cannot_be_deleted | новые соединения получают новый сертификат сразу; уже открытые соединения продолжают со старым; только файлы, которые отдаёт слушатель (tls: {cert, key} и ACME), и новые файлы (crt-list читает их из памяти для ca-file и crl-file); .ocsp, .issuer, .sctl, JWT не поддержаны; имя, начинающееся со звёздочки, адресуется только как транзакция (экранирование не сохраняется); изменения только в памяти, перезагрузка читает файлы заново |
| `commit ssl crl-file` | 9.3 (стр. 2148) | partial | crates/uniproxy-api/src/trust.rs, crates/uniproxy-api/src/exec/trust.rs, crates/uniproxy-api/src/parse/trust.rs, crates/uniproxy-tls/src/trust.rs, crates/uniproxy-tls/src/live.rs, crates/uniproxy-tls/src/crl_info.rs, crates/uniproxy-admin/src/api/trust.rs; тест a_commit_of_the_ca_file_changes_what_new_handshakes_trust_and_not_what_is_open, a_session_resumes_between_commits_and_not_after_one, the_request_names_the_ca_of_the_file_and_the_new_one_after_a_commit, without_ca_names_the_request_names_no_ca_and_the_certificate_is_still_checked, a_revoked_certificate_is_refused_once_the_crl_file_is_committed (crates/uniproxy/tests/client_ca.rs) | show выводит версию, подпись, издателя, даты и число отозванных, а не полный текст openssl; сессии возобновляются между commit и не возобновляются после него; новый файл подключается строкой crt-list (ca-file, crl-file) |
| `debug counters` | 9.3 (стр. 2170) | todo |  |  |
| `debug dev` | 9.3 (стр. 2204) | todo |  |  |
| `del acl` | 9.3 (стр. 2214) | done | crates/uniproxy-api/src/exec/maps.rs, crates/uniproxy-admin/src/api/lists.rs; crates/uniproxy-acl/src/lists/list.rs; тест a_rule_puts_a_client_on_the_list_that_another_rule_reads; crates/uniproxy-api/tests/maps.rs |  |
| `del backend` | 9.3 (стр. 2221) | todo |  |  |
| `del map` | 9.3 (стр. 2243) | done | crates/uniproxy-api/src/exec/maps.rs, crates/uniproxy-admin/src/api/lists.rs; crates/uniproxy-acl/src/lists/list.rs; тест a_map_is_changed_by_responses_and_by_the_api; crates/uniproxy-api/tests/maps.rs |  |
| `del ssl ca-file` | 9.3 (стр. 2250) | partial | crates/uniproxy-api/src/trust.rs, crates/uniproxy-api/src/exec/trust.rs, crates/uniproxy-api/src/parse/trust.rs, crates/uniproxy-tls/src/trust.rs, crates/uniproxy-tls/src/live.rs, crates/uniproxy-tls/src/crl_info.rs, crates/uniproxy-admin/src/api/trust.rs; тест a_commit_of_the_ca_file_changes_what_new_handshakes_trust_and_not_what_is_open, a_session_resumes_between_commits_and_not_after_one, the_request_names_the_ca_of_the_file_and_the_new_one_after_a_commit, without_ca_names_the_request_names_no_ca_and_the_certificate_is_still_checked, a_revoked_certificate_is_refused_once_the_crl_file_is_committed (crates/uniproxy/tests/client_ca.rs) | новые рукопожатия получают новый CA сразу после commit, открытые соединения продолжают; неверный payload ничего не меняет; новый файл подключается строкой crt-list (ca-file, crl-file); имена CA в запросе как у HAProxy (ca_names); сессии возобновляются между commit и не возобновляются после него |
| `del ssl cert` | 9.3 (стр. 2256) | partial | crates/uniproxy-api/src/certs.rs, crates/uniproxy-api/src/exec/ssl.rs, crates/uniproxy-tls/src/served.rs, crates/uniproxy-tls/src/book.rs, crates/uniproxy-admin/src/api/certs.rs; тест a_transaction_changes_what_clients_see_only_when_committed (uniproxy/tests/certs.rs); тест commit_changes_what_clients_get_and_abort_does_not; тест one_transaction_at_a_time_and_only_for_existing_files; тест a_broken_or_mismatched_payload_is_refused_and_changes_nothing; тест a_new_file_is_listed_and_not_served_until_it_is_used; тест a_served_file_cannot_be_deleted | удаляется только файл, который не отдаётся; только файлы, которые отдаёт слушатель (tls: {cert, key} и ACME), и новые файлы (crt-list читает их из памяти для ca-file и crl-file); .ocsp, .issuer, .sctl, JWT не поддержаны; имя, начинающееся со звёздочки, адресуется только как транзакция (экранирование не сохраняется); изменения только в памяти, перезагрузка читает файлы заново |
| `del ssl crl-file` | 9.3 (стр. 2263) | partial | crates/uniproxy-api/src/trust.rs, crates/uniproxy-api/src/exec/trust.rs, crates/uniproxy-api/src/parse/trust.rs, crates/uniproxy-tls/src/trust.rs, crates/uniproxy-tls/src/live.rs, crates/uniproxy-tls/src/crl_info.rs, crates/uniproxy-admin/src/api/trust.rs; тест a_commit_of_the_ca_file_changes_what_new_handshakes_trust_and_not_what_is_open, a_session_resumes_between_commits_and_not_after_one, the_request_names_the_ca_of_the_file_and_the_new_one_after_a_commit, without_ca_names_the_request_names_no_ca_and_the_certificate_is_still_checked, a_revoked_certificate_is_refused_once_the_crl_file_is_committed (crates/uniproxy/tests/client_ca.rs) | show выводит версию, подпись, издателя, даты и число отозванных, а не полный текст openssl; сессии возобновляются между commit и не возобновляются после него; новый файл подключается строкой crt-list (ca-file, crl-file) |
| `del ssl crt-list` | 9.3 (стр. 2269) | partial | uniproxy-tls/src/crt_registry.rs (crt_del, plan_del); uniproxy/src/certs/crt_lists.rs (тест deleting_the_default_line_is_refused_unless_strict) | строки сертификата; при нескольких строках нужен номер; строка по умолчанию (не strict) не удаляется, как в HAProxy; группа остаётся, даже если строк в ней не осталось |
| `del ssl ech` | 9.3 (стр. 2275) | todo |  |  |
| `del ssl jwt` | 9.3 (стр. 2295) | todo |  |  |
| `del server` | 9.3 (стр. 2302) | done | crates/uniproxy-admin/src/api/roster.rs, crates/uniproxy-core/src/lb/pool.rs; тесты a_server_comes_and_goes_while_requests_are_served, what_cannot_be_added_is_told_and_changes_nothing | из maintenance и без соединений; можно удалить и сервер из конфигурации, если его никто не называет |
| `disable agent` | 9.3 (стр. 2324) | partial | те же, что enable agent | новые проверки агента не начинаются, пока агент выключен: сделано в agent_loop, отдельного теста на это нет. Не сделано: set server agent up/down (отвечает not supported). |
| `disable dynamic-cookie backend` | 9.3 (стр. 2346) | done | crates/uniproxy-admin/src/api/mod.rs (control_backend), crates/uniproxy-core/src/lb/dyncookie.rs; тесты the_cookie_names_the_server_by_the_hash_of_the_key_and_follows_the_switch, the_dynamic_cookie_commands_need_admin (uniproxy-http/tests/api_dynamic_cookie.rs) | как enable: выключенные id - тот же id из имени сервера, что без dynamic; у HAProxy после выключения id сервера становится NULL (номер) |
| `disable frontend` | 9.3 (стр. 2349) | done | crates/uniproxy-core/src/gate.rs; тесты a_disabled_frontend_takes_no_new_connections_until_enabled, a_disabled_frontend_keeps_its_clients_and_takes_no_new_ones_until_enabled, a_change_of_the_limits_is_felt_at_once | действует сразу; открытые соединения живут, новые клиенты ждут, в show stat статус STOP. Порт освобождается только командой shutdown frontend |
| `disable health` | 9.3 (стр. 2365) | partial | crates/uniproxy-admin/src/api/servers.rs (set_health_check); флаг читает health.rs (crates/uniproxy-core/src/health.rs); тестов эффекта нет | проверки выключаются флагом; эффект на health-цикл тестом не проверен |
| `disable server` | 9.3 (стр. 2374) | done | crates/uniproxy-api/src/exec.rs; тест disable_enable_and_weight_are_visible_in_stats; crates/uniproxy-admin/src/api/mod.rs; тест runtime_api_shows_state_and_changes_servers_only_with_the_token | выключенный сервер не получает трафика (проверено живым прокси) |
| `dump ssl cert` | 9.3 (стр. 2389) | partial | crates/uniproxy-api/src/parse/ssl.rs (команда не разбирается, отвечает 'is not implemented') | намеренно не реализовано: дамп печатает закрытый ключ, а эндпоинт работает по HTTP, который может не быть защищён TLS |
| `dump stats-file` | 9.3 (стр. 2406) | todo |  |  |
| `echo` | 9.3 (стр. 2410) | done | crates/uniproxy-api/src/exec.rs; тест session_commands |  |
| `enable agent` | 9.3 (стр. 2419) | partial | crates/uniproxy-core/src/lb/server.rs (agent_configured, agent_enabled); crates/uniproxy-core/src/agent.rs (apply); crates/uniproxy-admin/src/api/servers.rs (set_agent_check); тесты a_disabled_agent_changes_neither_weight_nor_drain_but_its_maxconn_and_state_apply (uniproxy-core/tests/health_agent.rs); тест enable_agent_needs_an_agent_check_and_disable_agent_always_works (uniproxy-http/tests/api_next.rs) | без настроенной проверки агента отвечает Agent was not configured on this server, cannot enable.; состояние agent_enabled выключает изменения веса и drain от агента, maxconn и up/down действуют. |
| `enable dynamic-cookie backend` | 9.3 (стр. 2428) | done | crates/uniproxy-api/src/parse.rs, crates/uniproxy-admin/src/api/mod.rs (control_backend), crates/uniproxy-core/src/lb/dyncookie.rs; тесты the_cookie_names_the_server_by_the_hash_of_the_key_and_follows_the_switch, enabling_needs_a_key_and_a_backend_with_cookies (uniproxy-http/tests/api_dynamic_cookie.rs); the_id_is_the_xxh64_of_key_address_and_port_as_haproxy_computes_it (uniproxy-core/tests/dynamic_cookie.rs) | уровень admin. Без ключа ошибка 'No dynamic cookie key is set' (HAProxy молча ничего не делает). Бэкенд без cookie - ошибка. Выключенные id - из имени сервера, не номера |
| `enable frontend` | 9.3 (стр. 2432) | done | crates/uniproxy-core/src/gate.rs; тест a_disabled_frontend_takes_no_new_connections_until_enabled | те, кто ждал, обслуживаются сразу |
| `enable health` | 9.3 (стр. 2445) | partial | crates/uniproxy-admin/src/api/servers.rs (set_health_check); флаг читает health.rs (crates/uniproxy-core/src/health.rs); тестов эффекта нет | проверки включаются флагом; эффект на health-цикл тестом не проверен |
| `enable server` | 9.3 (стр. 2452) | done | crates/uniproxy-api/src/exec.rs; тест disable_enable_and_weight_are_visible_in_stats; crates/uniproxy-admin/src/api/mod.rs; тест runtime_api_shows_state_and_changes_servers_only_with_the_token |  |
| `experimental-mode` | 9.3 (стр. 2462) | partial | crates/uniproxy-api/src/exec.rs (Session::experimental); тест expert_and_experimental_mode_are_recorded | режим запоминается; ничего не открывает. |
| `expert-mode` | 9.3 (стр. 2479) | partial | crates/uniproxy-api/src/exec.rs (Session::expert); тест expert_and_experimental_mode_are_recorded | режим запоминается; команд, которые HAProxy открывает в экспертном режиме (httpclient), здесь нет. |
| `get map` | 9.3 (стр. 2498) | done | crates/uniproxy-api/src/exec/maps.rs, crates/uniproxy-admin/src/api/lists.rs; crates/uniproxy-acl/src/lists/list.rs; тест a_map_is_changed_by_responses_and_by_the_api; crates/uniproxy-api/tests/maps.rs |  |
| `get acl` | 9.3 (стр. 2499) | done | crates/uniproxy-api/src/exec/maps.rs, crates/uniproxy-admin/src/api/lists.rs; crates/uniproxy-acl/src/lists/list.rs; тест a_rule_puts_a_client_on_the_list_that_another_rule_reads; crates/uniproxy-api/tests/maps.rs |  |
| `get var` | 9.3 (стр. 2533) | partial | crates/uniproxy-api/src/exec.rs (get_var); crates/uniproxy-admin/src/api/mod.rs (process_var); crates/uniproxy-rules/src/vars.rs (process_value); тесты get_var_reads_process_variables_and_set_var_needs_experimental_mode_and_operator (uniproxy-api/tests/exec.rs); тест process_variables_are_set_in_experimental_mode_and_read_back (uniproxy-http/tests/api_next.rs) | только proc. имена, тип и значение без непечатных символов, до 1024 символов. Значения, которые задали правила через proc., тоже видны. |
| `get weight` | 9.3 (стр. 2539) | done | crates/uniproxy-api/tests/exec.rs; тест get_weight_reports_current_and_initial; crates/uniproxy-admin/src/api/mod.rs; тест runtime_api_shows_state_and_changes_servers_only_with_the_token | живой тест проверяет вес мягко (0 или 1 при 50% от 1); точное значение проверяет только тест executor |
| `help` | 9.3 (стр. 2547) | partial | crates/uniproxy-api/src/render.rs (render_help); тест session_commands; тест help_lists_commands_for_the_level | список команд своего уровня и поиск по началу слова (`help show`). Описания команд нет: только имена, как в HAProxy-списке без текста. |
| `httpclient` | 9.3 (стр. 2552) | todo |  |  |
| `kill` | 9.3 (стр. 2565) | todo |  |  |
| `new ssl ca-file` | 9.3 (стр. 2572) | partial | crates/uniproxy-api/src/trust.rs, crates/uniproxy-api/src/exec/trust.rs, crates/uniproxy-api/src/parse/trust.rs, crates/uniproxy-tls/src/trust.rs, crates/uniproxy-tls/src/live.rs, crates/uniproxy-tls/src/crl_info.rs, crates/uniproxy-admin/src/api/trust.rs; тест a_commit_of_the_ca_file_changes_what_new_handshakes_trust_and_not_what_is_open, a_session_resumes_between_commits_and_not_after_one, the_request_names_the_ca_of_the_file_and_the_new_one_after_a_commit, without_ca_names_the_request_names_no_ca_and_the_certificate_is_still_checked, a_revoked_certificate_is_refused_once_the_crl_file_is_committed (crates/uniproxy/tests/client_ca.rs) | новые рукопожатия получают новый CA сразу после commit, открытые соединения продолжают; неверный payload ничего не меняет; новый файл подключается строкой crt-list (ca-file, crl-file); имена CA в запросе как у HAProxy (ca_names); сессии возобновляются между commit и не возобновляются после него |
| `new ssl cert` | 9.3 (стр. 2577) | partial | crates/uniproxy-api/src/certs.rs, crates/uniproxy-api/src/exec/ssl.rs, crates/uniproxy-tls/src/served.rs, crates/uniproxy-tls/src/book.rs, crates/uniproxy-admin/src/api/certs.rs; тест a_transaction_changes_what_clients_see_only_when_committed (uniproxy/tests/certs.rs); тест commit_changes_what_clients_get_and_abort_does_not; тест one_transaction_at_a_time_and_only_for_existing_files; тест a_broken_or_mismatched_payload_is_refused_and_changes_nothing; тест a_new_file_is_listed_and_not_served_until_it_is_used; тест a_served_file_cannot_be_deleted | файл появляется без сертификата и не отдаётся, пока не станет частью crt-list (add ssl crt-list) |
| `new ssl crl-file` | 9.3 (стр. 2582) | partial | crates/uniproxy-api/src/trust.rs, crates/uniproxy-api/src/exec/trust.rs, crates/uniproxy-api/src/parse/trust.rs, crates/uniproxy-tls/src/trust.rs, crates/uniproxy-tls/src/live.rs, crates/uniproxy-tls/src/crl_info.rs, crates/uniproxy-admin/src/api/trust.rs; тест a_commit_of_the_ca_file_changes_what_new_handshakes_trust_and_not_what_is_open, a_session_resumes_between_commits_and_not_after_one, the_request_names_the_ca_of_the_file_and_the_new_one_after_a_commit, without_ca_names_the_request_names_no_ca_and_the_certificate_is_still_checked, a_revoked_certificate_is_refused_once_the_crl_file_is_committed (crates/uniproxy/tests/client_ca.rs) | show выводит версию, подпись, издателя, даты и число отозванных, а не полный текст openssl; сессии возобновляются между commit и не возобновляются после него; новый файл подключается строкой crt-list (ca-file, crl-file) |
| `prepare acl` | 9.3 (стр. 2587) | done | crates/uniproxy-api/src/exec/maps.rs, crates/uniproxy-admin/src/api/lists.rs; crates/uniproxy-acl/src/lists/list.rs; тест a_rule_puts_a_client_on_the_list_that_another_rule_reads; crates/uniproxy-api/tests/maps.rs |  |
| `prepare map` | 9.3 (стр. 2600) | done | crates/uniproxy-api/src/exec/maps.rs, crates/uniproxy-admin/src/api/lists.rs; crates/uniproxy-acl/src/lists/list.rs; тест a_map_is_changed_by_responses_and_by_the_api; crates/uniproxy-api/tests/maps.rs |  |
| `prompt` | 9.3 (стр. 2611) | partial | crates/uniproxy-api/src/exec.rs (Session::prompt); тест session_commands | режим запоминается в сессии. Запрос HTTP - это одна сессия, приглашения и интерактивного режима нет. |
| `publish backend` | 9.3 (стр. 2633) | done | crates/uniproxy-api/src/parse.rs, crates/uniproxy-api/src/exec.rs (Command::Backend), crates/uniproxy-admin/src/api/mod.rs (set_published); тест an_unpublished_route_is_passed_over_until_it_is_published (uniproxy-http/tests/api_publish.rs); тест publish_and_unpublish_are_refused_without_the_token | уровень operator, как в manual; исходники HAProxy (cli_has_level ADMIN) требуют admin. Бэкенд - маршрут, имя как в show stat. Состояние в памяти: после перезагрузки снова из конфига, как у HAProxy. Нет отказа 'No effect on a disabled backend' (отключённых маршрутов нет) |
| `purge backend` | 9.3 (стр. 2638) | todo |  |  |
| `purge all servers` | 9.3 (стр. 2647) | done | crates/uniproxy-admin/src/api/roster.rs, crates/uniproxy-core/src/lb/pool.rs; тест a_purged_server_goes_with_its_last_connection | как purge server, для всех серверов бэкенда |
| `purge server` | 9.3 (стр. 2652) | done | crates/uniproxy-admin/src/api/roster.rs, crates/uniproxy-core/src/lb/pool.rs; тест a_purged_server_goes_with_its_last_connection | уходит с последним соединением |
| `quit` | 9.3 (стр. 2660) | done | crates/uniproxy-api/src/exec.rs; тест quit_closes_the_connection |  |
| `set anon` | 9.3 (стр. 2663) | partial | crates/uniproxy-api/src/exec/anon.rs (hide, hash); crates/uniproxy-api/src/exec.rs (execute); crates/uniproxy-admin/src/api/mod.rs (anon_names); тесты names_and_addresses_are_hashed_and_the_rest_is_kept; anonymized_mode_hides_names_and_addresses_under_the_session_key | имена прокси, серверов и адреса серверов, а также IPv4/IPv6 адреса в ответах скрываются 24-битным хешем под ключом сессии. Значения хеша не совпадают с HAProxy; совпадают между собой для одного ключа. Скрываются не все поля, а все совпавшие слова ответа. |
| `set dynamic-cookie-key backend` | 9.3 (стр. 2679) | done | crates/uniproxy-api/src/parse.rs, crates/uniproxy-core/src/lb/pool.rs (set_dynamic_key), crates/uniproxy-admin/src/api/mod.rs; тесты enable_again_and_a_new_key_change_the_ids_given_out, the_dynamic_cookie_commands_need_admin (uniproxy-http/tests/api_dynamic_cookie.rs) | ключ ровно из одного слова; для бэкенда без cookie ошибка |
| `set anon global-key` | 9.3 (стр. 2683) | partial | crates/uniproxy-admin/src/api/mod.rs (GLOBAL_ANON_KEY); тест set_anon_refuses_a_key_when_turning_off_and_a_bad_global_key | ключ по умолчанию для set anon on. Не читается из конфигурации (anonkey не поддержан). |
| `set http-hardening` | 9.3 (стр. 2688) | todo |  |  |
| `set map` | 9.3 (стр. 2701) | done | crates/uniproxy-api/src/exec/maps.rs, crates/uniproxy-admin/src/api/lists.rs; crates/uniproxy-acl/src/lists/list.rs; тест a_map_is_changed_by_responses_and_by_the_api; crates/uniproxy-api/tests/maps.rs |  |
| `set maxconn frontend` | 9.3 (стр. 2706) | done | crates/uniproxy-core/src/gate.rs; тесты set_maxconn_frontend_shows_in_stats_and_global_is_bounded_by_the_configuration, max_connections_holds_the_excess_client_until_one_ends, a_change_of_the_limits_is_felt_at_once, the_limits_are_exact_across_threads | фронтенды: http, https, tcp:адрес. 0 не принимает никого |
| `set maxconn server` | 9.3 (стр. 2715) | done | crates/uniproxy-core/tests/queue.rs; тест runtime_controls_drain_maint_weight_and_maxconn; crates/uniproxy-api/tests/exec.rs; тест state_and_maxconn_visible_in_stats_and_servers_state |  |
| `set maxconn global` | 9.3 (стр. 2720) | done | crates/uniproxy-core/src/gate.rs; тесты set_maxconn_frontend_shows_in_stats_and_global_is_bounded_by_the_configuration, a_frontend_that_is_full_does_not_close_the_others, the_limits_are_exact_across_threads | HTTP, HTTPS и TCP вместе, как maxconn процесса в HAProxy; 0 возвращает настроенный лимит, больше настроенного нельзя |
| `set profiling memory` | 9.3 (стр. 2728) | todo |  |  |
| `set profiling tasks` | 9.3 (стр. 2729) | todo |  |  |
| `set rate-limit connections global` | 9.3 (стр. 2746) | done | crates/uniproxy-core/src/gate.rs; тесты a_rate_limit_delays_clients_and_drops_none, connections_that_come_too_fast_wait | скользящая секунда, как freq_ctr HAProxy; лишние соединения ждут, а не отбрасываются; при гонке потоков возможно превышение на несколько соединений |
| `set rate-limit http-compression global` | 9.3 (стр. 2752) | done | crates/uniproxy-admin/src/api/frontends.rs, crates/uniproxy-core/src/gate.rs; тест above_the_rate_nothing_is_compressed | в килобайтах за секунду, как в HAProxy |
| `set rate-limit sessions global` | 9.3 (стр. 2758) | done | crates/uniproxy-admin/src/api/frontends.rs (set_rate_limit); crates/uniproxy-core/src/gate.rs; тест a_rate_limit_delays_clients_and_drops_none (uniproxy-http/tests/api_runtime.rs) |  |
| `set rate-limit ssl-sessions global` | 9.3 (стр. 2764) | done | crates/uniproxy-admin/src/api/frontends.rs (set_rate_limit); crates/uniproxy-core/src/gate.rs; тесты a_rate_limit_delays_clients_and_drops_none, every_rate_has_its_own_clients (uniproxy-http/tests/api_runtime.rs) |  |
| `set server` | 9.3 (стр. 2771) | partial | crates/uniproxy-api/src/exec.rs (server_command), crates/uniproxy-admin/src/api/servers.rs (ServerCtl::set_addr, set_health); тест state_and_maxconn_visible_in_stats_and_servers_state; crates/uniproxy-core/tests/queue.rs; тест runtime_controls_drain_maint_weight_and_maxconn; crates/uniproxy-http/tests/api_runtime.rs: тест set_server_addr_reports_haproxy_text_and_moves_the_server, тест set_server_health_is_refused_on_a_tracking_server_and_state_is_not, тест set_server_addr_needs_admin_and_a_valid_address | state (ready, drain, maint), health, addr и maxconn применяются; addr меняет адрес через Server::move_to (порт тоже), ответ как у HAProxy (IP/port changed ... by 'stats socket command', nothing changed). Имя, которое ведёт резолвер, получает свой адрес обратно при следующем ответе (в журнале есть строка). health на tracking-сервере отказывает текстом HAProxy; state на нём принимается, как в HAProxy (там нет проверки). Не сделано: agent (not supported), agent-addr, check-addr, check-port, fqdn, name, ssl, порт через +X/-Y (маппинг портов), сервер, чьё имя ещё не разрешено, принимает addr только с портом (иначе ошибка). |
| `set severity-output` | 9.3 (стр. 2873) | partial | crates/uniproxy-api/src/exec/feedback.rs; тест severity_output_prefixes_feedback_and_errors_but_not_show_output | [ERR] или [3] у ошибок и [INFO] или [6] у отчётов команд; у show, get и help префикса нет. HAProxy выбирает уровень для каждого сообщения, здесь два уровня по виду ответа. |
| `set ssl ca-file` | 9.3 (стр. 2877) | partial | crates/uniproxy-api/src/trust.rs, crates/uniproxy-api/src/exec/trust.rs, crates/uniproxy-api/src/parse/trust.rs, crates/uniproxy-tls/src/trust.rs, crates/uniproxy-tls/src/live.rs, crates/uniproxy-tls/src/crl_info.rs, crates/uniproxy-admin/src/api/trust.rs; тест a_commit_of_the_ca_file_changes_what_new_handshakes_trust_and_not_what_is_open, a_session_resumes_between_commits_and_not_after_one, the_request_names_the_ca_of_the_file_and_the_new_one_after_a_commit, without_ca_names_the_request_names_no_ca_and_the_certificate_is_still_checked, a_revoked_certificate_is_refused_once_the_crl_file_is_committed (crates/uniproxy/tests/client_ca.rs) | новые рукопожатия получают новый CA сразу после commit, открытые соединения продолжают; неверный payload ничего не меняет; новый файл подключается строкой crt-list (ca-file, crl-file); имена CA в запросе как у HAProxy (ca_names); сессии возобновляются между commit и не возобновляются после него |
| `set ssl cert` | 9.3 (стр. 2894) | partial | crates/uniproxy-api/src/certs.rs, crates/uniproxy-api/src/exec/ssl.rs, crates/uniproxy-tls/src/served.rs, crates/uniproxy-tls/src/book.rs, crates/uniproxy-admin/src/api/certs.rs; тест a_transaction_changes_what_clients_see_only_when_committed (uniproxy/tests/certs.rs); тест commit_changes_what_clients_get_and_abort_does_not; тест one_transaction_at_a_time_and_only_for_existing_files; тест a_broken_or_mismatched_payload_is_refused_and_changes_nothing; тест a_new_file_is_listed_and_not_served_until_it_is_used; тест a_served_file_cannot_be_deleted | payload — PEM с цепочкой и ключом в одном блоке; ключ проверяется при set, а не при commit; только файлы, которые отдаёт слушатель (tls: {cert, key} и ACME), и новые файлы (crt-list читает их из памяти для ca-file и crl-file); .ocsp, .issuer, .sctl, JWT не поддержаны; имя, начинающееся со звёздочки, адресуется только как транзакция (экранирование не сохраняется); изменения только в памяти, перезагрузка читает файлы заново |
| `set ssl crl-file` | 9.3 (стр. 2930) | partial | crates/uniproxy-api/src/trust.rs, crates/uniproxy-api/src/exec/trust.rs, crates/uniproxy-api/src/parse/trust.rs, crates/uniproxy-tls/src/trust.rs, crates/uniproxy-tls/src/live.rs, crates/uniproxy-tls/src/crl_info.rs, crates/uniproxy-admin/src/api/trust.rs; тест a_commit_of_the_ca_file_changes_what_new_handshakes_trust_and_not_what_is_open, a_session_resumes_between_commits_and_not_after_one, the_request_names_the_ca_of_the_file_and_the_new_one_after_a_commit, without_ca_names_the_request_names_no_ca_and_the_certificate_is_still_checked, a_revoked_certificate_is_refused_once_the_crl_file_is_committed (crates/uniproxy/tests/client_ca.rs) | show выводит версию, подпись, издателя, даты и число отозванных, а не полный текст openssl; сессии возобновляются между commit и не возобновляются после него; новый файл подключается строкой crt-list (ca-file, crl-file) |
| `set ssl ech` | 9.3 (стр. 2946) | todo |  |  |
| `set ssl ocsp-response` | 9.3 (стр. 2969) | todo |  |  |
| `set ssl tls-key` | 9.3 (стр. 2986) | n/a |  | см. show tls-keys: ключей билетов, которые можно задать, у rustls нет |
| `set table` | 9.3 (стр. 2993) | partial | crates/uniproxy-api/src/exec.rs (SetTable); crates/uniproxy-admin/src/api/tables.rs (TableCtl::set); тест set_table_creates_entries_and_checks_types_and_values; тест set_passes_pairs_to_the_table_and_reports_its_errors | key и data.<тип> <значение> создают и меняют записи; все пары проверяются до записи. Скорости (*_rate) и conn_cur задать нельзя. Форма ptr не поддержана. |
| `set timeout cli` | 9.3 (стр. 3011) | partial | crates/uniproxy-api/src/exec.rs (SetTimeoutCli); тест set_timeout_cli_takes_whole_seconds_and_is_kept_by_the_session | значение запоминается в сессии и нигде не действует: запрос HTTP заканчивается по таймауту сервера, а не по этой команде. |
| `set var` | 9.3 (стр. 3016) | partial | crates/uniproxy-api/src/parse.rs (set var), crates/uniproxy-api/src/exec.rs; crates/uniproxy-admin/src/api/mod.rs (set_process_var); тест get_and_set_var_parse_proc_names_and_fmt_texts; тест get_var_reads_process_variables_and_set_var_needs_experimental_mode_and_operator | только fmt с обычным текстом (без %-подстановок); expr отвечает not implemented: выражения вычисляет движок правил. Нужен режим experimental-mode, как в HAProxy. Имён не больше 256 (ограничение таблицы процесса), текст до 4096 байт. |
| `set weight` | 9.3 (стр. 3030) | done | crates/uniproxy-api/src/exec.rs; тест disable_enable_and_weight_are_visible_in_stats; crates/uniproxy-core/tests/queue.rs; тест runtime_controls_drain_maint_weight_and_maxconn | вес меняется живо; 0 = нет новых запросов; максимум 256 |
| `show acl` | 9.3 (стр. 3047) | partial | crates/uniproxy-api/src/exec/maps.rs, crates/uniproxy-admin/src/api/lists.rs; crates/uniproxy-acl/src/lists/list.rs; тест a_rule_puts_a_client_on_the_list_that_another_rule_reads; crates/uniproxy-api/tests/maps.rs | ответ собирается в памяти целиком, а не выдаётся по частям |
| `show anon` | 9.3 (стр. 3061) | partial | crates/uniproxy-api/src/exec.rs (ShowAnon); тесты anonymized_mode_hides_names_and_addresses_under_the_session_key (uniproxy-api/tests/exec.rs) | ключ показывается оператору и выше, как в HAProxy; пользователь видит только состояние. |
| `show backend` | 9.3 (стр. 3065) | done | crates/uniproxy-api/src/render.rs (render_backends); тест show_backend_lists_names |  |
| `show cli level` | 9.3 (стр. 3068) | done | crates/uniproxy-api/src/exec.rs (ShowCliLevel); тест a_user_session_cannot_change_its_settings_or_raise_its_level |  |
| `operator` | 9.3 (стр. 3085) | done | crates/uniproxy-api/src/exec.rs (SetLevel); тест operator_and_user_commands_lower_the_session_level; тест a_user_session_cannot_change_its_settings_or_raise_its_level |  |
| `unpublish backend` | 9.3 (стр. 3090) | done | crates/uniproxy-api/src/parse.rs, crates/uniproxy-api/src/exec.rs (Command::Backend), crates/uniproxy-admin/src/api/mod.rs (set_published); тест an_unpublished_route_is_passed_over_until_it_is_published (uniproxy-http/tests/api_publish.rs); тест publish_and_unpublish_are_refused_without_the_token | уровень operator, как в manual (исходники: admin). Снятый маршрут пропускается при выборе, его серверы продолжают проверяться; в show stat статус 'UP (UNPUB)'. Не видно в /stats.csv и /stats.json. Для TCP-слушателей ошибка: у них нет маршрутов |
| `user` | 9.3 (стр. 3097) | done | crates/uniproxy-api/src/exec.rs (SetLevel); тест operator_and_user_commands_lower_the_session_level; тест a_user_session_cannot_change_its_settings_or_raise_its_level |  |
| `show activity` | 9.3 (стр. 3102) | partial | crates/uniproxy-api/src/render.rs (render_activity); crates/uniproxy-admin/src/api/mod.rs (activity); тест show_activity_and_threads_are_minimal_and_keep_their_levels; тест activity_and_threads_report_the_backend_or_say_not_implemented | только худшая задержка цикла (uniproxy_rt::overload::max_lag) и уровень перегрузки. Счётчиков HAProxy нет; вывод не разбирается инструментами, поля свои. |
| `show cli sockets` | 9.3 (стр. 3121) | partial | crates/uniproxy-admin/src/api/mod.rs (cli_sockets); тест show_cli_sockets_lists_the_endpoint_with_its_level | один сокет: HTTP-адрес API. Уровень admin, если задан api.token, иначе user. Unix-сокетов и списка процессов нет (всегда all). |
| `show cache` | 9.3 (стр. 3138) | done | crates/uniproxy-cache/src/dump.rs, crates/uniproxy-cache/src/cache.rs (dump), crates/uniproxy-admin/src/api/caches.rs; тесты uniproxy-cache/tests/dump.rs fresh_entries_come_most_recently_used_first_and_stale_ones_are_left_out, the_values_of_the_headers_it_varies_on_are_not_shown; uniproxy-http/tests/api_cache.rs show_cache_lists_the_cache_and_its_fresh_entries, one_answer_holds_at_most_a_thousand_entries | строка на кеш (их столько, сколько сайтов с cache на каждом потоке) и на свежую запись. Вместо адресов в памяти - номера; vary - хеш значений заголовков, как в HAProxy (0 - ответ не зависит от них). Не больше 1000 записей в ответе, тогда последняя строка говорит об этом. type всегда full |
| `show default-server` | 9.3 (стр. 3161) | n/a |  | default-server здесь не объект времени выполнения: его значения уходят в серверы при импорте и конфигурации. Команда отвечает 'not implemented'. |
| `show defaults` | 9.3 (стр. 3166) | n/a |  | именованных секций defaults в нашем конфиге нет (импорт разворачивает их в бэкенды), так что список всегда пуст. Команда отвечает 'not implemented'. |
| `show dev` | 9.3 (стр. 3171) | todo |  |  |
| `show env` | 9.3 (стр. 3212) | done | crates/uniproxy-api/src/exec/env.rs (show, is_secret); crates/uniproxy-admin/src/api/mod.rs (env); тест show_env_lists_sorted_variables_and_hides_secrets; тест show_env_one_variable_or_not_found; тест show_env_needs_operator_level (uniproxy-api/tests/env.rs) | NAME=значение, как в HAProxy, но отсортировано по имени, а значения имён со словами PASS, SECRET, TOKEN, KEY, CREDENTIAL, AUTH, PRIVATE, COOKIE, SESSION и значения с паролем внутри (postgres://user:pass@host) печатаются как <hidden>. Имя совпадает целиком (в HAProxy - по префиксу с '='). |
| `show errors` | 9.3 (стр. 3222) | done | crates/uniproxy-stats/src/errors.rs, crates/uniproxy-http/src/bad_message.rs, crates/uniproxy-api/src/errors.rs; тесты show_errors_dumps_the_last_bad_request_without_its_credentials, show_errors_has_the_last_bad_response_of_a_backend, the_latest_bad_message_per_side_is_kept_and_cut_and_a_flood_is_not, the_position_is_the_line_that_is_wrong | последний плохой запрос каждого фронтенда и ответ каждого бэкенда (HTTP/1), до 16 КиБ; значения Authorization, Cookie и Set-Cookie скрыты; место ошибки — начало строки; имя прокси вместо iid |
| `show events` | 9.3 (стр. 3278) | partial | crates/uniproxy-api/src/events.rs (run, parse); crates/uniproxy-admin/src/api/events.rs; crates/uniproxy/src/rings.rs (RingEvents); тесты events.rs (show_events_*, dumping_a_ring_needs_operator_level, a_ring_is_dumped_one_line_per_event, zero_ends_the_events_with_nul, sanitize_replaces_control_and_non_ascii_bytes, wait_is_refused_with_its_reason) | список буферов и дамп строк уровнем operator; -0, -n, -s, -r, -h. -w и -u — ошибка с объяснением: ответ — один блок текста. Дамп — самые новые строки, до 100000 |
| `show fd` | 9.3 (стр. 3326) | n/a |  | таблицы дескрипторов по потокам здесь нет: дескрипторы живут в задачах и сокетах, учёта по номеру нет. Предел дескрипторов виден в show info (Ulimit-n, когда будет задан). Команда отвечает 'not implemented'. |
| `show filter classes` | 9.3 (стр. 3359) | todo |  |  |
| `show filter instance` | 9.3 (стр. 3370) | todo |  |  |
| `show filter instances` | 9.3 (стр. 3380) | todo |  |  |
| `show http-hardening` | 9.3 (стр. 3391) | todo |  |  |
| `show info` | 9.3 (стр. 3412) | partial | crates/uniproxy-admin/src/api/mod.rs (Backend::info); тест runtime_api_shows_state_and_changes_servers_only_with_the_token; тест show_info_reports_connection_counters_and_rate | CurrConns, CumConns, CumReq, ConnRate (по фронтендам), Uptime, Start_time_sec, Nbproc и Process_num (1), Hard_maxconn (maxconn при старте), Maxsock (2 x Hard_maxconn + 1024, как расчёт дескрипторов), Ulimit-n (мягкий предел при старте), ConnRateLimit, SessRateLimit, SslRateLimit, CurrSslConns, MaxSslConns, Idle_pct. Не заданы: Run_queue (нет счётчика задач планировщика), Memmax_MB и PoolAlloc_MB (нет аллокатора с учётом), Release_date (нет даты сборки). |
| `show libs` | 9.3 (стр. 3526) | partial | crates/uniproxy-admin/src/api/libs.rs; тест show_libs_lists_the_build_and_needs_operator | пакеты и версии из Cargo.lock, вкомпилированного в бинарник. Разделяемых объектов с диапазонами адресов нет; формат строки свой, первая строка - заголовок. |
| `show map` | 9.3 (стр. 3539) | partial | crates/uniproxy-api/src/exec/maps.rs, crates/uniproxy-admin/src/api/lists.rs; crates/uniproxy-acl/src/lists/list.rs; тест a_map_is_changed_by_responses_and_by_the_api; crates/uniproxy-api/tests/maps.rs | ответ собирается в памяти целиком, а не выдаётся по частям |
| `show peers` | 9.3 (стр. 3556) | partial | uniproxy-api: command.rs (ShowPeers), parse.rs (parse_show_peers), exec.rs, peers.rs (show, json, prometheus); uniproxy: peers/hub.rs (snapshot, report), link.rs; uniproxy-admin pages.rs (/peers.json, /metrics); тест show_peers_metrics_and_json_show_a_session_up_and_down (crates/uniproxy/tests/peers_show.rs) | текст, JSON и метрики по снимку раз в секунду; без указателей, task_calls, appctx, таймеров reconnect/heartbeat, confirm, tx_hbt, no_hbt и даты изменения; dict отвечает ошибкой (словарей нет) |
| `show pools` | 9.3 (стр. 3611) | n/a |  | у UniProxy нет пулов памяти: буферы берутся у аллокатора под каждое использование. Список пулов нечего показать. Команда отвечает 'not implemented'. |
| `show profiling` | 9.3 (стр. 3645) | n/a |  | профилирования задач и памяти нет (set profiling не поддержан). Команда отвечает 'not implemented'. |
| `show resolvers` | 9.3 (стр. 3664) | done | crates/uniproxy-core/src/names/stats.rs, crates/uniproxy-api/src/render.rs; тесты queries_and_answers_are_counted, resolvers_are_shown_as_by_haproxy, the_runtime_api_shows_how_the_dns_servers_do | секция — dns, имя зоны или system (кого спрашивают о SRV, если dns.servers не заданы); update приписан серверу, который ответил последним |
| `show quic` | 9.3 (стр. 3683) | partial | crates/uniproxy-quic/src/figures.rs, crates/uniproxy-core/src/sessions.rs, crates/uniproxy-core/src/sessions/quic.rs, crates/uniproxy-http/src/h3/serve.rs, crates/uniproxy-http/src/h3/link.rs, crates/uniproxy-api/src/quic.rs, crates/uniproxy-admin/src/api/quic.rs; тесты the_format_and_the_filter_are_read_as_haproxy_reads_them, oneline_keeps_the_legend_and_writes_what_the_library_does_not_tell_as_dashes, a_connection_asked_for_by_its_id_is_shown_in_full, stream_stops_at_a_thousand_lines_and_counts_the_rest, an_open_request_is_shown_and_a_connection_that_has_gone_is_not (uniproxy-http/tests/show_quic.rs) | oneline, stream, full и уровни cc, sock, mux; фильтры all, clo, 0x<id>; be ничего не выводит (QUIC к серверам нет). Уровни tp и pktns пусты: библиотека не отдаёт параметры транспорта и номера пакетов. В oneline столбцы in_flight, infl_p и CID пишутся как '-': библиотека не сообщает байты в полёте и идентификаторы соединения. Нет fd. Состояние HDSHK видно, но клиент допускается уже после рукопожатия. Пустой список фильтра 0x<id> не печатает ничего, как в HAProxy. Лишние слова после фильтра отвергаются (HAProxy их молча пропускает). Не больше 1000 соединений и 1000 строк stream. |
| `show servers conn` | 9.3 (стр. 3702) | partial | crates/uniproxy-admin/src/api/servers.rs (conns); тест show_servers_conn_keeps_haproxy_columns_and_checks_the_backend | столбцы HAProxy. served и used_cur - соединения в использовании; used_max - текущее значение (максимум не ведётся). Простаивающие соединения держат воркеры по потокам и не считаются: idle-колонки, need_est, purge_delay и idle_lim - нули. |
| `show servers state` | 9.3 (стр. 3742) | partial | crates/uniproxy-admin/src/api/servers.rs (state, check_state); crates/uniproxy-core/src/lb/restore.rs (op_state, admin_bits); тесты runtime_api_shows_state_and_changes_servers_only_with_the_token, check_status_shows_the_probe_kind_for_up_servers_when_the_site_checks, crates/uniproxy-api/tests/state_file.rs what_we_write_is_what_we_read | формат HAProxy, первая строка - версия. srv_op_state (STARTING и STOPPING по счётчику rise/fall, STOPPED при maint), srv_admin_state (CMAINT у disabled, FMAINT, FDRAIN), srv_check_health, srv_check_state (с PAUSED), srv_check_status и srv_check_result по последней проверке (код по уровню: L4CON/L7STS при сбое, приближённо), srv_fqdn для имени, srv_check_addr и srv_check_port. Не заданы srvrecord (SRV-записей нет), srv_use_ssl только как наличие TLS, агентные адреса и bk/srv_f_forced_id (ключа id нет). |
| `show sess` | 9.3 (стр. 3844) | done | crates/uniproxy-core/src/sessions.rs, crates/uniproxy-admin/src/api/sess.rs, crates/uniproxy-api/src/sess.rs; тесты a_kept_connection_is_shown_with_its_requests_and_can_be_ended, an_http2_connection_is_shown_and_ended_as_well, a_list_is_as_long_as_asked_for_and_says_how_many_there_are, show_sess_takes_a_selector_and_options | строка на соединение клиента, а не на поток HTTP/2: id, proto, src, fe, be, srv, age как в HAProxy и requests; фильтры backend, frontend, server, older; не больше 1000, самые старые. Подробного вида (all) со внутренностями HAProxy нет, show-uri и susp — ошибка |
| `show stat` | 9.3 (стр. 3890) | partial | crates/uniproxy-api/src/exec.rs (show_stat); crates/uniproxy-admin/src/api/stat.rs; тест runtime_api_shows_state_and_changes_servers_only_with_the_token; тест show_stat_backend_row_has_queue_length_and_no_check_without_health; тест check_status_shows_the_probe_kind_for_up_servers_when_the_site_checks; TCP-листенеры: crates/uniproxy-core/src/meter.rs, тест tcp_listeners_are_in_the_statistics_and_the_runtime_api_without_any_site | BACKEND: qcur, qmax (наибольшая очередь пула, на пути ожидания), smax, rate_max, lbtot (равен stot: каждая сессия проходит балансировщик один раз); SERVER: smax, rate_max, qmax (очередь, в которой ждали только этот сервер); FRONTEND: smax, rate_max (соединения в секунду). smax и rate_max - сумма максимумов по потокам: не меньше истинного максимума, может быть больше. check_status L4OK/L7OK у up-сервера, когда у сайта есть проверка. Нет qlimit. Также /stats.csv и /metrics на admin-порту. |
| `show ssl ca-file` | 9.3 (стр. 4054) | partial | crates/uniproxy-api/src/trust.rs, crates/uniproxy-api/src/exec/trust.rs, crates/uniproxy-api/src/parse/trust.rs, crates/uniproxy-tls/src/trust.rs, crates/uniproxy-tls/src/live.rs, crates/uniproxy-tls/src/crl_info.rs, crates/uniproxy-admin/src/api/trust.rs; тест a_commit_of_the_ca_file_changes_what_new_handshakes_trust_and_not_what_is_open, a_session_resumes_between_commits_and_not_after_one, the_request_names_the_ca_of_the_file_and_the_new_one_after_a_commit, without_ca_names_the_request_names_no_ca_and_the_certificate_is_still_checked, a_revoked_certificate_is_refused_once_the_crl_file_is_committed (crates/uniproxy/tests/client_ca.rs) | новые рукопожатия получают новый CA сразу после commit, открытые соединения продолжают; неверный payload ничего не меняет; новый файл подключается строкой crt-list (ca-file, crl-file); имена CA в запросе как у HAProxy (ca_names); сессии возобновляются между commit и не возобновляются после него |
| `show ssl cert` | 9.3 (стр. 4104) | partial | crates/uniproxy-api/src/certs.rs, crates/uniproxy-api/src/exec/ssl.rs, crates/uniproxy-tls/src/served.rs, crates/uniproxy-tls/src/book.rs, crates/uniproxy-admin/src/api/certs.rs; тест a_transaction_changes_what_clients_see_only_when_committed (uniproxy/tests/certs.rs); тест commit_changes_what_clients_get_and_abort_does_not; тест one_transaction_at_a_time_and_only_for_existing_files; тест a_broken_or_mismatched_payload_is_refused_and_changes_nothing; тест a_new_file_is_listed_and_not_served_until_it_is_used; тест a_served_file_cannot_be_deleted | только файлы, которые отдаёт слушатель (tls: {cert, key} и ACME), и новые файлы (crt-list читает их из памяти для ca-file и crl-file); .ocsp, .issuer, .sctl, JWT не поддержаны; имя, начинающееся со звёздочки, адресуется только как транзакция (экранирование не сохраняется); изменения только в памяти, перезагрузка читает файлы заново |
| `show ssl crl-file` | 9.3 (стр. 4149) | partial | crates/uniproxy-api/src/trust.rs, crates/uniproxy-api/src/exec/trust.rs, crates/uniproxy-api/src/parse/trust.rs, crates/uniproxy-tls/src/trust.rs, crates/uniproxy-tls/src/live.rs, crates/uniproxy-tls/src/crl_info.rs, crates/uniproxy-admin/src/api/trust.rs; тест a_commit_of_the_ca_file_changes_what_new_handshakes_trust_and_not_what_is_open, a_session_resumes_between_commits_and_not_after_one, the_request_names_the_ca_of_the_file_and_the_new_one_after_a_commit, without_ca_names_the_request_names_no_ca_and_the_certificate_is_still_checked, a_revoked_certificate_is_refused_once_the_crl_file_is_committed (crates/uniproxy/tests/client_ca.rs) | show выводит версию, подпись, издателя, даты и число отозванных, а не полный текст openssl; сессии возобновляются между commit и не возобновляются после него; новый файл подключается строкой crt-list (ca-file, crl-file) |
| `show ssl crt-list` | 9.3 (стр. 4195) | partial | uniproxy-admin/src/api/crt_lists.rs (заголовок # файл), uniproxy-api/src/exec/ssl.rs; тест parse: uniproxy-api/tests/parse.rs; uniproxy/src/certs/crt_lists.rs (runtime_lines_are_added_shown_and_deleted_and_a_refused_one_changes_nothing) | файлы, строки и -n как в HAProxy; строки выводятся как в файле |
| `show ssl ech` | 9.3 (стр. 4212) | todo |  |  |
| `show ssl jwt` | 9.3 (стр. 4263) | todo |  |  |
| `show ssl ocsp-response` | 9.3 (стр. 4273) | todo |  |  |
| `show ssl ocsp-updates` | 9.3 (стр. 4318) | todo |  |  |
| `show ssl providers` | 9.3 (стр. 4349) | n/a |  | rustls не имеет провайдеров OpenSSL; конфигурация их не выбирает |
| `show ssl sni` | 9.3 (стр. 4361) | partial | uniproxy-api/src/exec/ssl.rs (show_sni), uniproxy/src/certs/crt_lists/control.rs (sni); тест parse: uniproxy-api/tests/parse.rs | столбцы как в HAProxy; Frontend/Bind — <слушатель>/<файл>:<строка>, по строке на каждый слушатель; -f, -A, -t не поддерживаются (ошибка); строки из конфигурации без crt-list не показываются |
| `show startup-logs` | 9.3 (стр. 4409) | done | crates/uniproxy-rt/src/note.rs (startup_logs, mark_serving), crates/uniproxy/src/main.rs; тесты show_startup_logs_gives_what_was_told_before_the_start_was_marked_done, the_startup_buffer_keeps_what_fits_and_says_once_that_more_was_lost | всё, что сказано до начала обслуживания, до 64 КиБ |
| `show table` | 9.3 (стр. 4416) | partial | crates/uniproxy-api/src/exec.rs (show_table, entry_line); crates/uniproxy-admin/src/api/tables.rs (TableCtl); тест dump_prints_header_then_key_use_exp_and_data_in_order; тест show_table_dumps_entries_in_haproxy_layout_with_rate_periods; тест show_table_filters_by_data_and_by_key; тест show_table_contents_need_operator_level_as_in_haproxy | список таблиц; дамп с фильтрами data.<тип> (также <тип>[n]) и key. Строка как в HAProxy, но без shard=, а указатель в начале строки - стабильный идентификатор от ключа, не адрес. Форма ptr не поддержана. Пользователь без operator видит только заголовок, как в HAProxy. |
| `show tasks` | 9.3 (стр. 4518) | n/a |  | задачи здесь - futures локальных потоков (async), очереди выполнения с подсчётом нет. Команда отвечает 'not implemented'. |
| `show threads` | 9.3 (стр. 4529) | partial | crates/uniproxy-api/src/render.rs (render_threads); тест show_activity_and_threads_are_minimal_and_keep_their_levels | только число потоков и худшая задержка: дампа состояния потоков нет (uniproxy-rt не отдаёт задержку по каждому потоку). Вывод не разбирается инструментами. |
| `show tls-keys` | 9.3 (стр. 4549) | n/a |  | rustls держит ключи билетов внутри Ticketer, случайные при старте; ни прочитать, ни задать их нельзя; билеты меняются перезапуском |
| `show schema json` | 9.3 (стр. 4556) | partial | crates/uniproxy-api/src/schema.rs; тест show_schema_json_is_the_schema_of_show_info_json | схема для show info json. Схемы show stat json нет: show stat json не реализован. |
| `show trace` | 9.3 (стр. 4570) | todo |  |  |
| `show version` | 9.3 (стр. 4581) | done | crates/uniproxy-api/src/exec.rs (ShowVersion), crates/uniproxy-api/src/parse.rs; тест show_version_is_the_version_line_for_users_and_the_bad_forms_are_refused | одна строка с версией, без лишних слов, как в HAProxy; доступна уровню user |
| `shutdown frontend` | 9.3 (стр. 4592) | partial | crates/uniproxy-core/src/gate.rs (shut), crates/uniproxy-rt/src/close.rs, crates/uniproxy-io/src/link.rs (closed), crates/uniproxy/src/supervisor.rs, crates/uniproxy-admin/src/api/frontends.rs, crates/uniproxy-http/src/service.rs (attach_listener); тесты uniproxy/tests/shutdown_frontend.rs shutdown_frees_the_port_and_the_frontend_is_gone_for_good, shutdown_frees_a_tcp_frontend_too, the_next_worker_opens_what_was_shut, shutdown_of_https_lets_no_more_clients_of_http3_in, shutdown_frontend_needs_admin_and_names_a_frontend; uniproxy-core/tests/gate.rs whoever_waits_when_a_frontend_is_shut_is_let_in; uniproxy-rt/tests/close.rs a_closed_listener_ends_its_loops_on_every_thread | порт TCP свободен сразу: сокет закрывают и рабочий, и главный процесс. Перезагрузка открывает фронтенд снова. UDP-порт HTTP/3 остаётся у главного процесса до перезагрузки (он хранит эти сокеты, чтобы она не рвала соединения), но новых клиентов там не принимают. Фронтенд исчезает из show stat и из команд; кто подключён, обслуживается дальше. Не сделано: '#<id>' вместо имени |
| `shutdown session` | 9.3 (стр. 4607) | done | crates/uniproxy-core/src/sessions.rs (kill); тесты a_silent_connection_ends_at_once_when_it_is_killed_and_no_other_does, a_request_that_waits_for_its_server_ends_at_once_and_the_log_says_who_ended_it, a_client_that_keeps_its_proxy_header_back_can_be_killed_too | закрывается соединение клиента целиком, со всеми его потоками HTTP/2; в журнале K, как в HAProxy |
| `shutdown sessions server` | 9.3 (стр. 4615) | done | crates/uniproxy-admin/src/api/servers.rs (shutdown_sessions) -> crates/uniproxy-core/src/cut.rs; тесты shutdown_sessions_server_ends_what_is_open, the_operator_can_end_the_sessions_of_a_server_that_goes_on |  |
| `trace` | 9.3 (стр. 4625) | todo |  |  |
| `update ssl ocsp-response` | 9.3 (стр. 4816) | todo |  |  |
| `wait` | 9.3 (стр. 4829) | done | crates/uniproxy-api/src/parse.rs (parse_wait), crates/uniproxy-api/src/exec.rs (WAIT_USAGE); crates/uniproxy-admin/src/api/wait.rs; тесты wait_sleeps_for_the_delay_and_says_done, wait_conditions_are_checked_with_haproxy_texts, wait_needs_admin_and_refuses_bad_delays_and_long_ones (uniproxy-http/tests/api_wait.rs); тест wait_takes_units_flags_and_one_condition | без условия и с be-removable, be-unknown, srv-removable, srv-unknown; тексты Done./Failed. как в HAProxy. -u принимается, но ожидание всегда неприрываемое: соединение не проверяется во время ожидания. Задержка не больше 60 с. Текст по истечении: 'Wait delay expired.' без пробела в конце. be-removable: бэкенды здесь не удаляются, поэтому существующий бэкенд не станет удаляемым (Failed). |

## Команды master CLI (management 9.4.1)

Раздел HAProxy: mgmt 9.4.1. Ключ категории: `master-cli`.

| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |
|---|---|---|---|---|
| `@` | 9.4.1 (стр. 4909) | todo |  |  |
| `@@` | 9.4.1 (стр. 4974) | todo |  |  |
| `expert-mode` | 9.4.1 (стр. 5016) | todo |  |  |
| `experimental-mode` | 9.4.1 (стр. 5023) | todo |  |  |
| `hard-reload` | 9.4.1 (стр. 5030) | todo |  |  |
| `mcli-debug-mode` | 9.4.1 (стр. 5038) | todo |  |  |
| `prompt` | 9.4.1 (стр. 5045) | todo |  |  |
| `reload` | 9.4.1 (стр. 5066) | todo |  |  |
| `show proc` | 9.4.1 (стр. 5109) | todo |  |  |
| `show startup-logs` | 9.4.1 (стр. 5131) | todo |  |  |
