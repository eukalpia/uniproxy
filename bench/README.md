# Стенд сравнения прокси

Стенд меряет прокси по сценариям из таблицы «Цели» в
`docs/superpowers/specs/2026-11-25-uniproxy-design.md`: HTTP/1.1 и HTTP/2 (h2c), 1 и 500 сайтов,
файл 64 КБ, журнал, память, плюс L4 (TCP) и HTTPS (часть `tls`: TLS 1.3, сертификат ECDSA P-256,
соединение на каждый запрос, полные рукопожатия). Прокси: `haproxy` (эталон), `uniproxy` (наш), `nginx`,
`caddy`, `traefik`, `envoy` (их конфиги — в `others.py`), `nginx-direct` (бэкенд без прокси, потолок
стенда). На GitHub: `gh workflow run bench -f refs=main -f others="haproxy nginx caddy traefik envoy"`.

## Запуск

Нужны Docker (compose v2), bash и python3 (только стандартная библиотека).

```sh
bench/run.sh haproxy --duration 30 --repeat 3     # рекомендуется: медиана и разброс по 3 прогонам
bench/run.sh uniproxy --duration 30 --repeat 3
bench/run.sh nginx-direct --duration 30 --repeat 3
bench/run.sh haproxy --duration 5                 # короткая проверка: все ячейки с результатами ненулевые
```

Результаты:
- `bench/results/<YYYY-MM-DD>-<hostname>-<proxy>.md` — подробный отчёт одного прокси (параметры, таблица,
  проверки, загрузка CPU, сырой вывод wrk и oha);
- `bench/results/<YYYY-MM-DD>-<hostname>-comparison.md` — таблица сравнения: колонка на прокси. Строится
  из `bench/results/raw/<дата>-<hostname>-<proxy>/`, которые `run.sh` сохраняет для каждого прокси.
  Повторный запуск за ту же дату перезаписывает файлы.

Проверить конфиг без запуска:

```sh
python3 bench/gen.py --proxy haproxy --sites 500 --log off --out bench/.gen/haproxy.cfg
docker run --rm --add-host backend:127.0.0.1 -v "$PWD/bench/.gen:/c" haproxy:3.5.1 haproxy -c -V -f /c/haproxy.cfg
python3 bench/gen.py --proxy uniproxy --sites 500 --log off --out bench/.gen/uniproxy.yaml
docker run --rm -v "$PWD/bench/.gen:/cfg:ro" uniproxy-bench-uniproxy uniproxy -c /cfg/uniproxy.yaml --check
```

`haproxy -c` без `-V` не печатает «Configuration file is valid». `--add-host` нужен, потому что `backend`
резолвится только внутри сети compose.

Остановка и уборка (только проект стенда, чужие контейнеры не трогаются):

```sh
docker compose -f bench/compose.yaml -p uniproxy-bench down -v
```

## Состав

| Путь | Что |
|---|---|
| `compose.yaml` | сервисы `backend` (nginx), `proxy`, `client`; cpuset, лимиты журнала контейнера |
| `stand.env` | раскладка CPU (непересекающиеся cpuset) |
| `backend/` | nginx: `/` отдаёт 13 байт, `/64k` отдаёт файл 64 КиБ, `access_log off`, 4 воркера |
| `client/` | образ клиента: wrk, curl, oha (версия и sha256 зафиксированы); `rotate.lua` |
| `proxies/haproxy/` | `Dockerfile` (версия закреплена), `template.cfg` (HTTP), `template_tcp.cfg` (L4) |
| `proxies/uniproxy/` | `Dockerfile` (multi-stage: сборка `cargo build --release -p uniproxy` в `rust:1-bookworm`, рантайм `debian:bookworm-slim`), `Dockerfile.dockerignore` |
| `gen.py` | генерация конфига: `--proxy {haproxy,uniproxy} --mode {http,tcp,tls} --sites {1,500} --log {on,off}` |
| `report.py` | разбор вывода инструментов, таблицы результатов и сравнения |
| `run.sh` | оркестрация сценариев |

## Сценарии и инструменты

- **HTTP/1.1, p99:** `wrk -t4 -c256 --latency`. Для 500 сайтов `rotate.lua` по кругу ставит
  `Host: site1.test` … `site500.test`. Запросы собираются один раз в `init`.
- **HTTP/2 (h2c, prior knowledge):** `oha --http-version 2 -c256 -p10` (256 соединений по 10 потоков;
  эквивалент `h2load -c256 -m10`). Для 500 сайтов URL берутся из `.gen/h2-urls-500.txt`, `:authority` = siteN.test.
  Почему не h2load: он берёт `:authority` только из первого URI (проверено: все запросы уходили на site1).
  p99 для HTTP/2 не выводится; в таблице он только для HTTP/1.1.
- **Файл 64 КБ:** wrk по `/64k`, 500 сайтов по кругу.
- **С журналом:** HAProxy пишет журнал каждого запроса в stdout; Docker хранит его через `json-file`
  с лимитом 2×50 МБ. Стоимость включает работу Docker с логами.
- **L4 (TCP), 1 сайт:** wrk по HTTP/1.1 с keep-alive через TCP-листенер (порт 8090): HAProxy `mode tcp`,
  UniProxy секция `tcp:`. Прокси не разбирает HTTP.
- **Файлы с диска:** 1 КиБ, 64 КиБ и 10 МиБ из `/cfg/www`, без бэкенда: UniProxy (`files`), nginx (`sendfile`,
  `tcp_nopush`, `open_file_cache` с проверкой раз в секунду, как у UniProxy) и Caddy (`file_server`).
  HAProxy, Traefik и Envoy файлы не отдают. Перед замером проверяется, что файл отдан целиком.
- **Память:** `VmRSS` процесса PID 1 прокси (`/proc/1/status`) после прогонов 500 сайтов. Для UniProxy
  бинарник запущен через `exec`, поэтому он PID 1. `docker stats` в отчёте только для справки: MEM включает page cache.
- **Прогрев:** перед каждым замером та же нагрузка `WARMUP=5` с, вывод отбрасывается.
- **Проверка маршрутов:** перед каждым замером curl проверяет все сайты (HTTP/1.1, и h2c у HAProxy).
  Любой код, кроме 200, останавливает прогон. Для TCP проверяется один сайт.
- **Ошибки:** non-2xx и ошибки сокетов в любом прогоне дают «ПРОВЕРКА НЕ ПРОЙДЕНА» и код выхода 1.
  Запросы oha, не завершённые к концу прогона (`aborted due to deadline`), считаются отдельно.
- **«не реализовано»:** если прокси не умеет сценарий, ячейка помечается маркером `NOT_IMPLEMENTED`
  и не считается ошибкой. Сейчас это TCP у Caddy: в стандартной сборке его нет.

## Топология и CPU

Клиент, прокси и бэкенд работают в одной Docker-VM на непересекающихся наборах CPU (`stand.env`):

| Сервис | cpuset | Число CPU |
|---|---|---|
| client | 0-3 | 4 (`wrk -t4`) |
| proxy | 4-9 | 6 (HAProxy `nbthread 6`, UniProxy `--threads 6`; число берёт `gen.py --proxy-threads`) |
| backend | 10-13 | 4 (nginx `worker_processes 4`) |

Чтобы поменять раскладку, правьте `stand.env`. `worker_processes` в `backend/nginx.conf` задан вручную и должен
совпадать с `CPUSET_BACKEND`. `THREADS` в `run.sh` (`-t` для wrk) должен совпадать с `CPUSET_CLIENT`.

Бэкенд не должен быть узким местом. Это проверяет `nginx-direct`: его результаты лежат в сравнении как потолок.

## Как добавить прокси

Контракт:
- HTTP/1.1 на порту 8080; при наличии h2c — на 8081; TCP — на 8090 (если прокси умеет L4);
- маршрутизация по заголовку Host на бэкенд `backend:8080` (500 сайтов или 1);
- конфиг монтируется каталогом `bench/.gen` в `/cfg`; процесс прокси — PID 1 контейнера (через `exec`);
- число потоков — переменная окружения `PROXY_THREADS`;
- для не реализованных сценариев `run.sh` пишет `NOT_IMPLEMENTED` (см. `na_cell`).

Шаги: `proxies/<имя>/Dockerfile` (CMD читает `/cfg/<файл>`), функция в `GENERATORS` в `gen.py`, ветка
в `run.sh` (`case` по прокси, `CFG_FILE`, контекст сборки) и в `report.py` (порядок колонок — по списку в `run.sh`).

## Ограничения и отличия от прогона пользователя

- Стенд на Docker Desktop (macOS, Apple M4 Pro, VM на 14 CPU). Это не Linux на железе. Сравнивать с цифрами
  пользователя можно только колонки одного прогона, а не с его таблицей.
- Трафик идёт через loopback VM, без физического канала. Сценарий 64 КБ поэтому не упирается в канал
  (у пользователя, вероятно, предел ~12,7 Гбит/с).
- Хост (macOS) общий. Прогоны шли при работе других программ, и разброс между повторами заметен;
  поэтому `--repeat 3` и loadavg в отчётах.
- UniProxy принимает h2c на том же порту 8080, что и HTTP/1.1. Health-проверки включены
  по умолчанию (каждые 5 с на каждый бэкенд); у HAProxy проверок в стенде нет.
- Бэкенд слушает 8080, а не 80, как в исходном плане: одинаковый бэкенд для обоих прокси важнее номера порта.
- `Dockerfile.dockerignore` лежит рядом с Dockerfile: BuildKit читает его из каталога Dockerfile, а
  `.dockerignore` в корне репозитория пришлось бы класть вне `bench/`.
- Сборка UniProxy берёт состояние дерева на момент запуска `run.sh`; незакоммиченные изменения других
  работ попадают в бинарник. Число таких файлов записано в `meta.txt` каждого прогона.
