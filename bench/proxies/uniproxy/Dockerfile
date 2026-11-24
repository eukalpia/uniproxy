# UniProxy для стенда. Контекст сборки — корень репозитория (см. compose.yaml / run.sh).
# Сборка в rust:1-bookworm, рантайм в debian:bookworm-slim.
FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release -p uniproxy

FROM debian:bookworm-slim
COPY --from=build /src/target/release/uniproxy /usr/local/bin/uniproxy
# exec: uniproxy становится PID 1 (run.sh читает VmRSS из /proc/1/status).
# Конфиг монтируется в /cfg; число потоков — переменная PROXY_THREADS (задаёт compose из stand.env).
CMD ["sh", "-c", "exec uniproxy -c /cfg/uniproxy.yaml --threads $PROXY_THREADS"]
