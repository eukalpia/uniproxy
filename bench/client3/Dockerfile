# Клиент HTTP/3: та же oha, собранная с поддержкой HTTP/3 (в готовых сборках её нет).
FROM rust:1-bookworm AS build
ARG OHA_VERSION=1.17.0
RUN cargo install oha --version "$OHA_VERSION" --locked --no-default-features --features rustls,http3 --root /out

FROM debian:bookworm-slim
COPY --from=build /out/bin/oha /usr/local/bin/oha
CMD ["sleep", "infinity"]
