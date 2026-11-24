# Клиент стенда.
#  - wrk (HTTP/1.1, задержки p99) и curl (проверки маршрутов);
#  - oha (HTTP/2 по h2c): умеет разный Host на каждый запрос (h2load берёт :authority
#    только из первого URI, поэтому для 500 сайтов не подходит).
FROM debian:bookworm-slim
ARG TARGETARCH
ARG OHA_VERSION=1.17.0
RUN apt-get update \
 && apt-get install -y --no-install-recommends wrk curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
# Бинарник oha с GitHub, sha256 зафиксирован. Проверено на arm64 (Apple M4) и amd64.
RUN set -eux; \
    case "$TARGETARCH" in \
      arm64) sha=0b360c858f6277a5fca691d38adbd2dbc8c344d049ddf1a12fee8a762351ea24 ;; \
      amd64) sha=85c6eb98066b8c8bd513b2dd96fafd8f9863249ea653606bae1ca2e3a75c43d2 ;; \
      *) echo "unsupported arch $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /usr/local/bin/oha "https://github.com/hatoo/oha/releases/download/v${OHA_VERSION}/oha-linux-${TARGETARCH}"; \
    echo "$sha  /usr/local/bin/oha" | sha256sum -c -; \
    chmod +x /usr/local/bin/oha
COPY rotate.lua /bench/rotate.lua
WORKDIR /bench
CMD ["sleep", "infinity"]
