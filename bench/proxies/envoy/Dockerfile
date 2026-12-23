# Конфиг монтируется из bench/.gen в /cfg. Число потоков — PROXY_THREADS (задаёт compose).
FROM envoyproxy/envoy:v1.40.2
CMD ["sh", "-c", "exec envoy -c /cfg/envoy.yaml --concurrency $PROXY_THREADS --log-level error"]
