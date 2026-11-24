# Стенд: nginx-direct, 2026-11-25, MacBook-Pro-eukalpia

## Параметры

- повторов прогона: 3
- длительность одного прогона, с (после прогрева 5 с): 30
- соединений (wrk -c / oha -c): 256
- потоков клиента (-t): 4
- cpuset: клиент 0-3 / прокси 4-9 (6 потоков) / бэкенд 10-13
- CPU хоста / Docker VM: macOS 14 CPU; Docker VM 14 CPU, 12599529472 байт
- клиент: wrk debian/4.1.0-3+b2 [epoll] Copyright (C) 2012 Will Glozer; oha 1.17.0
- прокси: не запускался
- бэкенд: nginx version: nginx/1.30.8
- режим: бэкенд nginx напрямую, без прокси (потолок стенда)

## Результаты

| Сценарий | nginx-direct: запр./с, медиана (min–max) | p99 мс, медиана (min–max) | ошибки (сумма) |
|---|---:|---:|---:|
| 1 сайт, HTTP/1.1 | 635 001 (611 110–644 229) | 4.72 мс (4.68–5.96) | 0 |
| 500 сайтов, HTTP/1.1 | 637 328 (634 207–643 112) | 4.44 мс (4.42–4.52) | 0 |
| 1 сайт, HTTP/2 (h2c) | — | — | — |
| 500 сайтов, HTTP/2 (h2c) | — | — | — |
| 500 сайтов, файл 64 КБ | 210 708 (205 798–211 139) | 4.45 мс (4.20–4.83) | 0 |
| 500 сайтов, HTTP/1.1, с журналом | — | — | — |
| 1 сайт, L4 (TCP), HTTP/1.1 keep-alive | — | — | — |
| Память, 500 сайтов, VmRSS | — | | |

docker stats после прогона 500 сайтов (MEM включает page cache): —.

## Проверки

Все ячейки с результатами: ответы есть, non-2xx = 0, ошибок сокетов = 0.

## Загрузка и CPU

### run1: loadavg хоста до прогона: 3:36  up 26 days, 16:45, 1 user, load averages: 15.37 18.64 17.62

- 1 сайт, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 300.54% MEM 116MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 324.77% MEM 4.965MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 0.03% MEM 8.465MiB / 11.73GiB
  ```
- 500 сайтов, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 299.95% MEM 112.8MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 325.44% MEM 9.594MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 0.03% MEM 9.141MiB / 11.73GiB
  ```
- 500 сайтов, файл 64 КБ:
  ```
  uniproxy-bench-backend-1 CPU 295.83% MEM 112.7MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 292.43% MEM 7.816MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 0.03% MEM 8.02MiB / 11.73GiB
  ```

### run2: loadavg хоста до прогона: 3:38  up 26 days, 16:46, 1 user, load averages: 10.36 15.84 16.64

- 1 сайт, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 300.75% MEM 113.3MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 316.52% MEM 6.059MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 0.04% MEM 9.387MiB / 11.73GiB
  ```
- 500 сайтов, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 299.67% MEM 113.3MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 323.18% MEM 6.676MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 0.02% MEM 9.387MiB / 11.73GiB
  ```
- 500 сайтов, файл 64 КБ:
  ```
  uniproxy-bench-backend-1 CPU 297.73% MEM 113.7MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 281.91% MEM 9.953MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 0.03% MEM 7.98MiB / 11.73GiB
  ```

### run3: loadavg хоста до прогона: 3:40  up 26 days, 16:48, 1 user, load averages: 8.85 13.71 15.71

- 1 сайт, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 300.80% MEM 113.1MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 336.16% MEM 6.625MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 0.03% MEM 9.422MiB / 11.73GiB
  ```
- 500 сайтов, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 301.73% MEM 112.9MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 333.37% MEM 5.543MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 0.03% MEM 7.852MiB / 11.73GiB
  ```
- 500 сайтов, файл 64 КБ:
  ```
  uniproxy-bench-backend-1 CPU 298.32% MEM 113MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 270.30% MEM 6.465MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 0.03% MEM 7.918MiB / 11.73GiB
  ```

## Сырой вывод инструментов

<details><summary>1 сайт, HTTP/1.1, run1</summary>

```
Running 30s test @ http://backend:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency   729.62us    1.05ms  34.27ms   86.07%
    Req/Sec   159.69k    35.11k  249.57k    64.17%
  Latency Distribution
     50%  288.00us
     75%  501.00us
     90%    2.39ms
     99%    4.68ms
  19078612 requests in 30.05s, 2.86GB read
Requests/sec: 635001.13
Transfer/sec:     97.50MB
```
</details>

<details><summary>1 сайт, HTTP/1.1, run2</summary>

```
Running 30s test @ http://backend:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency   728.87us    1.03ms  11.14ms   85.53%
    Req/Sec   162.06k    40.05k  249.82k    55.25%
  Latency Distribution
     50%  275.00us
     75%  525.00us
     90%    2.40ms
     99%    4.72ms
  19362592 requests in 30.06s, 2.90GB read
Requests/sec: 644228.98
Transfer/sec:     98.92MB
```
</details>

<details><summary>1 сайт, HTTP/1.1, run3</summary>

```
Running 30s test @ http://backend:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency   832.44us    1.86ms  53.72ms   91.95%
    Req/Sec   153.72k    41.75k  262.35k    72.58%
  Latency Distribution
     50%  295.00us
     75%  519.00us
     90%    2.40ms
     99%    5.96ms
  18364883 requests in 30.05s, 2.75GB read
Requests/sec: 611110.37
Transfer/sec:     93.83MB
```
</details>

<details><summary>500 сайтов, HTTP/1.1, run1</summary>

```
Running 30s test @ http://backend:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency   717.02us    1.00ms  13.84ms   85.66%
    Req/Sec   159.46k    35.33k  239.39k    61.83%
  Latency Distribution
     50%  290.00us
     75%  481.00us
     90%    2.35ms
     99%    4.52ms
  19048291 requests in 30.03s, 2.86GB read
Requests/sec: 634207.44
Transfer/sec:     97.38MB
```
</details>

<details><summary>500 сайтов, HTTP/1.1, run2</summary>

```
Running 30s test @ http://backend:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency   716.51us    1.00ms  10.28ms   85.18%
    Req/Sec   161.76k    34.56k  242.96k    63.83%
  Latency Distribution
     50%  289.00us
     75%  484.00us
     90%    2.37ms
     99%    4.42ms
  19325547 requests in 30.05s, 2.90GB read
Requests/sec: 643111.83
Transfer/sec:     98.74MB
```
</details>

<details><summary>500 сайтов, HTTP/1.1, run3</summary>

```
Running 30s test @ http://backend:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency   705.55us    0.99ms  13.42ms   85.74%
    Req/Sec   160.31k    36.35k  249.78k    61.08%
  Latency Distribution
     50%  288.00us
     75%  441.00us
     90%    2.29ms
     99%    4.44ms
  19150959 requests in 30.05s, 2.87GB read
Requests/sec: 637327.94
Transfer/sec:     97.86MB
```
</details>

<details><summary>500 сайтов, файл 64 КБ, run1</summary>

```
Running 30s test @ http://backend:8080/64k
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     1.32ms    1.10ms  30.93ms   83.66%
    Req/Sec    52.96k     5.78k   68.91k    69.75%
  Latency Distribution
     50%    0.93ms
     75%    1.34ms
     90%    2.91ms
     99%    4.45ms
  6325768 requests in 30.02s, 387.61GB read
Requests/sec: 210707.70
Transfer/sec:     12.91GB
```
</details>

<details><summary>500 сайтов, файл 64 КБ, run2</summary>

```
Running 30s test @ http://backend:8080/64k
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     1.31ms    0.99ms  10.11ms   80.93%
    Req/Sec    53.07k     5.41k   74.10k    67.75%
  Latency Distribution
     50%    0.94ms
     75%    1.33ms
     90%    2.85ms
     99%    4.20ms
  6338022 requests in 30.02s, 388.36GB read
Requests/sec: 211138.85
Transfer/sec:     12.94GB
```
</details>

<details><summary>500 сайтов, файл 64 КБ, run3</summary>

```
Running 30s test @ http://backend:8080/64k
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     1.36ms    1.25ms  40.45ms   86.14%
    Req/Sec    51.72k     7.06k   69.54k    73.50%
  Latency Distribution
     50%    0.94ms
     75%    1.37ms
     90%    2.96ms
     99%    4.83ms
  6179570 requests in 30.03s, 378.65GB read
Requests/sec: 205797.81
Transfer/sec:     12.61GB
```
</details>

