# Стенд: uniproxy, 2026-11-25, MacBook-Pro-eukalpia

## Параметры

- повторов прогона: 3
- длительность одного прогона, с (после прогрева 5 с): 30
- соединений (wrk -c / oha -c): 256
- потоков клиента (-t): 4
- cpuset: клиент 0-3 / прокси 4-9 (6 потоков) / бэкенд 10-13
- CPU хоста / Docker VM: macOS 14 CPU; Docker VM 14 CPU, 12599529472 байт
- клиент: wrk debian/4.1.0-3+b2 [epoll] Copyright (C) 2012 Will Glozer; oha 1.17.0
- прокси: UniProxy, сборка из коммита b06d6b9 (archive HEAD)
- бэкенд: nginx version: nginx/1.30.8
- режим: нет (трафик через прокси; HTTP/2 не реализован)

## Результаты

| Сценарий | uniproxy: запр./с, медиана (min–max) | p99 мс, медиана (min–max) | ошибки (сумма) |
|---|---:|---:|---:|
| 1 сайт, HTTP/1.1 | 432 256 (407 727–468 241) | 9.65 мс (3.61–10.20) | 0 |
| 500 сайтов, HTTP/1.1 | 437 648 (364 926–441 259) | 5.31 мс (3.58–12.43) | 0 |
| 1 сайт, HTTP/2 (h2c) | не реализовано | не реализовано | — |
| 500 сайтов, HTTP/2 (h2c) | не реализовано | не реализовано | — |
| 500 сайтов, файл 64 КБ | 129 553 (122 456–135 193) | 10.15 мс (6.68–25.55) | 0 |
| 500 сайтов, HTTP/1.1, с журналом | 400 292 (343 718–407 072) | 11.97 мс (11.45–14.39) | 0 |
| 1 сайт, L4 (TCP), HTTP/1.1 keep-alive | 445 578 (392 440–492 566) | 6.27 мс (3.72–6.89) | 0 |
| Память, 500 сайтов, VmRSS | 26.9 МиБ (26.2–27.5) | | |

docker stats после прогона 500 сайтов (MEM включает page cache): 26.8MiB / 11.73GiB; 25.7MiB / 11.73GiB; 26.04MiB / 11.73GiB.

## Проверки

Все ячейки с результатами: ответы есть, non-2xx = 0, ошибок сокетов = 0.

## Загрузка и CPU

### run1: loadavg хоста до прогона: 3:25  up 26 days, 16:33, 1 user, load averages: 20.72 20.99 14.58

- 1 сайт, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 249.39% MEM 112.9MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 272.47% MEM 17.75MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 546.01% MEM 10.72MiB / 11.73GiB
  ```
- 500 сайтов, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 256.94% MEM 112.7MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 255.23% MEM 7.613MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 530.98% MEM 24.54MiB / 11.73GiB
  ```
- 500 сайтов, файл 64 КБ:
  ```
  uniproxy-bench-backend-1 CPU 266.93% MEM 113.3MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 348.52% MEM 5.078MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 551.05% MEM 26.34MiB / 11.73GiB
  ```
- 500 сайтов, HTTP/1.1, с журналом:
  ```
  uniproxy-bench-backend-1 CPU 242.53% MEM 113.2MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 318.86% MEM 22.57MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 550.68% MEM 27.22MiB / 11.73GiB
  ```
- 1 сайт, L4 (TCP), HTTP/1.1 keep-alive:
  ```
  uniproxy-bench-backend-1 CPU 272.91% MEM 113.3MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 319.52% MEM 10.75MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 525.78% MEM 8.242MiB / 11.73GiB
  ```

### run2: loadavg хоста до прогона: 3:28  up 26 days, 16:37, 1 user, load averages: 29.50 25.47 18.04

- 1 сайт, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 282.69% MEM 112.7MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 350.76% MEM 14.18MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 570.65% MEM 12.29MiB / 11.73GiB
  ```
- 500 сайтов, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 279.04% MEM 112.9MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 351.67% MEM 6.742MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 568.38% MEM 20.66MiB / 11.73GiB
  ```
- 500 сайтов, файл 64 КБ:
  ```
  uniproxy-bench-backend-1 CPU 222.22% MEM 113.7MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 291.49% MEM 8.406MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 577.12% MEM 25.97MiB / 11.73GiB
  ```
- 500 сайтов, HTTP/1.1, с журналом:
  ```
  uniproxy-bench-backend-1 CPU 273.32% MEM 113.1MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 306.34% MEM 12.49MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 541.31% MEM 27.31MiB / 11.73GiB
  ```
- 1 сайт, L4 (TCP), HTTP/1.1 keep-alive:
  ```
  uniproxy-bench-backend-1 CPU 267.48% MEM 112.7MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 315.80% MEM 7.906MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 520.02% MEM 8.945MiB / 11.73GiB
  ```

### run3: loadavg хоста до прогона: 3:32  up 26 days, 16:41, 1 user, load averages: 20.52 22.22 18.25

- 1 сайт, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 286.60% MEM 112.8MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 365.22% MEM 19.3MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 571.09% MEM 11.22MiB / 11.73GiB
  ```
- 500 сайтов, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 279.06% MEM 112.8MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 328.58% MEM 14.04MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 574.26% MEM 21.27MiB / 11.73GiB
  ```
- 500 сайтов, файл 64 КБ:
  ```
  uniproxy-bench-backend-1 CPU 252.19% MEM 113.7MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 322.20% MEM 5.18MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 551.56% MEM 25.05MiB / 11.73GiB
  ```
- 500 сайтов, HTTP/1.1, с журналом:
  ```
  uniproxy-bench-backend-1 CPU 254.36% MEM 113MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 302.02% MEM 14.17MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 547.18% MEM 30.16MiB / 11.73GiB
  ```
- 1 сайт, L4 (TCP), HTTP/1.1 keep-alive:
  ```
  uniproxy-bench-backend-1 CPU 286.66% MEM 112.8MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 356.69% MEM 5.395MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 551.64% MEM 8.797MiB / 11.73GiB
  ```

## Сырой вывод инструментов

<details><summary>1 сайт, HTTP/1.1, run1</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     0.96ms    2.62ms  84.22ms   96.81%
    Req/Sec   102.57k    21.82k  145.21k    83.42%
  Latency Distribution
     50%  462.00us
     75%  802.00us
     90%    1.63ms
     99%   10.20ms
  12251532 requests in 30.05s, 1.56GB read
Requests/sec: 407726.79
Transfer/sec:     53.27MB
```
</details>

<details><summary>1 сайт, HTTP/1.1, run2</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     0.93ms    2.71ms 129.22ms   97.32%
    Req/Sec   108.70k    20.67k  141.77k    87.50%
  Latency Distribution
     50%  430.00us
     75%  737.00us
     90%    1.62ms
     99%    9.65ms
  12980872 requests in 30.03s, 1.66GB read
Requests/sec: 432256.36
Transfer/sec:     56.48MB
```
</details>

<details><summary>1 сайт, HTTP/1.1, run3</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency   648.49us  807.47us  29.36ms   91.07%
    Req/Sec   117.70k    10.13k  145.46k    73.17%
  Latency Distribution
     50%  407.00us
     75%  666.00us
     90%    1.33ms
     99%    3.61ms
  14052068 requests in 30.01s, 1.79GB read
Requests/sec: 468241.08
Transfer/sec:     61.18MB
```
</details>

<details><summary>500 сайтов, HTTP/1.1, run1</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     1.13ms    3.03ms 102.53ms   96.69%
    Req/Sec    91.85k    23.06k  146.29k    69.25%
  Latency Distribution
     50%  509.00us
     75%    0.92ms
     90%    2.04ms
     99%   12.43ms
  10972520 requests in 30.07s, 1.40GB read
Requests/sec: 364925.95
Transfer/sec:     47.68MB
```
</details>

<details><summary>500 сайтов, HTTP/1.1, run2</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency   779.50us    1.70ms  87.43ms   95.68%
    Req/Sec   110.10k    17.47k  132.31k    89.42%
  Latency Distribution
     50%  436.00us
     75%  716.00us
     90%    1.41ms
     99%    5.31ms
  13149802 requests in 30.05s, 1.68GB read
Requests/sec: 437647.97
Transfer/sec:     57.18MB
```
</details>

<details><summary>500 сайтов, HTTP/1.1, run3</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency   655.12us    0.86ms  38.65ms   93.25%
    Req/Sec   110.92k    11.22k  142.18k    73.25%
  Latency Distribution
     50%  440.00us
     75%  708.00us
     90%    1.18ms
     99%    3.58ms
  13242431 requests in 30.01s, 1.69GB read
Requests/sec: 441258.81
Transfer/sec:     57.65MB
```
</details>

<details><summary>1 сайт, HTTP/2 (h2c), run1</summary>

```
NOT_IMPLEMENTED: HTTP/2 не реализован в UniProxy
```
</details>

<details><summary>1 сайт, HTTP/2 (h2c), run2</summary>

```
NOT_IMPLEMENTED: HTTP/2 не реализован в UniProxy
```
</details>

<details><summary>1 сайт, HTTP/2 (h2c), run3</summary>

```
NOT_IMPLEMENTED: HTTP/2 не реализован в UniProxy
```
</details>

<details><summary>500 сайтов, HTTP/2 (h2c), run1</summary>

```
NOT_IMPLEMENTED: HTTP/2 не реализован в UniProxy
```
</details>

<details><summary>500 сайтов, HTTP/2 (h2c), run2</summary>

```
NOT_IMPLEMENTED: HTTP/2 не реализован в UniProxy
```
</details>

<details><summary>500 сайтов, HTTP/2 (h2c), run3</summary>

```
NOT_IMPLEMENTED: HTTP/2 не реализован в UniProxy
```
</details>

<details><summary>500 сайтов, файл 64 КБ, run1</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     2.03ms    2.32ms  80.68ms   94.97%
    Req/Sec    32.59k     5.02k   44.61k    82.58%
  Latency Distribution
     50%    1.58ms
     75%    2.23ms
     90%    3.33ms
     99%   10.15ms
  3893195 requests in 30.05s, 238.47GB read
Requests/sec: 129552.64
Transfer/sec:      7.94GB
```
</details>

<details><summary>500 сайтов, файл 64 КБ, run2</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     2.65ms    5.22ms 126.73ms   96.39%
    Req/Sec    30.84k     7.70k   41.69k    83.22%
  Latency Distribution
     50%    1.59ms
     75%    2.45ms
     90%    4.11ms
     99%   25.55ms
  3679686 requests in 30.05s, 225.39GB read
Requests/sec: 122455.82
Transfer/sec:      7.50GB
```
</details>

<details><summary>500 сайтов, файл 64 КБ, run3</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     1.85ms    1.38ms  34.87ms   89.24%
    Req/Sec    33.98k     3.66k   42.74k    80.75%
  Latency Distribution
     50%    1.53ms
     75%    2.13ms
     90%    3.14ms
     99%    6.68ms
  4057753 requests in 30.01s, 248.55GB read
Requests/sec: 135193.40
Transfer/sec:      8.28GB
```
</details>

<details><summary>500 сайтов, HTTP/1.1, с журналом, run1</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     1.29ms    2.84ms  88.77ms   94.53%
    Req/Sec    86.59k    19.36k  172.76k    71.39%
  Latency Distribution
     50%  533.00us
     75%    1.00ms
     90%    2.46ms
     99%   14.39ms
  10343394 requests in 30.09s, 1.32GB read
Requests/sec: 343718.16
Transfer/sec:     44.91MB
```
</details>

<details><summary>500 сайтов, HTTP/1.1, с журналом, run2</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     1.02ms    2.02ms  43.53ms   94.10%
    Req/Sec   100.66k    13.20k  136.80k    72.33%
  Latency Distribution
     50%  471.00us
     75%  805.00us
     90%    1.88ms
     99%   11.97ms
  12028437 requests in 30.05s, 1.53GB read
Requests/sec: 400291.78
Transfer/sec:     52.30MB
```
</details>

<details><summary>500 сайтов, HTTP/1.1, с журналом, run3</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     1.00ms    1.96ms  39.46ms   93.99%
    Req/Sec   102.40k    13.06k  145.41k    74.25%
  Latency Distribution
     50%  465.00us
     75%  785.00us
     90%    1.90ms
     99%   11.45ms
  12235982 requests in 30.06s, 1.56GB read
Requests/sec: 407072.40
Transfer/sec:     53.19MB
```
</details>

<details><summary>1 сайт, L4 (TCP), HTTP/1.1 keep-alive, run1</summary>

```
Running 30s test @ http://proxy:8090/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency   808.70us    1.56ms  60.62ms   94.00%
    Req/Sec   112.06k    22.44k  154.96k    80.92%
  Latency Distribution
     50%  427.00us
     75%  749.00us
     90%    1.65ms
     99%    6.27ms
  13383983 requests in 30.04s, 2.01GB read
Requests/sec: 445578.39
Transfer/sec:     68.41MB
```
</details>

<details><summary>1 сайт, L4 (TCP), HTTP/1.1 keep-alive, run2</summary>

```
Running 30s test @ http://proxy:8090/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     0.94ms    2.04ms  88.49ms   94.70%
    Req/Sec    98.69k    25.86k  158.15k    63.00%
  Latency Distribution
     50%  472.00us
     75%    0.90ms
     90%    2.02ms
     99%    6.89ms
  11785861 requests in 30.03s, 1.77GB read
Requests/sec: 392440.41
Transfer/sec:     60.26MB
```
</details>

<details><summary>1 сайт, L4 (TCP), HTTP/1.1 keep-alive, run3</summary>

```
Running 30s test @ http://proxy:8090/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency   631.22us    1.01ms  47.02ms   93.33%
    Req/Sec   124.08k    13.46k  186.98k    72.77%
  Latency Distribution
     50%  395.00us
     75%  648.00us
     90%    1.20ms
     99%    3.72ms
  14827011 requests in 30.10s, 2.22GB read
Requests/sec: 492565.71
Transfer/sec:     75.63MB
```
</details>

