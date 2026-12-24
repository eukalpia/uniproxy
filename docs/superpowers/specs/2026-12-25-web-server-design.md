# Files from the disk: design

UniProxy serves sites from the disk as nginx and Caddy do, over HTTP/1.1, HTTP/2 and HTTP/3, with
the same rules, limits, compression, logs and statistics as a proxied request. Goals, in this
order: nothing outside the directory can ever be read; right answers (RFC 9110); faster than nginx
on small and on large files; one line of configuration for the common case.

## Configuration

```yaml
sites:
  example.com:
    files: /srv/www                 # a site of files only

  app.example.com:
    routes:
      - path: /assets/*
        files: { root: /srv/app/public, strip: true }     # /assets/a.css -> /srv/app/public/a.css
        response_headers: { set: { Cache-Control: "public, max-age=31536000, immutable" } }
      - files: /srv/app/public      # a file, if there is one ...
        to: ["127.0.0.1:3000"]      # ... otherwise the application
```

| Key | Default | Meaning |
|---|---|---|
| `root` | required | The directory. A symbolic link here is followed, also when it is changed later (`current -> releases/42`). |
| `index` | `[index.html]` | Tried for a path that ends with `/`. |
| `fallback` | none | The file for a path that names nothing, with status 200: `/index.html` for single-page applications. |
| `strip` | `false` | The prefix of the route's `path` is not part of the name on the disk. |
| `precompressed` | `[br, zstd, gzip]` | `a.css.br`, `a.css.zst`, `a.css.gz` beside `a.css` are sent to clients that take them. |
| `hidden` | `false` | Names that begin with a dot are served. `/.well-known/` always is. |
| `listing` | `false` | A directory without an index is shown as a list. |
| `symlinks` | `inside` | `inside`: links are followed while they stay under `root`; an absolute link counts as one that leaves it. `none`: a link is not found. `any`: links are followed wherever they lead (`public/storage` of Laravel). |

`files` together with `to`: what is not found goes to the servers. A route with only
`files` answers 404. Methods other than GET and HEAD go to the servers, or get 405 with `Allow`.
`fallback` is only for a route without servers. In the model such a route is a `Proxy` without
backends, so that statistics, limits, rules, timeouts and compression are those of any route.

## Which file a path names

The rules (`http-request`) see the path as the client wrote it. If the file layer read the path
more generously than the rules, `deny if { path_beg /private }` could be passed with `/%70rivate`
or `/a/../private`. So a path is served only in its canonical form; any other spelling of it is
answered with a redirect (308) to the canonical one, which the rules then see. On a route that has
servers it is not redirected but not a file either: the application gets it as it came.

- a letter, a digit and `-._~!$&'()*+,;=:@` are written as themselves, every other byte as `%XX`
  with capital digits, so that each name has exactly one path;
- `.` and `..` segments are resolved, never above the root; `//` is `/`;
- never served, 404: a segment with NUL, `/` (`%2f`) or `\`, in any spelling; control characters;
- never served, 404: a segment that begins with a dot, except `/.well-known/`, unless `hidden`;
- never served, 404: the sources of PHP (`*.php`, `*.phtml`, `*.phar`, `*.php.bak` ...): a
  `wp-config.php` with its passwords is never sent by mistake. PHP itself is not supported: there
  is no way from a file to an application that runs it (decided on 2026-12-25).

The redirect always begins with exactly one `/`, so that it cannot lead to another host.

A directory without the final `/` is redirected (308) to the name with it, if it has an index or is
listed; otherwise it is not found. A file with a final `/` is not found.

A compressed neighbour is sent only if it is not older than the file itself.

## Opening

The kernel, not a comparison of strings, keeps the name inside the directory: on Linux
`openat2(root, name, RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS)`; elsewhere a walk with `openat` and
`O_NOFOLLOW` that resolves links itself. Only regular files are sent: never a device, a pipe or a
socket (`O_NONBLOCK` at the open, then `fstat`).

Threads must not wait for a disk. `RESOLVE_CACHED` and `preadv2(RWF_NOWAIT)` answer at once when
the kernel has the data in memory; when it has not, a few helper threads do the call and the event
loop goes on. Systems without these calls always use the helper threads for reads of files that are
not in our own cache.

## Speed

- Small files (up to 64 KiB) are kept in memory per thread, with the finished head of the answer,
  within a limit. An entry is looked at again (`statx`) at most once a second.
- Large files on a connection without TLS go with `sendfile`; otherwise in 64 KiB reads.
- `bench/` gets nginx and Caddy on 1 KiB, 64 KiB and 10 MiB files.

## Parts

| Part | Where |
|---|---|
| Names, types, conditions, ranges, choice of a coding, listing: no input or output, no `unsafe` | `crates/uniproxy-files` |
| Opening beneath a directory, reading without waiting, `sendfile` | `crates/uniproxy-io/src/file/` |
| Helper threads and their awaitable calls | `crates/uniproxy-rt/src/aside.rs` |
| The answer: rules, compression, all three protocols, cache in memory | `crates/uniproxy-http/src/files/` |
| `files` in the configuration | `crates/uniproxy-config` |
