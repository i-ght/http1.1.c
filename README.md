# http1.1.c

An HTTP/1.1 client library in C11 (RFC 2616, with RFC 3986 URIs). Blocking and
non-blocking (`poll`) APIs share one engine.

- `http://` and `https://` (mbedTLS; certificate and hostname always verified)
- Redirects (301/302/303/307, relative `Location`), `100 Continue`
- Chunked transfer encoding, gzip/deflate decompression
- HTTP, HTTPS and SOCKS5 proxies (`CONNECT` tunnels, TLS inside TLS)
- Keep-alive: connection pools, same-origin redirect reuse, stale-connection retry
- Timeouts, threaded DNS for the async API
- Every allocation through a pluggable `Allocator` (heap or arena)
- Pluggable TLS engines (`struct TlsEngine`; mbedTLS provided)

## Build

Dependencies: a C11 compiler, mbedTLS 3.x, zlib.

```sh
sudo apt install libmbedtls-dev zlib1g-dev
./build.sh            # everything
./build.sh static     # one or more targets
./clean.sh            # empty bin/
```

| Target     | Output                                             |
|------------|----------------------------------------------------|
| `static`   | `bin/libhttp1.1.a`                                 |
| `shared`   | `bin/libhttp1.1.so`                                |
| `single`   | `bin/http1.1-single.h` (header-only build)         |
| `cli`      | `bin/http1.1`                                      |
| `examples` | `bin/example_get`, `_async`, `_arena`, `_single_header` |
| `tests`    | `bin/http1.1_tests`                                |

`CC`, `OPT` (default `-g -O2`), `CFLAGS` and `LDFLAGS` are read from the
environment. Link with `-lmbedtls -lmbedx509 -lmbedcrypto -lz -lm -pthread`.

### Header-only

```c
#define HTTP11_IMPLEMENTATION   /* in exactly one .c file */
#include "http1.1-single.h"
```

## CLI

```sh
$ bin/http1.1 GET https://httpbin.org/get
HTTP/1.1 200 OK
content-type: application/json
...

{ "url": "https://httpbin.org/get", ... }
```

Prints the final response: status line, headers, blank line, body. Exits 0 if
a response arrived, 1 on failure, 2 on bad usage.

## Usage

Blocking:

```c
static struct TlsMbedtls tls;                 /* caller-owned */
tls_mbedtls_init(&tls, NULL);                 /* NULL: system CA bundle */
struct TlsEngine engine = tls_mbedtls_engine(&tls);

struct HttpRequest req = http_req_construct_cstr("GET", "https://httpbin.org/get",
    Vec_construct(sizeof(struct HttpHeader), heap_allocator), 5000 /* connect ms */);
req.io_timeout = 10000;
req.tls = &engine;

struct HttpResponse res;
if (http_retrieve_response(&req, heap_allocator, &res, NULL) == HTTP_CONNECT_OK) {
    fwrite(res.content.slice.data, 1, Bytes_writ(&res.content), stdout);
    http_response_destruct(&res);
}
tls_mbedtls_destruct(&tls);
```

Async, with a callback per request:

```c
static void done(struct HttpResponse* res, enum HttpConnectionError err,
                 const struct HttpErrorDetail* detail, void* user_data)
{
    if (res) { /* ... */ http_response_destruct(res); }   /* the callback owns it */
    else     fprintf(stderr, "%s\n", http_error_string(err));
}

struct HttpClient* client = http_client_create(heap_allocator);
http_client_send(client, &req, done, NULL);   /* any number of requests */
while (http_client_poll(client, -1) > 0) {}  /* or: http_client_fds + poll + http_client_process */
http_client_destroy(client);
```

Keep-alive across requests (an `HttpClient` has its own pool already):

```c
struct HttpPool pool;
http_pool_init(&pool, heap_allocator);   /* max_idle 16, idle_timeout 30 s */
req.pool = &pool;                        /* repeat requests reuse connections */
/* ... */
http_pool_destruct(&pool);
```

`HttpRequest` options: `auto_redirect` (default on), `max_redirects` (10),
`auto_decompress` (on), `connect_timeout`, `io_timeout`, `tls`, `pool`, and
`proxy` (`http://`, `https://`, `socks5://`, `socks5h://`, with optional
`user:pass@`). Whatever a request points to (URI text, headers, proxy string,
TLS engine) must outlive it.

See `examples/` for complete programs, and the headers in `include/` for the
full API.

## Layout

```
include/   public headers        src/      implementation
cli/       the http1.1 CLI       examples/ example programs
tests/     test program          doc/      RFC 2616, RFC 3986
```

## Tests

`./build.sh tests && bin/http1.1_tests` runs everything offline, against
forked local servers (plain, TLS, and fake HTTP/HTTPS/SOCKS5 proxies). The
suite is clean under `-fsanitize=address,undefined`, `-fsanitize=thread` and
`valgrind --leak-check=full`.

## Limitations

- No pipelining: a connection carries one request at a time.
- No request bodies yet (GET/HEAD-style requests).
- No brotli/zstd; no proxy settings from the environment.
- mbedTLS allocates internally with `malloc` unless built with `MBEDTLS_PLATFORM_MEMORY`.
