/* Blocking GET: the simplest use. */
#include <stdio.h>

#include "http1.1.h"
#include "tls_mbedtls.h"

int main(void)
{
    static struct TlsMbedtls tls; /* caller-owned; must not move once initialized */
    if (!tls_mbedtls_init(&tls, NULL)) /* NULL: system CA bundle */
    {
        return 1;
    }
    const struct TlsEngine engine = tls_mbedtls_engine(&tls);

    struct HttpRequest req = http_req_construct_cstr(
        "GET", "https://httpbin.org/get", Vec_construct(sizeof(struct HttpHeader), heap_allocator), 5000);
    req.io_timeout = 10000;
    req.tls = &engine;

    struct HttpResponse res;
    struct HttpErrorDetail detail;
    const enum HttpConnectionError err = http_retrieve_response(&req, heap_allocator, &res, &detail);
    if (err != HTTP_CONNECT_OK)
    {
        fprintf(stderr, "failed: %s\n", http_error_string(err));
        tls_mbedtls_destruct(&tls);
        return 1;
    }

    printf("%d %.*s\n", res.status.code, (int)res.status.reason_phrase.length, res.status.reason_phrase.data);
    const struct OptionSlice type = http_headers_find(&res.headers, "Content-Type");
    if (type.some)
    {
        printf("Content-Type: %.*s\n", (int)type.value.length, type.value.data);
    }
    fwrite(res.content.slice.data, 1, Bytes_writ(&res.content), stdout);

    http_response_destruct(&res);
    tls_mbedtls_destruct(&tls);
    return 0;
}
