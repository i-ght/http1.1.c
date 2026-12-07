/* Several requests at once, each answered through a callback. */
#include <stdio.h>
#include <time.h>

#include "http1.1.h"
#include "tls_mbedtls.h"

static void on_response(struct HttpResponse* res, enum HttpConnectionError err,
                        const struct HttpErrorDetail* detail, void* user_data)
{
    const char* url = user_data;
    (void)detail;
    if (res == NULL)
    {
        printf("%-40s %s\n", url, http_error_string(err));
        return;
    }
    printf("%-40s %d, %zu bytes\n", url, res->status.code, Bytes_writ(&res->content));
    http_response_destruct(res); /* the callback owns the response */
}

int main(void)
{
    static const char* const urls[] = {
        "https://httpbin.org/delay/1",
        "https://httpbin.org/delay/1",
        "https://httpbin.org/gzip",
        "http://httpbin.org/redirect/2",
        "https://example.com/",
    };
    enum { N = sizeof urls / sizeof urls[0] };

    static struct TlsMbedtls tls;
    if (!tls_mbedtls_init(&tls, NULL))
    {
        return 1;
    }
    const struct TlsEngine engine = tls_mbedtls_engine(&tls);
    struct HttpClient* client = http_client_create(heap_allocator);

    /* Requests are copied, but what they point to must live until their callback. */
    struct HttpRequest reqs[N];
    for (int i = 0; i < N; i++)
    {
        reqs[i] = http_req_construct_cstr("GET", urls[i], Vec_construct(sizeof(struct HttpHeader), heap_allocator), 5000);
        reqs[i].io_timeout = 10000;
        reqs[i].tls = &engine;
        http_client_send(client, &reqs[i], on_response, (void*)urls[i]);
    }

    struct timespec start, end;
    clock_gettime(CLOCK_MONOTONIC, &start);
    while (http_client_poll(client, -1) > 0)
    {
        /* Or run your own loop: http_client_fds + poll + http_client_process. */
    }
    clock_gettime(CLOCK_MONOTONIC, &end);
    printf("all done in %.2f s\n", (double)(end.tv_sec - start.tv_sec) + (end.tv_nsec - start.tv_nsec) / 1e9);

    http_client_destroy(client);
    tls_mbedtls_destruct(&tls);
    return 0;
}
