/* One arena per request: no frees, reset when done. */
#include <stdio.h>

#include "http1.1.h"

int main(void)
{
    static _Alignas(16) uint8_t memory[1 << 20];
    struct Arena arena = arena_construct(memory, sizeof memory);
    const struct Allocator allocator = arena_allocator(&arena);

    for (int i = 1; i <= 3; i++)
    {
        char url[64];
        snprintf(url, sizeof url, "http://httpbin.org/bytes/%d", i * 1000);
        const struct HttpRequest req = http_req_construct_cstr(
            "GET", url, Vec_construct(sizeof(struct HttpHeader), allocator), 5000);

        struct HttpResponse res;
        const enum HttpConnectionError err = http_retrieve_response(&req, allocator, &res, NULL);
        if (err == HTTP_CONNECT_OK)
        {
            printf("%s: %d, %zu bytes, arena used %zu bytes\n", url, res.status.code, Bytes_writ(&res.content), arena.used);
        }
        else
        {
            printf("%s: %s\n", url, http_error_string(err));
        }
        arena_reset(&arena); /* everything from this request, at once */
    }
    return 0;
}
