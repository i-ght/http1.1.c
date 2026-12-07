/*
   http1.1 GET <url>

   Prints the final response (status line, headers, blank line, body) to
   stdout. Follows redirects, decompresses gzip/deflate, verifies TLS against
   the system CA bundle. Exits 0 if a response arrived, 1 otherwise.
*/
#include <stdio.h>
#include <string.h>
#include <strings.h>

#include "http1.1.h"
#include "tls_mbedtls.h"

static int usage(void)
{
    fprintf(stderr, "usage: http1.1 GET <url>\n");
    return 2;
}

static void print_response(const struct HttpResponse* res)
{
    printf("HTTP/%u.%u %d %.*s\n", res->status.version_major, res->status.version_minor, res->status.code,
           (int)res->status.reason_phrase.length, res->status.reason_phrase.data);
    for (size_t i = 0; i < Vec_count(&res->headers); i++)
    {
        const struct HttpHeader* h = Vec_get(&res->headers, i);
        printf("%.*s: %.*s\n", (int)h->key.length, h->key.data, (int)h->value.length, h->value.data);
    }
    printf("\n");
    fwrite(res->content.slice.data, 1, Bytes_writ(&res->content), stdout);
}

int main(int argc, char** argv)
{
    if (argc != 3)
    {
        return usage();
    }
    if (strcasecmp(argv[1], "GET") != 0)
    {
        fprintf(stderr, "http1.1: only GET is supported\n");
        return usage();
    }

    struct URI uri;
    if (uri_parse(slice_construct0(argv[2]), &uri) != URI_PARSE_OK)
    {
        fprintf(stderr, "http1.1: invalid URI: %s\n", argv[2]);
        return 1;
    }

    static struct TlsMbedtls tls;
    if (!tls_mbedtls_init(&tls, NULL))
    {
        fprintf(stderr, "http1.1: could not load the system CA bundle\n");
        return 1;
    }
    const struct TlsEngine engine = tls_mbedtls_engine(&tls);

    struct HttpRequest req = http_req_construct("GET", uri, Vec_construct(sizeof(struct HttpHeader), heap_allocator), 10000);
    req.io_timeout = 30000;
    req.tls = &engine;

    struct HttpResponse res;
    struct HttpErrorDetail detail;
    const enum HttpConnectionError err = http_retrieve_response(&req, heap_allocator, &res, &detail);
    if (err != HTTP_CONNECT_OK)
    {
        fprintf(stderr, "http1.1: %s", http_error_string(err));
        if (err == HTTP_CONNECT_PROTOCOL_VIOLATION_ERR)
        {
            fprintf(stderr, ": %s", http_violation_string(detail.violation));
        }
        else if (err == HTTP_CONNECT_IO_ERR)
        {
            fprintf(stderr, ": %s", strerror(detail.os_error));
        }
        fprintf(stderr, "\n");
        tls_mbedtls_destruct(&tls);
        return 1;
    }

    print_response(&res);
    http_response_destruct(&res);
    tls_mbedtls_destruct(&tls);
    return 0;
}
