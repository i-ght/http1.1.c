/*
   The single-header build: ./build.sh single makes bin/http1.1-single.h.
   Define HTTP11_IMPLEMENTATION in exactly one .c file before including it.
*/
#define HTTP11_IMPLEMENTATION
#include "http1.1-single.h"

#include <stdio.h>

int main(void)
{
    struct URI uri;
    const char* text = "https://user@example.com:8443/a/./b/../c?q#f";
    if (uri_parse(slice_construct0(text), &uri) != URI_PARSE_OK)
    {
        return 1;
    }
    printf("scheme %.*s, host %.*s, port %u, path %.*s\n",
           (int)uri.scheme.length, uri.scheme.data,
           (int)uri.authority.value.host.length, uri.authority.value.host.data,
           uri.authority.value.port.value,
           (int)uri.path.length, uri.path.data);

    const struct HttpRequest req = http_req_construct_cstr(
        "GET", "http://httpbin.org/status/204", Vec_construct(sizeof(struct HttpHeader), heap_allocator), 5000);
    struct HttpResponse res;
    const enum HttpConnectionError err = http_retrieve_response(&req, heap_allocator, &res, NULL);
    if (err != HTTP_CONNECT_OK)
    {
        printf("GET failed: %s\n", http_error_string(err));
        return 1;
    }
    printf("GET %d\n", res.status.code);
    http_response_destruct(&res);
    return 0;
}
