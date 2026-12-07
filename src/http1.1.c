#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <arpa/inet.h>

#include "decompress.h"
#include "http1.1.h"

enum
{
    HTTP_PORT = 80,
    HTTPS_PORT = 443,
    SOCKS_PORT = 1080,
    HEAD_MAX = 64 * 1024,
    CHUNK_LINE_MAX = 4096
};

static bool is_https(const struct URI* uri)
{
    return slice_equal_ignore_case_cstr(uri->scheme, "https");
}

static uint16_t http_default_port(const struct URI* uri)
{
    return is_https(uri) ? HTTPS_PORT : HTTP_PORT;
}

static bool http_is_digit(const char c) { return c >= '0' && c <= '9'; }

/* 1*DIGIT starting at *i, capped so it can't overflow. */
static bool http_parse_digits(const struct Slice s, uint64_t* i, unsigned* value)
{
    const uint64_t start = *i;
    *value = 0;
    while (*i < s.length && http_is_digit(s.data[*i]))
    {
        *value = *value * 10 + (unsigned)(s.data[*i] - '0');
        if (*value > 1000)
        {
            return false;
        }
        (*i)++;
    }
    return *i > start;
}

enum ParseHttpStatusLineError http_parse_status_line(const struct Slice line, struct HttpStatusLine* status)
{
    struct HttpStatusLine result = {0};

    uint64_t i = 5;
    if (!slice_starts_with_cstr(line, "HTTP/") ||
        !http_parse_digits(line, &i, &result.version_major) ||
        i >= line.length || line.data[i++] != '.' ||
        !http_parse_digits(line, &i, &result.version_minor) ||
        i >= line.length || line.data[i++] != ' ')
    {
        return PARSE_STATUS_LINE_ERR_INVALID_VERSION;
    }

    /* Status-Code = 3DIGIT */
    if (i + 3 > line.length || !http_is_digit(line.data[i]) || !http_is_digit(line.data[i + 1]) || !http_is_digit(line.data[i + 2]))
    {
        return PARSE_STATUS_LINE_ERR_INVALID_CODE;
    }
    const int code = (line.data[i] - '0') * 100 + (line.data[i + 1] - '0') * 10 + (line.data[i + 2] - '0');
    if (code < 100 || code > 599)
    {
        return PARSE_STATUS_LINE_ERR_INVALID_CODE;
    }
    result.code = (enum HttpStatusCode)code;
    i += 3;

    /* Lenient: accept a missing " Reason-Phrase", which some servers send. */
    if (i < line.length && line.data[i++] != ' ')
    {
        return PARSE_STATUS_LINE_ERR_INVALID_CODE;
    }

    /* Reason-Phrase = *<TEXT, excluding CR, LF> */
    result.reason_phrase = slice_drop(line, i);
    for (uint64_t j = 0; j < result.reason_phrase.length; j++)
    {
        const unsigned char c = (unsigned char)result.reason_phrase.data[j];
        if ((c < 32 && c != '\t') || c == 127)
        {
            return PARSE_STATUS_LINE_ERR_INVALID_REASON;
        }
    }

    *status = result;
    return PARSE_STATUS_LINE_OK;
}

struct OptionSlice http_headers_find(const struct Vec* headers, const char key[])
{
    for (size_t i = 0; i < Vec_count(headers); i++)
    {
        const struct HttpHeader* header = Vec_get(headers, i);
        if (slice_equal_ignore_case_cstr(header->key, key))
        {
            return option_slice_some(header->value);
        }
    }
    return option_slice_none();
}

struct HttpRequest http_req_construct(const char* method, const struct URI uri, struct Vec headers, int connect_timeout)
{
    const struct HttpRequest req = {
        .method = method,
        .uri = uri,
        .headers = headers,
        .connect_timeout = connect_timeout,
        .io_timeout = 0,
        .auto_redirect = true,
        .max_redirects = 10,
        .tls = NULL,
        .auto_decompress = true,
        .proxy = NULL};
    return req;
}

struct HttpRequest http_req_construct_cstr(const char* method, const char* uri, struct Vec headers, int connect_timeout)
{
    struct URI parsed;
    if (uri_parse(slice_construct0(uri), &parsed) != URI_PARSE_OK)
    {
        abort();
    }
    return http_req_construct(method, parsed, headers, connect_timeout);
}

/* Copies s into an exact-size allocation. Empty slices point at a static "". */
static bool own(const struct Allocator a, struct Slice* s)
{
    if (s->length == 0)
    {
        *s = slice_construct("", 0);
        return true;
    }
    char* copy = a.resize(a.ctx, NULL, 0, s->length);
    if (copy == NULL)
    {
        return false;
    }
    memcpy(copy, s->data, s->length);
    s->data = copy;
    return true;
}

static void disown(const struct Allocator a, const struct Slice s)
{
    if (s.length > 0)
    {
        a.resize(a.ctx, (char*)s.data, s.length, 0);
    }
}

static void free_owned(
    const struct Allocator a,
    struct HttpStatusLineOption* status,
    struct Vec* headers)
{
    if (status->some)
    {
        disown(a, status->value.reason_phrase);
        status->some = false;
    }
    for (size_t i = 0; i < Vec_count(headers); i++)
    {
        const struct HttpHeader* header = Vec_get(headers, i);
        disown(a, header->key);
        disown(a, header->value);
    }
    Vec_destruct(headers);
}


static void components_destruct(const struct Allocator a, struct HttpResponseComponents* components)
{
    free_owned(a, &components->status, &components->headers);
    Bytes_destruct(&components->body);
}

static struct HttpResponseComponents* last_response(const struct HttpConnection* connection)
{
    assert(Vec_count(&connection->responses) > 0);
    return Vec_get(&connection->responses, Vec_count(&connection->responses) - 1);
}

static enum HttpConnectionError violation(struct HttpConnection* connection, const enum ProtocolViolationKind kind)
{
    connection->violation = kind;
    return HTTP_CONNECT_PROTOCOL_VIOLATION_ERR;
}

/* Socket errors that aren't protocol violations. */
static enum HttpConnectionError socket_error(const enum SocketError err)
{
    switch (err)
    {
    case SOCKET_OK: return HTTP_CONNECT_OK;
    case SOCKET_ERR_RESOLVE: return HTTP_CONNECT_RESOLVE_ERR;
    case SOCKET_ERR_TIMEOUT: return HTTP_CONNECT_TIMEOUT_ERR;
    case SOCKET_ERR_ALLOC: return HTTP_CONNECT_ALLOC_ERR;
    case SOCKET_ERR_TLS: return HTTP_CONNECT_TLS_ERR;
    case SOCKET_ERR_TLS_VERIFY: return HTTP_CONNECT_TLS_VERIFY_ERR;
    case SOCKET_ERR_PROXY: return HTTP_CONNECT_PROXY_ERR;
    default: return HTTP_CONNECT_IO_ERR;
    }
}

static int64_t now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static bool http_put(struct Bytes* bytes, const struct Slice s)
{
    return s.length == 0 || Bytes_write(bytes, (const uint8_t*)s.data, s.length) == OK;
}

static bool http_put_cstr(struct Bytes* bytes, const char c_str[])
{
    return http_put(bytes, slice_construct0(c_str));
}

static bool http_is_hex(const char c)
{
    return http_is_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static unsigned http_hex_value(const char c)
{
    return http_is_digit(c) ? (unsigned)(c - '0') : (unsigned)((c | 0x20) - 'a' + 10);
}

static struct Slice bytes_slice(const struct Bytes* bytes)
{
    return slice_construct(bytes->slice.data, Bytes_writ(bytes));
}

/* Host to connect to / verify: IP-literal brackets stripped. IPvFuture can't be used. */
static bool connect_host(const struct Authority* authority, struct Slice* host)
{
    *host = authority->host;
    if (host->length >= 2 && host->data[0] == '[')
    {
        if (host->data[1] == 'v' || host->data[1] == 'V')
        {
            return false;
        }
        *host = slice_subslice(*host, 1, host->length - 1);
    }
    return host->length > 0;
}

static bool percent_decode(struct Bytes* out, const struct Slice s)
{
    out->writ = 0;
    for (uint64_t i = 0; i < s.length; i++)
    {
        char c = s.data[i];
        if (c == '%' && i + 2 < s.length)
        {
            c = (char)(http_hex_value(s.data[i + 1]) * 16 + http_hex_value(s.data[i + 2]));
            i += 2;
        }
        if (Bytes_write(out, (const uint8_t*)&c, 1) != OK)
        {
            return false;
        }
    }
    return true;
}

static uint16_t effective_port(const struct URI* uri)
{
    return uri->authority.value.port.some ? uri->authority.value.port.value : http_default_port(uri);
}

/* RFC 6454 origin: scheme, host, port. */
static bool same_origin(const struct URI* a, const struct URI* b)
{
    return a->authority.some && b->authority.some &&
           slice_equal_ignore_case(a->scheme, b->scheme) &&
           slice_equal_ignore_case(a->authority.value.host, b->authority.value.host) &&
           effective_port(a) == effective_port(b);
}

static bool has_proxy_credentials(const struct HttpConnection* connection)
{
    return connection->proxy_kind != HTTP_PROXY_NONE && connection->proxy.authority.value.user_info.some;
}

/* Parses req->proxy and decodes its credentials. */
static enum HttpConnectionError setup_proxy(struct HttpConnection* connection)
{
    connection->proxy_kind = HTTP_PROXY_NONE;
    if (connection->req->proxy == NULL)
    {
        return HTTP_CONNECT_OK;
    }
    struct URI* proxy = &connection->proxy;
    if (uri_parse(slice_construct0(connection->req->proxy), proxy) != URI_PARSE_OK || !proxy->authority.some)
    {
        return HTTP_CONNECT_URI_ERR;
    }

    const struct { const char* scheme; enum HttpProxyKind kind; } kinds[] = {
        {"http", HTTP_PROXY_HTTP}, {"https", HTTP_PROXY_HTTPS},
        {"socks5", HTTP_PROXY_SOCKS5}, {"socks5h", HTTP_PROXY_SOCKS5H}};
    for (size_t i = 0; i < sizeof kinds / sizeof kinds[0]; i++)
    {
        if (slice_equal_ignore_case_cstr(proxy->scheme, kinds[i].scheme))
        {
            connection->proxy_kind = kinds[i].kind;
        }
    }
    if (connection->proxy_kind == HTTP_PROXY_NONE)
    {
        return HTTP_CONNECT_URI_ERR;
    }

    /* userinfo = user [ ":" password ] */
    const struct OptionSlice user_info = proxy->authority.value.user_info;
    if (user_info.some)
    {
        const struct OptionU64 colon = slice_index_of_cstr(user_info.value, ":");
        const uint64_t user_end = colon.some ? colon.value : user_info.value.length;
        const struct Slice pass = colon.some ? slice_drop(user_info.value, colon.value + 1) : slice_construct("", 0);
        if (!percent_decode(&connection->proxy_user, slice_take(user_info.value, user_end)) ||
            !percent_decode(&connection->proxy_pass, pass))
        {
            return HTTP_CONNECT_ALLOC_ERR;
        }
    }
    return HTTP_CONNECT_OK;
}

/* RFC 2617 2: "Basic " base64(user ":" password) */
static bool put_basic_auth(struct Bytes* out, const struct HttpConnection* connection)
{
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    struct Bytes plain = Bytes_construct(connection->allocator);
    bool ok = http_put(&plain, bytes_slice(&connection->proxy_user)) && http_put_cstr(&plain, ":") &&
              http_put(&plain, bytes_slice(&connection->proxy_pass)) && http_put_cstr(out, "Basic ");

    const unsigned char* p = (const unsigned char*)plain.slice.data;
    const size_t n = Bytes_writ(&plain);
    for (size_t i = 0; ok && i < n; i += 3)
    {
        const unsigned v = (unsigned)p[i] << 16 | (i + 1 < n ? (unsigned)p[i + 1] << 8 : 0) | (i + 2 < n ? p[i + 2] : 0);
        const char quad[4] = {
            alphabet[v >> 18 & 63],
            alphabet[v >> 12 & 63],
            i + 1 < n ? alphabet[v >> 6 & 63] : '=',
            i + 2 < n ? alphabet[v & 63] : '='};
        ok = http_put(out, slice_construct(quad, 4));
    }
    Bytes_destruct(&plain);
    return ok;
}

static uint16_t proxy_port(const struct HttpConnection* connection)
{
    const struct OptionU16 port = connection->proxy.authority.value.port;
    if (port.some)
    {
        return port.value;
    }
    switch (connection->proxy_kind)
    {
    case HTTP_PROXY_HTTP: return HTTP_PORT;
    case HTTP_PROXY_HTTPS: return HTTPS_PORT;
    default: return SOCKS_PORT;
    }
}

/*
   After a redirect the caller's Host no longer applies, and once the target
   has left the original origin, credentials aren't forwarded.
*/
static bool skip_header(const struct HttpConnection* connection, const struct Slice key)
{
    return (connection->redirects > 0 && slice_equal_ignore_case_cstr(key, "Host")) ||
           (connection->cross_origin &&
            (slice_equal_ignore_case_cstr(key, "Authorization") || slice_equal_ignore_case_cstr(key, "Cookie")));
}

static bool format_request(const struct HttpConnection* connection, struct Bytes* out)
{
    const struct HttpRequest* req = connection->req;
    const struct URI* uri = &connection->uri;
    const struct Authority authority = connection->authority;

    bool ok = http_put_cstr(out, connection->method) && http_put_cstr(out, " ");
    /* 5.1.2: absolute-form to a proxy. */
    if (connection->forward)
    {
        ok = ok && http_put_cstr(out, "http://") && http_put(out, authority.host);
        if (authority.port.some)
        {
            char port[8];
            snprintf(port, sizeof port, ":%u", authority.port.value);
            ok = ok && http_put_cstr(out, port);
        }
    }
    ok = ok && http_put(out, uri->path.length > 0 ? uri->path : slice_construct0("/"));
    if (uri->query.some)
    {
        ok = ok && http_put_cstr(out, "?") && http_put(out, uri->query.value);
    }
    ok = ok && http_put_cstr(out, " HTTP/1.1\r\n");

    if (connection->redirects > 0 || !http_headers_find(&req->headers, "Host").some)
    {
        ok = ok && http_put_cstr(out, "Host: ") && http_put(out, authority.host);
        if (authority.port.some && authority.port.value != http_default_port(uri))
        {
            char port[8];
            snprintf(port, sizeof port, ":%u", authority.port.value);
            ok = ok && http_put_cstr(out, port);
        }
        ok = ok && http_put_cstr(out, "\r\n");
    }

    for (size_t i = 0; i < Vec_count(&req->headers); i++)
    {
        const struct HttpHeader* header = Vec_get(&req->headers, i);
        if (skip_header(connection, header->key))
        {
            continue;
        }
        ok = ok && http_put(out, header->key) && http_put_cstr(out, ": ") && http_put(out, header->value) && http_put_cstr(out, "\r\n");
    }

    if (connection->forward && has_proxy_credentials(connection) &&
        !http_headers_find(&req->headers, "Proxy-Authorization").some)
    {
        ok = ok && http_put_cstr(out, "Proxy-Authorization: ") && put_basic_auth(out, connection) && http_put_cstr(out, "\r\n");
    }

    if (req->auto_decompress && !http_headers_find(&req->headers, "Accept-Encoding").some)
    {
        ok = ok && http_put_cstr(out, "Accept-Encoding: gzip, deflate\r\n");
    }

    /* 8.1: persistent by default in HTTP/1.1; said explicitly for HTTP/1.0 servers and proxies. */
    if (!http_headers_find(&req->headers, "Connection").some)
    {
        ok = ok && http_put_cstr(out, "Connection: keep-alive\r\n");
    }

    return ok && http_put_cstr(out, "\r\n");
}

/* token = 1*<any CHAR except CTLs or separators> */
static bool is_token(const struct Slice s)
{
    for (uint64_t i = 0; i < s.length; i++)
    {
        const char c = s.data[i];
        if (c <= 32 || c >= 127 || strchr("()<>@,;:\\\"/[]?={}", c) != NULL)
        {
            return false;
        }
    }
    return s.length > 0;
}

/*
4.2 Message Headers

   message-header = field-name ":" [ field-value ]
   field-name     = token

   Header fields can be extended over multiple lines by preceding each
   extra line with at least one SP or HT. The folded value keeps its
   CRLF + whitespace, which is equivalent to a single SP.

   The status reason and every key/value are copied out of raw, which is
   then freed.
*/
static struct Slice next_line(struct Slice* rest)
{
    const uint64_t end = slice_index_of_cstr(*rest, "\r\n").value;
    const struct Slice line = slice_take(*rest, end);
    *rest = slice_drop(*rest, end + 2);
    return line;
}

static bool is_folded(const struct Slice s)
{
    return s.length > 0 && (s.data[0] == ' ' || s.data[0] == '\t');
}

/* Parses CRLF-terminated header lines, appending owned copies to response->headers. */
static enum HttpConnectionError parse_header_lines(
    struct HttpConnection* connection,
    struct HttpResponseComponents* response,
    struct Slice rest)
{
    const struct Allocator a = connection->allocator;
    while (rest.length > 0)
    {
        struct Slice line = next_line(&rest);
        if (is_folded(line))
        {
            return violation(connection, PROTOCOL_VIOLATION_INVALID_HEADER);
        }
        while (is_folded(rest))
        {
            const struct Slice continuation = next_line(&rest);
            line = slice_construct(line.data, (uint64_t)(continuation.data + continuation.length - line.data));
        }

        const struct OptionU64 colon = slice_index_of_cstr(line, ":");
        if (!colon.some || !is_token(slice_take(line, colon.value)))
        {
            return violation(connection, PROTOCOL_VIOLATION_INVALID_HEADER);
        }
        struct HttpHeader header = {
            .key = slice_take(line, colon.value),
            .value = slice_trim(slice_drop(line, colon.value + 1))};

        if (!own(a, &header.key))
        {
            return HTTP_CONNECT_ALLOC_ERR;
        }
        if (!own(a, &header.value))
        {
            disown(a, header.key);
            return HTTP_CONNECT_ALLOC_ERR;
        }
        if (Vec_push_back(&response->headers, &header) != OK)
        {
            disown(a, header.key);
            disown(a, header.value);
            return HTTP_CONNECT_ALLOC_ERR;
        }
    }
    return HTTP_CONNECT_OK;
}

enum TransferCoding
{
    CODING_IDENTITY,
    CODING_CHUNKED,
    CODING_UNSUPPORTED /* gzip, compress, deflate, unknown, or chunked not last */
};

/* Content-Length = 1*DIGIT */
static bool parse_content_length(const struct Slice s, uint64_t* length)
{
    *length = 0;
    for (uint64_t i = 0; i < s.length; i++)
    {
        if (!http_is_digit(s.data[i]) || *length > (UINT64_MAX - 9) / 10)
        {
            return false;
        }
        *length = *length * 10 + (uint64_t)(s.data[i] - '0');
    }
    return s.length > 0;
}

/*
14.41 Transfer-Encoding = "Transfer-Encoding" ":" 1#transfer-coding
   transfer-coding = "chunked" | transfer-extension
   Codings apply in order, so chunked must be last. "identity" is a no-op.
*/
static enum TransferCoding transfer_coding(const struct Slice value)
{
    bool chunked_last = false;
    struct SliceSplit split = slice_split_cstr(value, ",");
    for (struct OptionSlice item; (item = slice_split_next(&split)).some;)
    {
        const struct OptionU64 params = slice_index_of_cstr(item.value, ";");
        const struct Slice name = slice_trim(slice_take(item.value, params.some ? params.value : item.value.length));
        if (name.length == 0 || slice_equal_ignore_case_cstr(name, "identity"))
        {
            continue;
        }
        if (!slice_equal_ignore_case_cstr(name, "chunked") || chunked_last)
        {
            return CODING_UNSUPPORTED;
        }
        chunked_last = true;
    }
    return chunked_last ? CODING_CHUNKED : CODING_IDENTITY;
}

/* chunk-size [ chunk-extension ], CRLF already removed. Extensions are ignored. */
static bool parse_chunk_size(const struct Slice line, uint64_t* size)
{
    uint64_t i = 0;
    *size = 0;
    while (i < line.length && http_is_hex(line.data[i]))
    {
        if (*size > (UINT64_MAX >> 4))
        {
            return false;
        }
        *size = (*size << 4) | http_hex_value(line.data[i]);
        i++;
    }
    if (i == 0)
    {
        return false;
    }
    /* Lenient: whitespace before the extension or CRLF. */
    while (i < line.length && (line.data[i] == ' ' || line.data[i] == '\t'))
    {
        i++;
    }
    return i == line.length || line.data[i] == ';';
}

/*
3.5 Content Codings / 14.11 Content-Encoding

   Codings are listed in the order applied, so they're undone in reverse.
   206 bodies are byte ranges of the encoded entity and are left alone.
*/
static enum HttpConnectionError decode_content(struct HttpConnection* connection, struct HttpResponseComponents* response)
{
    const struct OptionSlice header = http_headers_find(&response->headers, "Content-Encoding");
    if (!header.some || Bytes_writ(&response->body) == 0 || response->status.value.code == HTTP_STATUS_PARTIAL_CONTENT)
    {
        return HTTP_CONNECT_OK;
    }

    enum { MAX_CODINGS = 8 };
    enum ContentCoding codings[MAX_CODINGS];
    size_t count = 0;
    struct SliceSplit split = slice_split_cstr(header.value, ",");
    for (struct OptionSlice item; (item = slice_split_next(&split)).some;)
    {
        const struct Slice name = slice_trim(item.value);
        if (name.length == 0 || slice_equal_ignore_case_cstr(name, "identity"))
        {
            continue;
        }
        if (count == MAX_CODINGS)
        {
            return violation(connection, PROTOCOL_VIOLATION_UNSUPPORTED_CONTENT_ENCODING);
        }
        if (slice_equal_ignore_case_cstr(name, "gzip") || slice_equal_ignore_case_cstr(name, "x-gzip"))
        {
            codings[count++] = CONTENT_CODING_GZIP;
        }
        else if (slice_equal_ignore_case_cstr(name, "deflate"))
        {
            codings[count++] = CONTENT_CODING_DEFLATE;
        }
        else
        {
            return violation(connection, PROTOCOL_VIOLATION_UNSUPPORTED_CONTENT_ENCODING);
        }
    }

    while (count > 0)
    {
        struct Bytes decoded = Bytes_construct(connection->allocator);
        if (!decompress(codings[--count], bytes_slice(&response->body), &decoded))
        {
            Bytes_destruct(&decoded);
            return violation(connection, PROTOCOL_VIOLATION_CORRUPT_CONTENT_ENCODING);
        }
        Bytes_destruct(&response->body);
        response->body = decoded;
    }
    return HTTP_CONNECT_OK;
}

void http_response_destruct(struct HttpResponse* response)
{
    const struct Allocator a = response->content.allocator;
    struct HttpStatusLineOption status = {.some = true, .value = response->status};
    free_owned(a, &status, &response->headers);
    Bytes_destruct(&response->content);
}

/*
10.3 Redirection 3xx

   301, 302 and 307 are followed for GET and HEAD only (other methods need
   user confirmation). 303 is followed with GET (HEAD stays HEAD).
   300 and 305 aren't followed. Location may be a relative reference,
   resolved against the current target (RFC 7231 7.1.2).
*/
static enum HttpConnectionError follow_redirect(struct HttpConnection* connection, bool* followed)
{
    *followed = false;
    const struct HttpResponseComponents* response = last_response(connection);
    const int code = response->status.value.code;
    const bool safe = strcmp(connection->method, "GET") == 0 || strcmp(connection->method, "HEAD") == 0;

    const bool redirect = code == HTTP_STATUS_SEE_OTHER ||
        (safe && (code == HTTP_STATUS_MOVED_PERMANENTLY || code == HTTP_STATUS_FOUND || code == HTTP_STATUS_TEMPORARY_REDIRECT));
    const struct OptionSlice location = http_headers_find(&response->headers, "Location");
    if (!redirect || !location.some)
    {
        return HTTP_CONNECT_OK;
    }
    if (connection->redirects >= connection->req->max_redirects)
    {
        return HTTP_CONNECT_REDIRECT_LIMIT_ERR;
    }

    struct URI ref;
    if (uri_parse_reference(location.value, &ref) != URI_PARSE_OK)
    {
        return violation(connection, PROTOCOL_VIOLATION_INVALID_LOCATION);
    }

    struct Bytes text = Bytes_construct(connection->allocator);
    struct URI target;
    const enum URIParseError err = uri_resolve(&connection->uri, &ref, &text, &target);
    if (err != URI_PARSE_OK)
    {
        Bytes_destruct(&text);
        return err == URI_PARSE_ERR_ALLOC
            ? HTTP_CONNECT_ALLOC_ERR
            : violation(connection, PROTOCOL_VIOLATION_INVALID_LOCATION);
    }

    connection->cross_origin = connection->cross_origin || !same_origin(&connection->uri, &target);
    Bytes_destruct(&connection->uri_text);
    connection->uri_text = text;
    connection->uri = target;
    if (code == HTTP_STATUS_SEE_OTHER && strcmp(connection->method, "HEAD") != 0)
    {
        connection->method = "GET";
    }
    connection->redirects++;
    *followed = true;
    return HTTP_CONNECT_OK;
}

/* ---------------------------------------------------------------------------
   The state machine. Every step either makes progress (STEP_CONTINUE), needs
   more input (STEP_READ), waits on an fd (STEP_WAIT) or finishes. Nothing
   blocks: http_connection_perform does the socket I/O between steps.
--------------------------------------------------------------------------- */

enum Step
{
    STEP_CONTINUE,
    STEP_READ,
    STEP_WAIT,
    STEP_FINISHED
};

static enum Step http_fail(struct HttpConnection* c, const enum HttpConnectionError err)
{
    c->state = HTTP_STATE_FAILED;
    c->error = err;
    return STEP_FINISHED;
}

static enum Step fail_io(struct HttpConnection* c, const enum SocketError err)
{
    if (err == SOCKET_ERR_IO)
    {
        c->os_error = errno;
    }
    return http_fail(c, socket_error(err));
}

static enum Step violate(struct HttpConnection* c, const enum ProtocolViolationKind kind)
{
    return http_fail(c, violation(c, kind));
}

static enum Step proxy_failed(struct HttpConnection* c, const int reply)
{
    c->proxy_reply = reply;
    return http_fail(c, reply == SOCKS5_OUT_OF_MEMORY ? HTTP_CONNECT_ALLOC_ERR : HTTP_CONNECT_PROXY_ERR);
}

static enum Step wait_socket(struct HttpConnection* c)
{
    c->wait_fd = c->socket.fd;
    c->wait_events = c->socket.want;
    return STEP_WAIT;
}

/* Unparsed input. */
static struct Slice rx_data(const struct HttpConnection* c)
{
    return c->rx_pos == Bytes_writ(&c->rx)
        ? slice_construct("", 0)
        : slice_construct(c->rx.slice.data + c->rx_pos, Bytes_writ(&c->rx) - c->rx_pos);
}

static void rx_consume(struct HttpConnection* c, const size_t n)
{
    c->rx_pos += n;
    if (c->rx_pos == Bytes_writ(&c->rx))
    {
        c->rx.writ = 0;
        c->rx_pos = 0;
        c->rx_scan = 0;
    }
}

/* Finds delim in the unparsed input; *end is the length up to and including it. */
static bool rx_find(struct HttpConnection* c, const char delim[], size_t* end)
{
    const struct Slice d = slice_construct0(delim);
    const size_t from = c->rx_scan > c->rx_pos ? c->rx_scan : c->rx_pos;
    const size_t writ = Bytes_writ(&c->rx);
    if (from < writ)
    {
        const struct OptionU64 at = slice_index_of(slice_construct(c->rx.slice.data + from, writ - from), d);
        if (at.some)
        {
            *end = from - c->rx_pos + (size_t)at.value + d.length;
            c->rx_scan = 0;
            return true;
        }
    }
    /* A delimiter may straddle reads: resume len - 1 back. */
    c->rx_scan = writ >= d.length - 1 ? writ - (d.length - 1) : 0;
    return false;
}

/* More input is needed; at EOF that's a violation. */
static enum Step need_more(struct HttpConnection* c, const enum ProtocolViolationKind at_eof)
{
    return c->eof ? violate(c, at_eof) : STEP_READ;
}

static bool tx_pending(const struct HttpConnection* c)
{
    return c->tx_pos < Bytes_writ(&c->tx);
}

static bool is_ip_literal(const struct Slice host)
{
    char text[64];
    uint8_t address[16];
    if (host.length == 0 || host.length >= sizeof text)
    {
        return false;
    }
    memcpy(text, host.data, host.length);
    text[host.length] = '\0';
    return inet_pton(AF_INET, text, address) == 1 || inet_pton(AF_INET6, text, address) == 1;
}

/* ---- Keep-alive ---- */

struct HttpPooled
{
    struct Socket socket;
    struct Slice key; /* owned by the pool's allocator */
    int64_t expires; /* monotonic ms */
};

/* Which connections are interchangeable: same scheme, host, port, proxy and TLS engine. */
static bool pool_key(const struct HttpConnection* c, struct Bytes* key)
{
    char tail[64];
    snprintf(tail, sizeof tail, ":%u\n%p\n", c->port, c->req->tls != NULL ? c->req->tls->ctx : NULL);
    bool ok = true;
    for (uint64_t i = 0; ok && i < c->uri.scheme.length; i++)
    {
        const char lower = (char)(c->uri.scheme.data[i] | 0x20);
        ok = Bytes_write(key, (const uint8_t*)&lower, 1) == OK;
    }
    ok = ok && http_put_cstr(key, "://");
    for (uint64_t i = 0; ok && i < c->host.length; i++)
    {
        const char ch = c->host.data[i];
        const char lower = ch >= 'A' && ch <= 'Z' ? (char)(ch | 0x20) : ch;
        ok = Bytes_write(key, (const uint8_t*)&lower, 1) == OK;
    }
    return ok && http_put_cstr(key, tail) && (c->req->proxy == NULL || http_put_cstr(key, c->req->proxy));
}

/* An idle socket that's readable has been closed by the peer (or sent junk): unusable. */
static bool socket_idle_alive(const struct Socket* socket)
{
    struct pollfd pfd = {.fd = socket->fd, .events = POLLIN};
    return socket->fd >= 0 && poll(&pfd, 1, 0) == 0;
}

static struct HttpPooled* pool_entry(const struct HttpPool* pool, const size_t i)
{
    return *(struct HttpPooled**)Vec_get(&pool->idle, i);
}

static void pool_remove(struct HttpPool* pool, const size_t i, const bool close)
{
    struct HttpPooled* entry = pool_entry(pool, i);
    for (size_t j = i; j + 1 < Vec_count(&pool->idle); j++)
    {
        *(struct HttpPooled**)Vec_get(&pool->idle, j) = pool_entry(pool, j + 1);
    }
    Vec_pop_back(&pool->idle, NULL);
    if (close)
    {
        socket_close(&entry->socket);
    }
    disown(pool->allocator, entry->key);
    pool->allocator.resize(pool->allocator.ctx, entry, sizeof *entry, 0);
}

static void pool_expire(struct HttpPool* pool)
{
    const int64_t now = now_ms();
    for (size_t i = 0; i < Vec_count(&pool->idle);)
    {
        if (pool_entry(pool, i)->expires <= now)
        {
            pool_remove(pool, i, true);
        }
        else
        {
            i++;
        }
    }
}

/* Moves an idle, still-open socket for key into *socket. */
static bool pool_take(struct HttpPool* pool, const struct Slice key, struct Socket* socket)
{
    pool_expire(pool);
    for (size_t i = Vec_count(&pool->idle); i-- > 0;) /* newest first */
    {
        struct HttpPooled* entry = pool_entry(pool, i);
        if (!slice_equal(entry->key, key))
        {
            continue;
        }
        if (!socket_idle_alive(&entry->socket))
        {
            pool_remove(pool, i, true);
            continue;
        }
        *socket = entry->socket;
        pool_remove(pool, i, false);
        return true;
    }
    return false;
}

/* Keeps *socket for later (or closes it if the pool can't); *socket is closed either way. */
static void pool_put(struct HttpPool* pool, const struct Slice key, struct Socket* socket, const int timeout_ms)
{
    pool_expire(pool);
    struct HttpPooled* entry = NULL;
    if (pool->max_idle > 0 && timeout_ms > 0)
    {
        while (Vec_count(&pool->idle) >= pool->max_idle)
        {
            pool_remove(pool, 0, true);
        }
        entry = pool->allocator.resize(pool->allocator.ctx, NULL, 0, sizeof *entry);
    }
    if (entry != NULL)
    {
        entry->key = key;
        entry->socket = *socket;
        entry->expires = now_ms() + timeout_ms;
        if (own(pool->allocator, &entry->key))
        {
            if (Vec_push_back(&pool->idle, &entry) == OK)
            {
                *socket = socket_from_fd(-1, socket->timeout_ms);
                return;
            }
            disown(pool->allocator, entry->key);
        }
        pool->allocator.resize(pool->allocator.ctx, entry, sizeof *entry, 0);
    }
    socket_close(socket);
}

void http_pool_init(struct HttpPool* pool, const struct Allocator allocator)
{
    pool->allocator = allocator;
    pool->idle = Vec_construct(sizeof(struct HttpPooled*), allocator);
    pool->max_idle = 16;
    pool->idle_timeout = 30000;
}

void http_pool_destruct(struct HttpPool* pool)
{
    while (Vec_count(&pool->idle) > 0)
    {
        pool_remove(pool, Vec_count(&pool->idle) - 1, true);
    }
    Vec_destruct(&pool->idle);
}

size_t http_pool_idle(const struct HttpPool* pool)
{
    return Vec_count(&pool->idle);
}

/* Done with the socket: into the pool if it can carry another request, else closed. */
static void release_socket(struct HttpConnection* c)
{
    if (c->socket.fd >= 0 && c->socket_reusable && c->pool != NULL)
    {
        const int timeout = c->keep_alive_ms > 0 && c->keep_alive_ms < c->pool->idle_timeout
            ? c->keep_alive_ms
            : c->pool->idle_timeout;
        pool_put(c->pool, c->socket_key, &c->socket, timeout);
    }
    socket_close(&c->socket);
    c->socket_reusable = false;
}

/* Whether a comma-separated header value contains token (case-insensitive). */
static bool has_token(const struct OptionSlice value, const char token[])
{
    if (!value.some)
    {
        return false;
    }
    struct SliceSplit split = slice_split_cstr(value.value, ",");
    for (struct OptionSlice item; (item = slice_split_next(&split)).some;)
    {
        if (slice_equal_ignore_case_cstr(slice_trim(item.value), token))
        {
            return true;
        }
    }
    return false;
}

/* Keep-Alive: timeout=N[, max=M] (seconds). 0 if absent. */
static int keep_alive_timeout(const struct HttpResponseComponents* response)
{
    const struct OptionSlice header = http_headers_find(&response->headers, "Keep-Alive");
    const struct OptionSlice at = header.some ? slice_find_ignore_case_cstr(header.value, "timeout=") : option_slice_none();
    if (!at.some)
    {
        return 0;
    }
    const struct Slice digits = slice_drop(header.value, (uint64_t)(at.value.data - header.value.data) + 8);
    long seconds = 0;
    for (uint64_t i = 0; i < digits.length && http_is_digit(digits.data[i]) && seconds < 86400; i++)
    {
        seconds = seconds * 10 + (digits.data[i] - '0');
    }
    return seconds > 0 ? (int)(seconds * 1000) : -1; /* timeout=0: don't keep it */
}

/*
8.1.2 Persistent connections

   HTTP/1.1 connections persist unless either side says Connection: close;
   HTTP/1.0 ones only with Connection: keep-alive. The body must end without
   EOF, and nothing may have arrived past it (no pipelining here).
*/
static bool response_reusable(struct HttpConnection* c, const struct HttpResponseComponents* response)
{
    const struct HttpStatusLine* status = &response->status.value;
    const struct OptionSlice connection = http_headers_find(&response->headers, "Connection");
    const bool http11 = status->version_major > 1 || (status->version_major == 1 && status->version_minor >= 1);
    if (!c->framed || c->eof || rx_data(c).length > 0 || status->code == HTTP_STATUS_SWITCHING_PROTOCOLS ||
        has_token(http_headers_find(&c->req->headers, "Connection"), "close") ||
        has_token(connection, "close") || (!http11 && !has_token(connection, "keep-alive")))
    {
        return false;
    }
    c->keep_alive_ms = keep_alive_timeout(response);
    return c->keep_alive_ms >= 0;
}

static bool idempotent(const char* method)
{
    static const char* const methods[] = {"GET", "HEAD", "PUT", "DELETE", "OPTIONS", "TRACE"};
    for (size_t i = 0; i < sizeof methods / sizeof methods[0]; i++)
    {
        if (strcmp(method, methods[i]) == 0)
        {
            return true;
        }
    }
    return false;
}

/*
   8.1.4: a server may close an idle connection just as it's reused. If
   nothing came back yet, an idempotent request is retried once on a new one.
*/
static bool retry_stale(struct HttpConnection* c)
{
    if (!c->reused || c->received > 0 || c->retried || !idempotent(c->method))
    {
        return false;
    }
    c->retried = true;
    c->fresh = true;
    c->socket_reusable = false;
    socket_close(&c->socket);
    /* Drop the response pushed for the request that never got an answer. */
    struct HttpResponseComponents* last = Vec_count(&c->responses) > 0 ? last_response(c) : NULL;
    if (last != NULL && !last->status.some)
    {
        struct HttpResponseComponents dropped;
        Vec_pop_back(&c->responses, &dropped);
        components_destruct(c->allocator, &dropped);
    }
    c->state = HTTP_STATE_START;
    c->progress = true;
    return true;
}

static enum Step begin_request(struct HttpConnection* c)
{
    c->tx.writ = c->tx_pos = 0;
    c->received = 0;
    c->socket_reusable = false;
    c->keep_alive_ms = 0;
    disown(c->allocator, c->socket_key);
    c->socket_key = c->key;
    if (!own(c->allocator, &c->socket_key))
    {
        c->socket_key = slice_construct("", 0);
        return http_fail(c, HTTP_CONNECT_ALLOC_ERR);
    }
    if (!format_request(c, &c->tx))
    {
        return http_fail(c, HTTP_CONNECT_ALLOC_ERR);
    }
    c->state = HTTP_STATE_SEND;
    return STEP_CONTINUE;
}

/* Starts TLS over whatever the socket is now (TCP, tunnel, or TLS to a proxy). */
static enum Step begin_tls(struct HttpConnection* c, const struct Slice host, const enum HttpState next)
{
    if (rx_data(c).length > 0)
    {
        return http_fail(c, HTTP_CONNECT_TLS_ERR); /* plaintext where the handshake should be */
    }
    /* A pooled socket outlives this request, so its TLS state comes from the pool's allocator. */
    const struct Allocator allocator = c->pool != NULL ? c->pool->allocator : c->allocator;
    const enum SocketError err = socket_tls_begin(&c->socket, c->req->tls, host, allocator);
    if (err != SOCKET_OK)
    {
        return fail_io(c, err);
    }
    c->state = next;
    return STEP_CONTINUE;
}

/* The transport reaches the target: TLS if https, then the request. */
static enum Step to_target(struct HttpConnection* c)
{
    return is_https(&c->uri) ? begin_tls(c, c->host, HTTP_STATE_TLS) : begin_request(c);
}

/*
   RFC 2817 5.2: CONNECT host:port through an HTTP(S) proxy for https targets;
   http targets are sent to the proxy in absolute-form instead.
*/
static enum Step through_proxy(struct HttpConnection* c)
{
    if (!is_https(&c->uri))
    {
        c->forward = true;
        return begin_request(c);
    }
    char port[8];
    snprintf(port, sizeof port, ":%u", c->port);
    const struct Slice host = c->authority.host;
    struct Bytes* out = &c->tx;
    bool ok = http_put_cstr(out, "CONNECT ") && http_put(out, host) && http_put_cstr(out, port) &&
              http_put_cstr(out, " HTTP/1.1\r\nHost: ") && http_put(out, host) && http_put_cstr(out, port) && http_put_cstr(out, "\r\n");
    if (has_proxy_credentials(c))
    {
        ok = ok && http_put_cstr(out, "Proxy-Authorization: ") && put_basic_auth(out, c) && http_put_cstr(out, "\r\n");
    }
    if (!(ok && http_put_cstr(out, "\r\n")))
    {
        return http_fail(c, HTTP_CONNECT_ALLOC_ERR);
    }
    c->state = HTTP_STATE_TUNNEL;
    return STEP_CONTINUE;
}

static enum Step begin_socks(struct HttpConnection* c, const struct sockaddr* address)
{
    const struct Socks5Credentials credentials = {bytes_slice(&c->proxy_user), bytes_slice(&c->proxy_pass)};
    enum Socks5Reply reply;
    if (socks5_begin(&c->socks, c->host, c->port, address, has_proxy_credentials(c) ? &credentials : NULL,
                     &c->tx, &reply) == SOCKS5_STEP_FAILED)
    {
        return proxy_failed(c, reply);
    }
    c->state = HTTP_STATE_SOCKS;
    return STEP_CONTINUE;
}

/* TCP is up to the first hop. */
static enum Step connected(struct HttpConnection* c)
{
    freeaddrinfo(c->addresses);
    c->addresses = c->next_address = NULL;
    c->progress = true;
    switch (c->proxy_kind)
    {
    case HTTP_PROXY_NONE: return to_target(c);
    case HTTP_PROXY_HTTP: return through_proxy(c);
    case HTTP_PROXY_HTTPS: return begin_tls(c, c->proxy_host, HTTP_STATE_PROXY_TLS);
    case HTTP_PROXY_SOCKS5:
        if (!is_ip_literal(c->host))
        {
            if ((c->resolve = resolve_start(c->host, c->port)) == NULL)
            {
                return http_fail(c, HTTP_CONNECT_RESOLVE_ERR);
            }
            c->state = HTTP_STATE_SOCKS_RESOLVE;
            return STEP_CONTINUE;
        }
        return begin_socks(c, NULL);
    case HTTP_PROXY_SOCKS5H: return begin_socks(c, NULL);
    }
    return http_fail(c, HTTP_CONNECT_URI_ERR);
}

/*
   Direct:            TCP to target [+ TLS]
   HTTP(S) proxy:     TCP to proxy [+ TLS to proxy], then
                        https target: CONNECT tunnel + TLS to target
                        http target:  requests in absolute-form (forward)
   SOCKS5(h) proxy:   TCP to proxy + SOCKS5 CONNECT [+ TLS to target]
*/
static enum Step step_start(struct HttpConnection* c)
{
    const struct HttpRequest* req = c->req;
    c->tx.writ = c->tx_pos = 0;
    c->rx.writ = c->rx_pos = c->rx_scan = 0;
    c->eof = false;
    c->forward = false;
    c->reused = false;

    const bool https = is_https(&c->uri);
    if ((!https && !slice_equal_ignore_case_cstr(c->uri.scheme, "http")) || !c->uri.authority.some)
    {
        return http_fail(c, HTTP_CONNECT_URI_ERR);
    }
    if (https && req->tls == NULL)
    {
        return http_fail(c, HTTP_CONNECT_TLS_ERR);
    }
    c->authority = c->uri.authority.value;
    if (!connect_host(&c->authority, &c->host))
    {
        return http_fail(c, HTTP_CONNECT_URI_ERR);
    }
    c->port = effective_port(&c->uri);

    const enum HttpConnectionError err = setup_proxy(c);
    if (err != HTTP_CONNECT_OK)
    {
        return http_fail(c, err);
    }
    struct Slice hop = c->host;
    uint16_t hop_port = c->port;
    if (c->proxy_kind != HTTP_PROXY_NONE)
    {
        if (!connect_host(&c->proxy.authority.value, &c->proxy_host))
        {
            return http_fail(c, HTTP_CONNECT_URI_ERR);
        }
        if (c->proxy_kind == HTTP_PROXY_HTTPS && req->tls == NULL)
        {
            return http_fail(c, HTTP_CONNECT_TLS_ERR);
        }
        hop = c->proxy_host;
        hop_port = proxy_port(c);
    }

    /* Keep-alive: the socket from the last response (a redirect), or one from the pool. */
    /* Built in tx (empty until the request is formatted), kept as an exact-size copy. */
    disown(c->allocator, c->key);
    c->key = slice_construct("", 0);
    const bool keyed = pool_key(c, &c->tx);
    struct Slice key = bytes_slice(&c->tx);
    if (!keyed || !own(c->allocator, &key))
    {
        return http_fail(c, HTTP_CONNECT_ALLOC_ERR);
    }
    c->key = key;
    c->tx.writ = 0;
    const bool fresh = c->fresh;
    c->fresh = false;
    if (c->socket.fd >= 0)
    {
        if (!fresh && c->socket_reusable && slice_equal(c->socket_key, c->key) &&
            socket_idle_alive(&c->socket))
        {
            c->reused = true;
        }
        else
        {
            release_socket(c);
        }
    }
    if (!c->reused && !fresh && c->pool != NULL && pool_take(c->pool, c->key, &c->socket))
    {
        c->reused = true;
    }
    if (c->reused)
    {
        /* The tunnel or TLS is already up; only absolute-form needs recomputing. */
        c->forward = (c->proxy_kind == HTTP_PROXY_HTTP || c->proxy_kind == HTTP_PROXY_HTTPS) && !https;
        c->progress = true;
        return begin_request(c);
    }
    c->socket = socket_from_fd(-1, req->io_timeout);

    if ((c->resolve = resolve_start(hop, hop_port)) == NULL)
    {
        return http_fail(c, HTTP_CONNECT_RESOLVE_ERR);
    }
    c->state = HTTP_STATE_RESOLVE;
    c->progress = true;
    return STEP_CONTINUE;
}

/* HTTP_STATE_RESOLVE and HTTP_STATE_SOCKS_RESOLVE. */
static enum Step step_resolve(struct HttpConnection* c)
{
    struct addrinfo* result;
    if (!resolve_poll(c->resolve, &result))
    {
        c->wait_fd = resolve_fd(c->resolve);
        c->wait_events = POLLIN;
        return STEP_WAIT;
    }
    c->resolve = NULL;
    c->progress = true;
    if (result == NULL)
    {
        return http_fail(c, HTTP_CONNECT_RESOLVE_ERR);
    }
    if (c->state == HTTP_STATE_SOCKS_RESOLVE)
    {
        const enum Step step = begin_socks(c, result->ai_addr);
        freeaddrinfo(result);
        return step;
    }
    c->addresses = c->next_address = result;
    c->state = HTTP_STATE_TCP_OPEN;
    return STEP_CONTINUE;
}

/* Tries each address in turn. */
static enum Step step_tcp_open(struct HttpConnection* c)
{
    if (c->next_address == NULL)
    {
        return http_fail(c, HTTP_CONNECT_IO_ERR); /* os_error: the last attempt's */
    }
    const struct addrinfo* address = c->next_address;
    c->next_address = address->ai_next;
    switch (socket_open(&c->socket, address, c->req->io_timeout))
    {
    case SOCKET_OK: return connected(c);
    case SOCKET_WOULD_BLOCK:
        c->state = HTTP_STATE_TCP_WAIT;
        c->progress = true; /* each address gets its own connect_timeout */
        return wait_socket(c);
    default:
        c->os_error = errno;
        return STEP_CONTINUE;
    }
}

static enum Step step_tcp_wait(struct HttpConnection* c)
{
    switch (socket_open_finish(&c->socket))
    {
    case SOCKET_OK: return connected(c);
    case SOCKET_WOULD_BLOCK: return wait_socket(c);
    default:
        c->os_error = errno;
        socket_close(&c->socket);
        c->state = HTTP_STATE_TCP_OPEN;
        return STEP_CONTINUE;
    }
}

/* HTTP_STATE_PROXY_TLS and HTTP_STATE_TLS. */
static enum Step step_tls(struct HttpConnection* c)
{
    const enum SocketError err = socket_tls_handshake(&c->socket);
    if (err == SOCKET_WOULD_BLOCK)
    {
        return wait_socket(c);
    }
    if (err != SOCKET_OK)
    {
        return fail_io(c, err);
    }
    c->progress = true;
    return c->state == HTTP_STATE_PROXY_TLS ? through_proxy(c) : begin_request(c);
}

static enum Step step_socks(struct HttpConnection* c)
{
    size_t consumed;
    enum Socks5Reply reply;
    const enum Socks5Step step = socks5_feed(&c->socks, rx_data(c), &consumed, &c->tx, &reply);
    rx_consume(c, consumed);
    switch (step)
    {
    case SOCKS5_STEP_MORE: return c->eof ? proxy_failed(c, SOCKS5_BAD_REPLY) : STEP_READ;
    case SOCKS5_STEP_FAILED: return proxy_failed(c, reply);
    case SOCKS5_STEP_DONE: break;
    }
    if (rx_data(c).length > 0)
    {
        return proxy_failed(c, SOCKS5_BAD_REPLY);
    }
    c->proxy_reply = SOCKS5_SUCCEEDED;
    return to_target(c);
}

/* Any 2xx opens the tunnel; anything else is HTTP_CONNECT_PROXY_ERR with proxy_reply = status. */
static enum Step step_tunnel(struct HttpConnection* c)
{
    size_t end;
    if (!rx_find(c, "\r\n\r\n", &end))
    {
        return c->eof || rx_data(c).length >= HEAD_MAX ? http_fail(c, HTTP_CONNECT_PROXY_ERR) : STEP_READ;
    }
    const struct Slice head = slice_take(rx_data(c), end);
    struct HttpStatusLine status;
    if (http_parse_status_line(slice_take(head, slice_index_of_cstr(head, "\r\n").value), &status) != PARSE_STATUS_LINE_OK)
    {
        return http_fail(c, HTTP_CONNECT_PROXY_ERR);
    }
    c->proxy_reply = status.code;
    if (status.code / 100 != 2)
    {
        return http_fail(c, HTTP_CONNECT_PROXY_ERR);
    }
    rx_consume(c, end);
    return to_target(c);
}

static enum Step push_response(struct HttpConnection* c)
{
    const struct HttpResponseComponents fresh = {
        .headers = Vec_construct(sizeof(struct HttpHeader), c->allocator),
        .body = Bytes_construct(c->allocator)};
    if (Vec_push_back(&c->responses, &fresh) != OK)
    {
        return http_fail(c, HTTP_CONNECT_ALLOC_ERR);
    }
    c->state = HTTP_STATE_HEAD;
    return STEP_CONTINUE;
}

/* Reached once tx is flushed. */
static enum Step step_send(struct HttpConnection* c)
{
    c->progress = true;
    return push_response(c);
}

/* Status line + headers; copies are owned, so head can be consumed. */
static enum HttpConnectionError parse_head(
    struct HttpConnection* c,
    struct HttpResponseComponents* response,
    const struct Slice head)
{
    /* Drop the final empty line so every remaining line ends in CRLF. */
    struct Slice rest = slice_take(head, head.length - 2);
    struct HttpStatusLine status;
    c->status_line_error = http_parse_status_line(next_line(&rest), &status);
    if (c->status_line_error != PARSE_STATUS_LINE_OK)
    {
        return violation(c, PROTOCOL_VIOLATION_INVALID_STATUS_LINE);
    }
    if (!own(c->allocator, &status.reason_phrase))
    {
        return HTTP_CONNECT_ALLOC_ERR;
    }
    response->status.some = true;
    response->status.value = status;
    return parse_header_lines(c, response, rest);
}

static enum Step finish_response(struct HttpConnection* c);

/*
4.4 Message Length

   1. 1xx, 204, 304 and responses to HEAD have no body.
   2. Transfer-Encoding other than identity: chunked (other codings unsupported).
   3. Content-Length: exactly that many bytes.
   5. Otherwise the server closing the connection ends the body.
*/
static enum Step begin_body(struct HttpConnection* c, const struct HttpResponseComponents* response)
{
    const int code = response->status.value.code;
    c->framed = true;
    if (strcmp(c->method, "HEAD") == 0 || code / 100 == 1 || code == 204 || code == 304)
    {
        return finish_response(c);
    }

    const struct OptionSlice encoding = http_headers_find(&response->headers, "Transfer-Encoding");
    switch (encoding.some ? transfer_coding(encoding.value) : CODING_IDENTITY)
    {
    case CODING_CHUNKED: /* Content-Length is ignored */
        c->state = HTTP_STATE_CHUNK_SIZE;
        return STEP_CONTINUE;
    case CODING_UNSUPPORTED: return violate(c, PROTOCOL_VIOLATION_UNSUPPORTED_TRANSFER_ENCODING);
    case CODING_IDENTITY: break;
    }

    const struct OptionSlice length = http_headers_find(&response->headers, "Content-Length");
    if (!length.some)
    {
        c->framed = false; /* ends at EOF: the connection can't be reused */
        c->state = HTTP_STATE_BODY_CLOSE;
        return STEP_CONTINUE;
    }
    if (!parse_content_length(length.value, &c->remaining))
    {
        return violate(c, PROTOCOL_VIOLATION_INVALID_CONTENT_LENGTH);
    }
    c->state = HTTP_STATE_BODY_LENGTH;
    return STEP_CONTINUE;
}

static enum Step step_head(struct HttpConnection* c)
{
    size_t end;
    if (!rx_find(c, "\r\n\r\n", &end))
    {
        return rx_data(c).length >= HEAD_MAX
            ? violate(c, PROTOCOL_VIOLATION_HEAD_TOO_LARGE)
            : need_more(c, PROTOCOL_VIOLATION_CRLFCRLF_NOT_FOUND);
    }
    struct HttpResponseComponents* response = last_response(c);
    const enum HttpConnectionError err = parse_head(c, response, slice_take(rx_data(c), end));
    rx_consume(c, end);
    if (err != HTTP_CONNECT_OK)
    {
        return http_fail(c, err);
    }
    /* 10.1: 1xx are interim; the real response follows on the same connection. */
    const int code = response->status.value.code;
    if (code / 100 == 1 && code != HTTP_STATUS_SWITCHING_PROTOCOLS)
    {
        return push_response(c);
    }
    return begin_body(c, response);
}

/* Moves up to c->remaining unparsed bytes into the body. */
static bool take_body(struct HttpConnection* c)
{
    const struct Slice data = rx_data(c);
    const size_t n = data.length < c->remaining ? data.length : (size_t)c->remaining;
    if (!http_put(&last_response(c)->body, slice_take(data, n)))
    {
        return false;
    }
    rx_consume(c, n);
    c->remaining -= n;
    return true;
}

static enum Step step_body_length(struct HttpConnection* c)
{
    if (!take_body(c))
    {
        return http_fail(c, HTTP_CONNECT_ALLOC_ERR);
    }
    return c->remaining == 0 ? finish_response(c) : need_more(c, PROTOCOL_VIOLATION_BODY_TRUNCATED);
}

static enum Step step_body_close(struct HttpConnection* c)
{
    const struct Slice data = rx_data(c);
    if (!http_put(&last_response(c)->body, data))
    {
        return http_fail(c, HTTP_CONNECT_ALLOC_ERR);
    }
    rx_consume(c, data.length);
    return c->eof ? finish_response(c) : STEP_READ;
}

/*
3.6.1 Chunked Transfer Coding

   Chunked-Body   = *chunk
                    last-chunk
                    trailer
                    CRLF
   chunk          = chunk-size [ chunk-extension ] CRLF
                    chunk-data CRLF
   chunk-size     = 1*HEX
   last-chunk     = 1*("0") [ chunk-extension ] CRLF
   trailer        = *(entity-header CRLF)

   Trailer fields are appended to the response headers.
*/
static enum Step step_chunk_size(struct HttpConnection* c)
{
    size_t end;
    if (!rx_find(c, "\r\n", &end))
    {
        return rx_data(c).length > CHUNK_LINE_MAX
            ? violate(c, PROTOCOL_VIOLATION_INVALID_CHUNK)
            : need_more(c, PROTOCOL_VIOLATION_BODY_TRUNCATED);
    }
    uint64_t size;
    if (!parse_chunk_size(slice_take(rx_data(c), end - 2), &size))
    {
        return violate(c, PROTOCOL_VIOLATION_INVALID_CHUNK);
    }
    rx_consume(c, end);
    c->remaining = size;
    c->state = size == 0 ? HTTP_STATE_TRAILER : HTTP_STATE_CHUNK_DATA;
    return STEP_CONTINUE;
}

static enum Step step_chunk_data(struct HttpConnection* c)
{
    if (!take_body(c))
    {
        return http_fail(c, HTTP_CONNECT_ALLOC_ERR);
    }
    if (c->remaining > 0)
    {
        return need_more(c, PROTOCOL_VIOLATION_BODY_TRUNCATED);
    }
    c->state = HTTP_STATE_CHUNK_CRLF;
    return STEP_CONTINUE;
}

static enum Step step_chunk_crlf(struct HttpConnection* c)
{
    const struct Slice data = rx_data(c);
    if (data.length < 2)
    {
        return need_more(c, PROTOCOL_VIOLATION_BODY_TRUNCATED);
    }
    if (data.data[0] != '\r' || data.data[1] != '\n')
    {
        return violate(c, PROTOCOL_VIOLATION_INVALID_CHUNK);
    }
    rx_consume(c, 2);
    c->state = HTTP_STATE_CHUNK_SIZE;
    return STEP_CONTINUE;
}

static enum Step step_trailer(struct HttpConnection* c)
{
    size_t end;
    if (!rx_find(c, "\r\n", &end))
    {
        return rx_data(c).length > HEAD_MAX
            ? violate(c, PROTOCOL_VIOLATION_HEAD_TOO_LARGE)
            : need_more(c, PROTOCOL_VIOLATION_BODY_TRUNCATED);
    }
    if (end == 2) /* the empty line */
    {
        rx_consume(c, end);
        const enum HttpConnectionError err = Bytes_writ(&c->trailers) == 0
            ? HTTP_CONNECT_OK
            : parse_header_lines(c, last_response(c), bytes_slice(&c->trailers));
        c->trailers.writ = 0;
        return err == HTTP_CONNECT_OK ? finish_response(c) : http_fail(c, err);
    }
    if (Bytes_writ(&c->trailers) + end > HEAD_MAX)
    {
        return violate(c, PROTOCOL_VIOLATION_HEAD_TOO_LARGE);
    }
    if (!http_put(&c->trailers, slice_take(rx_data(c), end)))
    {
        return http_fail(c, HTTP_CONNECT_ALLOC_ERR);
    }
    rx_consume(c, end);
    return STEP_CONTINUE;
}

/* Body complete: decode it, then finish or follow a redirect. */
static enum Step finish_response(struct HttpConnection* c)
{
    c->progress = true;
    c->socket_reusable = response_reusable(c, last_response(c));
    if (!c->socket_reusable)
    {
        socket_close(&c->socket);
    }
    enum HttpConnectionError err;
    if (c->req->auto_decompress && (err = decode_content(c, last_response(c))) != HTTP_CONNECT_OK)
    {
        return http_fail(c, err);
    }
    if (c->req->auto_redirect)
    {
        bool followed;
        if ((err = follow_redirect(c, &followed)) != HTTP_CONNECT_OK)
        {
            return http_fail(c, err);
        }
        if (followed)
        {
            c->state = HTTP_STATE_START;
            return STEP_CONTINUE;
        }
    }
    release_socket(c);
    c->state = HTTP_STATE_DONE;
    return STEP_FINISHED;
}

static enum Step advance(struct HttpConnection* c)
{
    switch (c->state)
    {
    case HTTP_STATE_START: return step_start(c);
    case HTTP_STATE_RESOLVE:
    case HTTP_STATE_SOCKS_RESOLVE: return step_resolve(c);
    case HTTP_STATE_TCP_OPEN: return step_tcp_open(c);
    case HTTP_STATE_TCP_WAIT: return step_tcp_wait(c);
    case HTTP_STATE_PROXY_TLS:
    case HTTP_STATE_TLS: return step_tls(c);
    case HTTP_STATE_SOCKS: return step_socks(c);
    case HTTP_STATE_TUNNEL: return step_tunnel(c);
    case HTTP_STATE_SEND: return step_send(c);
    case HTTP_STATE_HEAD: return step_head(c);
    case HTTP_STATE_BODY_LENGTH: return step_body_length(c);
    case HTTP_STATE_BODY_CLOSE: return step_body_close(c);
    case HTTP_STATE_CHUNK_SIZE: return step_chunk_size(c);
    case HTTP_STATE_CHUNK_DATA: return step_chunk_data(c);
    case HTTP_STATE_CHUNK_CRLF: return step_chunk_crlf(c);
    case HTTP_STATE_TRAILER: return step_trailer(c);
    case HTTP_STATE_DONE:
    case HTTP_STATE_FAILED: return STEP_FINISHED;
    }
    return http_fail(c, HTTP_CONNECT_ALLOC_ERR);
}

static bool finished(const struct HttpConnection* c)
{
    return c->state == HTTP_STATE_DONE || c->state == HTTP_STATE_FAILED;
}

/* Name lookup and connecting use connect_timeout; everything else io_timeout. */
static int state_timeout(const struct HttpConnection* c)
{
    switch (c->state)
    {
    case HTTP_STATE_RESOLVE:
    case HTTP_STATE_TCP_OPEN:
    case HTTP_STATE_TCP_WAIT:
    case HTTP_STATE_SOCKS_RESOLVE: return c->req->connect_timeout;
    default: return c->req->io_timeout;
    }
}

struct HttpConnection http_connection_construct(const struct HttpRequest* req, struct Allocator allocator)
{
    const struct HttpConnection connection = {
        .state = HTTP_STATE_START,
        .error = HTTP_CONNECT_OK,
        .req = req,
        .allocator = allocator,
        .method = req->method,
        .uri = req->uri,
        .uri_text = Bytes_construct(allocator),
        .proxy_kind = HTTP_PROXY_NONE,
        .proxy_user = Bytes_construct(allocator),
        .proxy_pass = Bytes_construct(allocator),
        .socket = socket_from_fd(-1, req->io_timeout),
        .tx = Bytes_construct(allocator),
        .rx = Bytes_construct(allocator),
        .wait_fd = -1,
        .deadline = -1,
        .progress = true,
        .trailers = Bytes_construct(allocator),
        .pool = req->pool,
        .key = {"", 0},
        .socket_key = {"", 0},
        .responses = Vec_construct(sizeof(struct HttpResponseComponents), allocator),
        .violation = PROTOCOL_VIOLATION_NONE,
        .status_line_error = PARSE_STATUS_LINE_OK};
    return connection;
}

void http_connection_destruct(struct HttpConnection* c)
{
    resolve_cancel(c->resolve);
    c->resolve = NULL;
    if (c->addresses != NULL)
    {
        freeaddrinfo(c->addresses);
        c->addresses = NULL;
    }
    socket_close(&c->socket);
    struct HttpResponseComponents components;
    while (Vec_pop_back(&c->responses, &components) == OK)
    {
        components_destruct(c->allocator, &components);
    }
    Vec_destruct(&c->responses);
    Bytes_destruct(&c->uri_text);
    Bytes_destruct(&c->proxy_user);
    Bytes_destruct(&c->proxy_pass);
    Bytes_destruct(&c->tx);
    Bytes_destruct(&c->rx);
    Bytes_destruct(&c->trailers);
    disown(c->allocator, c->key);
    disown(c->allocator, c->socket_key);
}

enum HttpConnectionError http_connection_perform(struct HttpConnection* c, bool* done)
{
    const int64_t started = now_ms();
    c->wait_fd = -1;
    while (!finished(c))
    {
        if (tx_pending(c))
        {
            size_t sent;
            const enum SocketError err = socket_try_send(
                &c->socket, slice_drop(bytes_slice(&c->tx), c->tx_pos), &sent);
            if (err == SOCKET_WOULD_BLOCK)
            {
                wait_socket(c);
                break;
            }
            if (err != SOCKET_OK)
            {
                if (retry_stale(c))
                {
                    continue;
                }
                fail_io(c, err);
                break;
            }
            c->tx_pos += sent;
            if (!tx_pending(c))
            {
                c->tx.writ = c->tx_pos = 0;
            }
            c->progress = true;
            continue;
        }

        const enum Step step = advance(c);
        if (step == STEP_CONTINUE)
        {
            continue;
        }
        if (step != STEP_READ)
        {
            break;
        }
        if (tx_pending(c)) /* e.g. a SOCKS5 message to send before the reply can come */
        {
            continue;
        }
        const size_t before = Bytes_writ(&c->rx);
        const enum SocketError err = socket_try_recv(&c->socket, &c->rx);
        if (err != SOCKET_OK && err != SOCKET_WOULD_BLOCK && retry_stale(c))
        {
            continue;
        }
        c->received += Bytes_writ(&c->rx) - before;
        if (err == SOCKET_OK || err == SOCKET_ERR_CLOSED)
        {
            c->eof = err == SOCKET_ERR_CLOSED;
            c->progress = true;
            continue;
        }
        if (err == SOCKET_WOULD_BLOCK)
        {
            wait_socket(c);
            break;
        }
        fail_io(c, err);
        break;
    }

    *done = finished(c);
    if (*done)
    {
        return c->error;
    }

    /* Timeouts measure time without progress. */
    if (c->progress)
    {
        c->progress = false;
        const int timeout = state_timeout(c);
        c->deadline = timeout > 0 ? now_ms() + timeout : -1;
    }
    else if (c->deadline >= 0 && started >= c->deadline)
    {
        if (c->state == HTTP_STATE_TCP_WAIT && c->next_address != NULL)
        {
            /* That address timed out; try the next. */
            c->os_error = ETIMEDOUT;
            socket_close(&c->socket);
            c->state = HTTP_STATE_TCP_OPEN;
            c->progress = true;
            return http_connection_perform(c, done);
        }
        c->os_error = ETIMEDOUT;
        http_fail(c, HTTP_CONNECT_TIMEOUT_ERR);
        *done = true;
        return c->error;
    }
    return HTTP_CONNECT_OK;
}

struct pollfd http_connection_pollfd(const struct HttpConnection* c)
{
    const struct pollfd pfd = {.fd = c->wait_fd, .events = c->wait_events, .revents = 0};
    return pfd;
}

int http_connection_timeout(const struct HttpConnection* c)
{
    if (finished(c) || c->wait_fd < 0)
    {
        return 0; /* call perform now */
    }
    if (c->deadline < 0)
    {
        return -1;
    }
    const int64_t left = c->deadline - now_ms();
    return left <= 0 ? 0 : left > INT_MAX ? INT_MAX : (int)left;
}

void http_connection_detail(const struct HttpConnection* c, struct HttpErrorDetail* detail)
{
    detail->violation = c->violation;
    detail->status_line_error = c->status_line_error;
    detail->proxy_reply = c->proxy_reply;
    detail->os_error = c->os_error;
}

void http_connection_take_response(struct HttpConnection* c, struct HttpResponse* response)
{
    struct HttpResponseComponents present;
    const Code popped = Vec_pop_back(&c->responses, &present);
    assert(popped == OK && present.status.some);
    (void)popped;
    response->status = present.status.value;
    response->headers = present.headers;
    response->content = present.body;
}

enum HttpConnectionError http_retrieve_response(
    const struct HttpRequest* req,
    struct Allocator allocator,
    struct HttpResponse* response,
    struct HttpErrorDetail* detail)
{
    struct HttpConnection connection = http_connection_construct(req, allocator);
    enum HttpConnectionError err;
    bool done;
    while ((err = http_connection_perform(&connection, &done)), !done)
    {
        struct pollfd pfd = http_connection_pollfd(&connection);
        while (poll(&pfd, 1, http_connection_timeout(&connection)) < 0 && errno == EINTR)
        {
        }
    }

    if (err == HTTP_CONNECT_OK)
    {
        http_connection_take_response(&connection, response);
    }
    if (detail != NULL)
    {
        http_connection_detail(&connection, detail);
    }
    const int os_error = connection.os_error;
    http_connection_destruct(&connection);
    if (err == HTTP_CONNECT_IO_ERR || err == HTTP_CONNECT_TIMEOUT_ERR)
    {
        errno = os_error;
    }
    return err;
}

/* ---- HttpClient ---- */

struct ClientRequest
{
    struct HttpRequest req; /* the connection points here */
    struct HttpConnection connection;
    HttpResponseCallback callback;
    void* user_data;
};

struct HttpClient
{
    struct Allocator allocator;
    struct HttpPool pool; /* for requests without their own */
    struct Vec requests; /* T=struct ClientRequest* */
    struct pollfd* fds;
    size_t fds_capacity;
};

static struct ClientRequest* client_request(const struct HttpClient* client, const size_t i)
{
    return *(struct ClientRequest**)Vec_get(&client->requests, i);
}

struct HttpClient* http_client_create(const struct Allocator allocator)
{
    struct HttpClient* client = allocator.resize(allocator.ctx, NULL, 0, sizeof *client);
    if (client != NULL)
    {
        client->allocator = allocator;
        client->requests = Vec_construct(sizeof(struct ClientRequest*), allocator);
        client->fds = NULL;
        client->fds_capacity = 0;
        http_pool_init(&client->pool, allocator);
    }
    return client;
}

/* Runs the callback and frees the request. */
static void client_finish(struct HttpClient* client, struct ClientRequest* r, const enum HttpConnectionError err)
{
    struct HttpErrorDetail detail;
    http_connection_detail(&r->connection, &detail);
    struct HttpResponse response;
    if (err == HTTP_CONNECT_OK)
    {
        http_connection_take_response(&r->connection, &response);
    }
    r->callback(err == HTTP_CONNECT_OK ? &response : NULL, err, &detail, r->user_data);
    http_connection_destruct(&r->connection);
    client->allocator.resize(client->allocator.ctx, r, sizeof *r, 0);
}

void http_client_destroy(struct HttpClient* client)
{
    if (client == NULL)
    {
        return;
    }
    struct ClientRequest* r;
    while (Vec_pop_back(&client->requests, &r) == OK)
    {
        client_finish(client, r, HTTP_CONNECT_CANCELLED);
    }
    Vec_destruct(&client->requests);
    http_pool_destruct(&client->pool);
    const struct Allocator a = client->allocator;
    if (client->fds != NULL)
    {
        a.resize(a.ctx, client->fds, client->fds_capacity * sizeof *client->fds, 0);
    }
    a.resize(a.ctx, client, sizeof *client, 0);
}

enum HttpConnectionError http_client_send(
    struct HttpClient* client,
    const struct HttpRequest* req,
    const HttpResponseCallback callback,
    void* user_data)
{
    struct ClientRequest* r = client->allocator.resize(client->allocator.ctx, NULL, 0, sizeof *r);
    if (r == NULL)
    {
        return HTTP_CONNECT_ALLOC_ERR;
    }
    r->req = *req;
    if (r->req.pool == NULL)
    {
        r->req.pool = &client->pool;
    }
    r->connection = http_connection_construct(&r->req, client->allocator);
    r->callback = callback;
    r->user_data = user_data;
    if (Vec_push_back(&client->requests, &r) != OK)
    {
        http_connection_destruct(&r->connection);
        client->allocator.resize(client->allocator.ctx, r, sizeof *r, 0);
        return HTTP_CONNECT_ALLOC_ERR;
    }
    return HTTP_CONNECT_OK;
}

size_t http_client_pending(const struct HttpClient* client)
{
    return Vec_count(&client->requests);
}

size_t http_client_fds(const struct HttpClient* client, struct pollfd* fds, const size_t capacity)
{
    const size_t count = Vec_count(&client->requests);
    for (size_t i = 0; i < count && i < capacity; i++)
    {
        fds[i] = http_connection_pollfd(&client_request(client, i)->connection);
    }
    return count;
}

int http_client_timeout(const struct HttpClient* client)
{
    int timeout = -1;
    for (size_t i = 0; i < Vec_count(&client->requests); i++)
    {
        const int t = http_connection_timeout(&client_request(client, i)->connection);
        if (t >= 0 && (timeout < 0 || t < timeout))
        {
            timeout = t;
        }
    }
    return timeout;
}

void http_client_process(struct HttpClient* client)
{
    /* Callbacks may add requests; those are started in this pass too. */
    for (size_t i = 0; i < Vec_count(&client->requests);)
    {
        struct ClientRequest* r = client_request(client, i);
        bool done;
        const enum HttpConnectionError err = http_connection_perform(&r->connection, &done);
        if (!done)
        {
            i++;
            continue;
        }
        const size_t last = Vec_count(&client->requests) - 1;
        *(struct ClientRequest**)Vec_get(&client->requests, i) = client_request(client, last);
        Vec_pop_back(&client->requests, NULL);
        client_finish(client, r, err);
    }
}

size_t http_client_poll(struct HttpClient* client, const int timeout_ms)
{
    const size_t count = Vec_count(&client->requests);
    if (count == 0)
    {
        return 0;
    }
    if (count > client->fds_capacity)
    {
        const struct Allocator a = client->allocator;
        struct pollfd* fds = a.resize(a.ctx, client->fds, client->fds_capacity * sizeof *fds, count * sizeof *fds);
        if (fds == NULL)
        {
            http_client_process(client); /* still make progress */
            return Vec_count(&client->requests);
        }
        client->fds = fds;
        client->fds_capacity = count;
    }
    http_client_fds(client, client->fds, count);

    int timeout = http_client_timeout(client);
    if (timeout_ms >= 0 && (timeout < 0 || timeout_ms < timeout))
    {
        timeout = timeout_ms;
    }
    if (poll(client->fds, count, timeout) < 0 && errno != EINTR)
    {
        /* Nothing to do but carry on: perform reports real socket errors. */
    }
    http_client_process(client);
    return Vec_count(&client->requests);
}

const char* http_error_string(const enum HttpConnectionError error)
{
    switch (error)
    {
    case HTTP_CONNECT_OK: return "ok";
    case HTTP_CONNECT_URI_ERR: return "unsupported or unusable URI";
    case HTTP_CONNECT_RESOLVE_ERR: return "could not resolve host";
    case HTTP_CONNECT_IO_ERR: return "network error";
    case HTTP_CONNECT_TIMEOUT_ERR: return "timed out";
    case HTTP_CONNECT_ALLOC_ERR: return "out of memory";
    case HTTP_CONNECT_PROTOCOL_VIOLATION_ERR: return "server broke the HTTP protocol";
    case HTTP_CONNECT_REDIRECT_LIMIT_ERR: return "too many redirects";
    case HTTP_CONNECT_TLS_ERR: return "TLS error";
    case HTTP_CONNECT_TLS_VERIFY_ERR: return "TLS certificate verification failed";
    case HTTP_CONNECT_PROXY_ERR: return "proxy refused the connection";
    case HTTP_CONNECT_CANCELLED: return "cancelled";
    }
    return "unknown error";
}

const char* http_violation_string(const enum ProtocolViolationKind violation)
{
    switch (violation)
    {
    case PROTOCOL_VIOLATION_NONE: return "none";
    case PROTOCOL_VIOLATION_CRLFCRLF_NOT_FOUND: return "connection closed before the end of the response head";
    case PROTOCOL_VIOLATION_HEAD_TOO_LARGE: return "response head too large";
    case PROTOCOL_VIOLATION_INVALID_STATUS_LINE: return "invalid status line";
    case PROTOCOL_VIOLATION_INVALID_HEADER: return "invalid header";
    case PROTOCOL_VIOLATION_INVALID_CONTENT_LENGTH: return "invalid Content-Length";
    case PROTOCOL_VIOLATION_UNSUPPORTED_TRANSFER_ENCODING: return "unsupported Transfer-Encoding";
    case PROTOCOL_VIOLATION_INVALID_CHUNK: return "invalid chunked encoding";
    case PROTOCOL_VIOLATION_BODY_TRUNCATED: return "body truncated";
    case PROTOCOL_VIOLATION_INVALID_LOCATION: return "invalid redirect Location";
    case PROTOCOL_VIOLATION_UNSUPPORTED_CONTENT_ENCODING: return "unsupported Content-Encoding";
    case PROTOCOL_VIOLATION_CORRUPT_CONTENT_ENCODING: return "body failed to decompress";
    }
    return "unknown violation";
}
