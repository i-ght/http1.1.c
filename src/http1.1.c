#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "http1.1.h"

enum
{
    HTTP_PORT = 80,
    HTTPS_PORT = 443,
    HEAD_MAX = 64 * 1024
};

static bool is_https(const struct URI* uri)
{
    return slice_equal_ignore_case_cstr(uri->scheme, "https");
}

static uint16_t default_port(const struct URI* uri)
{
    return is_https(uri) ? HTTPS_PORT : HTTP_PORT;
}

static bool is_digit(const char c) { return c >= '0' && c <= '9'; }

/* 1*DIGIT starting at *i, capped so it can't overflow. */
static bool parse_digits(const struct Slice s, uint64_t* i, unsigned* value)
{
    const uint64_t start = *i;
    *value = 0;
    while (*i < s.length && is_digit(s.data[*i]))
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
        !parse_digits(line, &i, &result.version_major) ||
        i >= line.length || line.data[i++] != '.' ||
        !parse_digits(line, &i, &result.version_minor) ||
        i >= line.length || line.data[i++] != ' ')
    {
        return PARSE_STATUS_LINE_ERR_INVALID_VERSION;
    }

    /* Status-Code = 3DIGIT */
    if (i + 3 > line.length || !is_digit(line.data[i]) || !is_digit(line.data[i + 1]) || !is_digit(line.data[i + 2]))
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
        .tls = NULL};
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
    Bytes_destruct(&components->raw);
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

struct HttpConnection http_connection_construct(const struct HttpRequest* req, struct Allocator allocator)
{
    const struct HttpConnection connection = {
        .socket = {.fd = -1},
        .req = req,
        .method = req->method,
        .uri = req->uri,
        .uri_text = Bytes_construct(allocator),
        .redirects = 0,
        .cross_origin = false,
        .allocator = allocator,
        .responses = Vec_construct(sizeof(struct HttpResponseComponents), allocator),
        .violation = PROTOCOL_VIOLATION_NONE,
        .status_line_error = PARSE_STATUS_LINE_OK};
    return connection;
}

void http_connection_destruct(struct HttpConnection* connection)
{
    socket_close(&connection->socket);
    struct HttpResponseComponents components;
    while (Vec_pop_back(&connection->responses, &components) == OK)
    {
        components_destruct(connection->allocator, &components);
    }
    Vec_destruct(&connection->responses);
    Bytes_destruct(&connection->uri_text);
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
    default: return HTTP_CONNECT_IO_ERR;
    }
}

enum HttpConnectionError http_connect(struct HttpConnection* connection)
{
    const struct HttpRequest* req = connection->req;
    const bool https = is_https(&connection->uri);
    if ((!https && !slice_equal_ignore_case_cstr(connection->uri.scheme, "http")) || !connection->uri.authority.some)
    {
        return HTTP_CONNECT_URI_ERR;
    }
    if (https && req->tls == NULL)
    {
        return HTTP_CONNECT_TLS_ERR;
    }
    connection->authority = connection->uri.authority.value;

    /* IP-literal: strip the brackets. IPvFuture can't be resolved. */
    struct Slice host = connection->authority.host;
    if (host.length >= 2 && host.data[0] == '[')
    {
        if (host.data[1] == 'v' || host.data[1] == 'V')
        {
            return HTTP_CONNECT_URI_ERR;
        }
        host = slice_subslice(host, 1, host.length - 1);
    }
    if (host.length == 0)
    {
        return HTTP_CONNECT_URI_ERR;
    }

    const struct OptionU16 port = connection->authority.port;
    enum SocketError err = socket_connect(
        &connection->socket, host, port.some ? port.value : default_port(&connection->uri),
        req->connect_timeout, req->io_timeout);
    if (err == SOCKET_OK && https)
    {
        err = socket_start_tls(&connection->socket, req->tls, host);
    }
    return socket_error(err);
}

static bool put(struct Bytes* bytes, const struct Slice s)
{
    return s.length == 0 || Bytes_write(bytes, (const uint8_t*)s.data, s.length) == OK;
}

static bool put_cstr(struct Bytes* bytes, const char c_str[])
{
    return put(bytes, slice_construct0(c_str));
}

/*
5 Request

   Request       = Request-Line
                   *(( general-header | request-header | entity-header ) CRLF)
                   CRLF
                   [ message-body ]
   Request-Line  = Method SP Request-URI SP HTTP-Version CRLF

   Request-URI is abs_path [ "?" query ]; the fragment is never sent.
   Host is required in HTTP/1.1 (14.23); port is omitted when it's the default.
*/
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

    bool ok = put_cstr(out, connection->method) && put_cstr(out, " ") &&
              put(out, uri->path.length > 0 ? uri->path : slice_construct0("/"));
    if (uri->query.some)
    {
        ok = ok && put_cstr(out, "?") && put(out, uri->query.value);
    }
    ok = ok && put_cstr(out, " HTTP/1.1\r\n");

    if (connection->redirects > 0 || !http_headers_find(&req->headers, "Host").some)
    {
        ok = ok && put_cstr(out, "Host: ") && put(out, authority.host);
        if (authority.port.some && authority.port.value != default_port(uri))
        {
            char port[8];
            snprintf(port, sizeof port, ":%u", authority.port.value);
            ok = ok && put_cstr(out, port);
        }
        ok = ok && put_cstr(out, "\r\n");
    }

    for (size_t i = 0; i < Vec_count(&req->headers); i++)
    {
        const struct HttpHeader* header = Vec_get(&req->headers, i);
        if (skip_header(connection, header->key))
        {
            continue;
        }
        ok = ok && put(out, header->key) && put_cstr(out, ": ") && put(out, header->value) && put_cstr(out, "\r\n");
    }

    /* One request per connection for now, so the server may close after responding. */
    if (!http_headers_find(&req->headers, "Connection").some)
    {
        ok = ok && put_cstr(out, "Connection: close\r\n");
    }

    return ok && put_cstr(out, "\r\n");
}

enum HttpConnectionError http_send_req(struct HttpConnection* connection)
{
    struct Bytes out = Bytes_construct(connection->allocator);
    enum HttpConnectionError err = HTTP_CONNECT_ALLOC_ERR;
    if (format_request(connection, &out))
    {
        err = socket_error(socket_send_all(
            &connection->socket, slice_construct(out.slice.data, Bytes_writ(&out))));
    }
    Bytes_destruct(&out);
    return err;
}

enum HttpConnectionError http_recv_head(struct HttpConnection* connection)
{
    const struct HttpResponseComponents fresh = {
        .raw = Bytes_construct(connection->allocator),
        .headers = Vec_construct(sizeof(struct HttpHeader), connection->allocator),
        .body = Bytes_construct(connection->allocator)};
    if (Vec_push_back(&connection->responses, &fresh) != OK)
    {
        return HTTP_CONNECT_ALLOC_ERR;
    }
    struct HttpResponseComponents* response = last_response(connection);

    size_t length;
    const enum SocketError err = socket_recv_until(
        &connection->socket, &response->raw, slice_construct0("\r\n\r\n"), HEAD_MAX, &length);
    switch (err)
    {
    case SOCKET_OK:
        response->head = slice_construct(response->raw.slice.data, length);
        return HTTP_CONNECT_OK;
    case SOCKET_ERR_CLOSED: return violation(connection, PROTOCOL_VIOLATION_CRLFCRLF_NOT_FOUND);
    case SOCKET_ERR_LIMIT: return violation(connection, PROTOCOL_VIOLATION_HEAD_TOO_LARGE);
    default: return socket_error(err);
    }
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

enum HttpConnectionError http_parse_head(struct HttpConnection* connection)
{
    const struct Allocator a = connection->allocator;
    struct HttpResponseComponents* response = last_response(connection);
    /* Drop the final empty line so every remaining line ends in CRLF. */
    struct Slice rest = slice_take(response->head, response->head.length - 2);

    struct HttpStatusLine status;
    connection->status_line_error = http_parse_status_line(next_line(&rest), &status);
    if (connection->status_line_error != PARSE_STATUS_LINE_OK)
    {
        return violation(connection, PROTOCOL_VIOLATION_INVALID_STATUS_LINE);
    }
    if (!own(a, &status.reason_phrase))
    {
        return HTTP_CONNECT_ALLOC_ERR;
    }
    response->status.some = true;
    response->status.value = status;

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

    Bytes_destruct(&response->raw);
    response->head = slice_construct("", 0);
    return HTTP_CONNECT_OK;
}

/* Content-Length = 1*DIGIT */
static bool parse_content_length(const struct Slice s, uint64_t* length)
{
    *length = 0;
    for (uint64_t i = 0; i < s.length; i++)
    {
        if (!is_digit(s.data[i]) || *length > (UINT64_MAX - 9) / 10)
        {
            return false;
        }
        *length = *length * 10 + (uint64_t)(s.data[i] - '0');
    }
    return s.length > 0;
}

/*
4.4 Message Length

   1. 1xx, 204, 304 and responses to HEAD have no body.
   2. Transfer-Encoding other than identity: chunked (not supported yet).
   3. Content-Length: exactly that many bytes.
   5. Otherwise the server closing the connection ends the body.
*/
enum HttpConnectionError http_recv_body(struct HttpConnection* connection)
{
    struct HttpResponseComponents* response = last_response(connection);
    assert(response->status.some);
    const int code = response->status.value.code;

    if (strcmp(connection->method, "HEAD") == 0 || code / 100 == 1 || code == 204 || code == 304)
    {
        return HTTP_CONNECT_OK;
    }

    const struct OptionSlice encoding = http_headers_find(&response->headers, "Transfer-Encoding");
    if (encoding.some && !slice_equal_ignore_case_cstr(encoding.value, "identity"))
    {
        return violation(connection, PROTOCOL_VIOLATION_UNSUPPORTED_TRANSFER_ENCODING);
    }

    const struct OptionSlice length_header = http_headers_find(&response->headers, "Content-Length");
    if (!length_header.some)
    {
        return socket_error(socket_recv_to_close(&connection->socket, &response->body));
    }

    uint64_t length;
    if (!parse_content_length(length_header.value, &length))
    {
        return violation(connection, PROTOCOL_VIOLATION_INVALID_CONTENT_LENGTH);
    }
    const enum SocketError err = socket_recv_exact(&connection->socket, &response->body, length);
    return err == SOCKET_ERR_CLOSED
        ? violation(connection, PROTOCOL_VIOLATION_BODY_TRUNCATED)
        : socket_error(err);
}

static uint16_t effective_port(const struct URI* uri)
{
    return uri->authority.value.port.some ? uri->authority.value.port.value : default_port(uri);
}

/* RFC 6454 origin: scheme, host, port. */
static bool same_origin(const struct URI* a, const struct URI* b)
{
    return a->authority.some && b->authority.some &&
           slice_equal_ignore_case(a->scheme, b->scheme) &&
           slice_equal_ignore_case(a->authority.value.host, b->authority.value.host) &&
           effective_port(a) == effective_port(b);
}

/*
10.3 Redirection 3xx

   301, 302 and 307 are followed for GET and HEAD only (other methods need
   user confirmation). 303 is followed with GET (HEAD stays HEAD).
   300 and 305 aren't followed. Location may be a relative reference,
   resolved against the current target (RFC 7231 7.1.2).
*/
enum HttpConnectionError http_redirect(struct HttpConnection* connection, bool* followed)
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
    socket_close(&connection->socket);
    connection->redirects++;
    *followed = true;
    return HTTP_CONNECT_OK;
}

enum HttpConnectionError http_retrieve_response(
    const struct HttpRequest* req,
    struct Allocator allocator,
    struct HttpResponse* response,
    enum ProtocolViolationKind* violation_kind)
{
    struct HttpConnection connection = http_connection_construct(req, allocator);

    enum HttpConnectionError err;
    bool followed;
    do
    {
        followed = false;
        if ((err = http_connect(&connection)) != HTTP_CONNECT_OK ||
            (err = http_send_req(&connection)) != HTTP_CONNECT_OK ||
            (err = http_recv_head(&connection)) != HTTP_CONNECT_OK ||
            (err = http_parse_head(&connection)) != HTTP_CONNECT_OK ||
            (err = http_recv_body(&connection)) != HTTP_CONNECT_OK)
        {
            break;
        }
        if (req->auto_redirect)
        {
            err = http_redirect(&connection, &followed);
        }
    } while (err == HTTP_CONNECT_OK && followed);

    if (err == HTTP_CONNECT_OK)
    {
        struct HttpResponseComponents present;
        Vec_pop_back(&connection.responses, &present);
        response->status = present.status.value;
        response->headers = present.headers;
        response->content = present.body;
    }

    if (violation_kind != NULL)
    {
        *violation_kind = connection.violation;
    }
    http_connection_destruct(&connection);
    return err;
}

void http_response_destruct(struct HttpResponse* response)
{
    const struct Allocator a = response->content.allocator;
    struct HttpStatusLineOption status = {.some = true, .value = response->status};
    free_owned(a, &status, &response->headers);
    Bytes_destruct(&response->content);
}
