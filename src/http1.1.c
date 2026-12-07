#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "http1.1.h"

enum
{
    DEFAULT_PORT = 80,
    HEAD_MAX = 64 * 1024,
    RECV_CHUNK = 4096,
    HOST_MAX = 256
};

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
        .connect_timeout = connect_timeout};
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

static void components_destruct(struct HttpResponseComponents* components)
{
    Bytes_destruct(&components->raw);
    Vec_destruct(&components->headers);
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
        .socket = -1,
        .req = req,
        .allocator = allocator,
        .responses = Vec_construct(sizeof(struct HttpResponseComponents), allocator),
        .violation = PROTOCOL_VIOLATION_NONE,
        .status_line_error = PARSE_STATUS_LINE_OK};
    return connection;
}

void http_connection_destruct(struct HttpConnection* connection)
{
    const int saved_errno = errno;
    if (connection->socket >= 0)
    {
        close(connection->socket);
        connection->socket = -1;
    }
    struct HttpResponseComponents components;
    while (Vec_pop_back(&connection->responses, &components) == OK)
    {
        components_destruct(&components);
    }
    Vec_destruct(&connection->responses);
    errno = saved_errno;
}

/* Non-blocking connect so the timeout can be enforced, then back to blocking. */
static int connect_with_timeout(const struct addrinfo* ai, const int timeout_ms)
{
    const int fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (fd < 0)
    {
        return -1;
    }

    const int flags = fcntl(fd, F_GETFL);
    int rc = fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    if (rc == 0)
    {
        rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
    }
    if (rc < 0 && errno == EINPROGRESS)
    {
        struct pollfd pfd = {.fd = fd, .events = POLLOUT};
        rc = poll(&pfd, 1, timeout_ms > 0 ? timeout_ms : -1);
        if (rc == 0)
        {
            errno = ETIMEDOUT;
            rc = -1;
        }
        else if (rc > 0)
        {
            int err = 0;
            socklen_t len = sizeof err;
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len);
            errno = err;
            rc = err == 0 ? 0 : -1;
        }
    }
    if (rc == 0)
    {
        rc = fcntl(fd, F_SETFL, flags);
    }
    if (rc < 0)
    {
        const int saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return -1;
    }
    return fd;
}

enum HttpConnectionError http_connect(struct HttpConnection* connection)
{
    const struct URI* uri = &connection->req->uri;
    if (!slice_equal_ignore_case_cstr(uri->scheme, "http") || !uri->authority.some)
    {
        return HTTP_CONNECT_URI_ERR;
    }
    connection->authority = uri->authority.value;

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
    if (host.length == 0 || host.length >= HOST_MAX)
    {
        return HTTP_CONNECT_URI_ERR;
    }

    char host_cstr[HOST_MAX];
    memcpy(host_cstr, host.data, host.length);
    host_cstr[host.length] = '\0';

    char port_cstr[8];
    const struct OptionU16 port = connection->authority.port;
    snprintf(port_cstr, sizeof port_cstr, "%u", port.some ? port.value : DEFAULT_PORT);

    const struct addrinfo hints = {.ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM};
    struct addrinfo* addrs = NULL;
    if (getaddrinfo(host_cstr, port_cstr, &hints, &addrs) != 0)
    {
        return HTTP_CONNECT_RESOLVE_ERR;
    }

    int fd = -1;
    for (const struct addrinfo* ai = addrs; ai != NULL && fd < 0; ai = ai->ai_next)
    {
        fd = connect_with_timeout(ai, connection->req->connect_timeout);
    }
    const int saved_errno = errno;
    freeaddrinfo(addrs);
    errno = saved_errno;

    if (fd < 0)
    {
        return HTTP_CONNECT_IO_ERR;
    }
    connection->socket = fd;
    return HTTP_CONNECT_OK;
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
static bool format_request(const struct HttpConnection* connection, struct Bytes* out)
{
    const struct HttpRequest* req = connection->req;
    const struct Authority authority = connection->authority;

    bool ok = put_cstr(out, req->method) && put_cstr(out, " ") &&
              put(out, req->uri.path.length > 0 ? req->uri.path : slice_construct0("/"));
    if (req->uri.query.some)
    {
        ok = ok && put_cstr(out, "?") && put(out, req->uri.query.value);
    }
    ok = ok && put_cstr(out, " HTTP/1.1\r\n");

    if (!http_headers_find(&req->headers, "Host").some)
    {
        ok = ok && put_cstr(out, "Host: ") && put(out, authority.host);
        if (authority.port.some && authority.port.value != DEFAULT_PORT)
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
    enum HttpConnectionError err = HTTP_CONNECT_OK;

    if (!format_request(connection, &out))
    {
        err = HTTP_CONNECT_ALLOC_ERR;
    }

    size_t sent = 0;
    while (err == HTTP_CONNECT_OK && sent < Bytes_writ(&out))
    {
        const ssize_t n = send(connection->socket, out.slice.data + sent, Bytes_writ(&out) - sent, MSG_NOSIGNAL);
        if (n < 0 && errno != EINTR)
        {
            err = HTTP_CONNECT_IO_ERR;
        }
        else if (n > 0)
        {
            sent += (size_t)n;
        }
    }

    Bytes_destruct(&out);
    return err;
}

/* recv, retrying on EINTR. */
static ssize_t receive(const int socket, char buffer[], const size_t capacity)
{
    ssize_t n;
    do
    {
        n = recv(socket, buffer, capacity, 0);
    } while (n < 0 && errno == EINTR);
    return n;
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

    /* The CRLFCRLF may straddle two recvs, so re-search the last 3 bytes. */
    uint64_t searched = 0;
    for (;;)
    {
        const struct Slice received = slice_construct(response->raw.slice.data, Bytes_writ(&response->raw));
        const struct OptionU64 at = slice_index_of_cstr(slice_drop(received, searched), "\r\n\r\n");
        if (at.some)
        {
            response->head = slice_take(received, searched + at.value + 4);
            return HTTP_CONNECT_OK;
        }
        searched = received.length >= 3 ? received.length - 3 : 0;

        if (received.length >= HEAD_MAX)
        {
            return violation(connection, PROTOCOL_VIOLATION_HEAD_TOO_LARGE);
        }

        char buffer[RECV_CHUNK];
        const ssize_t n = receive(connection->socket, buffer, sizeof buffer);
        if (n < 0)
        {
            return HTTP_CONNECT_IO_ERR;
        }
        if (n == 0)
        {
            return violation(connection, PROTOCOL_VIOLATION_CRLFCRLF_NOT_FOUND);
        }
        if (Bytes_write(&response->raw, (const uint8_t*)buffer, (size_t)n) != OK)
        {
            return HTTP_CONNECT_ALLOC_ERR;
        }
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
*/
enum HttpConnectionError http_parse_head(struct HttpConnection* connection)
{
    struct HttpResponseComponents* response = last_response(connection);
    /* Drop the final empty line so every remaining line ends in CRLF. */
    struct Slice rest = slice_take(response->head, response->head.length - 2);

    bool first = true;
    while (rest.length > 0)
    {
        const uint64_t end = slice_index_of_cstr(rest, "\r\n").value;
        const struct Slice line = slice_take(rest, end);
        rest = slice_drop(rest, end + 2);

        if (first)
        {
            first = false;
            struct HttpStatusLine status;
            connection->status_line_error = http_parse_status_line(line, &status);
            if (connection->status_line_error != PARSE_STATUS_LINE_OK)
            {
                return violation(connection, PROTOCOL_VIOLATION_INVALID_STATUS_LINE);
            }
            response->status.some = true;
            response->status.value = status;
            continue;
        }

        if (line.length > 0 && (line.data[0] == ' ' || line.data[0] == '\t'))
        {
            const size_t count = Vec_count(&response->headers);
            if (count == 0)
            {
                return violation(connection, PROTOCOL_VIOLATION_INVALID_HEADER);
            }
            struct HttpHeader* header = Vec_get(&response->headers, count - 1);
            const char* start = header->value.length > 0 ? header->value.data : line.data;
            header->value = slice_trim(slice_construct(start, (uint64_t)(line.data + line.length - start)));
            continue;
        }

        const struct OptionU64 colon = slice_index_of_cstr(line, ":");
        if (!colon.some || !is_token(slice_take(line, colon.value)))
        {
            return violation(connection, PROTOCOL_VIOLATION_INVALID_HEADER);
        }
        const struct HttpHeader header = {
            .key = slice_take(line, colon.value),
            .value = slice_trim(slice_drop(line, colon.value + 1))};
        if (Vec_push_back(&response->headers, &header) != OK)
        {
            return HTTP_CONNECT_ALLOC_ERR;
        }
    }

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

    /* Bytes received past the head belong to the body. Take them out of raw. */
    const struct Slice leftover = slice_drop(
        slice_construct(response->raw.slice.data, Bytes_writ(&response->raw)),
        response->head.length);
    const int code = response->status.value.code;

    enum HttpConnectionError err = HTTP_CONNECT_OK;
    if (strcmp(connection->req->method, "HEAD") == 0 || code / 100 == 1 || code == 204 || code == 304)
    {
        goto done;
    }

    const struct OptionSlice encoding = http_headers_find(&response->headers, "Transfer-Encoding");
    if (encoding.some && !slice_equal_ignore_case_cstr(encoding.value, "identity"))
    {
        err = violation(connection, PROTOCOL_VIOLATION_UNSUPPORTED_TRANSFER_ENCODING);
        goto done;
    }

    const struct OptionSlice length_header = http_headers_find(&response->headers, "Content-Length");
    uint64_t length = UINT64_MAX;
    if (length_header.some && !parse_content_length(length_header.value, &length))
    {
        err = violation(connection, PROTOCOL_VIOLATION_INVALID_CONTENT_LENGTH);
        goto done;
    }

    if (!put(&response->body, slice_take(leftover, leftover.length < length ? leftover.length : length)))
    {
        err = HTTP_CONNECT_ALLOC_ERR;
        goto done;
    }

    while (Bytes_writ(&response->body) < length)
    {
        char buffer[RECV_CHUNK];
        const uint64_t remaining = length - Bytes_writ(&response->body);
        const ssize_t n = receive(connection->socket, buffer, remaining < sizeof buffer ? remaining : sizeof buffer);
        if (n < 0)
        {
            err = HTTP_CONNECT_IO_ERR;
            break;
        }
        if (n == 0)
        {
            if (length_header.some)
            {
                err = violation(connection, PROTOCOL_VIOLATION_BODY_TRUNCATED);
            }
            break;
        }
        if (Bytes_write(&response->body, (const uint8_t*)buffer, (size_t)n) != OK)
        {
            err = HTTP_CONNECT_ALLOC_ERR;
            break;
        }
    }

done:
    response->raw.writ = response->head.length;
    return err;
}

enum HttpConnectionError http_retrieve_response(
    const struct HttpRequest* req,
    struct Allocator allocator,
    struct HttpResponse* response,
    enum ProtocolViolationKind* violation_kind)
{
    struct HttpConnection connection = http_connection_construct(req, allocator);

    enum HttpConnectionError err;
    if ((err = http_connect(&connection)) == HTTP_CONNECT_OK &&
        (err = http_send_req(&connection)) == HTTP_CONNECT_OK &&
        (err = http_recv_head(&connection)) == HTTP_CONNECT_OK &&
        (err = http_parse_head(&connection)) == HTTP_CONNECT_OK &&
        (err = http_recv_body(&connection)) == HTTP_CONNECT_OK)
    {
        struct HttpResponseComponents present;
        Vec_pop_back(&connection.responses, &present);
        response->status = present.status.value;
        response->headers = present.headers;
        response->content = present.body;
        response->raw = present.raw;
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
    Vec_destruct(&response->headers);
    Bytes_destruct(&response->content);
    Bytes_destruct(&response->raw);
}
