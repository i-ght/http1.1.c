#ifndef _HTTP_1_1_
#define _HTTP_1_1_

#include "allocator.h"
#include "bytes.h"
#include "socket.h"
#include "uri.h"
#include "vec.h"

/* RFC 2616 section 10. Any 3-digit code 100-599 is accepted (extension codes). */
enum HttpStatusCode
{
    HTTP_STATUS_CONTINUE = 100,
    HTTP_STATUS_SWITCHING_PROTOCOLS = 101,

    HTTP_STATUS_OK = 200,
    HTTP_STATUS_CREATED = 201,
    HTTP_STATUS_ACCEPTED = 202,
    HTTP_STATUS_NON_AUTHORITATIVE_INFORMATION = 203,
    HTTP_STATUS_NO_CONTENT = 204,
    HTTP_STATUS_RESET_CONTENT = 205,
    HTTP_STATUS_PARTIAL_CONTENT = 206,

    HTTP_STATUS_MULTIPLE_CHOICES = 300,
    HTTP_STATUS_MOVED_PERMANENTLY = 301,
    HTTP_STATUS_FOUND = 302,
    HTTP_STATUS_SEE_OTHER = 303,
    HTTP_STATUS_NOT_MODIFIED = 304,
    HTTP_STATUS_USE_PROXY = 305,
    HTTP_STATUS_TEMPORARY_REDIRECT = 307,

    HTTP_STATUS_BAD_REQUEST = 400,
    HTTP_STATUS_UNAUTHORIZED = 401,
    HTTP_STATUS_PAYMENT_REQUIRED = 402,
    HTTP_STATUS_FORBIDDEN = 403,
    HTTP_STATUS_NOT_FOUND = 404,
    HTTP_STATUS_METHOD_NOT_ALLOWED = 405,
    HTTP_STATUS_NOT_ACCEPTABLE = 406,
    HTTP_STATUS_PROXY_AUTHENTICATION_REQUIRED = 407,
    HTTP_STATUS_REQUEST_TIMEOUT = 408,
    HTTP_STATUS_CONFLICT = 409,
    HTTP_STATUS_GONE = 410,
    HTTP_STATUS_LENGTH_REQUIRED = 411,
    HTTP_STATUS_PRECONDITION_FAILED = 412,
    HTTP_STATUS_REQUEST_ENTITY_TOO_LARGE = 413,
    HTTP_STATUS_REQUEST_URI_TOO_LONG = 414,
    HTTP_STATUS_UNSUPPORTED_MEDIA_TYPE = 415,
    HTTP_STATUS_REQUESTED_RANGE_NOT_SATISFIABLE = 416,
    HTTP_STATUS_EXPECTATION_FAILED = 417,

    HTTP_STATUS_INTERNAL_SERVER_ERROR = 500,
    HTTP_STATUS_NOT_IMPLEMENTED = 501,
    HTTP_STATUS_BAD_GATEWAY = 502,
    HTTP_STATUS_SERVICE_UNAVAILABLE = 503,
    HTTP_STATUS_GATEWAY_TIMEOUT = 504,
    HTTP_STATUS_HTTP_VERSION_NOT_SUPPORTED = 505,
};

/*
6.1 Status-Line

   The first line of a Response message is the Status-Line, consisting
   of the protocol version followed by a numeric status code and its
   associated textual phrase, with each element separated by SP
   characters. No CR or LF is allowed except in the final CRLF sequence.

       Status-Line = HTTP-Version SP Status-Code SP Reason-Phrase CRLF
       HTTP-Version = "HTTP" "/" 1*DIGIT "." 1*DIGIT
*/
struct HttpStatusLine
{
    unsigned version_major;
    unsigned version_minor;
    enum HttpStatusCode code;
    struct Slice reason_phrase;
};

struct HttpStatusLineOption
{
    bool some;
    struct HttpStatusLine value;
};

enum ParseHttpStatusLineError
{
    PARSE_STATUS_LINE_OK = 0,
    PARSE_STATUS_LINE_ERR_INVALID_VERSION,
    /* If HTTP Server returns invalid code (out of range or not a number) */
    PARSE_STATUS_LINE_ERR_INVALID_CODE,
    /* Reason-Phrase contains CR, LF or another control character */
    PARSE_STATUS_LINE_ERR_INVALID_REASON
};

/* line excludes the trailing CRLF. reason_phrase points into line. */
enum ParseHttpStatusLineError http_parse_status_line(struct Slice line, struct HttpStatusLine* status);

/* Request headers borrow from the caller. Response headers own their key/value. */
struct HttpHeader
{
    struct Slice key;
    struct Slice value;
};

/* Case-insensitive lookup of the first header named key. */
struct OptionSlice http_headers_find(const struct Vec* headers /* T=HttpHeader */, const char key[]);

/*
   The caller owns the request (and its headers); it must outlive the connection.
   Host and "Connection: close" are added unless headers already has them.
*/
struct HttpRequest
{
    const char* method;
    struct URI uri;
    struct Vec headers /* T=HttpHeader */;
    int connect_timeout; /* milliseconds, <= 0 waits forever */
    int io_timeout; /* per send/recv wait in milliseconds, <= 0 waits forever (the default) */
    bool auto_redirect; /* follow 301/302/303/307 in http_retrieve_response (default true) */
    unsigned max_redirects; /* default 10 */
    const struct TlsEngine* tls; /* needed for https (e.g. tls_mbedtls_engine), default NULL */
};

struct HttpRequest http_req_construct(const char* method, const struct URI uri, struct Vec headers, int connect_timeout);
/* abort if URI parse fails. uri must outlive the request (the URI points into it). */
struct HttpRequest http_req_construct_cstr(const char* method, const char* uri, struct Vec headers, int connect_timeout);

/* will be parsed as the request progresses */
struct HttpResponseComponents
{
    struct Bytes raw;   /* the head as received; freed by parse_head */
    struct Slice head;  /* raw up to and including CRLFCRLF; set by recv_head */
    struct HttpStatusLineOption status; /* set to some if parsed successfully; owns reason_phrase */
    struct Vec headers; /* T=HttpHeader, owned copies made by parse_head */
    struct Bytes body;
};

/* a single connection can receive multiple responses because of redirect

connection made, request sent, status line parsed and now we got our first response
when a chunk of a response is rcvd, the string "\r\n\r\n" needs to be found
if \r\n\r\n is found, split it. the left of the split is the head of the message, the right the body
set head of componments to the header of the message
set body of componets to body
*/

enum ProtocolViolationKind
{
    PROTOCOL_VIOLATION_NONE = 0,
    PROTOCOL_VIOLATION_CRLFCRLF_NOT_FOUND, /* connection closed before end of head */
    PROTOCOL_VIOLATION_HEAD_TOO_LARGE,
    PROTOCOL_VIOLATION_INVALID_STATUS_LINE, /* detail in HttpConnection.status_line_error */
    PROTOCOL_VIOLATION_INVALID_HEADER,
    PROTOCOL_VIOLATION_INVALID_CONTENT_LENGTH,
    PROTOCOL_VIOLATION_UNSUPPORTED_TRANSFER_ENCODING, /* chunked: not yet */
    PROTOCOL_VIOLATION_BODY_TRUNCATED, /* closed before Content-Length bytes arrived */
    PROTOCOL_VIOLATION_INVALID_LOCATION, /* redirect Location isn't a valid URI-reference */
};

enum HttpConnectionError
{
    HTTP_CONNECT_OK = 0,
    HTTP_CONNECT_URI_ERR, /* not http://, or host can't be used */
    HTTP_CONNECT_RESOLVE_ERR, /* getaddrinfo failed */
    HTTP_CONNECT_IO_ERR,  /* see errno */
    HTTP_CONNECT_TIMEOUT_ERR, /* connect_timeout or io_timeout elapsed */
    HTTP_CONNECT_ALLOC_ERR,
    HTTP_CONNECT_PROTOCOL_VIOLATION_ERR, /* see HttpConnection.violation */
    HTTP_CONNECT_REDIRECT_LIMIT_ERR, /* more than max_redirects */
    HTTP_CONNECT_TLS_ERR, /* https without HttpRequest.tls, or handshake/record error */
    HTTP_CONNECT_TLS_VERIFY_ERR, /* certificate or hostname verification failed */
};

struct HttpConnection
{
    struct Socket socket;
    const struct HttpRequest* req;
    const char* method; /* req->method, or GET after a 303 */
    struct URI uri;     /* current target: req->uri, then each resolved Location */
    struct Bytes uri_text; /* owns uri after a redirect */
    unsigned redirects;
    bool cross_origin;  /* a redirect left req->uri's origin: Authorization/Cookie dropped */
    struct Authority authority;
    struct Allocator allocator;
    struct Vec responses; /* T=HttpResponseComponents */
    enum ProtocolViolationKind violation;
    enum ParseHttpStatusLineError status_line_error;
};

struct HttpConnection http_connection_construct(const struct HttpRequest* req, struct Allocator allocator);
/* Closes the socket and frees every response still in responses. */
void http_connection_destruct(struct HttpConnection* connection);

/* Steps, in order. Each acts on the last response in connection->responses. */
enum HttpConnectionError http_connect(struct HttpConnection* connection);
enum HttpConnectionError http_send_req(struct HttpConnection* connection);
enum HttpConnectionError http_recv_head(struct HttpConnection* connection); /* appends a response */
enum HttpConnectionError http_parse_head(struct HttpConnection* connection);
enum HttpConnectionError http_recv_body(struct HttpConnection* connection);
/* If the last response is a redirect to follow, retargets the connection and
   closes the socket; run the steps again from http_connect. */
enum HttpConnectionError http_redirect(struct HttpConnection* connection, bool* followed);

struct HttpResponse
{
    struct HttpStatusLine status;
    struct Vec headers; /*T=HttpHeader*/
    struct Bytes content;
};

/*
   Runs every step. On HTTP_CONNECT_OK the caller owns *response.
   violation (may be NULL) receives the detail of a protocol violation.
*/
enum HttpConnectionError http_retrieve_response(
    const struct HttpRequest* req,
    struct Allocator allocator,
    struct HttpResponse* response,
    enum ProtocolViolationKind* violation);
void http_response_destruct(struct HttpResponse* response);

#endif
