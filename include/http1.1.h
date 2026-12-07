#ifndef _HTTP_1_1_
#define _HTTP_1_1_

#include <poll.h>

#include "allocator.h"
#include "bytes.h"
#include "resolve.h"
#include "socket.h"
#include "socks5.h"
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

struct HttpPool;

/*
   The caller owns the request (and its headers); it must outlive the connection.
   Host and "Connection: keep-alive" are added unless headers already has them.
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
    const struct TlsEngine* tls; /* needed for https targets/proxies (e.g. tls_mbedtls_engine), default NULL */
    bool auto_decompress; /* send Accept-Encoding: gzip, deflate and decode Content-Encoding (default true) */
    /*
       Proxy URI, or NULL (the default) to connect directly. Must outlive the request.
         http://[user:pass@]host[:port]     plain HTTP proxy (default port 80)
         https://[user:pass@]host[:port]    TLS to the proxy (default port 443), needs tls
         socks5://[user:pass@]host[:port]   SOCKS5, names resolved locally (default port 1080)
         socks5h://[user:pass@]host[:port]  SOCKS5, names resolved by the proxy
       user and pass are percent-decoded. https targets are tunneled with CONNECT.
    */
    const char* proxy;
    /*
       Reuse connections across requests (keep-alive), default NULL. Without a
       pool, a connection is still reused for redirects to the same origin.
       HttpClient requests use the client's pool when this is NULL.
    */
    struct HttpPool* pool;
};

/*
   Idle keep-alive connections, keyed by scheme, host, port, proxy and TLS
   engine. Caller-owned storage. Not thread-safe; whatever the pooled
   connections use (TLS engine) must outlive the pool.
*/
struct HttpPool
{
    struct Allocator allocator; /* pooled connections, and their TLS state, live here */
    struct Vec idle;            /* T=struct HttpPooled*, oldest first */
    size_t max_idle;            /* default 16; the oldest is closed beyond it */
    int idle_timeout;           /* ms, default 30000; a server's Keep-Alive: timeout=N can lower it */
};

void http_pool_init(struct HttpPool* pool, struct Allocator allocator);
/* Closes every idle connection. */
void http_pool_destruct(struct HttpPool* pool);
size_t http_pool_idle(const struct HttpPool* pool);

struct HttpRequest http_req_construct(const char* method, const struct URI uri, struct Vec headers, int connect_timeout);
/* abort if URI parse fails. uri must outlive the request (the URI points into it). */
struct HttpRequest http_req_construct_cstr(const char* method, const char* uri, struct Vec headers, int connect_timeout);

/* One response, filled in as it arrives. */
struct HttpResponseComponents
{
    struct HttpStatusLineOption status; /* set to some if parsed successfully; owns reason_phrase */
    struct Vec headers; /* T=HttpHeader, owned copies */
    struct Bytes body;
};

/* a single connection can receive multiple responses: redirects, and 1xx
   interim responses (e.g. 100 Continue) before the final one. */

enum ProtocolViolationKind
{
    PROTOCOL_VIOLATION_NONE = 0,
    PROTOCOL_VIOLATION_CRLFCRLF_NOT_FOUND, /* connection closed before end of head */
    PROTOCOL_VIOLATION_HEAD_TOO_LARGE,
    PROTOCOL_VIOLATION_INVALID_STATUS_LINE, /* detail in HttpErrorDetail.status_line_error */
    PROTOCOL_VIOLATION_INVALID_HEADER,
    PROTOCOL_VIOLATION_INVALID_CONTENT_LENGTH,
    PROTOCOL_VIOLATION_UNSUPPORTED_TRANSFER_ENCODING, /* anything but chunked/identity, e.g. gzip */
    PROTOCOL_VIOLATION_INVALID_CHUNK, /* bad chunk-size line, or chunk-data not followed by CRLF */
    PROTOCOL_VIOLATION_BODY_TRUNCATED, /* closed before Content-Length bytes arrived */
    PROTOCOL_VIOLATION_INVALID_LOCATION, /* redirect Location isn't a valid URI-reference */
    PROTOCOL_VIOLATION_UNSUPPORTED_CONTENT_ENCODING, /* e.g. br, zstd (auto_decompress only) */
    PROTOCOL_VIOLATION_CORRUPT_CONTENT_ENCODING, /* body didn't decompress */
};

enum HttpConnectionError
{
    HTTP_CONNECT_OK = 0,
    HTTP_CONNECT_URI_ERR, /* not http(s)://, or host can't be used */
    HTTP_CONNECT_RESOLVE_ERR, /* name lookup failed */
    HTTP_CONNECT_IO_ERR,  /* see HttpErrorDetail.os_error (and errno, for the blocking API) */
    HTTP_CONNECT_TIMEOUT_ERR, /* connect_timeout or io_timeout elapsed */
    HTTP_CONNECT_ALLOC_ERR,
    HTTP_CONNECT_PROTOCOL_VIOLATION_ERR, /* see HttpErrorDetail.violation */
    HTTP_CONNECT_REDIRECT_LIMIT_ERR, /* more than max_redirects */
    HTTP_CONNECT_TLS_ERR, /* https without HttpRequest.tls, or handshake/record error */
    HTTP_CONNECT_TLS_VERIFY_ERR, /* certificate or hostname verification failed */
    HTTP_CONNECT_PROXY_ERR, /* the proxy refused: see HttpErrorDetail.proxy_reply (bad proxy URI is URI_ERR) */
    HTTP_CONNECT_CANCELLED, /* HttpClient destroyed before the request finished */
};

/* Short English descriptions, for messages. */
const char* http_error_string(enum HttpConnectionError error);
const char* http_violation_string(enum ProtocolViolationKind violation);

/* Why a request failed, beyond its HttpConnectionError. */
struct HttpErrorDetail
{
    enum ProtocolViolationKind violation;           /* HTTP_CONNECT_PROTOCOL_VIOLATION_ERR */
    enum ParseHttpStatusLineError status_line_error; /* PROTOCOL_VIOLATION_INVALID_STATUS_LINE */
    int proxy_reply;                                /* HTTP_CONNECT_PROXY_ERR: CONNECT status, or enum Socks5Reply */
    int os_error;                                   /* HTTP_CONNECT_IO_ERR: errno value */
};

enum HttpProxyKind
{
    HTTP_PROXY_NONE,
    HTTP_PROXY_HTTP,
    HTTP_PROXY_HTTPS,
    HTTP_PROXY_SOCKS5,
    HTTP_PROXY_SOCKS5H
};

/* Where an HttpConnection is. Each state waits on at most one fd. */
enum HttpState
{
    HTTP_STATE_START,        /* pick the first hop (target or proxy) */
    HTTP_STATE_RESOLVE,      /* name lookup of the first hop */
    HTTP_STATE_TCP_OPEN,     /* start connecting to the next address */
    HTTP_STATE_TCP_WAIT,     /* waiting for the connect to finish */
    HTTP_STATE_PROXY_TLS,    /* TLS handshake with an https:// proxy */
    HTTP_STATE_SOCKS_RESOLVE,/* socks5:// resolves the target locally */
    HTTP_STATE_SOCKS,        /* SOCKS5 handshake */
    HTTP_STATE_TUNNEL,       /* waiting for the CONNECT reply */
    HTTP_STATE_TLS,          /* TLS handshake with the target */
    HTTP_STATE_SEND,         /* sending the request */
    HTTP_STATE_HEAD,         /* waiting for CRLFCRLF */
    HTTP_STATE_BODY_LENGTH,  /* Content-Length body */
    HTTP_STATE_BODY_CLOSE,   /* body ends at EOF */
    HTTP_STATE_CHUNK_SIZE,
    HTTP_STATE_CHUNK_DATA,
    HTTP_STATE_CHUNK_CRLF,
    HTTP_STATE_TRAILER,
    HTTP_STATE_DONE,         /* finished: the final response is the last one */
    HTTP_STATE_FAILED        /* finished: see error */
};

/*
   One request, as a non-blocking state machine: it may follow redirects
   (each a new TCP connection) and collects every response it sees.
   The fields are internal; use the functions below.
*/
struct HttpConnection
{
    enum HttpState state;
    enum HttpConnectionError error;
    const struct HttpRequest* req;
    struct Allocator allocator;

    /* target */
    const char* method; /* req->method, or GET after a 303 */
    struct URI uri;     /* current target: req->uri, then each resolved Location */
    struct Bytes uri_text; /* owns uri after a redirect */
    unsigned redirects;
    bool cross_origin;  /* a redirect left req->uri's origin: Authorization/Cookie dropped */
    struct Authority authority;
    struct Slice host;  /* target host, no brackets */
    uint16_t port;

    /* proxy */
    enum HttpProxyKind proxy_kind;
    struct URI proxy;        /* parsed req->proxy */
    struct Slice proxy_host; /* no brackets */
    struct Bytes proxy_user; /* percent-decoded */
    struct Bytes proxy_pass;
    bool forward;            /* request goes to an HTTP(S) proxy in absolute-form */
    struct Socks5 socks;

    /* keep-alive */
    struct HttpPool* pool;   /* req->pool */
    struct Slice key;        /* this hop's pool key (owned, exact size) */
    struct Slice socket_key; /* key of the socket held, if any (owned) */
    bool socket_reusable;    /* the socket held can carry another request */
    bool reused;             /* the request went out on a reused socket */
    bool retried;            /* a stale reused socket was already replaced once */
    bool fresh;              /* next hop must open a new connection */
    bool framed;             /* the body's end is known without EOF */
    uint64_t received;       /* bytes received since the request was sent */
    int keep_alive_ms;       /* server's Keep-Alive: timeout, 0: none */

    /* transport */
    struct Resolve* resolve;
    struct addrinfo* addresses;
    struct addrinfo* next_address;
    struct Socket socket;
    struct Bytes tx;  /* pending output from tx_pos */
    size_t tx_pos;
    struct Bytes rx;  /* unparsed input from rx_pos */
    size_t rx_pos;
    size_t rx_scan;   /* delimiter search resumes here */
    bool eof;
    int wait_fd;
    short wait_events;
    int64_t deadline; /* monotonic ms, -1: none */
    bool progress;

    /* response being received */
    uint64_t remaining;
    struct Bytes trailers;
    struct Vec responses; /* T=HttpResponseComponents */

    enum ProtocolViolationKind violation;
    enum ParseHttpStatusLineError status_line_error;
    int proxy_reply;
    int os_error;
};

/* req must outlive the connection. Nothing happens until http_connection_perform. */
struct HttpConnection http_connection_construct(const struct HttpRequest* req, struct Allocator allocator);
/* Closes the socket and frees every response still in responses. */
void http_connection_destruct(struct HttpConnection* connection);

/*
   Does as much as possible without blocking. When *done, the return value is
   the result. Otherwise wait for http_connection_pollfd (at most
   http_connection_timeout ms) and call again.
*/
enum HttpConnectionError http_connection_perform(struct HttpConnection* connection, bool* done);
struct pollfd http_connection_pollfd(const struct HttpConnection* connection);
/* Milliseconds until a timeout fires, -1 if none. */
int http_connection_timeout(const struct HttpConnection* connection);
void http_connection_detail(const struct HttpConnection* connection, struct HttpErrorDetail* detail);

struct HttpResponse
{
    struct HttpStatusLine status;
    struct Vec headers; /*T=HttpHeader*/
    struct Bytes content;
};

/* After perform finished with HTTP_CONNECT_OK: moves the final response out (caller owns it). */
void http_connection_take_response(struct HttpConnection* connection, struct HttpResponse* response);

/* Blocking: runs the connection to completion. On HTTP_CONNECT_OK the caller owns *response. detail may be NULL. */
enum HttpConnectionError http_retrieve_response(
    const struct HttpRequest* req,
    struct Allocator allocator,
    struct HttpResponse* response,
    struct HttpErrorDetail* detail);
void http_response_destruct(struct HttpResponse* response);

/* ---- Asynchronous API ---- */

/*
   Called once per request when it finishes. On HTTP_CONNECT_OK the callback
   owns *response (free it with http_response_destruct); otherwise response is
   NULL. detail is only valid during the call. The callback may send new
   requests, but must not destroy the client.
*/
typedef void (*HttpResponseCallback)(
    struct HttpResponse* response,
    enum HttpConnectionError error,
    const struct HttpErrorDetail* detail,
    void* user_data);

/* A set of requests in flight, driven by poll(2). Not thread-safe. */
struct HttpClient;

struct HttpClient* http_client_create(struct Allocator allocator);
/* Every unfinished request's callback gets HTTP_CONNECT_CANCELLED, then the client is freed. */
void http_client_destroy(struct HttpClient* client);

/*
   Starts req. The request struct is copied, but what it points to (headers,
   URI text, proxy string, TLS engine) must outlive the request.
*/
enum HttpConnectionError http_client_send(
    struct HttpClient* client,
    const struct HttpRequest* req,
    HttpResponseCallback callback,
    void* user_data);

size_t http_client_pending(const struct HttpClient* client);

/*
   Waits up to timeout_ms (-1: until something happens, 0: not at all) for
   any request to make progress, advances them all and runs the callbacks of
   those that finished. Returns how many are still pending.
*/
size_t http_client_poll(struct HttpClient* client, int timeout_ms);

/* Own event loop: poll these fds (fills at most capacity, returns how many
   there are) for at most http_client_timeout ms, then http_client_process. */
size_t http_client_fds(const struct HttpClient* client, struct pollfd* fds, size_t capacity);
int http_client_timeout(const struct HttpClient* client);
void http_client_process(struct HttpClient* client);

#endif
