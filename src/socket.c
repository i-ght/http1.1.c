#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "socket.h"

enum { HOST_MAX = 256 };

/* One TLS session; its transport is the layer below, or the fd. */
struct TlsLayer
{
    struct TlsEngine engine;
    void* session; /* engine.session_size bytes right after the layer, same block */
    struct TlsLayer* below;
    int fd;
    struct Allocator allocator;
    size_t block_size;
};

/* The session follows the layer, aligned for any type. */
static size_t session_offset(void)
{
    const size_t align = _Alignof(max_align_t);
    return (sizeof(struct TlsLayer) + align - 1) / align * align;
}

static enum TlsStatus errno_status(const enum TlsStatus would_block)
{
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR ? would_block : TLS_ERR;
}

static enum TlsStatus transport_send(void* ctx, const char* buffer, const size_t length, size_t* n)
{
    const struct TlsLayer* layer = ctx;
    if (layer->below != NULL)
    {
        return layer->below->engine.write(layer->below->session, buffer, length, n);
    }
    const ssize_t sent = send(layer->fd, buffer, length, MSG_NOSIGNAL);
    if (sent < 0)
    {
        return errno_status(TLS_WANT_WRITE);
    }
    *n = (size_t)sent;
    return TLS_OK;
}

static enum TlsStatus transport_recv(void* ctx, char* buffer, const size_t capacity, size_t* n)
{
    const struct TlsLayer* layer = ctx;
    if (layer->below != NULL)
    {
        return layer->below->engine.read(layer->below->session, buffer, capacity, n);
    }
    const ssize_t received = recv(layer->fd, buffer, capacity, 0);
    if (received < 0)
    {
        return errno_status(TLS_WANT_READ);
    }
    if (received == 0)
    {
        return TLS_CLOSED;
    }
    *n = (size_t)received;
    return TLS_OK;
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

struct Socket socket_from_fd(const int fd, const int timeout_ms)
{
    struct Socket s = {.fd = fd, .timeout_ms = timeout_ms, .start = 0, .end = 0, .tls = NULL, .want = 0};
    return s;
}

enum SocketError socket_connect(
    struct Socket* s,
    const struct Slice host,
    const uint16_t port,
    const int connect_timeout_ms,
    const int timeout_ms)
{
    s->fd = -1;
    if (host.length == 0 || host.length >= HOST_MAX)
    {
        return SOCKET_ERR_RESOLVE;
    }
    char host_cstr[HOST_MAX];
    memcpy(host_cstr, host.data, host.length);
    host_cstr[host.length] = '\0';

    char port_cstr[8];
    snprintf(port_cstr, sizeof port_cstr, "%u", port);

    const struct addrinfo hints = {.ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM};
    struct addrinfo* addrs = NULL;
    if (getaddrinfo(host_cstr, port_cstr, &hints, &addrs) != 0)
    {
        return SOCKET_ERR_RESOLVE;
    }

    int fd = -1;
    for (const struct addrinfo* ai = addrs; ai != NULL && fd < 0; ai = ai->ai_next)
    {
        fd = connect_with_timeout(ai, connect_timeout_ms);
    }
    const int saved_errno = errno;
    freeaddrinfo(addrs);
    errno = saved_errno;

    if (fd < 0)
    {
        return errno == ETIMEDOUT ? SOCKET_ERR_TIMEOUT : SOCKET_ERR_IO;
    }
    *s = socket_from_fd(fd, timeout_ms);
    return SOCKET_OK;
}

void socket_close(struct Socket* s)
{
    while (s->tls != NULL)
    {
        struct TlsLayer* layer = s->tls;
        s->tls = layer->below;
        layer->engine.session_destruct(layer->session);
        layer->allocator.resize(layer->allocator.ctx, layer, layer->block_size, 0);
    }
    if (s->fd >= 0)
    {
        const int saved_errno = errno;
        close(s->fd);
        errno = saved_errno;
        s->fd = -1;
    }
    s->start = s->end = 0;
}

/* Waits until the socket is ready for events, or times out. */
static enum SocketError wait_for(const struct Socket* s, const short events)
{
    struct pollfd pfd = {.fd = s->fd, .events = events};
    int rc;
    do
    {
        rc = poll(&pfd, 1, s->timeout_ms > 0 ? s->timeout_ms : -1);
    } while (rc < 0 && errno == EINTR);

    if (rc < 0)
    {
        return SOCKET_ERR_IO;
    }
    if (rc == 0)
    {
        errno = ETIMEDOUT;
        return SOCKET_ERR_TIMEOUT;
    }
    return SOCKET_OK;
}

static enum SocketError tls_error(const enum TlsStatus status)
{
    return status == TLS_ERR_VERIFY ? SOCKET_ERR_TLS_VERIFY : SOCKET_ERR_TLS;
}

/* TLS wants the fd readable/writable before it can make progress. */
static enum SocketError tls_wait(const struct Socket* s, const enum TlsStatus status)
{
    return wait_for(s, status == TLS_WANT_READ ? POLLIN : POLLOUT);
}

enum SocketError socket_start_tls(
    struct Socket* s, const struct TlsEngine* engine, const struct Slice host, const struct Allocator allocator)
{
    enum SocketError err = socket_tls_begin(s, engine, host, allocator);
    while (err == SOCKET_OK && (err = socket_tls_handshake(s)) == SOCKET_WOULD_BLOCK)
    {
        err = wait_for(s, s->want);
    }
    return err;
}

enum SocketError socket_tls_handshake(struct Socket* s)
{
    const enum TlsStatus status = s->tls->engine.handshake(s->tls->session);
    if (status == TLS_OK)
    {
        return SOCKET_OK;
    }
    if (status != TLS_WANT_READ && status != TLS_WANT_WRITE)
    {
        return tls_error(status);
    }
    s->want = status == TLS_WANT_READ ? POLLIN : POLLOUT;
    return SOCKET_WOULD_BLOCK;
}

enum SocketError socket_tls_begin(
    struct Socket* s, const struct TlsEngine* engine, const struct Slice host, const struct Allocator allocator)
{
    if (s->start != s->end)
    {
        return SOCKET_ERR_TLS; /* plaintext arrived where the handshake should be */
    }
    if (host.length == 0 || host.length >= HOST_MAX)
    {
        return SOCKET_ERR_TLS_VERIFY;
    }
    char host_cstr[HOST_MAX];
    memcpy(host_cstr, host.data, host.length);
    host_cstr[host.length] = '\0';

    /* Sessions run non-blocking; waits go through poll so timeouts apply. */
    const int flags = fcntl(s->fd, F_GETFL);
    if (flags < 0 || fcntl(s->fd, F_SETFL, flags | O_NONBLOCK) < 0)
    {
        return SOCKET_ERR_IO;
    }

    const size_t block_size = session_offset() + engine->session_size;
    struct TlsLayer* layer = allocator.resize(allocator.ctx, NULL, 0, block_size);
    if (layer == NULL)
    {
        return SOCKET_ERR_ALLOC;
    }
    layer->engine = *engine;
    layer->session = (char*)layer + session_offset();
    layer->below = s->tls;
    layer->fd = s->fd;
    layer->allocator = allocator;
    layer->block_size = block_size;
    const struct TlsTransport transport = {.send = transport_send, .recv = transport_recv, .ctx = layer};
    if (!engine->session_init(engine->ctx, layer->session, transport, host_cstr))
    {
        allocator.resize(allocator.ctx, layer, block_size, 0);
        return SOCKET_ERR_TLS;
    }
    /* Owned by the socket from here, so socket_close frees it on any failure. */
    s->tls = layer;
    return SOCKET_OK;
}

static enum SocketError tls_send_all(struct Socket* s, const struct Slice data)
{
    uint64_t sent = 0;
    while (sent < data.length)
    {
        size_t n;
        const enum TlsStatus status = s->tls->engine.write(s->tls->session, data.data + sent, data.length - sent, &n);
        if (status == TLS_OK)
        {
            sent += n;
            continue;
        }
        if (status != TLS_WANT_READ && status != TLS_WANT_WRITE)
        {
            return status == TLS_CLOSED ? SOCKET_ERR_CLOSED : tls_error(status);
        }
        const enum SocketError err = tls_wait(s, status);
        if (err != SOCKET_OK)
        {
            return err;
        }
    }
    return SOCKET_OK;
}

enum SocketError socket_send_all(struct Socket* s, const struct Slice data)
{
    if (s->tls != NULL)
    {
        return tls_send_all(s, data);
    }
    uint64_t sent = 0;
    while (sent < data.length)
    {
        const enum SocketError err = wait_for(s, POLLOUT);
        if (err != SOCKET_OK)
        {
            return err;
        }
        const ssize_t n = send(s->fd, data.data + sent, data.length - sent, MSG_NOSIGNAL);
        if (n < 0 && errno != EINTR)
        {
            return SOCKET_ERR_IO;
        }
        if (n > 0)
        {
            sent += (uint64_t)n;
        }
    }
    return SOCKET_OK;
}

/* Refills the buffer if it's empty. *closed is set when the peer has closed. */
static enum SocketError fill(struct Socket* s, bool* closed)
{
    *closed = false;
    if (s->start < s->end)
    {
        return SOCKET_OK;
    }
    s->start = s->end = 0;

    /* TLS: read first, since the engine may already hold decrypted bytes. */
    while (s->tls != NULL)
    {
        size_t n;
        const enum TlsStatus status = s->tls->engine.read(s->tls->session, s->buffer, sizeof s->buffer, &n);
        if (status == TLS_OK)
        {
            s->end = n;
            return SOCKET_OK;
        }
        if (status == TLS_CLOSED)
        {
            *closed = true;
            return SOCKET_OK;
        }
        if (status != TLS_WANT_READ && status != TLS_WANT_WRITE)
        {
            return tls_error(status);
        }
        const enum SocketError err = tls_wait(s, status);
        if (err != SOCKET_OK)
        {
            return err;
        }
    }

    for (;;)
    {
        const enum SocketError err = wait_for(s, POLLIN);
        if (err != SOCKET_OK)
        {
            return err;
        }
        const ssize_t n = recv(s->fd, s->buffer, sizeof s->buffer, 0);
        if (n > 0)
        {
            s->end = (size_t)n;
            return SOCKET_OK;
        }
        if (n == 0)
        {
            *closed = true;
            return SOCKET_OK;
        }
        if (errno != EINTR)
        {
            return SOCKET_ERR_IO;
        }
    }
}

/* Moves up to n buffered bytes into bytes. */
static enum SocketError drain(struct Socket* s, struct Bytes* bytes, const uint64_t n, size_t* moved)
{
    const size_t available = s->end - s->start;
    *moved = n < available ? (size_t)n : available;
    if (*moved > 0 && Bytes_write(bytes, (const uint8_t*)s->buffer + s->start, *moved) != OK)
    {
        return SOCKET_ERR_ALLOC;
    }
    s->start += *moved;
    return SOCKET_OK;
}

enum SocketError socket_recv_until(
    struct Socket* s,
    struct Bytes* bytes,
    const struct Slice delimiter,
    const size_t max,
    size_t* length)
{
    assert(delimiter.length > 0);
    const size_t origin = Bytes_writ(bytes);

    for (;;)
    {
        bool closed;
        enum SocketError err = fill(s, &closed);
        if (err != SOCKET_OK)
        {
            return err;
        }
        if (closed)
        {
            return SOCKET_ERR_CLOSED;
        }

        /* A delimiter may straddle two chunks: search from (len - 1) back. */
        const size_t before = Bytes_writ(bytes) - origin;
        const size_t search_from = before >= delimiter.length - 1 ? before - (delimiter.length - 1) : 0;
        const size_t room = max - before;
        size_t moved;
        if ((err = drain(s, bytes, room, &moved)) != SOCKET_OK)
        {
            return err;
        }

        const struct Slice received = slice_drop(slice_construct(bytes->slice.data + origin, before + moved), search_from);
        const struct OptionU64 at = slice_index_of(received, delimiter);
        if (at.some)
        {
            /* Hand bytes past the delimiter back to the buffer. */
            const size_t total = search_from + (size_t)at.value + delimiter.length;
            const size_t overshoot = before + moved - total;
            s->start -= overshoot;
            bytes->writ = origin + total;
            *length = total;
            return SOCKET_OK;
        }
        if (before + moved >= max)
        {
            return SOCKET_ERR_LIMIT;
        }
    }
}

enum SocketError socket_recv_into(struct Socket* s, void* buffer, size_t n)
{
    char* out = buffer;
    while (n > 0)
    {
        bool closed;
        const enum SocketError err = fill(s, &closed);
        if (err != SOCKET_OK)
        {
            return err;
        }
        if (closed)
        {
            return SOCKET_ERR_CLOSED;
        }
        const size_t available = s->end - s->start;
        const size_t moved = n < available ? n : available;
        memcpy(out, s->buffer + s->start, moved);
        s->start += moved;
        out += moved;
        n -= moved;
    }
    return SOCKET_OK;
}

enum SocketError socket_recv_exact(struct Socket* s, struct Bytes* bytes, uint64_t n)
{
    while (n > 0)
    {
        bool closed;
        enum SocketError err = fill(s, &closed);
        if (err != SOCKET_OK)
        {
            return err;
        }
        if (closed)
        {
            return SOCKET_ERR_CLOSED;
        }
        size_t moved;
        if ((err = drain(s, bytes, n, &moved)) != SOCKET_OK)
        {
            return err;
        }
        n -= moved;
    }
    return SOCKET_OK;
}

enum SocketError socket_recv_to_close(struct Socket* s, struct Bytes* bytes)
{
    for (;;)
    {
        bool closed;
        enum SocketError err = fill(s, &closed);
        if (err != SOCKET_OK || closed)
        {
            return err;
        }
        size_t moved;
        if ((err = drain(s, bytes, UINT64_MAX, &moved)) != SOCKET_OK)
        {
            return err;
        }
    }
}

enum SocketError socket_open(struct Socket* s, const struct addrinfo* ai, const int timeout_ms)
{
    *s = socket_from_fd(-1, timeout_ms);
    const int fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (fd < 0)
    {
        return SOCKET_ERR_IO;
    }
    const int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
    {
        const int saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return SOCKET_ERR_IO;
    }
    s->fd = fd;
    if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0)
    {
        return SOCKET_OK;
    }
    if (errno == EINPROGRESS)
    {
        s->want = POLLOUT;
        return SOCKET_WOULD_BLOCK;
    }
    socket_close(s);
    return SOCKET_ERR_IO;
}

enum SocketError socket_open_finish(struct Socket* s)
{
    struct pollfd pfd = {.fd = s->fd, .events = POLLOUT};
    const int rc = poll(&pfd, 1, 0);
    if (rc == 0 || (rc < 0 && errno == EINTR))
    {
        s->want = POLLOUT;
        return SOCKET_WOULD_BLOCK;
    }
    int err = 0;
    socklen_t len = sizeof err;
    if (rc < 0 || getsockopt(s->fd, SOL_SOCKET, SO_ERROR, &err, &len) < 0)
    {
        return SOCKET_ERR_IO;
    }
    if (err != 0)
    {
        errno = err;
        return SOCKET_ERR_IO;
    }
    return SOCKET_OK;
}

/* Maps a TLS status from a non-blocking call. */
static enum SocketError tls_try_status(struct Socket* s, const enum TlsStatus status)
{
    switch (status)
    {
    case TLS_OK: return SOCKET_OK;
    case TLS_WANT_READ: s->want = POLLIN; return SOCKET_WOULD_BLOCK;
    case TLS_WANT_WRITE: s->want = POLLOUT; return SOCKET_WOULD_BLOCK;
    case TLS_CLOSED: return SOCKET_ERR_CLOSED;
    default: return tls_error(status);
    }
}

enum SocketError socket_try_send(struct Socket* s, const struct Slice data, size_t* sent)
{
    *sent = 0;
    if (data.length == 0)
    {
        return SOCKET_OK;
    }
    if (s->tls != NULL)
    {
        return tls_try_status(s, s->tls->engine.write(s->tls->session, data.data, data.length, sent));
    }
    const ssize_t n = send(s->fd, data.data, data.length, MSG_NOSIGNAL);
    if (n >= 0)
    {
        *sent = (size_t)n;
        return SOCKET_OK;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
    {
        s->want = POLLOUT;
        return SOCKET_WOULD_BLOCK;
    }
    return SOCKET_ERR_IO;
}

enum SocketError socket_try_recv(struct Socket* s, struct Bytes* bytes)
{
    size_t n = 0;
    if (s->start == s->end)
    {
        s->start = s->end = 0;
        if (s->tls != NULL)
        {
            const enum SocketError err = tls_try_status(s, s->tls->engine.read(s->tls->session, s->buffer, sizeof s->buffer, &n));
            if (err != SOCKET_OK)
            {
                return err;
            }
        }
        else
        {
            const ssize_t received = recv(s->fd, s->buffer, sizeof s->buffer, 0);
            if (received == 0)
            {
                return SOCKET_ERR_CLOSED;
            }
            if (received < 0)
            {
                if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                {
                    s->want = POLLIN;
                    return SOCKET_WOULD_BLOCK;
                }
                return SOCKET_ERR_IO;
            }
            n = (size_t)received;
        }
        s->end = n;
    }
    if (Bytes_write(bytes, (const uint8_t*)s->buffer + s->start, s->end - s->start) != OK)
    {
        return SOCKET_ERR_ALLOC;
    }
    s->start = s->end = 0;
    return SOCKET_OK;
}
