#ifndef _SOCKET_H_
#define _SOCKET_H_

#include <netdb.h>
#include <stddef.h>
#include <stdint.h>

#include "allocator.h"
#include "bytes.h"
#include "slice.h"
#include "tls.h"

/*
   Blocking TCP socket with a read buffer, shaped for HTTP/1.1 framing:
     head            socket_recv_until(..., "\r\n\r\n", ...)
     Content-Length  socket_recv_exact
     close-delimited socket_recv_to_close
     chunk lines     socket_recv_until(..., "\r\n", ...)
   Bytes read past a delimiter stay buffered for the next call.
*/

enum { SOCKET_BUFFER_SIZE = 4096 };

struct TlsLayer;

enum SocketError
{
    SOCKET_OK = 0,
    SOCKET_ERR_RESOLVE, /* getaddrinfo failed */
    SOCKET_ERR_IO,      /* see errno */
    SOCKET_ERR_TIMEOUT,
    SOCKET_ERR_CLOSED,  /* peer closed before the read was satisfied */
    SOCKET_ERR_LIMIT,   /* recv_until hit max without finding the delimiter */
    SOCKET_ERR_ALLOC,
    SOCKET_ERR_TLS,       /* handshake or record error */
    SOCKET_ERR_TLS_VERIFY, /* certificate or hostname verification failed */
    SOCKET_ERR_PROXY,      /* proxy refused or spoke nonsense */
    SOCKET_WOULD_BLOCK     /* non-blocking calls: wait for socket->want on socket->fd, then call again */
};

struct Socket
{
    int fd; /* -1 when closed */
    int timeout_ms; /* per send/recv wait, <= 0 waits forever */
    size_t start, end; /* unread bytes are buffer[start, end) */
    struct TlsLayer* tls; /* innermost TLS session, NULL: plain TCP */
    short want; /* after SOCKET_WOULD_BLOCK: POLLIN or POLLOUT */
    char buffer[SOCKET_BUFFER_SIZE];
};

/* host has no brackets (e.g. "::1", "example.com"). */
enum SocketError socket_connect(
    struct Socket* socket,
    struct Slice host,
    uint16_t port,
    int connect_timeout_ms,
    int timeout_ms);

/* Wraps an already connected fd (e.g. from accept or socketpair). */
struct Socket socket_from_fd(int fd, int timeout_ms);

/*
   Runs a TLS handshake over the connected socket; every read and write after
   this is encrypted. host (no brackets) is verified against the certificate.
   Can be called again to nest TLS (e.g. through an HTTPS proxy's tunnel).
   Unread buffered bytes must be empty.
*/
enum SocketError socket_start_tls(
    struct Socket* socket, const struct TlsEngine* engine, struct Slice host, struct Allocator allocator);

/* Sends close_notify if TLS is on, then closes. */
void socket_close(struct Socket* socket);

enum SocketError socket_send_all(struct Socket* socket, struct Slice data);

/*
   Appends to bytes up to and including delimiter, reading at most max bytes.
   On SOCKET_OK, *length is the number of bytes appended.
*/
enum SocketError socket_recv_until(
    struct Socket* socket,
    struct Bytes* bytes,
    struct Slice delimiter,
    size_t max,
    size_t* length);

/* Reads exactly n bytes into buffer. */
enum SocketError socket_recv_into(struct Socket* socket, void* buffer, size_t n);

/* Appends exactly n bytes. */
enum SocketError socket_recv_exact(struct Socket* socket, struct Bytes* bytes, uint64_t n);

/* Appends everything until the peer closes. */
enum SocketError socket_recv_to_close(struct Socket* socket, struct Bytes* bytes);

/*
   Non-blocking API, for event loops. None of these wait: SOCKET_WOULD_BLOCK
   means poll socket->fd for socket->want and call the same function again.
   The fd is non-blocking from socket_open / socket_tls_begin on.
*/

/* Starts connecting to address. SOCKET_OK if it connected at once. */
enum SocketError socket_open(struct Socket* socket, const struct addrinfo* address, int timeout_ms);
/* Completes socket_open once the fd is writable. */
enum SocketError socket_open_finish(struct Socket* socket);

/* Adds a TLS layer (see socket_start_tls) without running the handshake.
   The layer and its session are one block from allocator, freed by socket_close. */
enum SocketError socket_tls_begin(
    struct Socket* socket, const struct TlsEngine* engine, struct Slice host, struct Allocator allocator);
/* Runs the newest layer's handshake as far as it can go. */
enum SocketError socket_tls_handshake(struct Socket* socket);

/* Sends some of data; *sent may be less than data.length. */
enum SocketError socket_try_send(struct Socket* socket, struct Slice data, size_t* sent);
/* Appends whatever is available (at least 1 byte) to bytes. SOCKET_ERR_CLOSED at EOF. */
enum SocketError socket_try_recv(struct Socket* socket, struct Bytes* bytes);

#endif
