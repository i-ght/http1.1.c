#ifndef _SOCKET_H_
#define _SOCKET_H_

#include <stddef.h>
#include <stdint.h>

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
    SOCKET_ERR_TLS_VERIFY /* certificate or hostname verification failed */
};

struct Socket
{
    int fd; /* -1 when closed */
    int timeout_ms; /* per send/recv wait, <= 0 waits forever */
    size_t start, end; /* unread bytes are buffer[start, end) */
    struct TlsEngine tls;
    void* tls_session; /* NULL: plain TCP */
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
*/
enum SocketError socket_start_tls(struct Socket* socket, const struct TlsEngine* engine, struct Slice host);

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

/* Appends exactly n bytes. */
enum SocketError socket_recv_exact(struct Socket* socket, struct Bytes* bytes, uint64_t n);

/* Appends everything until the peer closes. */
enum SocketError socket_recv_to_close(struct Socket* socket, struct Bytes* bytes);

#endif
