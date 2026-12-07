#ifndef _TLS_H_
#define _TLS_H_

#include <stdbool.h>
#include <stddef.h>

/*
   A TLS engine, plugged in the same way as an Allocator: a table of functions
   plus a context. Each implementation (tls_mbedtls.h, ...) provides one.

   Sessions run over a TlsTransport: a non-blocking fd, or another TLS
   session (TLS through an HTTPS proxy). Operations that would block return
   TLS_WANT_READ / TLS_WANT_WRITE; the caller polls the fd and calls again.
   This is how mbedTLS, OpenSSL, BearSSL etc. all work.
*/

enum TlsStatus
{
    TLS_OK = 0,
    TLS_WANT_READ,
    TLS_WANT_WRITE,
    TLS_CLOSED,     /* peer closed (close_notify or EOF) */
    TLS_ERR_VERIFY, /* certificate or hostname verification failed */
    TLS_ERR
};

/* Where a session's encrypted bytes go. Same status rules as TlsEngine. */
struct TlsTransport
{
    enum TlsStatus (*send)(void* ctx, const char* buffer, size_t length, size_t* n);
    enum TlsStatus (*recv)(void* ctx, char* buffer, size_t capacity, size_t* n); /* TLS_CLOSED on EOF */
    void* ctx;
};

/*
   Engines never allocate sessions: the caller provides session_size bytes
   (aligned for any type) that must not move while the session lives.
*/
struct TlsEngine
{
    size_t session_size;
    /* Sets up a session in memory over transport. host is used for SNI and
       certificate verification. On false, nothing needs destructing. */
    bool (*session_init)(void* ctx, void* session, struct TlsTransport transport, const char* host);
    enum TlsStatus (*handshake)(void* session);
    /* On TLS_OK, *n > 0 bytes were read / written. */
    enum TlsStatus (*read)(void* session, char* buffer, size_t capacity, size_t* n);
    enum TlsStatus (*write)(void* session, const char* buffer, size_t length, size_t* n);
    /* Sends close_notify (best effort) and releases the session's resources,
       not its memory. Doesn't close the transport. */
    void (*session_destruct)(void* session);
    void* ctx;
};

#endif
