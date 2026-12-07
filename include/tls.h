#ifndef _TLS_H_
#define _TLS_H_

#include <stddef.h>

/*
   A TLS engine, plugged in the same way as an Allocator: a table of functions
   plus a context. Each implementation (tls_mbedtls.h, ...) provides one.

   Sessions run over a non-blocking connected fd. Operations that would block
   return TLS_WANT_READ / TLS_WANT_WRITE; the caller polls the fd and calls
   again. This is how mbedTLS, OpenSSL, BearSSL etc. all work.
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

struct TlsEngine
{
    /* New session over fd. host is used for SNI and certificate verification.
       Returns NULL on failure. */
    void* (*session_new)(void* ctx, int fd, const char* host);
    enum TlsStatus (*handshake)(void* session);
    /* On TLS_OK, *n > 0 bytes were read / written. */
    enum TlsStatus (*read)(void* session, char* buffer, size_t capacity, size_t* n);
    enum TlsStatus (*write)(void* session, const char* buffer, size_t length, size_t* n);
    /* Sends close_notify (best effort) and frees the session. Doesn't close fd. */
    void (*session_free)(void* session);
    void* ctx;
};

#endif
