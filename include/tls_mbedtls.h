#ifndef _TLS_MBEDTLS_H_
#define _TLS_MBEDTLS_H_

#include "tls.h"

/* mbedTLS 3.x engine. Opaque, so users don't need mbedTLS headers. */
struct TlsMbedtls;

/*
   ca_file: PEM bundle of trusted CAs, or NULL for the system bundle.
   Peers are always verified (certificate chain and hostname).
   Returns NULL on failure.
*/
struct TlsMbedtls* tls_mbedtls_create(const char* ca_file);
void tls_mbedtls_destroy(struct TlsMbedtls* tls);

/* The engine borrows tls; tls must outlive every session. */
struct TlsEngine tls_mbedtls_engine(struct TlsMbedtls* tls);

#endif
