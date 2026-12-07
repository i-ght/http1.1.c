#ifndef _TLS_MBEDTLS_H_
#define _TLS_MBEDTLS_H_

#include <stdbool.h>

#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>

#include "tls.h"

/*
   mbedTLS 3.x engine. The caller owns the storage (stack, static, embedded);
   it must not move once initialized, since mbedTLS keeps pointers into it.
*/
struct TlsMbedtls
{
    mbedtls_ssl_config config;
    mbedtls_x509_crt ca;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
};

/*
   ca_file: PEM bundle of trusted CAs, or NULL for the system bundle.
   Peers are always verified (certificate chain and hostname).
   On false, tls is left destructed.
*/
bool tls_mbedtls_init(struct TlsMbedtls* tls, const char* ca_file);
void tls_mbedtls_destruct(struct TlsMbedtls* tls);

/* The engine borrows tls; tls must outlive every session. */
struct TlsEngine tls_mbedtls_engine(struct TlsMbedtls* tls);

#endif
