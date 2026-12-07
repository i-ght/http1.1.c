#define _GNU_SOURCE

#include <errno.h>
#include <stdbool.h>
#include <stdlib.h>
#include <sys/socket.h>

#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

#include "tls_mbedtls.h"

struct TlsMbedtls
{
    mbedtls_ssl_config config;
    mbedtls_x509_crt ca;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
};

struct Session
{
    mbedtls_ssl_context ssl;
    int fd;
};

/* Debian/Ubuntu, Fedora/RHEL, Alpine/macOS/BSD. */
static const char* const SYSTEM_CA_FILES[] = {
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/cert.pem",
};

void tls_mbedtls_destroy(struct TlsMbedtls* tls)
{
    if (tls == NULL)
    {
        return;
    }
    mbedtls_ssl_config_free(&tls->config);
    mbedtls_x509_crt_free(&tls->ca);
    mbedtls_ctr_drbg_free(&tls->drbg);
    mbedtls_entropy_free(&tls->entropy);
    free(tls);
}

/* >= 0: some certs parsed (a few bad ones in a system bundle are tolerated). */
static bool load_ca(mbedtls_x509_crt* ca, const char* ca_file)
{
    if (ca_file != NULL)
    {
        return mbedtls_x509_crt_parse_file(ca, ca_file) == 0;
    }
    for (size_t i = 0; i < sizeof SYSTEM_CA_FILES / sizeof SYSTEM_CA_FILES[0]; i++)
    {
        if (mbedtls_x509_crt_parse_file(ca, SYSTEM_CA_FILES[i]) >= 0 && ca->version != 0)
        {
            return true;
        }
    }
    return false;
}

struct TlsMbedtls* tls_mbedtls_create(const char* ca_file)
{
    /* Required by mbedTLS 3.x for TLS 1.3. Safe to call more than once. */
    if (psa_crypto_init() != PSA_SUCCESS)
    {
        return NULL;
    }

    struct TlsMbedtls* tls = calloc(1, sizeof *tls);
    if (tls == NULL)
    {
        return NULL;
    }
    mbedtls_ssl_config_init(&tls->config);
    mbedtls_x509_crt_init(&tls->ca);
    mbedtls_entropy_init(&tls->entropy);
    mbedtls_ctr_drbg_init(&tls->drbg);

    static const unsigned char personalization[] = "http1.1.c";
    const bool ok =
        mbedtls_ctr_drbg_seed(&tls->drbg, mbedtls_entropy_func, &tls->entropy,
                              personalization, sizeof personalization - 1) == 0 &&
        load_ca(&tls->ca, ca_file) &&
        mbedtls_ssl_config_defaults(&tls->config, MBEDTLS_SSL_IS_CLIENT,
                                    MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) == 0;
    if (!ok)
    {
        tls_mbedtls_destroy(tls);
        return NULL;
    }

    mbedtls_ssl_conf_authmode(&tls->config, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_chain(&tls->config, &tls->ca, NULL);
    mbedtls_ssl_conf_rng(&tls->config, mbedtls_ctr_drbg_random, &tls->drbg);
    return tls;
}

/* BIO over the non-blocking fd. MSG_NOSIGNAL: a closed peer mustn't SIGPIPE us. */
static int bio_send(void* ctx, const unsigned char* buffer, size_t length)
{
    const struct Session* session = ctx;
    const ssize_t n = send(session->fd, buffer, length, MSG_NOSIGNAL);
    if (n >= 0)
    {
        return (int)n;
    }
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR
        ? MBEDTLS_ERR_SSL_WANT_WRITE
        : MBEDTLS_ERR_SSL_INTERNAL_ERROR;
}

static int bio_recv(void* ctx, unsigned char* buffer, size_t capacity)
{
    const struct Session* session = ctx;
    const ssize_t n = recv(session->fd, buffer, capacity, 0);
    if (n >= 0)
    {
        return (int)n;
    }
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR
        ? MBEDTLS_ERR_SSL_WANT_READ
        : MBEDTLS_ERR_SSL_INTERNAL_ERROR;
}

static void* session_new(void* ctx, const int fd, const char* host)
{
    struct TlsMbedtls* tls = ctx;
    struct Session* session = calloc(1, sizeof *session);
    if (session == NULL)
    {
        return NULL;
    }
    session->fd = fd;
    mbedtls_ssl_init(&session->ssl);
    if (mbedtls_ssl_setup(&session->ssl, &tls->config) != 0 ||
        mbedtls_ssl_set_hostname(&session->ssl, host) != 0)
    {
        mbedtls_ssl_free(&session->ssl);
        free(session);
        return NULL;
    }
    mbedtls_ssl_set_bio(&session->ssl, session, bio_send, bio_recv, NULL);
    return session;
}

static enum TlsStatus status(const struct Session* session, const int ret)
{
    switch (ret)
    {
    case MBEDTLS_ERR_SSL_WANT_READ: return TLS_WANT_READ;
    case MBEDTLS_ERR_SSL_WANT_WRITE: return TLS_WANT_WRITE;
    case MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY: return TLS_CLOSED;
    default:
        return mbedtls_ssl_get_verify_result(&session->ssl) != 0 ? TLS_ERR_VERIFY : TLS_ERR;
    }
}

static enum TlsStatus handshake(void* ctx)
{
    struct Session* session = ctx;
    const int ret = mbedtls_ssl_handshake(&session->ssl);
    return ret == 0 ? TLS_OK : status(session, ret);
}

static enum TlsStatus tls_read(void* ctx, char* buffer, const size_t capacity, size_t* n)
{
    struct Session* session = ctx;
    for (;;)
    {
        const int ret = mbedtls_ssl_read(&session->ssl, (unsigned char*)buffer, capacity);
        if (ret > 0)
        {
            *n = (size_t)ret;
            return TLS_OK;
        }
        if (ret == 0)
        {
            return TLS_CLOSED;
        }
        /* TLS 1.3 servers send tickets after the handshake; not an error. */
        if (ret != MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET)
        {
            return status(session, ret);
        }
    }
}

static enum TlsStatus tls_write(void* ctx, const char* buffer, const size_t length, size_t* n)
{
    struct Session* session = ctx;
    const int ret = mbedtls_ssl_write(&session->ssl, (const unsigned char*)buffer, length);
    if (ret > 0)
    {
        *n = (size_t)ret;
        return TLS_OK;
    }
    return status(session, ret);
}

static void session_free(void* ctx)
{
    struct Session* session = ctx;
    mbedtls_ssl_close_notify(&session->ssl);
    mbedtls_ssl_free(&session->ssl);
    free(session);
}

struct TlsEngine tls_mbedtls_engine(struct TlsMbedtls* tls)
{
    const struct TlsEngine engine = {
        .session_new = session_new,
        .handshake = handshake,
        .read = tls_read,
        .write = tls_write,
        .session_free = session_free,
        .ctx = tls};
    return engine;
}
