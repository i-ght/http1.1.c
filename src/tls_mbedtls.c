#include <psa/crypto.h>

#include "tls_mbedtls.h"

struct Session
{
    mbedtls_ssl_context ssl;
    struct TlsTransport transport;
};

/* Debian/Ubuntu, Fedora/RHEL, Alpine/macOS/BSD. */
static const char* const SYSTEM_CA_FILES[] = {
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/cert.pem",
};

void tls_mbedtls_destruct(struct TlsMbedtls* tls)
{
    mbedtls_ssl_config_free(&tls->config);
    mbedtls_x509_crt_free(&tls->ca);
    mbedtls_ctr_drbg_free(&tls->drbg);
    mbedtls_entropy_free(&tls->entropy);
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

bool tls_mbedtls_init(struct TlsMbedtls* tls, const char* ca_file)
{
    mbedtls_ssl_config_init(&tls->config);
    mbedtls_x509_crt_init(&tls->ca);
    mbedtls_entropy_init(&tls->entropy);
    mbedtls_ctr_drbg_init(&tls->drbg);

    static const unsigned char personalization[] = "http1.1.c";
    /* psa_crypto_init is required by mbedTLS 3.x for TLS 1.3; safe to call more than once. */
    const bool ok =
        psa_crypto_init() == PSA_SUCCESS &&
        mbedtls_ctr_drbg_seed(&tls->drbg, mbedtls_entropy_func, &tls->entropy,
                              personalization, sizeof personalization - 1) == 0 &&
        load_ca(&tls->ca, ca_file) &&
        mbedtls_ssl_config_defaults(&tls->config, MBEDTLS_SSL_IS_CLIENT,
                                    MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) == 0;
    if (!ok)
    {
        tls_mbedtls_destruct(tls);
        return false;
    }

    mbedtls_ssl_conf_authmode(&tls->config, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_chain(&tls->config, &tls->ca, NULL);
    mbedtls_ssl_conf_rng(&tls->config, mbedtls_ctr_drbg_random, &tls->drbg);
    return true;
}

/* BIO over the transport: map TlsStatus to mbedTLS return codes. */
static int bio_result(const enum TlsStatus status, const size_t n)
{
    switch (status)
    {
    case TLS_OK: return (int)n;
    case TLS_CLOSED: return 0;
    case TLS_WANT_READ: return MBEDTLS_ERR_SSL_WANT_READ;
    case TLS_WANT_WRITE: return MBEDTLS_ERR_SSL_WANT_WRITE;
    default: return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
}

static int bio_send(void* ctx, const unsigned char* buffer, size_t length)
{
    const struct Session* session = ctx;
    size_t n = 0;
    const enum TlsStatus status = session->transport.send(session->transport.ctx, (const char*)buffer, length, &n);
    return status == TLS_CLOSED ? MBEDTLS_ERR_SSL_INTERNAL_ERROR : bio_result(status, n);
}

static int bio_recv(void* ctx, unsigned char* buffer, size_t capacity)
{
    const struct Session* session = ctx;
    size_t n = 0;
    const enum TlsStatus status = session->transport.recv(session->transport.ctx, (char*)buffer, capacity, &n);
    return bio_result(status, n);
}

static bool session_init(void* ctx, void* memory, const struct TlsTransport transport, const char* host)
{
    struct TlsMbedtls* tls = ctx;
    struct Session* session = memory;
    session->transport = transport;
    mbedtls_ssl_init(&session->ssl);
    if (mbedtls_ssl_setup(&session->ssl, &tls->config) != 0 ||
        mbedtls_ssl_set_hostname(&session->ssl, host) != 0)
    {
        mbedtls_ssl_free(&session->ssl);
        return false;
    }
    mbedtls_ssl_set_bio(&session->ssl, session, bio_send, bio_recv, NULL);
    return true;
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

static void session_destruct(void* ctx)
{
    struct Session* session = ctx;
    mbedtls_ssl_close_notify(&session->ssl);
    mbedtls_ssl_free(&session->ssl);
}

struct TlsEngine tls_mbedtls_engine(struct TlsMbedtls* tls)
{
    const struct TlsEngine engine = {
        .session_size = sizeof(struct Session),
        .session_init = session_init,
        .handshake = handshake,
        .read = tls_read,
        .write = tls_write,
        .session_destruct = session_destruct,
        .ctx = tls};
    return engine;
}
