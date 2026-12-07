#include <arpa/inet.h>
#include <netinet/in.h>
#include <string.h>

#include "socks5.h"

enum
{
    VERSION = 5,
    METHOD_NONE = 0x00,
    METHOD_PASSWORD = 0x02,
    AUTH_VERSION = 1,
    CMD_CONNECT = 1,
    ATYP_IPV4 = 1,
    ATYP_DOMAIN = 3,
    ATYP_IPV6 = 4,
    NAME_MAX_LENGTH = 255
};

enum { STATE_CHOICE, STATE_AUTH, STATE_REPLY, STATE_DONE };

static enum Socks5Step fail(enum Socks5Reply* reply, const enum Socks5Reply why)
{
    *reply = why;
    return SOCKS5_STEP_FAILED;
}

static bool socks5_put(struct Bytes* out, const void* data, const size_t n)
{
    return Bytes_write(out, data, n) == OK;
}

/* ATYP + DST.ADDR. 0 if host can't be sent. */
static size_t encode_address(const struct Slice host, const struct sockaddr* address, uint8_t* out)
{
    if (address != NULL && address->sa_family == AF_INET)
    {
        out[0] = ATYP_IPV4;
        memcpy(out + 1, &((const struct sockaddr_in*)address)->sin_addr, 4);
        return 1 + 4;
    }
    if (address != NULL && address->sa_family == AF_INET6)
    {
        out[0] = ATYP_IPV6;
        memcpy(out + 1, &((const struct sockaddr_in6*)address)->sin6_addr, 16);
        return 1 + 16;
    }
    if (host.length == 0 || host.length > NAME_MAX_LENGTH)
    {
        return 0;
    }
    char text[NAME_MAX_LENGTH + 1];
    memcpy(text, host.data, host.length);
    text[host.length] = '\0';
    if (inet_pton(AF_INET, text, out + 1) == 1)
    {
        out[0] = ATYP_IPV4;
        return 1 + 4;
    }
    if (inet_pton(AF_INET6, text, out + 1) == 1)
    {
        out[0] = ATYP_IPV6;
        return 1 + 16;
    }
    out[0] = ATYP_DOMAIN;
    out[1] = (uint8_t)host.length;
    memcpy(out + 2, host.data, host.length);
    return 2 + host.length;
}

enum Socks5Step socks5_begin(
    struct Socks5* h,
    const struct Slice host,
    const uint16_t port,
    const struct sockaddr* address,
    const struct Socks5Credentials* credentials,
    struct Bytes* out,
    enum Socks5Reply* reply)
{
    *reply = SOCKS5_SUCCEEDED;
    h->state = STATE_CHOICE;
    h->has_credentials = credentials != NULL;
    if (credentials != NULL)
    {
        if (credentials->user.length == 0 || credentials->user.length > NAME_MAX_LENGTH ||
            credentials->password.length == 0 || credentials->password.length > NAME_MAX_LENGTH)
        {
            return fail(reply, SOCKS5_AUTH_FAILED);
        }
        h->credentials = *credentials;
    }

    /* CONNECT: VER CMD RSV ATYP DST.ADDR DST.PORT, sent once a method is agreed. */
    h->request[0] = VERSION;
    h->request[1] = CMD_CONNECT;
    h->request[2] = 0;
    const size_t address_length = encode_address(host, address, h->request + 3);
    if (address_length == 0)
    {
        return fail(reply, SOCKS5_BAD_HOST);
    }
    h->request_length = 3 + address_length;
    h->request[h->request_length++] = (uint8_t)(port >> 8);
    h->request[h->request_length++] = (uint8_t)(port & 0xff);

    /* Greeting: offer no-auth, and username/password if we have them. */
    const uint8_t greeting[] = {VERSION, credentials != NULL ? 2 : 1, METHOD_NONE, METHOD_PASSWORD};
    return socks5_put(out, greeting, credentials != NULL ? 4 : 3) ? SOCKS5_STEP_MORE : fail(reply, SOCKS5_OUT_OF_MEMORY);
}

/* RFC 1929: VER ULEN UNAME PLEN PASSWD */
static bool put_auth(const struct Socks5* h, struct Bytes* out)
{
    const uint8_t version = AUTH_VERSION;
    const uint8_t user_length = (uint8_t)h->credentials.user.length;
    const uint8_t pass_length = (uint8_t)h->credentials.password.length;
    return socks5_put(out, &version, 1) && socks5_put(out, &user_length, 1) &&
           socks5_put(out, h->credentials.user.data, user_length) && socks5_put(out, &pass_length, 1) &&
           socks5_put(out, h->credentials.password.data, pass_length);
}

enum Socks5Step socks5_feed(
    struct Socks5* h,
    const struct Slice in,
    size_t* consumed,
    struct Bytes* out,
    enum Socks5Reply* reply)
{
    *consumed = 0;
    *reply = SOCKS5_SUCCEEDED;
    const uint8_t* p = (const uint8_t*)in.data;

    for (;;)
    {
        const size_t available = in.length - *consumed;
        const uint8_t* at = p + *consumed;
        switch (h->state)
        {
        case STATE_CHOICE: /* VER METHOD */
            if (available < 2)
            {
                return SOCKS5_STEP_MORE;
            }
            *consumed += 2;
            if (at[0] != VERSION)
            {
                return fail(reply, SOCKS5_BAD_REPLY);
            }
            if (at[1] == SOCKS5_NO_ACCEPTABLE_METHOD)
            {
                return fail(reply, SOCKS5_NO_ACCEPTABLE_METHOD);
            }
            if (at[1] == METHOD_PASSWORD && h->has_credentials)
            {
                if (!put_auth(h, out))
                {
                    return fail(reply, SOCKS5_OUT_OF_MEMORY);
                }
                h->state = STATE_AUTH;
                continue;
            }
            if (at[1] != METHOD_NONE)
            {
                return fail(reply, SOCKS5_BAD_REPLY);
            }
            if (!socks5_put(out, h->request, h->request_length))
            {
                return fail(reply, SOCKS5_OUT_OF_MEMORY);
            }
            h->state = STATE_REPLY;
            continue;

        case STATE_AUTH: /* VER STATUS */
            if (available < 2)
            {
                return SOCKS5_STEP_MORE;
            }
            *consumed += 2;
            if (at[1] != 0)
            {
                return fail(reply, SOCKS5_AUTH_FAILED);
            }
            if (!socks5_put(out, h->request, h->request_length))
            {
                return fail(reply, SOCKS5_OUT_OF_MEMORY);
            }
            h->state = STATE_REPLY;
            continue;

        case STATE_REPLY: /* VER REP RSV ATYP BND.ADDR BND.PORT */
        {
            if (available < 5)
            {
                return SOCKS5_STEP_MORE;
            }
            if (at[0] != VERSION)
            {
                return fail(reply, SOCKS5_BAD_REPLY);
            }
            if (at[1] != SOCKS5_SUCCEEDED)
            {
                return fail(reply, (enum Socks5Reply)at[1]);
            }
            size_t total;
            switch (at[3])
            {
            case ATYP_IPV4: total = 4 + 4 + 2; break;
            case ATYP_IPV6: total = 4 + 16 + 2; break;
            case ATYP_DOMAIN: total = 4 + 1 + at[4] + 2u; break;
            default: return fail(reply, SOCKS5_BAD_REPLY);
            }
            if (available < total)
            {
                return SOCKS5_STEP_MORE;
            }
            *consumed += total;
            h->state = STATE_DONE;
            return SOCKS5_STEP_DONE;
        }

        default:
            return SOCKS5_STEP_DONE;
        }
    }
}
