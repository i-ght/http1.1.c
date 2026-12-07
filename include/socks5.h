#ifndef _SOCKS5_H_
#define _SOCKS5_H_

#include <sys/socket.h>

#include "bytes.h"
#include "slice.h"

/* RFC 1928 replies, plus failures before the reply. */
enum Socks5Reply
{
    SOCKS5_SUCCEEDED = 0x00,
    SOCKS5_GENERAL_FAILURE = 0x01,
    SOCKS5_NOT_ALLOWED = 0x02,
    SOCKS5_NETWORK_UNREACHABLE = 0x03,
    SOCKS5_HOST_UNREACHABLE = 0x04,
    SOCKS5_CONNECTION_REFUSED = 0x05,
    SOCKS5_TTL_EXPIRED = 0x06,
    SOCKS5_COMMAND_NOT_SUPPORTED = 0x07,
    SOCKS5_ADDRESS_TYPE_NOT_SUPPORTED = 0x08,
    SOCKS5_NO_ACCEPTABLE_METHOD = 0xff, /* e.g. proxy wants a password we don't have */
    SOCKS5_AUTH_FAILED = 0x100,         /* RFC 1929 username/password rejected (or unusable) */
    SOCKS5_BAD_REPLY = 0x101,           /* proxy isn't speaking SOCKS5 */
    SOCKS5_BAD_HOST = 0x102,            /* host name longer than 255 bytes */
    SOCKS5_OUT_OF_MEMORY = 0x103
};

struct Socks5Credentials
{
    struct Slice user;     /* 1-255 bytes */
    struct Slice password; /* 1-255 bytes */
};

/*
   SOCKS5 client handshake as a pure state machine: it never does I/O.
   Bytes to send are appended to out; received bytes are fed in.
*/
struct Socks5
{
    int state;
    bool has_credentials;
    struct Socks5Credentials credentials; /* borrowed */
    uint8_t request[3 + 1 + 1 + 255 + 2];
    size_t request_length;
};

enum Socks5Step
{
    SOCKS5_STEP_MORE,   /* send out, then feed more input */
    SOCKS5_STEP_DONE,   /* tunnel open */
    SOCKS5_STEP_FAILED  /* see *reply */
};

/*
   Starts a CONNECT to host:port and appends the greeting to out.
   address: host already resolved (socks5://), or NULL to send IP literals as
   addresses and names as names (socks5h://). credentials may be NULL.
*/
enum Socks5Step socks5_begin(
    struct Socks5* handshake,
    struct Slice host,
    uint16_t port,
    const struct sockaddr* address,
    const struct Socks5Credentials* credentials,
    struct Bytes* out,
    enum Socks5Reply* reply);

/* Consumes bytes from in (*consumed says how many), possibly appending to out. */
enum Socks5Step socks5_feed(
    struct Socks5* handshake,
    struct Slice in,
    size_t* consumed,
    struct Bytes* out,
    enum Socks5Reply* reply);

#endif
