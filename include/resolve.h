#ifndef _RESOLVE_H_
#define _RESOLVE_H_

#include <netdb.h>
#include <stdbool.h>
#include <stdint.h>

#include "slice.h"

/*
   Non-blocking getaddrinfo. Names are resolved on a background thread (like
   curl's threaded resolver); numeric hosts finish immediately. resolve_fd
   becomes readable when the answer is in.
*/
struct Resolve;

/* NULL if the thread or pipe can't be created (see errno). */
struct Resolve* resolve_start(struct Slice host, uint16_t port);

int resolve_fd(const struct Resolve* resolve);

/*
   false: still running. true: finished and the handle is freed;
   *result is the list (free with freeaddrinfo) or NULL if resolution failed.
*/
bool resolve_poll(struct Resolve* resolve, struct addrinfo** result);

/* Abandons a running resolve; the thread cleans up after itself. */
void resolve_cancel(struct Resolve* resolve);

#endif
