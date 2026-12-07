#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "resolve.h"

enum { RESOLVE_HOST_MAX = 256 };

struct Resolve
{
    pthread_mutex_t lock;
    int refs; /* owner + thread */
    int pipe[2];
    char host[RESOLVE_HOST_MAX];
    char port[8];
    bool done;
    struct addrinfo* result;
};

static void release(struct Resolve* r)
{
    pthread_mutex_lock(&r->lock);
    const int refs = --r->refs;
    pthread_mutex_unlock(&r->lock);
    if (refs > 0)
    {
        return;
    }
    if (r->result != NULL)
    {
        freeaddrinfo(r->result);
    }
    close(r->pipe[0]);
    close(r->pipe[1]);
    pthread_mutex_destroy(&r->lock);
    free(r);
}

static void finish(struct Resolve* r, struct addrinfo* result)
{
    pthread_mutex_lock(&r->lock);
    r->result = result;
    r->done = true;
    pthread_mutex_unlock(&r->lock);
    const char signal = 1;
    (void)!write(r->pipe[1], &signal, 1);
}

static void* run(void* arg)
{
    struct Resolve* r = arg;
    const struct addrinfo hints = {.ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM};
    struct addrinfo* result = NULL;
    if (getaddrinfo(r->host, r->port, &hints, &result) != 0)
    {
        result = NULL;
    }
    finish(r, result);
    release(r);
    return NULL;
}

struct Resolve* resolve_start(const struct Slice host, const uint16_t port)
{
    if (host.length == 0 || host.length >= RESOLVE_HOST_MAX)
    {
        return NULL;
    }
    struct Resolve* r = calloc(1, sizeof *r);
    if (r == NULL)
    {
        return NULL;
    }
    if (pipe(r->pipe) != 0)
    {
        free(r);
        return NULL;
    }
    for (int i = 0; i < 2; i++)
    {
        fcntl(r->pipe[i], F_SETFL, fcntl(r->pipe[i], F_GETFL) | O_NONBLOCK);
        fcntl(r->pipe[i], F_SETFD, FD_CLOEXEC);
    }
    pthread_mutex_init(&r->lock, NULL);
    r->refs = 1;
    memcpy(r->host, host.data, host.length);
    snprintf(r->port, sizeof r->port, "%u", port);

    /* IP literals don't need a thread. */
    const struct addrinfo numeric = {.ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM, .ai_flags = AI_NUMERICHOST};
    struct addrinfo* result = NULL;
    if (getaddrinfo(r->host, r->port, &numeric, &result) == 0)
    {
        finish(r, result);
        return r;
    }

    pthread_attr_t attr;
    pthread_t thread;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    r->refs = 2;
    const int rc = pthread_create(&thread, &attr, run, r);
    pthread_attr_destroy(&attr);
    if (rc != 0)
    {
        r->refs = 1;
        release(r);
        return NULL;
    }
    return r;
}

int resolve_fd(const struct Resolve* r)
{
    return r->pipe[0];
}

bool resolve_poll(struct Resolve* r, struct addrinfo** result)
{
    pthread_mutex_lock(&r->lock);
    const bool done = r->done;
    *result = r->result;
    if (done)
    {
        r->result = NULL; /* now the caller's */
    }
    pthread_mutex_unlock(&r->lock);
    if (done)
    {
        release(r);
    }
    return done;
}

void resolve_cancel(struct Resolve* r)
{
    if (r != NULL)
    {
        release(r);
    }
}
