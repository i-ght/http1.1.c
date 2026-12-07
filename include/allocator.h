#ifndef _ALLOCATOR_H_
#define _ALLOCATOR_H_

#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>

/*
   One function covers every operation:
     ptr == NULL     allocate new_size bytes
     new_size == 0   free ptr (returns NULL)
     otherwise       resize ptr, preserving min(old_size, new_size) bytes
   Returns NULL on failure, leaving ptr untouched.
*/
struct Allocator
{
    void* (*resize)(void* ctx, void* ptr, size_t old_size, size_t new_size);
    void* ctx;
};

/* realloc/free. */
extern const struct Allocator heap_allocator;

/*
   Bump allocator over caller-owned memory. Freeing is a no-op except for the
   most recent allocation, which can also grow/shrink in place.
   Release everything at once with arena_reset.
*/
struct Arena
{
    uint8_t* base;
    size_t capacity;
    size_t used;
};

struct Arena arena_construct(void* buffer, size_t capacity);
struct Allocator arena_allocator(struct Arena* arena);
void arena_reset(struct Arena* arena);

#endif
