#include <stdlib.h>
#include <string.h>

#include "allocator.h"

enum { ARENA_ALIGNMENT = 16 };

static void* heap_resize(void* ctx, void* ptr, size_t old_size, size_t new_size)
{
    (void)ctx;
    (void)old_size;
    if (new_size == 0)
    {
        free(ptr);
        return NULL;
    }
    return realloc(ptr, new_size);
}

const struct Allocator heap_allocator = {.resize = heap_resize, .ctx = NULL};

struct Arena arena_construct(void* buffer, size_t capacity)
{
    const struct Arena arena = {.base = buffer, .capacity = capacity, .used = 0};
    return arena;
}

void arena_reset(struct Arena* arena)
{
    arena->used = 0;
}

static void* arena_resize(void* ctx, void* ptr, size_t old_size, size_t new_size)
{
    struct Arena* arena = ctx;
    uint8_t* const p = ptr;
    const bool is_last = p != NULL && p + old_size == arena->base + arena->used;

    if (new_size == 0)
    {
        if (is_last)
        {
            arena->used = (size_t)(p - arena->base);
        }
        return NULL;
    }

    if (is_last)
    {
        const size_t start = (size_t)(p - arena->base);
        if (new_size > arena->capacity - start)
        {
            return NULL;
        }
        arena->used = start + new_size;
        return ptr;
    }

    const uintptr_t addr = (uintptr_t)(arena->base + arena->used);
    const size_t padding = (size_t)(-addr & (ARENA_ALIGNMENT - 1));
    const size_t available = arena->capacity - arena->used;
    if (padding > available || new_size > available - padding)
    {
        return NULL;
    }

    uint8_t* const block = arena->base + arena->used + padding;
    arena->used += padding + new_size;
    if (p != NULL)
    {
        memcpy(block, p, old_size < new_size ? old_size : new_size);
    }
    return block;
}

struct Allocator arena_allocator(struct Arena* arena)
{
    const struct Allocator allocator = {.resize = arena_resize, .ctx = arena};
    return allocator;
}
