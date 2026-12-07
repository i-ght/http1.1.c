#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include <assert.h>

#include "bytes.h"

static Code realloc_buffer(
    const size_t required_space,
    uint8_t** buffer)
{
    if (required_space > MAX_BUFFER_SIZE) {
        return ERR;
    }

    char* tmp = 
        realloc(
            *buffer,
            required_space
        );
    if (NULL == tmp) {
        return ERR;
    }
    
    *buffer = tmp;
    return OK;

}

struct Bytes Bytes_construct(void)
{
    const struct Bytes bytes = {
        .writ = 0,
        .slice = {
            .data = NULL,
            .length = 0
        }
    };
    
    return bytes;
}

static Code Bytes_realloc_buffer(
    struct Bytes* bytes,
    const size_t required_space)
{
    if (ERR == realloc_buffer(
        required_space,
        (uint8_t**)&bytes->slice.data
    )) {
        return ERR;
    }

    bytes->slice.length = required_space;

    return OK;
}

void Bytes_destruct(
    struct Bytes* bytes)
{
    if (NULL != bytes->slice.data) {
        free((char*)bytes->slice.data);
        bytes->slice.data = NULL;
    }

    bytes->writ = 0;
    bytes->slice.length = 0;
}

Code Bytes_write(
    struct Bytes* bytes,
    const uint8_t data[],
    const size_t len)
{
    if (NULL == data) {
        return ERR;
    }
    if (len == 0) {
        return ERR;
    }
    if (len > MAX_BUFFER_SIZE) {
        return ERR;
    }

    enum { DEFAULT_BUFFER_SIZE = 8192 };
    #define PHI 1.618033989

    size_t remaining_space;
    while ((remaining_space = bytes->slice.length - bytes->writ) < len) {
        size_t new_size = (bytes->slice.length < DEFAULT_BUFFER_SIZE ? DEFAULT_BUFFER_SIZE : bytes->slice.length * PHI);
        new_size = new_size < len
            ? bytes->writ + len
            : new_size;
        
        if (ERR == 
            Bytes_realloc_buffer(
                bytes, 
                new_size
            )
        ) {
            return ERR;
        }
    }

    const size_t index = bytes->writ;
    void* target = (char*)&bytes->slice.data[index];
    const void* _ =
        memmove(
            target,
            data,
            len
        );
    bytes->writ += len;

    return OK;
}

Code Bytes_write_cstr(
    struct Bytes* bytes,
    const char c_str[])
{
    return Bytes_write(
        bytes,
        (uint8_t*)c_str,
        strlen(c_str)
    );
}

size_t Bytes_writ(
    const struct Bytes* bytes)
{
    return bytes->writ;
}

Code Bytes_set_write_pos(
    struct Bytes* bytes,
    const size_t write_pos)
{
    if (write_pos >= bytes->slice.length) {
        return ERR;
    }

    bytes->writ = write_pos;
    return OK;
}

void Bytes_copy_to_cstr(
    const struct Bytes* bytes,
    char* c_str)
{
    const void* _ =
        memmove(
            c_str,
            bytes->slice.data,
            bytes->writ
        );
    (void)_;
}

