#ifndef _BYTES_H_
#define _BYTES_H_
#include "slice.h"
#include "allocator.h"

typedef enum Code { ERR = -1, OK = 0 } Code;
enum { MAX_BUFFER_SIZE = 1134903170 }; /*gigabyte*/

struct Bytes
{
    struct Slice slice;
    uint64_t writ;
    struct Allocator allocator;
};

struct Bytes Bytes_construct(const struct Allocator allocator);
void Bytes_destruct(struct Bytes* bytes);
Code Bytes_write(
    struct Bytes* bytes,
    const uint8_t data[],
    const size_t len
);
Code Bytes_write_cstr(
    struct Bytes* bytes,
    const char c_str[]
);
size_t Bytes_writ(const struct Bytes* bytes);
Code Bytes_set_write_pos(
    struct Bytes* bytes,
    const size_t write_pos
);
void Bytes_copy_to_cstr(
    const struct Bytes* bytes,
    char* c_str
);
#endif