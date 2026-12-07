#include <zlib.h>

#include "decompress.h"

enum { WINDOW_BITS = 15, GZIP_BITS = 16, CHUNK = 16384 };

/* RFC 1950: CM = 8 (deflate) and the 16-bit header is a multiple of 31. */
static bool is_zlib_header(const struct Slice in)
{
    if (in.length < 2)
    {
        return false;
    }
    const unsigned b0 = (unsigned char)in.data[0], b1 = (unsigned char)in.data[1];
    return (b0 & 0x0f) == 8 && (b0 * 256 + b1) % 31 == 0;
}

static bool is_gzip_magic(const unsigned char* p, const unsigned avail)
{
    return avail >= 2 && p[0] == 0x1f && p[1] == 0x8b;
}

bool decompress(const enum ContentCoding coding, const struct Slice in, struct Bytes* out)
{
    if (in.length > UINT32_MAX)
    {
        return false;
    }
    const int bits = coding == CONTENT_CODING_GZIP ? GZIP_BITS + WINDOW_BITS
                   : is_zlib_header(in) ? WINDOW_BITS
                   : -WINDOW_BITS; /* raw deflate */

    z_stream z = {0};
    if (inflateInit2(&z, bits) != Z_OK)
    {
        return false;
    }
    z.next_in = (Bytef*)in.data;
    z.avail_in = (uInt)in.length;

    const size_t origin = Bytes_writ(out);
    bool ok = true;
    for (;;)
    {
        unsigned char chunk[CHUNK];
        z.next_out = chunk;
        z.avail_out = sizeof chunk;
        const int ret = inflate(&z, Z_NO_FLUSH);
        const size_t produced = sizeof chunk - z.avail_out;
        if (produced > 0 && Bytes_write(out, chunk, produced) != OK)
        {
            ok = false;
            break;
        }
        if (ret == Z_STREAM_END)
        {
            /* Another gzip member follows; anything else after the end is ignored. */
            if (coding == CONTENT_CODING_GZIP && is_gzip_magic(z.next_in, z.avail_in) && inflateReset(&z) == Z_OK)
            {
                continue;
            }
            break;
        }
        if (ret != Z_OK)
        {
            /* Z_BUF_ERROR here means the input ended before the stream did. */
            ok = false;
            break;
        }
    }

    inflateEnd(&z);
    if (!ok)
    {
        out->writ = origin;
    }
    return ok;
}
