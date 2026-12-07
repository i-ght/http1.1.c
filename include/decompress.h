#ifndef _DECOMPRESS_H_
#define _DECOMPRESS_H_

#include "bytes.h"
#include "slice.h"

/* RFC 2616 3.5 content-codings this library decodes. */
enum ContentCoding
{
    CONTENT_CODING_GZIP,    /* RFC 1952; "x-gzip" too. Concatenated members are decoded. */
    CONTENT_CODING_DEFLATE  /* RFC 1950 zlib; raw RFC 1951 (sent by some servers) is accepted */
};

/* Appends the decoded in to out. false if in is corrupt/truncated or out can't grow. */
bool decompress(enum ContentCoding coding, struct Slice in, struct Bytes* out);

#endif
