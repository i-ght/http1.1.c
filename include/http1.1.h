#ifndef _HTTP_1_1_
#define _HTTP_1_1_

#include "slice.h"

enum HttpStatusCode
{
    /* fill out rest*/
    OK = 200,
};

/*
6.1 Status-Line

   The first line of a Response message is the Status-Line, consisting
   of the protocol version followed by a numeric status code and its
   associated textual phrase, with each element separated by SP
   characters. No CR or LF is allowed except in the final CRLF sequence.

       Status-Line = HTTP-Version SP Status-Code SP Reason-Phrase CRLF
*/
struct StatusLine 
{
    enum HttpStatusCode code;
    struct Slice reason_phrase;
};


enum ParseStatusLineError
{
    OK,
    /* If HTTP Server returns invalid code (out of range or not a number) */
    PARSE_STATUS_LINE_ERR_INVALID_CODE
};

#endif