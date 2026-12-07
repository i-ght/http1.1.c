/*
3.  Syntax Components

   The generic URI syntax consists of a hierarchical sequence of
   components referred to as the scheme, authority, path, query, and
   fragment.

      URI         = scheme ":" hier-part [ "?" query ] [ "#" fragment ]

      hier-part   = "//" authority path-abempty
                  / path-absolute
                  / path-rootless
                  / path-empty
    The following are two example URIs
     and their component parts:

         foo://example.com:8042/over/there?name=ferret#nose
         \_/   \______________/\_________/ \_________/ \__/
          |           |            |            |        |
       scheme     authority       path        query   fragment
          |   _____________________|__
         / \ /                        \
         urn:example:animal:ferret:nose

URI         = scheme ":" hier-part [ "?" query ] [ "#" fragment ]

The scheme and path components are required, though the path may be
empty (no characters).  When authority is present, the path must
either be empty or begin with a slash ("/") character.  When
authority is not present, the path cannot begin with two slash
characters ("//").

The following are two example URIs and their component parts:

         foo://example.com:8042/over/there?name=ferret#nose
         \_/   \______________/\_________/ \_________/ \__/
          |           |            |            |        |
       scheme     authority       path        query   fragment
          |   _____________________|__
         / \ /                        \
         urn:example:animal:ferret:nose

*/

#ifndef _URI_H_
#define _URI_H_

#include "slice.h"

typedef uint16_t u16;

enum URIParseError
{
    ERRONEOUS_SCHEME,
    ERRONEOUS_PATH
};

struct Authority
{
    struct Slice host;
    u16 port;
    struct Slice user_info;
};

struct AuthorityOption
{
   bool some;
   struct Authority value;
};

struct URI
{
   struct Slice scheme;
   struct AuthorityOption authority;
   struct Slice path;
   struct OptionSlice query;
   struct OptionSlice fragment;
};

struct URIComponents
{
   struct Slice tail;
   struct OptionSlice scheme;
   struct OptionSlice authority;
   struct OptionSlice path;
   struct OptionSlice query;
   struct OptionSlice fragment;
};

struct URIComponents structure_uri_components(
    struct Slice supposed_uri);

#endif