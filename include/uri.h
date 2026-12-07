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

#include "bytes.h"
#include "slice.h"

enum URIParseError
{
    URI_PARSE_OK = 0,
    URI_PARSE_ERR_SCHEME,
    URI_PARSE_ERR_USER_INFO,
    URI_PARSE_ERR_HOST,
    URI_PARSE_ERR_PORT,
    URI_PARSE_ERR_PATH,
    URI_PARSE_ERR_QUERY,
    URI_PARSE_ERR_FRAGMENT,
    URI_PARSE_ERR_ALLOC
};

/* authority = [ userinfo "@" ] host [ ":" port ] */
struct Authority
{
    struct OptionSlice user_info;
    struct Slice host; /* IP-literal keeps its brackets, e.g. "[::1]" */
    struct OptionU16 port; /* none when absent or empty ("host:") */
};

struct AuthorityOption
{
    bool some;
    struct Authority value;
};

/* All slices point into the parsed text. */
struct URI
{
    struct Slice scheme;
    struct AuthorityOption authority;
    struct Slice path;
    struct OptionSlice query;
    struct OptionSlice fragment;
};

/* Parses an absolute URI (RFC 3986 section 3). uri is only written on URI_PARSE_OK. */
enum URIParseError uri_parse(struct Slice text, struct URI* uri);

/* Parses a URI-reference (section 4.1): an absolute URI or a relative reference.
   A relative reference has an empty scheme. */
enum URIParseError uri_parse_reference(struct Slice text, struct URI* uri);

/*
   Resolves ref against an absolute base (section 5.2, strict) and appends the
   result's text to out. target points into out, so it's valid until out is
   written to again or destructed.
*/
enum URIParseError uri_resolve(
    const struct URI* base,
    const struct URI* ref,
    struct Bytes* out,
    struct URI* target);

/*
   Syntax- and scheme-based normalization (sections 6.2.2, 6.2.3), appended to
   out the same way as uri_resolve:
     - lowercase scheme and host, uppercase percent-encoding hex
     - decode percent-encoded unreserved characters
     - remove dot segments
     - http/https/ws/wss: drop the default port, empty path becomes "/"
   Two URIs are equivalent (6.2) when their normalized texts are equal.
*/
enum URIParseError uri_normalize(const struct URI* uri, struct Bytes* out, struct URI* target);

#endif
