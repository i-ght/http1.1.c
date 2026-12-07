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

   The scheme and path components are required, though the path may be
   empty (no characters).  When authority is present, the path must
   either be empty or begin with a slash ("/") character.  When
   authority is not present, the path cannot begin with two slash
   characters ("//").  These restrictions result in five different ABNF
   rules for a path (Section 3.3), only one of which will match any
   given URI reference.

   The following are two example URIs and their component parts:

         foo://example.com:8042/over/there?name=ferret#nose
         \_/   \______________/\_________/ \_________/ \__/
          |           |            |            |        |
       scheme     authority       path        query   fragment
          |   _____________________|__
         / \ /                        \
         urn:example:animal:ferret:nose

*/

#include <string.h>

#include "uri.h"

/* Internal: raw components split per RFC 3986 Appendix B, not yet validated. */
struct URIComponents
{
   struct Slice scheme;
   struct OptionSlice authority;
   struct Slice path;
   struct OptionSlice query;
   struct OptionSlice fragment;
};

static bool in_set(const char c, const char set[])
{
   return c != '\0' && strchr(set, c) != NULL;
}

static bool is_alpha(const char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
static bool is_digit(const char c) { return c >= '0' && c <= '9'; }
static bool is_hex(const char c) { return is_digit(c) || in_set(c, "abcdefABCDEF"); }

/* unreserved = ALPHA / DIGIT / "-" / "." / "_" / "~" */
static bool is_unreserved(const char c) { return is_alpha(c) || is_digit(c) || in_set(c, "-._~"); }

/* sub-delims = "!" / "$" / "&" / "'" / "(" / ")" / "*" / "+" / "," / ";" / "=" */
static bool is_sub_delim(const char c) { return in_set(c, "!$&'()*+,;="); }

/* True if every char is unreserved, sub-delims, pct-encoded or in extra. */
static bool valid_chars(const struct Slice s, const char extra[])
{
   for (uint64_t i = 0; i < s.length; i++)
   {
      const char c = s.data[i];
      if (c == '%')
      {
         if (i + 2 >= s.length || !is_hex(s.data[i + 1]) || !is_hex(s.data[i + 2]))
         {
            return false;
         }
         i += 2;
      }
      else if (!is_unreserved(c) && !is_sub_delim(c) && !in_set(c, extra))
      {
         return false;
      }
   }
   return true;
}

/* Index of the first char at or after i that is in stops, else s.length. */
static uint64_t span_until(const struct Slice s, uint64_t i, const char stops[])
{
   while (i < s.length && !in_set(s.data[i], stops))
   {
      i++;
   }
   return i;
}

/* ^(([^:/?#]+):)?(//([^/?#]*))?([^?#]*)(\?([^#]*))?(#(.*))? */
static bool split_components(const struct Slice s, struct URIComponents* c)
{
   uint64_t i = span_until(s, 0, ":/?#");
   if (i == 0 || i == s.length || s.data[i] != ':')
   {
      return false;
   }
   c->scheme = slice_take(s, i);
   i++;

   c->authority = option_slice_none();
   if (i + 1 < s.length && s.data[i] == '/' && s.data[i + 1] == '/')
   {
      const uint64_t j = span_until(s, i + 2, "/?#");
      c->authority = option_slice_some(slice_subslice(s, i + 2, j));
      i = j;
   }

   uint64_t j = span_until(s, i, "?#");
   c->path = slice_subslice(s, i, j);
   i = j;

   c->query = option_slice_none();
   if (i < s.length && s.data[i] == '?')
   {
      j = span_until(s, i + 1, "#");
      c->query = option_slice_some(slice_subslice(s, i + 1, j));
      i = j;
   }

   c->fragment = option_slice_none();
   if (i < s.length && s.data[i] == '#')
   {
      c->fragment = option_slice_some(slice_drop(s, i + 1));
   }
   return true;
}

/* scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) */
static bool valid_scheme(const struct Slice s)
{
   if (s.length == 0 || !is_alpha(s.data[0]))
   {
      return false;
   }
   for (uint64_t i = 1; i < s.length; i++)
   {
      if (!is_alpha(s.data[i]) && !is_digit(s.data[i]) && !in_set(s.data[i], "+-."))
      {
         return false;
      }
   }
   return true;
}

/*
   IPv4address = dec-octet "." dec-octet "." dec-octet "." dec-octet
   dec-octet   = 0-255 without leading zeros
*/
static bool valid_ipv4(const struct Slice s)
{
   uint64_t i = 0;
   for (int octet = 0; octet < 4; octet++)
   {
      if (octet > 0)
      {
         if (i >= s.length || s.data[i] != '.')
         {
            return false;
         }
         i++;
      }
      const uint64_t start = i;
      unsigned value = 0;
      while (i < s.length && is_digit(s.data[i]) && i - start < 3)
      {
         value = value * 10 + (unsigned)(s.data[i] - '0');
         i++;
      }
      const uint64_t len = i - start;
      if (len == 0 || value > 255 || (len > 1 && s.data[start] == '0'))
      {
         return false;
      }
   }
   return i == s.length;
}

/* IPv6address: 8 h16 groups (ls32 may be IPv4), at most one "::" for 1+ zero groups. */
static bool valid_ipv6(const struct Slice s)
{
   int groups = 0;
   bool elided = false;
   uint64_t i = 0;

   if (slice_starts_with_cstr(s, "::"))
   {
      elided = true;
      i = 2;
   }
   else if (s.length > 0 && s.data[0] == ':')
   {
      return false;
   }

   while (i < s.length)
   {
      if (valid_ipv4(slice_drop(s, i)))
      {
         groups += 2;
         break;
      }

      const uint64_t start = i;
      while (i < s.length && is_hex(s.data[i]) && i - start < 4)
      {
         i++;
      }
      if (i == start)
      {
         return false;
      }
      groups++;

      if (i == s.length)
      {
         break;
      }
      if (s.data[i] != ':')
      {
         return false;
      }
      i++;
      if (i < s.length && s.data[i] == ':')
      {
         if (elided)
         {
            return false;
         }
         elided = true;
         i++;
      }
      else if (i == s.length)
      {
         return false;
      }
   }

   return elided ? groups <= 7 : groups == 8;
}

/* IPvFuture = "v" 1*HEXDIG "." 1*( unreserved / sub-delims / ":" ) */
static bool valid_ipvfuture(const struct Slice s)
{
   uint64_t i = 1;
   while (i < s.length && is_hex(s.data[i]))
   {
      i++;
   }
   if (i == 1 || i >= s.length || s.data[i] != '.' || i + 1 == s.length)
   {
      return false;
   }
   for (i++; i < s.length; i++)
   {
      if (!is_unreserved(s.data[i]) && !is_sub_delim(s.data[i]) && s.data[i] != ':')
      {
         return false;
      }
   }
   return true;
}

/* port = *DIGIT */
static bool parse_port(const struct Slice s, struct OptionU16* port)
{
   uint32_t value = 0;
   for (uint64_t i = 0; i < s.length; i++)
   {
      if (!is_digit(s.data[i]))
      {
         return false;
      }
      value = value * 10 + (uint32_t)(s.data[i] - '0');
      if (value > UINT16_MAX)
      {
         return false;
      }
   }
   port->some = s.length > 0;
   port->value = (uint16_t)value;
   return true;
}

/*
   authority   = [ userinfo "@" ] host [ ":" port ]
   userinfo    = *( unreserved / pct-encoded / sub-delims / ":" )
   host        = IP-literal / IPv4address / reg-name
   IP-literal  = "[" ( IPv6address / IPvFuture  ) "]"
   reg-name    = *( unreserved / pct-encoded / sub-delims )
*/
static enum URIParseError parse_authority(struct Slice s, struct Authority* a)
{
   a->user_info = option_slice_none();
   const struct OptionU64 at = slice_index_of_cstr(s, "@");
   if (at.some)
   {
      a->user_info = option_slice_some(slice_take(s, at.value));
      if (!valid_chars(a->user_info.value, ":"))
      {
         return URI_PARSE_ERR_USER_INFO;
      }
      s = slice_drop(s, at.value + 1);
   }

   uint64_t host_end;
   if (s.length > 0 && s.data[0] == '[')
   {
      const struct OptionU64 close = slice_index_of_cstr(s, "]");
      if (!close.some)
      {
         return URI_PARSE_ERR_HOST;
      }
      const struct Slice inner = slice_subslice(s, 1, close.value);
      const bool future = inner.length > 0 && (inner.data[0] == 'v' || inner.data[0] == 'V');
      if (future ? !valid_ipvfuture(inner) : !valid_ipv6(inner))
      {
         return URI_PARSE_ERR_HOST;
      }
      host_end = close.value + 1;
      if (host_end < s.length && s.data[host_end] != ':')
      {
         return URI_PARSE_ERR_HOST;
      }
   }
   else
   {
      host_end = span_until(s, 0, ":");
      if (!valid_chars(slice_take(s, host_end), ""))
      {
         return URI_PARSE_ERR_HOST;
      }
   }
   a->host = slice_take(s, host_end);

   a->port.some = false;
   if (host_end < s.length && !parse_port(slice_drop(s, host_end + 1), &a->port))
   {
      return URI_PARSE_ERR_PORT;
   }
   return URI_PARSE_OK;
}

/*
   URI       = scheme ":" hier-part [ "?" query ] [ "#" fragment ]
   pchar     = unreserved / pct-encoded / sub-delims / ":" / "@"
   segment   = *pchar
   query     = *( pchar / "/" / "?" )
   fragment  = *( pchar / "/" / "?" )

   The split guarantees the path rules: after an authority the path is empty
   or starts with "/"; without one it cannot start with "//".
*/
enum URIParseError uri_parse(const struct Slice text, struct URI* uri)
{
   struct URIComponents c;
   if (!split_components(text, &c) || !valid_scheme(c.scheme))
   {
      return URI_PARSE_ERR_SCHEME;
   }

   struct URI result = {.scheme = c.scheme, .path = c.path, .query = c.query, .fragment = c.fragment};

   result.authority.some = c.authority.some;
   if (c.authority.some)
   {
      const enum URIParseError err = parse_authority(c.authority.value, &result.authority.value);
      if (err != URI_PARSE_OK)
      {
         return err;
      }
   }

   if (!valid_chars(c.path, ":@/"))
   {
      return URI_PARSE_ERR_PATH;
   }
   if (c.query.some && !valid_chars(c.query.value, ":@/?"))
   {
      return URI_PARSE_ERR_QUERY;
   }
   if (c.fragment.some && !valid_chars(c.fragment.value, ":@/?"))
   {
      return URI_PARSE_ERR_FRAGMENT;
   }

   *uri = result;
   return URI_PARSE_OK;
}
