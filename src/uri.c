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

#include <stdio.h>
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
static bool uri_is_digit(const char c) { return c >= '0' && c <= '9'; }
static bool is_hex(const char c) { return uri_is_digit(c) || in_set(c, "abcdefABCDEF"); }

/* unreserved = ALPHA / DIGIT / "-" / "." / "_" / "~" */
static bool is_unreserved(const char c) { return is_alpha(c) || uri_is_digit(c) || in_set(c, "-._~"); }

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
static void split_components(const struct Slice s, struct URIComponents* c)
{
   /* No scheme (relative reference): scheme is left empty. */
   uint64_t i = span_until(s, 0, ":/?#");
   if (i == 0 || i == s.length || s.data[i] != ':')
   {
      c->scheme = slice_take(s, 0);
      i = 0;
   }
   else
   {
      c->scheme = slice_take(s, i);
      i++;
   }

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
      if (!is_alpha(s.data[i]) && !uri_is_digit(s.data[i]) && !in_set(s.data[i], "+-."))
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
      while (i < s.length && uri_is_digit(s.data[i]) && i - start < 3)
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
      if (!uri_is_digit(s.data[i]))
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

   relative-ref  = relative-part [ "?" query ] [ "#" fragment ]
   path-noscheme = segment-nz-nc *( "/" segment )   ; first segment has no ":"
*/
static enum URIParseError parse(const struct Slice text, const bool require_scheme, struct URI* uri)
{
   struct URIComponents c;
   split_components(text, &c);
   if (c.scheme.length > 0 ? !valid_scheme(c.scheme) : require_scheme)
   {
      return URI_PARSE_ERR_SCHEME;
   }
   if (c.scheme.length == 0 && !c.authority.some &&
       span_until(c.path, 0, "/") > span_until(c.path, 0, ":"))
   {
      return URI_PARSE_ERR_PATH;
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

enum URIParseError uri_parse(const struct Slice text, struct URI* uri)
{
   return parse(text, true, uri);
}

enum URIParseError uri_parse_reference(const struct Slice text, struct URI* uri)
{
   return parse(text, false, uri);
}

static bool put(struct Bytes* out, const struct Slice s)
{
   return s.length == 0 || Bytes_write(out, (const uint8_t*)s.data, s.length) == OK;
}

static bool put_cstr(struct Bytes* out, const char c_str[])
{
   return put(out, slice_construct0(c_str));
}

/* Truncates out back to the last "/" at or after start (5.2.4 C). */
static void remove_last_segment(struct Bytes* out, const size_t start)
{
   size_t end = out->writ;
   while (end > start && out->slice.data[end - 1] != '/')
   {
      end--;
   }
   out->writ = end > start ? end - 1 : start;
}

/* 5.2.4. Remove Dot Segments: appends the result to out. */
static bool remove_dot_segments(struct Slice in, struct Bytes* out)
{
   const size_t start = out->writ;
   while (in.length > 0)
   {
      if (slice_starts_with_cstr(in, "../"))
      {
         in = slice_drop(in, 3);
      }
      else if (slice_starts_with_cstr(in, "./"))
      {
         in = slice_drop(in, 2);
      }
      else if (slice_starts_with_cstr(in, "/./"))
      {
         in = slice_drop(in, 2);
      }
      else if (slice_equal_cstr(in, "/."))
      {
         in = slice_take(in, 1);
      }
      else if (slice_starts_with_cstr(in, "/../"))
      {
         in = slice_drop(in, 3);
         remove_last_segment(out, start);
      }
      else if (slice_equal_cstr(in, "/.."))
      {
         in = slice_take(in, 1);
         remove_last_segment(out, start);
      }
      else if (slice_equal_cstr(in, ".") || slice_equal_cstr(in, ".."))
      {
         in = slice_drop(in, in.length);
      }
      else
      {
         const uint64_t end = span_until(in, 1, "/");
         if (!put(out, slice_take(in, end)))
         {
            return false;
         }
         in = slice_drop(in, end);
      }
   }
   return true;
}

/* 5.2.3. Merge Paths, then remove dot segments. */
static bool merge(const struct URI* base, const struct Slice path, struct Bytes* out)
{
   struct Bytes merged = Bytes_construct(out->allocator);
   bool ok;
   if (base->authority.some && base->path.length == 0)
   {
      ok = put_cstr(&merged, "/") && put(&merged, path);
   }
   else
   {
      uint64_t slash = base->path.length;
      while (slash > 0 && base->path.data[slash - 1] != '/')
      {
         slash--;
      }
      ok = put(&merged, slice_take(base->path, slash)) && put(&merged, path);
   }
   ok = ok && remove_dot_segments(slice_construct(merged.slice.data, merged.writ), out);
   Bytes_destruct(&merged);
   return ok;
}

static bool put_authority(struct Bytes* out, const struct Authority* a)
{
   bool ok = put_cstr(out, "//");
   if (a->user_info.some)
   {
      ok = ok && put(out, a->user_info.value) && put_cstr(out, "@");
   }
   ok = ok && put(out, a->host);
   if (a->port.some)
   {
      char port[8];
      snprintf(port, sizeof port, ":%u", a->port.value);
      ok = ok && put_cstr(out, port);
   }
   return ok;
}

/*
   Without an authority, a path starting with "//" would re-parse as one.
   Prefix "/." to keep it a path (RFC 3986 errata 4005).
*/
static bool guard_path(struct Bytes* out, const size_t path_start)
{
   const struct Slice path = slice_drop(slice_construct(out->slice.data, out->writ), path_start);
   if (!slice_starts_with_cstr(path, "//"))
   {
      return true;
   }
   if (!put_cstr(out, "/."))
   {
      return false;
   }
   char* data = (char*)out->slice.data;
   memmove(data + path_start + 2, data + path_start, out->writ - 2 - path_start);
   memcpy(data + path_start, "/.", 2);
   return true;
}

/* 5.2.2. Transform References (strict), recomposed per 5.3. */
enum URIParseError uri_resolve(
    const struct URI* base,
    const struct URI* ref,
    struct Bytes* out,
    struct URI* target)
{
   assert(base->scheme.length > 0);
   const size_t origin = out->writ;

   const struct URI* authority_from;
   struct OptionSlice query = ref->query;
   bool ok = put(out, ref->scheme.length > 0 ? ref->scheme : base->scheme) && put_cstr(out, ":");

   if (ref->scheme.length > 0 || ref->authority.some)
   {
      authority_from = ref;
   }
   else
   {
      authority_from = base;
   }
   if (authority_from->authority.some)
   {
      ok = ok && put_authority(out, &authority_from->authority.value);
   }

   const size_t path_start = out->writ;
   if (authority_from == ref)
   {
      ok = ok && remove_dot_segments(ref->path, out);
   }
   else if (ref->path.length == 0)
   {
      ok = ok && put(out, base->path);
      if (!ref->query.some)
      {
         query = base->query;
      }
   }
   else if (ref->path.data[0] == '/')
   {
      ok = ok && remove_dot_segments(ref->path, out);
   }
   else
   {
      ok = ok && merge(base, ref->path, out);
   }
   if (!authority_from->authority.some)
   {
      ok = ok && guard_path(out, path_start);
   }

   if (query.some)
   {
      ok = ok && put_cstr(out, "?") && put(out, query.value);
   }
   if (ref->fragment.some)
   {
      ok = ok && put_cstr(out, "#") && put(out, ref->fragment.value);
   }

   if (!ok)
   {
      out->writ = origin;
      return URI_PARSE_ERR_ALLOC;
   }
   return uri_parse(slice_construct(out->slice.data + origin, out->writ - origin), target);
}

static char to_lower(const char c) { return c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c; }
static char to_upper(const char c) { return c >= 'a' && c <= 'z' ? (char)(c - 'a' + 'A') : c; }

static int hex_value(const char c)
{
   return uri_is_digit(c) ? c - '0' : to_lower(c) - 'a' + 10;
}

static bool put_char(struct Bytes* out, const char c)
{
   return Bytes_write(out, (const uint8_t*)&c, 1) == OK;
}

/*
   6.2.2.1 / 6.2.2.2: decode percent-encoded unreserved characters, uppercase
   the hex of the rest. lower also lowercases everything else (scheme, host).
   s must already be valid (parsed).
*/
static bool put_normalized(struct Bytes* out, const struct Slice s, const bool lower)
{
   for (uint64_t i = 0; i < s.length; i++)
   {
      const char c = s.data[i];
      bool ok;
      if (c == '%')
      {
         const char decoded = (char)(hex_value(s.data[i + 1]) * 16 + hex_value(s.data[i + 2]));
         ok = is_unreserved(decoded)
            ? put_char(out, lower ? to_lower(decoded) : decoded)
            : put_char(out, '%') && put_char(out, to_upper(s.data[i + 1])) && put_char(out, to_upper(s.data[i + 2]));
         i += 2;
      }
      else
      {
         ok = put_char(out, lower ? to_lower(c) : c);
      }
      if (!ok)
      {
         return false;
      }
   }
   return true;
}

/* 6.2.3: default ports of schemes this library knows. 0 = unknown. */
static uint16_t default_port(const struct Slice scheme)
{
   if (slice_equal_ignore_case_cstr(scheme, "http") || slice_equal_ignore_case_cstr(scheme, "ws"))
   {
      return 80;
   }
   if (slice_equal_ignore_case_cstr(scheme, "https") || slice_equal_ignore_case_cstr(scheme, "wss"))
   {
      return 443;
   }
   return 0;
}

enum URIParseError uri_normalize(const struct URI* uri, struct Bytes* out, struct URI* target)
{
   assert(uri->scheme.length > 0);
   const size_t origin = out->writ;
   const uint16_t port = default_port(uri->scheme);

   bool ok = put_normalized(out, uri->scheme, true) && put_cstr(out, ":");

   if (uri->authority.some)
   {
      const struct Authority* a = &uri->authority.value;
      ok = ok && put_cstr(out, "//");
      if (a->user_info.some)
      {
         ok = ok && put_normalized(out, a->user_info.value, false) && put_cstr(out, "@");
      }
      ok = ok && put_normalized(out, a->host, true);
      if (a->port.some && a->port.value != port)
      {
         char buffer[8];
         snprintf(buffer, sizeof buffer, ":%u", a->port.value);
         ok = ok && put_cstr(out, buffer);
      }
   }

   /* 6.2.2.3: decode first, so "%2E%2E" is removed as "..". */
   struct Bytes decoded = Bytes_construct(out->allocator);
   ok = ok && put_normalized(&decoded, uri->path, false);
   const size_t path_start = out->writ;
   ok = ok && remove_dot_segments(slice_construct(decoded.slice.data, decoded.writ), out);
   Bytes_destruct(&decoded);

   if (uri->authority.some && port != 0 && out->writ == path_start)
   {
      ok = ok && put_cstr(out, "/");
   }
   if (!uri->authority.some)
   {
      ok = ok && guard_path(out, path_start);
   }

   if (uri->query.some)
   {
      ok = ok && put_cstr(out, "?") && put_normalized(out, uri->query.value, false);
   }
   if (uri->fragment.some)
   {
      ok = ok && put_cstr(out, "#") && put_normalized(out, uri->fragment.value, false);
   }

   if (!ok)
   {
      out->writ = origin;
      return URI_PARSE_ERR_ALLOC;
   }
   return uri_parse(slice_construct(out->slice.data + origin, out->writ - origin), target);
}
