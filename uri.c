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

#include <uri.h>
#include <stdio.h>
#include <stdbool.h>
#include <stdlib.h>

struct URIComponents
{
   struct Slice tail;
   struct OptionSlice scheme;
   struct OptionSlice authority;
   struct OptionSlice path;
   struct OptionSlice query;
   struct OptionSlice fragment;
};

static bool slice_index_of_str(
    const struct Slice heystack,
    const struct Slice needle,
    u32 *index)
{
   if (needle.length > heystack.length)
   {
      return false;
   }

   for (u32 i = 0; i <= heystack.length - needle.length; i++)
   {
      if (memcmp(heystack.data + i, needle.data, needle.length) == 0)
      {
         *index = i;
         return true;
      }
   }

   return false;
}

static bool slice_starts_with(
    const struct Slice slice,
    const struct Slice value)
{
   if (value.length > slice.length)
   {
      return false;
   }

   if (memcmp(
           slice.data,
           value.data,
           value.length) == 0)
   {
      return true;
   }

   return false;
}

struct OptionSlice parse_scheme(
    struct Slice tail,
    u32 *index_of_colon)
{
   const struct Slice colon = slice_construct0(":");

   if (!slice_index_of_str(tail, colon, index_of_colon))
   {
      return option_slice_none();
   }

   const struct Slice scheme = slice_construct_new_len(tail, *index_of_colon);
   return option_slice_some(scheme);
}

static bool has_authority(const struct Slice tail)
{
   const struct Slice slashSlash = slice_construct0("//");
   if (!slice_starts_with(tail, slashSlash))
   {
      return false;
   }

   return true;
}

static bool slice_index_of_any(
    const struct Slice slice,
    const struct Slice values,
    u32 *index,
    char *unit)
{
   for (u32 i = 0; i < slice.length; i++)
   {
      for (u32 j = 0; j < values.length; j++)
      {
         if (slice.data[i] == values.data[j])
         {
            *index = i;
            *unit = slice.data[i];
            return true;
         }
      }
   }

   return false;
}

static struct Slice parse_authority(
    const struct Slice tail,
    u32 *tail_index,
    char *unit)
{
   /*
      The authority component is preceded by a double slash ("//") and is
      terminated by the next slash ("/"), question mark ("?"), or number
      sign ("#") character, or by the end of the URI.

   */

   if (!slice_index_of_any(tail, slice_construct0("/?#"), tail_index, unit))
   {
      *tail_index = tail.length;
   }

   const struct Slice authority = slice_construct(tail.data, *tail_index);
   return authority;
}

struct Slice parse_path(const struct Slice tail, u32 *tail_index, char *unit)
{
   /*

      The path is terminated
      by the first question mark ("?") or number sign ("#") character, or
      by the end of the URI.

      If a URI contains an authority component, then the path component
      must either be empty or begin with a slash ("/") character.  If a URI
      does not contain an authority component, then the path cannot begin
      with two slash characters ("//").

      path          = path-abempty    ; begins with "/" or is empty
                  / path-absolute   ; begins with "/" but not "//"
                  / path-noscheme   ; begins with a non-colon segment
                  / path-rootless   ; begins with a segment
                  / path-empty      ; zero characters
   */

   if (!slice_index_of_any(tail, slice_construct0("?#"), tail_index, unit))
   {
      if (tail.length == 0)
      {
         return slice_construct0("");
      }
      else
      {
         *tail_index = 0;
         return tail;
      }
   }

   const struct Slice path = slice_construct(tail.data, *tail_index);
   return path;
}

struct Slice parse_query(const struct Slice tail, u32 *tail_index, char *unit)
{
   /*
      The query component is indicated by the first question
      mark ("?") character and terminated by a number sign ("#") character
      or by the end of the URI.
   */

   u32 number_sign_index = 0;
   if (!slice_index_of_any(tail, slice_construct0("#"), &number_sign_index, unit))
   {
      *tail_index = tail.length;
   }
   else
   {
      *tail_index = number_sign_index;
   }

   const struct Slice query = slice_construct_new_len(tail, *tail_index);
   return query;
}

struct URIComponents structure_uri_components(
    struct Slice supposed_uri)
{

   struct URIComponents components = {.tail = supposed_uri, 0};

   u32 i = 0;
   const struct OptionSlice scheme_opt = parse_scheme(components.tail, &i);
   if (!scheme_opt.some)
   {
      abort();
   }

   components.scheme = scheme_opt;

   const struct Slice scheme = scheme_opt.value;

   u32 tail_index = i + 1;
   assert(tail_index <= components.tail.length);

   components.tail = slice_slice(components.tail, tail_index);

   char delimiter = 0;
   struct OptionSlice authority;
   if (has_authority(components.tail))
   {
      components.tail = slice_slice(components.tail, 2);
      authority = option_slice_some(parse_authority(components.tail, &tail_index, &delimiter));
      components.tail = slice_slice(components.tail, tail_index);
   }
   else
   {
      authority = option_slice_none();
   }

   components.authority = authority;

   /*
      When authority is present, the path must
      either be empty or begin with a slash ("/") character.  When
      authority is not present, the path cannot begin with two slash
      characters ("//").
   */

   

   if (components.authority.some)
   {
      struct Slice path = parse_path(components.tail, &tail_index, &delimiter);
      if (path.length == 0 || path.data[0] == '/')
      {
         components.path = option_slice_some(path);
      }
      else
      {
         components.path = option_slice_none();
      }
   }
   else
   {
      if (components.tail.length >= 2 && components.tail.data[0] == '/' && components.tail.data[1] == '/') {
         abort();
      }
      struct Slice path = parse_path(components.tail, &tail_index, &delimiter);
      components.path = option_slice_some(path);
   }

   components.tail = slice_slice(components.tail, tail_index);

   const bool has_query = delimiter == '?';
   if (has_query)
   {
      delimiter = 0;
      components.tail = slice_slice(components.tail, 1);
      const struct Slice query = parse_query(components.tail, &tail_index, &delimiter);
      components.query = option_slice_some(query);
      components.tail = slice_slice(components.tail, tail_index);
   }

   const bool has_fragment = delimiter == '#';
   if (has_fragment)
   {
      components.tail = slice_slice(components.tail, 1);
      const struct Slice fragment = components.tail;
      components.fragment = option_slice_some(fragment);
      components.tail = slice_slice(components.tail, components.tail.length);
   }


   return components;
}

int main(void)
{
struct Slice uris[] = {
    slice_construct0("https://en.wikipedia.org/wiki/The_Secret_of_the_Golden_Flower#/media/File:Stage1.gif"),
    slice_construct0("ldap://[2001:db8::7]/c=GB?objectClass?one"),
    slice_construct0("http://httpbin.org/a/b/c?123#doreme"),
    slice_construct0("http://httpbin.org/a/b/c/?123#doreme"),
    slice_construct0("http://httpbin.org/get?a=1&b=2&c=3#hash"),
    slice_construct0("ftp://ftp.is.co.za/rfc/rfc1808.txt"),
    slice_construct0("http://www.ietf.org/rfc/rfc2396.txt"),
   slice_construct0("mailto:John.Doe@example.com"),
    slice_construct0("news:comp.infosystems.www.servers.unix"),
   slice_construct0("tel:+1-816-555-1212"),
   slice_construct0("telnet://192.0.2.16:80/"),
    slice_construct0("urn:oasis:names:specification:docbook:dtd:xml:4.1.2")
};
   
   for (int i = 0; i < 12; i++) {
      const struct Slice uri = uris[i];
      const struct URIComponents components = structure_uri_components(uri);

      char buffer[8192] = {0};
      slicef(components.scheme.value, buffer);
      printf("scheme=%s\n", buffer);

      slicef(components.authority.value, buffer);
      printf("authority=%s\n", buffer);

      slicef(components.path.value, buffer);
      printf("path=%s\n", buffer);

      slicef(components.query.value, buffer);
      printf("query=%s\n", buffer);

      slicef(components.fragment.value, buffer);
      printf("fragment=%s\n", buffer);

   }

   return 0;
}