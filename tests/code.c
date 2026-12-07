#include <assert.h>
#include <stdio.h>

#include "uri.h"

#define NONE NULL
#define NO_PORT -1

struct Case
{
   const char* text;
   const char* scheme;
   const char* user_info;
   const char* host; /* NONE = no authority */
   int port;
   const char* path;
   const char* query;
   const char* fragment;
};

static void assert_option(const struct OptionSlice o, const char* expected)
{
   assert(expected ? o.some && slice_equal_cstr(o.value, expected) : !o.some);
}

static void test_valid(const struct Case c)
{
   struct URI uri;
   assert(uri_parse(slice_construct0(c.text), &uri) == URI_PARSE_OK);
   assert(slice_equal_cstr(uri.scheme, c.scheme));
   assert(uri.authority.some == (c.host != NONE));
   if (uri.authority.some)
   {
      const struct Authority a = uri.authority.value;
      assert_option(a.user_info, c.user_info);
      assert(slice_equal_cstr(a.host, c.host));
      assert(c.port == NO_PORT ? !a.port.some : a.port.some && a.port.value == c.port);
   }
   assert(slice_equal_cstr(uri.path, c.path));
   assert_option(uri.query, c.query);
   assert_option(uri.fragment, c.fragment);
}

static void test_invalid(const char* text, const enum URIParseError expected)
{
   struct URI uri;
   assert(uri_parse(slice_construct0(text), &uri) == expected);
}

int main(void)
{
   const struct Case valid[] = {
      {"https://en.wikipedia.org/wiki/The_Secret_of_the_Golden_Flower#/media/File:Stage1.gif",
         "https", NONE, "en.wikipedia.org", NO_PORT, "/wiki/The_Secret_of_the_Golden_Flower", NONE, "/media/File:Stage1.gif"},
      {"ldap://[2001:db8::7]/c=GB?objectClass?one",
         "ldap", NONE, "[2001:db8::7]", NO_PORT, "/c=GB", "objectClass?one", NONE},
      {"http://httpbin.org/a/b/c?123#doreme", "http", NONE, "httpbin.org", NO_PORT, "/a/b/c", "123", "doreme"},
      {"http://httpbin.org/a/b/c/?123#doreme", "http", NONE, "httpbin.org", NO_PORT, "/a/b/c/", "123", "doreme"},
      {"http://httpbin.org/get?a=1&b=2&c=3#hash", "http", NONE, "httpbin.org", NO_PORT, "/get", "a=1&b=2&c=3", "hash"},
      {"ftp://ftp.is.co.za/rfc/rfc1808.txt", "ftp", NONE, "ftp.is.co.za", NO_PORT, "/rfc/rfc1808.txt", NONE, NONE},
      {"http://www.ietf.org/rfc/rfc2396.txt", "http", NONE, "www.ietf.org", NO_PORT, "/rfc/rfc2396.txt", NONE, NONE},
      {"mailto:John.Doe@example.com", "mailto", NONE, NONE, NO_PORT, "John.Doe@example.com", NONE, NONE},
      {"news:comp.infosystems.www.servers.unix", "news", NONE, NONE, NO_PORT, "comp.infosystems.www.servers.unix", NONE, NONE},
      {"tel:+1-816-555-1212", "tel", NONE, NONE, NO_PORT, "+1-816-555-1212", NONE, NONE},
      {"telnet://192.0.2.16:80/", "telnet", NONE, "192.0.2.16", 80, "/", NONE, NONE},
      {"urn:oasis:names:specification:docbook:dtd:xml:4.1.2",
         "urn", NONE, NONE, NO_PORT, "oasis:names:specification:docbook:dtd:xml:4.1.2", NONE, NONE},
      {"foo://user:pass@example.com:8042/over/there?name=ferret#nose",
         "foo", "user:pass", "example.com", 8042, "/over/there", "name=ferret", "nose"},
      {"file:///etc/hosts", "file", NONE, "", NO_PORT, "/etc/hosts", NONE, NONE},
      {"http://example.com", "http", NONE, "example.com", NO_PORT, "", NONE, NONE},
      {"http://example.com:/", "http", NONE, "example.com", NO_PORT, "/", NONE, NONE},
      {"http://a:65535", "http", NONE, "a", 65535, "", NONE, NONE},
      {"http://@a", "http", "", "a", NO_PORT, "", NONE, NONE},
      {"http://a?#", "http", NONE, "a", NO_PORT, "", "", ""},
      {"HTTP+s.1-x://a/%7Euser", "HTTP+s.1-x", NONE, "a", NO_PORT, "/%7Euser", NONE, NONE},
      {"http://[::1]:8080/", "http", NONE, "[::1]", 8080, "/", NONE, NONE},
      {"http://[::]/", "http", NONE, "[::]", NO_PORT, "/", NONE, NONE},
      {"http://[1:2:3:4:5:6:7:8]/", "http", NONE, "[1:2:3:4:5:6:7:8]", NO_PORT, "/", NONE, NONE},
      {"http://[::ffff:192.0.2.1]/", "http", NONE, "[::ffff:192.0.2.1]", NO_PORT, "/", NONE, NONE},
      {"http://[v7.fe:80]/", "http", NONE, "[v7.fe:80]", NO_PORT, "/", NONE, NONE},
      {"x:", "x", NONE, NONE, NO_PORT, "", NONE, NONE},
   };
   for (size_t i = 0; i < sizeof valid / sizeof valid[0]; i++)
   {
      test_valid(valid[i]);
   }

   test_invalid("", URI_PARSE_ERR_SCHEME);
   test_invalid("example.com", URI_PARSE_ERR_SCHEME);
   test_invalid(":foo", URI_PARSE_ERR_SCHEME);
   test_invalid("1http://a", URI_PARSE_ERR_SCHEME);
   test_invalid("ht tp://a", URI_PARSE_ERR_SCHEME);
   test_invalid("/a:b", URI_PARSE_ERR_SCHEME);
   test_invalid("http://a b@c/", URI_PARSE_ERR_USER_INFO);
   test_invalid("http://exa mple.com/", URI_PARSE_ERR_HOST);
   test_invalid("http://[::1/", URI_PARSE_ERR_HOST);
   test_invalid("http://[::1]x/", URI_PARSE_ERR_HOST);
   test_invalid("http://[1::2::3]/", URI_PARSE_ERR_HOST);
   test_invalid("http://[1:2:3:4:5:6:7:8:9]/", URI_PARSE_ERR_HOST);
   test_invalid("http://[1:2:3:4:5:6:7]/", URI_PARSE_ERR_HOST);
   test_invalid("http://[12345::]/", URI_PARSE_ERR_HOST);
   test_invalid("http://[::256.0.0.1]/", URI_PARSE_ERR_HOST);
   test_invalid("http://[v7.]/", URI_PARSE_ERR_HOST);
   test_invalid("http://[]/", URI_PARSE_ERR_HOST);
   test_invalid("http://a:65536/", URI_PARSE_ERR_PORT);
   test_invalid("http://a:8x/", URI_PARSE_ERR_PORT);
   test_invalid("http://a:1:2/", URI_PARSE_ERR_PORT);
   test_invalid("http://a/b c", URI_PARSE_ERR_PATH);
   test_invalid("http://a/%zz", URI_PARSE_ERR_PATH);
   test_invalid("http://a/%4", URI_PARSE_ERR_PATH);
   test_invalid("http://a/?q^", URI_PARSE_ERR_QUERY);
   test_invalid("http://a/#f#g", URI_PARSE_ERR_FRAGMENT);

   puts("uri: all tests passed");
   return 0;
}
