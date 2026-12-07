#define _GNU_SOURCE

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>

#include "http1.1.h"
#include "socket.h"
#include "tls_mbedtls.h"

#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <psa/crypto.h>
#include "uri.h"
#include "vec.h"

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

static void test_uri(void)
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

   /* URI-reference: relative forms parse with an empty scheme. */
   struct URI ref;
   assert(uri_parse_reference(slice_construct0(""), &ref) == URI_PARSE_OK && ref.scheme.length == 0);
   assert(uri_parse_reference(slice_construct0("//g/x"), &ref) == URI_PARSE_OK);
   assert(ref.authority.some && slice_equal_cstr(ref.authority.value.host, "g") && slice_equal_cstr(ref.path, "/x"));
   assert(uri_parse_reference(slice_construct0("../a/b?q#f"), &ref) == URI_PARSE_OK);
   assert(slice_equal_cstr(ref.path, "../a/b") && slice_equal_cstr(ref.query.value, "q"));
   assert(uri_parse_reference(slice_construct0("a/b:c"), &ref) == URI_PARSE_OK);
   assert(uri_parse_reference(slice_construct0(":a"), &ref) == URI_PARSE_ERR_PATH);
   assert(uri_parse_reference(slice_construct0("1a:b"), &ref) == URI_PARSE_ERR_SCHEME);
   assert(uri_parse(slice_construct0("/relative"), &ref) == URI_PARSE_ERR_SCHEME);

   /* RFC 3986 5.4: reference resolution examples. */
   struct URI base;
   assert(uri_parse(slice_construct0("http://a/b/c/d;p?q"), &base) == URI_PARSE_OK);
   const char* const examples[][2] = {
      {"g:h", "g:h"}, {"g", "http://a/b/c/g"}, {"./g", "http://a/b/c/g"},
      {"g/", "http://a/b/c/g/"}, {"/g", "http://a/g"}, {"//g", "http://g"},
      {"?y", "http://a/b/c/d;p?y"}, {"g?y", "http://a/b/c/g?y"}, {"#s", "http://a/b/c/d;p?q#s"},
      {"g#s", "http://a/b/c/g#s"}, {"g?y#s", "http://a/b/c/g?y#s"}, {";x", "http://a/b/c/;x"},
      {"g;x", "http://a/b/c/g;x"}, {"g;x?y#s", "http://a/b/c/g;x?y#s"}, {"", "http://a/b/c/d;p?q"},
      {".", "http://a/b/c/"}, {"./", "http://a/b/c/"}, {"..", "http://a/b/"},
      {"../", "http://a/b/"}, {"../g", "http://a/b/g"}, {"../..", "http://a/"},
      {"../../", "http://a/"}, {"../../g", "http://a/g"},
      /* 5.4.2 abnormal */
      {"../../../g", "http://a/g"}, {"../../../../g", "http://a/g"}, {"/./g", "http://a/g"},
      {"/../g", "http://a/g"}, {"g.", "http://a/b/c/g."}, {".g", "http://a/b/c/.g"},
      {"g..", "http://a/b/c/g.."}, {"..g", "http://a/b/c/..g"}, {"./../g", "http://a/b/g"},
      {"./g/.", "http://a/b/c/g/"}, {"g/./h", "http://a/b/c/g/h"}, {"g/../h", "http://a/b/c/h"},
      {"g;x=1/./y", "http://a/b/c/g;x=1/y"}, {"g;x=1/../y", "http://a/b/c/y"},
      {"g?y/./x", "http://a/b/c/g?y/./x"}, {"g?y/../x", "http://a/b/c/g?y/../x"},
      {"g#s/./x", "http://a/b/c/g#s/./x"}, {"g#s/../x", "http://a/b/c/g#s/../x"},
      {"http:g", "http:g"},
   };
   struct Bytes text = Bytes_construct(heap_allocator);
   for (size_t i = 0; i < sizeof examples / sizeof examples[0]; i++)
   {
      struct URI target;
      text.writ = 0;
      assert(uri_parse_reference(slice_construct0(examples[i][0]), &ref) == URI_PARSE_OK);
      assert(uri_resolve(&base, &ref, &text, &target) == URI_PARSE_OK);
      if (!slice_equal_cstr(slice_construct(text.slice.data, text.writ), examples[i][1]))
      {
         fprintf(stderr, "resolve %s: got %.*s\n", examples[i][0], (int)text.writ, text.slice.data);
         assert(false);
      }
   }

   /* Empty base path with authority: merge adds "/". Port survives. */
   assert(uri_parse(slice_construct0("http://h:8080"), &base) == URI_PARSE_OK);
   assert(uri_parse_reference(slice_construct0("x"), &ref) == URI_PARSE_OK);
   struct URI target;
   text.writ = 0;
   assert(uri_resolve(&base, &ref, &text, &target) == URI_PARSE_OK);
   assert(slice_equal_cstr(slice_construct(text.slice.data, text.writ), "http://h:8080/x"));
   assert(target.authority.value.port.value == 8080 && slice_equal_cstr(target.path, "/x"));
   Bytes_destruct(&text);

   /* Resolution can't turn a path into an authority. */
   assert(uri_parse(slice_construct0("a:/b/c"), &base) == URI_PARSE_OK);
   assert(uri_parse_reference(slice_construct0("..//d"), &ref) == URI_PARSE_OK);
   text = Bytes_construct(heap_allocator);
   assert(uri_resolve(&base, &ref, &text, &target) == URI_PARSE_OK);
   assert(slice_equal_cstr(slice_construct(text.slice.data, text.writ), "a:/.//d"));
   assert(!target.authority.some && slice_equal_cstr(target.path, "/.//d"));

   /* RFC 3986 6.2.2 / 6.2.3 normalization. */
   const char* const normal[][2] = {
      {"HTTP://www.Example.COM:80/a/./b/../c/%7euser/%2fx?%7e=%3d#%7E",
       "http://www.example.com/a/c/~user/%2Fx?~=%3D#~"},
      {"http://example.com", "http://example.com/"},
      {"http://example.com:", "http://example.com/"},
      {"https://h:443", "https://h/"},
      {"https://h:80/", "https://h:80/"},
      {"http://User%7e@H%41ST:8080/%2e%2E/x", "http://User~@hast:8080/x"},
      {"http://[2001:DB8::A]/", "http://[2001:db8::a]/"},
      {"mailto:Joe@Example.COM", "mailto:Joe@Example.COM"},
      {"foo://h", "foo://h"},
      {"foo:a/./b/../c", "foo:a/c"},
      {"a:/.//b", "a:/.//b"},
      {"http://a/b/c/./../../g", "http://a/g"},
   };
   for (size_t i = 0; i < sizeof normal / sizeof normal[0]; i++)
   {
      struct URI uri;
      text.writ = 0;
      assert(uri_parse(slice_construct0(normal[i][0]), &uri) == URI_PARSE_OK);
      assert(uri_normalize(&uri, &text, &target) == URI_PARSE_OK);
      if (!slice_equal_cstr(slice_construct(text.slice.data, text.writ), normal[i][1]))
      {
         fprintf(stderr, "normalize %s: got %.*s\n", normal[i][0], (int)text.writ, text.slice.data);
         assert(false);
      }
      /* Idempotent. */
      struct Bytes again = Bytes_construct(heap_allocator);
      struct URI twice;
      assert(uri_normalize(&target, &again, &twice) == URI_PARSE_OK);
      assert(slice_equal(slice_construct(again.slice.data, again.writ), slice_construct(text.slice.data, text.writ)));
      Bytes_destruct(&again);
   }
   Bytes_destruct(&text);

}

static void test_bytes(const struct Allocator allocator)
{
   struct Bytes bytes = Bytes_construct(allocator);
   uint8_t data[10000];
   for (size_t i = 0; i < sizeof data; i++)
   {
      data[i] = (uint8_t)i;
   }
   assert(Bytes_write(&bytes, data, sizeof data) == OK);
   assert(Bytes_write_cstr(&bytes, "tail") == OK);
   assert(Bytes_writ(&bytes) == sizeof data + 4);
   assert(memcmp(bytes.slice.data, data, sizeof data) == 0);
   assert(memcmp(bytes.slice.data + sizeof data, "tail", 4) == 0);
   Bytes_destruct(&bytes);
   assert(bytes.slice.data == NULL && bytes.slice.length == 0);
}

static void test_vec(const struct Allocator allocator)
{
   enum { N = 5000 };
   struct Vec vec = Vec_construct(sizeof(int), allocator);
   for (int i = 0; i < N; i++)
   {
      assert(Vec_push_back(&vec, &i) == OK);
   }
   assert(Vec_count(&vec) == N);
   const int needle = 1234, missing = N;
   assert(Vec_contains(&vec, &needle));
   assert(!Vec_contains(&vec, &missing));

   /* Pops past 8192 bytes of dead head, forcing compaction (twice). */
   for (int i = 0; i < N; i++)
   {
      int value = -1;
      assert(Vec_pop_front(&vec, &value) == OK);
      assert(value == i);
      if (i + 1 < N)
      {
         assert(*(int*)Vec_get(&vec, 0) == i + 1);
         assert(*(int*)Vec_get(&vec, Vec_count(&vec) - 1) == N - 1);
      }
   }
   assert(Vec_count(&vec) == 0);
   assert(Vec_pop_front(&vec, NULL) == ERR);
   Vec_destruct(&vec);
}

static void test_arena(void)
{
   static _Alignas(16) uint8_t memory[1 << 16];
   struct Arena arena = arena_construct(memory, sizeof memory);
   const struct Allocator a = arena_allocator(&arena);

   /* Allocation is aligned; the last allocation grows and shrinks in place. */
   char* p = a.resize(a.ctx, NULL, 0, 1);
   char* q = a.resize(a.ctx, NULL, 0, 100);
   assert((uintptr_t)q % 16 == 0 && q > p);
   assert(a.resize(a.ctx, q, 100, 1000) == q);
   assert(arena.used == (size_t)(q - (char*)memory) + 1000);

   /* A non-last allocation moves and keeps its contents. */
   p[0] = 'x';
   char* moved = a.resize(a.ctx, p, 1, 50);
   assert(moved != p && moved[0] == 'x');

   /* Freeing the last allocation reclaims it; freeing others is a no-op. */
   const size_t before = arena.used;
   assert(a.resize(a.ctx, moved, 50, 0) == NULL);
   assert(arena.used < before);
   const size_t after = arena.used;
   assert(a.resize(a.ctx, q, 1000, 0) == NULL && arena.used == after);

   /* Exhaustion fails without corrupting state. */
   assert(a.resize(a.ctx, NULL, 0, sizeof memory) == NULL && arena.used == after);

   arena_reset(&arena);
   assert(arena.used == 0);

   test_bytes(a);
   arena_reset(&arena);
   test_vec(a);
   arena_reset(&arena);

   /* Bytes larger than the arena reports ERR. */
   struct Bytes big = Bytes_construct(a);
   static uint8_t too_much[sizeof memory + 1];
   assert(Bytes_write(&big, too_much, sizeof too_much) == ERR);
}

static void test_status_line(void)
{
   struct HttpStatusLine status;
   assert(http_parse_status_line(slice_construct0("HTTP/1.1 404 Not Found"), &status) == PARSE_STATUS_LINE_OK);
   assert(status.version_major == 1 && status.version_minor == 1);
   assert(status.code == HTTP_STATUS_NOT_FOUND && slice_equal_cstr(status.reason_phrase, "Not Found"));
   assert(http_parse_status_line(slice_construct0("HTTP/1.0 200"), &status) == PARSE_STATUS_LINE_OK);
   assert(status.code == HTTP_STATUS_OK && status.reason_phrase.length == 0);
   assert(http_parse_status_line(slice_construct0("HTTP/1.1 299 "), &status) == PARSE_STATUS_LINE_OK);

   const struct { const char* line; enum ParseHttpStatusLineError err; } bad[] = {
      {"", PARSE_STATUS_LINE_ERR_INVALID_VERSION},
      {"HTTX/1.1 200 OK", PARSE_STATUS_LINE_ERR_INVALID_VERSION},
      {"HTTP/x.1 200 OK", PARSE_STATUS_LINE_ERR_INVALID_VERSION},
      {"HTTP/1. 200 OK", PARSE_STATUS_LINE_ERR_INVALID_VERSION},
      {"HTTP/1.1  200 OK", PARSE_STATUS_LINE_ERR_INVALID_CODE},
      {"HTTP/1.1 2x0 OK", PARSE_STATUS_LINE_ERR_INVALID_CODE},
      {"HTTP/1.1 099 OK", PARSE_STATUS_LINE_ERR_INVALID_CODE},
      {"HTTP/1.1 600 OK", PARSE_STATUS_LINE_ERR_INVALID_CODE},
      {"HTTP/1.1 2000 OK", PARSE_STATUS_LINE_ERR_INVALID_CODE},
      {"HTTP/1.1 200 O\rK", PARSE_STATUS_LINE_ERR_INVALID_REASON},
   };
   for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
   {
      assert(http_parse_status_line(slice_construct0(bad[i].line), &status) == bad[i].err);
   }
}

/* One request/response on its own connection. Both may contain %u = the server's port. */
struct Exchange
{
   const char* expected_fmt;
   const char* response_fmt; /* NULL: say nothing, so the client times out */
};

/*
   Forks a loopback server that accepts one connection per exchange, checks
   each request, sends the response (one byte at a time if trickle) and
   closes. Exits 0 iff every request matched.
*/
static pid_t serve_many(const struct Exchange* exchanges, const size_t count, const bool trickle, unsigned* port)
{
   const int listener = socket(AF_INET, SOCK_STREAM, 0);
   struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
   socklen_t len = sizeof addr;
   assert(bind(listener, (struct sockaddr*)&addr, sizeof addr) == 0);
   assert(listen(listener, 1) == 0);
   assert(getsockname(listener, (struct sockaddr*)&addr, &len) == 0);
   *port = ntohs(addr.sin_port);

   const pid_t pid = fork();
   assert(pid >= 0);
   if (pid != 0)
   {
      close(listener);
      return pid;
   }

   int mismatches = 0;
   for (size_t e = 0; e < count; e++)
   {
      char expected[1024], response[1024];
      snprintf(expected, sizeof expected, exchanges[e].expected_fmt, *port);
      if (exchanges[e].response_fmt != NULL)
      {
         snprintf(response, sizeof response, exchanges[e].response_fmt, *port);
      }

      const int fd = accept(listener, NULL, NULL);
      char request[4096];
      size_t n = 0;
      while (n < sizeof request - 1 && !(n >= 4 && memcmp(request + n - 4, "\r\n\r\n", 4) == 0))
      {
         if (recv(fd, request + n, 1, 0) <= 0)
         {
            break;
         }
         n++;
      }
      request[n] = '\0';
      if (strcmp(request, expected) != 0)
      {
         fprintf(stderr, "server: expected\n%s\ngot\n%s\n", expected, request);
         mismatches++;
      }

      if (exchanges[e].response_fmt == NULL)
      {
         sleep(1);
         close(fd);
         continue;
      }
      const int one = 1;
      setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
      const size_t total = strlen(response);
      for (size_t sent = 0; sent < total;)
      {
         const ssize_t k = send(fd, response + sent, trickle ? 1 : total - sent, MSG_NOSIGNAL);
         if (k <= 0)
         {
            break;
         }
         sent += (size_t)k;
         if (trickle)
         {
            usleep(200);
         }
      }
      close(fd);
   }
   _exit(mismatches == 0 ? 0 : 1);
}

static pid_t serve(const char* expected_fmt, const char* response_fmt, const bool trickle, unsigned* port)
{
   const struct Exchange exchange = {expected_fmt, response_fmt};
   return serve_many(&exchange, 1, trickle, port);
}

static void assert_served(const pid_t pid)
{
   int status;
   assert(waitpid(pid, &status, 0) == pid);
   assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static const char* const PLAIN_REQUEST =
   "GET / HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n\r\n";

/* GET http://127.0.0.1:port/ expecting a protocol violation. */
static void test_http_violation(const char* response, const enum ProtocolViolationKind expected)
{
   unsigned port;
   const pid_t pid = serve(PLAIN_REQUEST, response, false, &port);
   char uri[64];
   snprintf(uri, sizeof uri, "http://127.0.0.1:%u/", port);
   const struct HttpRequest req = http_req_construct_cstr("GET", uri, Vec_construct(sizeof(struct HttpHeader), heap_allocator), 1000);

   struct HttpResponse res;
   enum ProtocolViolationKind kind;
   assert(http_retrieve_response(&req, heap_allocator, &res, &kind) == HTTP_CONNECT_PROTOCOL_VIOLATION_ERR);
   assert(kind == expected);
   assert_served(pid);
}

/* GET with Content-Length, a folded header, extra bytes after the body, and a trickled response. */
static void test_http_get(const struct Allocator allocator)
{
   unsigned port;
   const pid_t pid = serve(
      "GET /a/b?x=1 HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nAccept: */*\r\nConnection: close\r\n\r\n",
      "HTTP/1.1 200 OK\r\n"
      "Content-Type: text/plain\r\n"
      "content-length:5\r\n"
      "X-Folded: a\r\n  b\r\n"
      "\r\n"
      "helloEXTRA",
      true, &port);

   char uri[64];
   snprintf(uri, sizeof uri, "http://127.0.0.1:%u/a/b?x=1#fragment", port);
   struct Vec headers = Vec_construct(sizeof(struct HttpHeader), allocator);
   const struct HttpHeader accept = {slice_construct0("Accept"), slice_construct0("*/*")};
   assert(Vec_push_back(&headers, &accept) == OK);
   const struct HttpRequest req = http_req_construct_cstr("GET", uri, headers, 1000);

   struct HttpResponse res;
   assert(http_retrieve_response(&req, allocator, &res, NULL) == HTTP_CONNECT_OK);
   assert(res.status.code == HTTP_STATUS_OK && slice_equal_cstr(res.status.reason_phrase, "OK"));
   assert(Vec_count(&res.headers) == 3);
   const struct OptionSlice type = http_headers_find(&res.headers, "CONTENT-TYPE");
   assert(type.some && slice_equal_cstr(type.value, "text/plain"));
   const struct OptionSlice folded = http_headers_find(&res.headers, "X-Folded");
   assert(folded.some && slice_equal_cstr(folded.value, "a\r\n  b"));
   assert(Bytes_writ(&res.content) == 5 && memcmp(res.content.slice.data, "hello", 5) == 0);
   http_response_destruct(&res);
   Vec_destruct(&headers);
   assert_served(pid);
}

static enum HttpConnectionError get(const char* uri_fmt, const unsigned port, struct Vec headers,
                                    const unsigned max_redirects, const bool auto_redirect, struct HttpResponse* res)
{
   char uri[128];
   snprintf(uri, sizeof uri, uri_fmt, port);
   struct HttpRequest req = http_req_construct_cstr("GET", uri, headers, 1000);
   req.io_timeout = 1000;
   req.max_redirects = max_redirects;
   req.auto_redirect = auto_redirect;
   return http_retrieve_response(&req, heap_allocator, res, NULL);
}

static void test_redirects(void)
{
   const struct Vec no_headers = Vec_construct(sizeof(struct HttpHeader), heap_allocator);
   struct HttpResponse res;

   /* Relative redirects on one server: 301 to an absolute path, then 303 to a relative path. */
   {
      const struct Exchange exchanges[] = {
         {"GET /a/start HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n\r\n",
          "HTTP/1.1 301 Moved Permanently\r\nLocation: /b/next?x=1\r\nContent-Length: 5\r\n\r\nmoved"},
         {"GET /b/next?x=1 HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n\r\n",
          "HTTP/1.1 303 See Other\r\nLocation: ../c/./final\r\n\r\n"},
         {"GET /c/final HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n\r\n",
          "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone"},
      };
      unsigned port;
      const pid_t pid = serve_many(exchanges, 3, false, &port);
      assert(get("http://127.0.0.1:%u/a/start", port, no_headers, 10, true, &res) == HTTP_CONNECT_OK);
      assert(res.status.code == HTTP_STATUS_OK);
      assert(Bytes_writ(&res.content) == 4 && memcmp(res.content.slice.data, "done", 4) == 0);
      http_response_destruct(&res);
      assert_served(pid);
   }

   /* Absolute redirect to another origin: Host is regenerated, Authorization and Cookie dropped. */
   {
      unsigned to;
      const pid_t to_pid = serve(
         "GET /landing HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nAccept: */*\r\nConnection: close\r\n\r\n",
         "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", false, &to);
      char location[256];
      snprintf(location, sizeof location,
               "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:%u/landing\r\nContent-Length: 0\r\n\r\n", to);
      unsigned from;
      const pid_t from_pid = serve(
         "GET / HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nAuthorization: Basic eDp5\r\nAccept: */*\r\n"
         "Cookie: a=b\r\nConnection: close\r\n\r\n",
         location, false, &from);

      struct Vec headers = Vec_construct(sizeof(struct HttpHeader), heap_allocator);
      const struct HttpHeader sent[] = {
         {slice_construct0("Authorization"), slice_construct0("Basic eDp5")},
         {slice_construct0("Accept"), slice_construct0("*/*")},
         {slice_construct0("Cookie"), slice_construct0("a=b")},
      };
      for (size_t i = 0; i < 3; i++)
      {
         assert(Vec_push_back(&headers, &sent[i]) == OK);
      }
      assert(get("http://127.0.0.1:%u/", from, headers, 10, true, &res) == HTTP_CONNECT_OK);
      assert(res.status.code == HTTP_STATUS_OK && Bytes_writ(&res.content) == 2);
      http_response_destruct(&res);
      Vec_destruct(&headers);
      assert_served(from_pid);
      assert_served(to_pid);
   }

   /* max_redirects = 1: the second redirect is an error. */
   {
      const struct Exchange exchanges[] = {
         {"GET /1 HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n\r\n",
          "HTTP/1.1 307 Temporary Redirect\r\nLocation: /2\r\nContent-Length: 0\r\n\r\n"},
         {"GET /2 HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n\r\n",
          "HTTP/1.1 302 Found\r\nLocation: /3\r\nContent-Length: 0\r\n\r\n"},
      };
      unsigned port;
      const pid_t pid = serve_many(exchanges, 2, false, &port);
      assert(get("http://127.0.0.1:%u/1", port, no_headers, 1, true, &res) == HTTP_CONNECT_REDIRECT_LIMIT_ERR);
      assert_served(pid);
   }

   /* Not followed: auto_redirect off, missing Location, or 300. */
   const char* const unfollowed[][2] = {
      {"HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n", "off"},
      {"HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n", "on"},
      {"HTTP/1.1 300 Multiple Choices\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n", "on"},
   };
   for (size_t i = 0; i < 3; i++)
   {
      unsigned port;
      const pid_t pid = serve(PLAIN_REQUEST, unfollowed[i][0], false, &port);
      const bool on = strcmp(unfollowed[i][1], "on") == 0;
      assert(get("http://127.0.0.1:%u/", port, no_headers, 10, on, &res) == HTTP_CONNECT_OK);
      assert(res.status.code / 100 == 3);
      http_response_destruct(&res);
      assert_served(pid);
   }

   /* Unparsable Location. */
   test_http_violation("HTTP/1.1 302 Found\r\nLocation: http://[bad/\r\n\r\n", PROTOCOL_VIOLATION_INVALID_LOCATION);
}

static void test_http(void)
{
   test_http_get(heap_allocator);

   static _Alignas(16) uint8_t memory[1 << 16];
   struct Arena arena = arena_construct(memory, sizeof memory);
   test_http_get(arena_allocator(&arena));

   /* No Content-Length: the body ends when the server closes. Empty path becomes "/". */
   {
      unsigned port;
      const pid_t pid = serve(PLAIN_REQUEST, "HTTP/1.0 200 OK\r\n\r\nuntil close", false, &port);
      char uri[64];
      snprintf(uri, sizeof uri, "http://127.0.0.1:%u", port);
      const struct HttpRequest req = http_req_construct_cstr("GET", uri, Vec_construct(sizeof(struct HttpHeader), heap_allocator), 0);
      struct HttpResponse res;
      assert(http_retrieve_response(&req, heap_allocator, &res, NULL) == HTTP_CONNECT_OK);
      assert(res.status.version_minor == 0 && Vec_count(&res.headers) == 0);
      assert(Bytes_writ(&res.content) == 11 && memcmp(res.content.slice.data, "until close", 11) == 0);
      http_response_destruct(&res);
      assert_served(pid);
   }

   /* 204 has no body even if bytes follow. */
   {
      unsigned port;
      const pid_t pid = serve(PLAIN_REQUEST, "HTTP/1.1 204 No Content\r\n\r\nignored", false, &port);
      char uri[64];
      snprintf(uri, sizeof uri, "http://127.0.0.1:%u/", port);
      const struct HttpRequest req = http_req_construct_cstr("GET", uri, Vec_construct(sizeof(struct HttpHeader), heap_allocator), 1000);
      struct HttpResponse res;
      assert(http_retrieve_response(&req, heap_allocator, &res, NULL) == HTTP_CONNECT_OK);
      assert(res.status.code == HTTP_STATUS_NO_CONTENT && Bytes_writ(&res.content) == 0);
      http_response_destruct(&res);
      assert_served(pid);
   }

   test_http_violation("HTTP/1.1 2x0 OK\r\n\r\n", PROTOCOL_VIOLATION_INVALID_STATUS_LINE);
   test_http_violation("HTTP/1.1 200 OK\r\nNoColon\r\n\r\n", PROTOCOL_VIOLATION_INVALID_HEADER);
   test_http_violation("HTTP/1.1 200 OK\r\n Folded-First: x\r\n\r\n", PROTOCOL_VIOLATION_INVALID_HEADER);
   test_http_violation("HTTP/1.1 200 OK\r\nBad Name: x\r\n\r\n", PROTOCOL_VIOLATION_INVALID_HEADER);
   test_http_violation("HTTP/1.1 200 OK\r\n", PROTOCOL_VIOLATION_CRLFCRLF_NOT_FOUND);
   test_http_violation("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc", PROTOCOL_VIOLATION_BODY_TRUNCATED);
   test_http_violation("HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n", PROTOCOL_VIOLATION_INVALID_CONTENT_LENGTH);
   test_http_violation("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", PROTOCOL_VIOLATION_UNSUPPORTED_TRANSFER_ENCODING);

   /* Server accepts but never answers. */
   {
      unsigned port;
      const pid_t pid = serve(PLAIN_REQUEST, NULL, false, &port);
      char uri[64];
      snprintf(uri, sizeof uri, "http://127.0.0.1:%u/", port);
      struct HttpRequest req = http_req_construct_cstr("GET", uri, Vec_construct(sizeof(struct HttpHeader), heap_allocator), 1000);
      req.io_timeout = 50;
      struct HttpResponse res;
      assert(http_retrieve_response(&req, heap_allocator, &res, NULL) == HTTP_CONNECT_TIMEOUT_ERR);
      assert_served(pid);
   }

   test_redirects();

   /* Unsupported scheme; https without a TLS engine. */
   {
      struct HttpRequest req = http_req_construct_cstr("GET", "ftp://example.com/", Vec_construct(sizeof(struct HttpHeader), heap_allocator), 1000);
      struct HttpResponse res;
      assert(http_retrieve_response(&req, heap_allocator, &res, NULL) == HTTP_CONNECT_URI_ERR);
      req = http_req_construct_cstr("GET", "https://example.com/", Vec_construct(sizeof(struct HttpHeader), heap_allocator), 1000);
      assert(http_retrieve_response(&req, heap_allocator, &res, NULL) == HTTP_CONNECT_TLS_ERR);
   }

   /* Nothing listening. */
   {
      const int fd = socket(AF_INET, SOCK_STREAM, 0);
      struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
      socklen_t len = sizeof addr;
      assert(bind(fd, (struct sockaddr*)&addr, sizeof addr) == 0);
      assert(getsockname(fd, (struct sockaddr*)&addr, &len) == 0);
      close(fd);
      char uri[64];
      snprintf(uri, sizeof uri, "http://127.0.0.1:%u/", ntohs(addr.sin_port));
      const struct HttpRequest req = http_req_construct_cstr("GET", uri, Vec_construct(sizeof(struct HttpHeader), heap_allocator), 1000);
      struct HttpResponse res;
      assert(http_retrieve_response(&req, heap_allocator, &res, NULL) == HTTP_CONNECT_IO_ERR);
      assert(errno == ECONNREFUSED);
   }
}

static void test_socket(void)
{
   int fds[2];
   assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
   struct Socket reader = socket_from_fd(fds[0], 1000);
   struct Socket writer = socket_from_fd(fds[1], 1000);
   struct Bytes bytes = Bytes_construct(heap_allocator);
   size_t length;

   /* Delimiter split across sends; bytes past it stay buffered. */
   assert(socket_send_all(&writer, slice_construct0("HTTP/1.1 200 OK\r\n\r")) == SOCKET_OK);
   assert(socket_send_all(&writer, slice_construct0("\nbody5line\r\nrest")) == SOCKET_OK);
   assert(socket_recv_until(&reader, &bytes, slice_construct0("\r\n\r\n"), 1024, &length) == SOCKET_OK);
   assert(length == 19 && Bytes_writ(&bytes) == 19 && memcmp(bytes.slice.data, "HTTP/1.1 200 OK\r\n\r\n", 19) == 0);

   assert(socket_recv_exact(&reader, &bytes, 5) == SOCKET_OK);
   assert(Bytes_writ(&bytes) == 24 && memcmp(bytes.slice.data + 19, "body5", 5) == 0);

   assert(socket_recv_until(&reader, &bytes, slice_construct0("\r\n"), 1024, &length) == SOCKET_OK);
   assert(length == 6 && memcmp(bytes.slice.data + 24, "line\r\n", 6) == 0);

   /* Nothing more yet: times out. */
   reader.timeout_ms = 20;
   assert(socket_recv_exact(&reader, &bytes, 5) == SOCKET_ERR_TIMEOUT);
   assert(Bytes_writ(&bytes) == 34); /* "rest" arrived before the timeout */

   /* Limit hit before the delimiter. */
   assert(socket_send_all(&writer, slice_construct0("0123456789")) == SOCKET_OK);
   assert(socket_recv_until(&reader, &bytes, slice_construct0("\n"), 4, &length) == SOCKET_ERR_LIMIT);

   /* Peer closes: to_close drains the rest; further reads report CLOSED. */
   assert(socket_send_all(&writer, slice_construct0("tail")) == SOCKET_OK);
   socket_close(&writer);
   Bytes_destruct(&bytes);
   bytes = Bytes_construct(heap_allocator);
   assert(socket_recv_to_close(&reader, &bytes) == SOCKET_OK);
   assert(Bytes_writ(&bytes) == 10 && memcmp(bytes.slice.data, "456789tail", 10) == 0);
   assert(socket_recv_exact(&reader, &bytes, 1) == SOCKET_ERR_CLOSED);
   assert(socket_recv_until(&reader, &bytes, slice_construct0("\n"), 4, &length) == SOCKET_ERR_CLOSED);

   socket_close(&reader);
   assert(reader.fd == -1);
   Bytes_destruct(&bytes);
}

/* Self-signed, CN/SAN = localhost, P-256, valid 100 years. Test use only. */
static const char TEST_CERT[] =
   "-----BEGIN CERTIFICATE-----\n"
   "MIIBlDCCATugAwIBAgIUNyCJNWExFl1YeDtz1GCkrjd0zSIwCgYIKoZIzj0EAwIw\n"
   "FDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTIwNzE1MTA1NVoYDzIxMjYxMTEz\n"
   "MTUxMDU1WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjO\n"
   "PQMBBwNCAASCDY0K5Uhjg8GBB/Qd31+tgV8807mzz5SO9TwlIKNawAWFtg08Qjfe\n"
   "jd5dq2NAd/MQAn3Ja3+G8JLF1wIfrsY6o2kwZzAdBgNVHQ4EFgQUVCzFW6fNPBXk\n"
   "rswOMPurP7jvHh4wHwYDVR0jBBgwFoAUVCzFW6fNPBXkrswOMPurP7jvHh4wDwYD\n"
   "VR0TAQH/BAUwAwEB/zAUBgNVHREEDTALgglsb2NhbGhvc3QwCgYIKoZIzj0EAwID\n"
   "RwAwRAIgGjmei9xhJdhyA1qhdnFJkm2aDJlubp2sGttVdl/YzEICIAV8DWhau6S2\n"
   "oOC0miHEKnqLpKABBIClcZB8l44flKjt\n"
   "-----END CERTIFICATE-----\n";

static const char TEST_KEY[] =
   "-----BEGIN PRIVATE KEY-----\n"
   "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgXEspNuqzI+xqaZz3\n"
   "33xEnX5SFRY4pZcwPUcdAutrzpWhRANCAASCDY0K5Uhjg8GBB/Qd31+tgV8807mz\n"
   "z5SO9TwlIKNawAWFtg08Qjfejd5dq2NAd/MQAn3Ja3+G8JLF1wIfrsY6\n"
   "-----END PRIVATE KEY-----\n";

/*
   Forks an mbedTLS server on 127.0.0.1 for one connection. Exits 0 iff the
   handshake succeeded and the request equals expected_fmt (%u = port);
   2 if the handshake failed (e.g. the client rejected the certificate).
*/
static pid_t serve_tls(const char* expected_fmt, const char* response, unsigned* port)
{
   const int listener = socket(AF_INET, SOCK_STREAM, 0);
   struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
   socklen_t len = sizeof addr;
   assert(bind(listener, (struct sockaddr*)&addr, sizeof addr) == 0);
   assert(listen(listener, 1) == 0);
   assert(getsockname(listener, (struct sockaddr*)&addr, &len) == 0);
   *port = ntohs(addr.sin_port);

   const pid_t pid = fork();
   assert(pid >= 0);
   if (pid != 0)
   {
      close(listener);
      return pid;
   }

   char expected[1024];
   snprintf(expected, sizeof expected, expected_fmt, *port);

   mbedtls_ssl_config config;
   mbedtls_ssl_context ssl;
   mbedtls_x509_crt cert;
   mbedtls_pk_context key;
   mbedtls_entropy_context entropy;
   mbedtls_ctr_drbg_context drbg;
   mbedtls_ssl_config_init(&config);
   mbedtls_ssl_init(&ssl);
   mbedtls_x509_crt_init(&cert);
   mbedtls_pk_init(&key);
   mbedtls_entropy_init(&entropy);
   mbedtls_ctr_drbg_init(&drbg);

   assert(psa_crypto_init() == PSA_SUCCESS);
   assert(mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy, NULL, 0) == 0);
   assert(mbedtls_x509_crt_parse(&cert, (const unsigned char*)TEST_CERT, sizeof TEST_CERT) == 0);
   assert(mbedtls_pk_parse_key(&key, (const unsigned char*)TEST_KEY, sizeof TEST_KEY, NULL, 0,
                               mbedtls_ctr_drbg_random, &drbg) == 0);
   assert(mbedtls_ssl_config_defaults(&config, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_STREAM,
                                      MBEDTLS_SSL_PRESET_DEFAULT) == 0);
   mbedtls_ssl_conf_rng(&config, mbedtls_ctr_drbg_random, &drbg);
   assert(mbedtls_ssl_conf_own_cert(&config, &cert, &key) == 0);
   assert(mbedtls_ssl_setup(&ssl, &config) == 0);

   mbedtls_net_context net = {.fd = accept(listener, NULL, NULL)};
   mbedtls_ssl_set_bio(&ssl, &net, mbedtls_net_send, mbedtls_net_recv, NULL);
   if (mbedtls_ssl_handshake(&ssl) != 0)
   {
      _exit(2);
   }

   char request[4096];
   size_t n = 0;
   while (n < sizeof request - 1 && !(n >= 4 && memcmp(request + n - 4, "\r\n\r\n", 4) == 0))
   {
      const int k = mbedtls_ssl_read(&ssl, (unsigned char*)request + n, 1);
      if (k <= 0)
      {
         break;
      }
      n += (size_t)k;
   }
   request[n] = '\0';

   for (size_t sent = 0, total = strlen(response); sent < total;)
   {
      const int k = mbedtls_ssl_write(&ssl, (const unsigned char*)response + sent, total - sent);
      if (k <= 0)
      {
         break;
      }
      sent += (size_t)k;
   }
   mbedtls_ssl_close_notify(&ssl);
   close(net.fd);
   if (strcmp(request, expected) != 0)
   {
      fprintf(stderr, "tls server: expected\n%s\ngot\n%s\n", expected, request);
      _exit(1);
   }
   _exit(0);
}

static int served_status(const pid_t pid)
{
   int status;
   assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status));
   return WEXITSTATUS(status);
}

static void test_tls(void)
{
   /* The engine takes a CA file; write the test cert to one. */
   char ca_path[] = "/tmp/http1.1-test-ca-XXXXXX";
   const int ca_fd = mkstemp(ca_path);
   assert(ca_fd >= 0 && write(ca_fd, TEST_CERT, sizeof TEST_CERT - 1) == (ssize_t)(sizeof TEST_CERT - 1));
   close(ca_fd);
   struct TlsMbedtls* trusted = tls_mbedtls_create(ca_path);
   unlink(ca_path);
   assert(trusted != NULL);
   const struct TlsEngine engine = tls_mbedtls_engine(trusted);
   assert(tls_mbedtls_create("/nonexistent/ca.pem") == NULL);

   char uri[128];
   struct HttpResponse res;

   /* GET over TLS; Host omits the port only when it's 443. */
   {
      unsigned port;
      const pid_t pid = serve_tls(
         "GET /secure?x=1 HTTP/1.1\r\nHost: localhost:%u\r\nConnection: close\r\n\r\n",
         "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecret", &port);
      snprintf(uri, sizeof uri, "https://localhost:%u/secure?x=1", port);
      struct HttpRequest req = http_req_construct_cstr("GET", uri, Vec_construct(sizeof(struct HttpHeader), heap_allocator), 1000);
      req.io_timeout = 2000;
      req.tls = &engine;
      assert(http_retrieve_response(&req, heap_allocator, &res, NULL) == HTTP_CONNECT_OK);
      assert(res.status.code == HTTP_STATUS_OK);
      assert(Bytes_writ(&res.content) == 6 && memcmp(res.content.slice.data, "secret", 6) == 0);
      http_response_destruct(&res);
      assert(served_status(pid) == 0);
   }

   /* Body delimited by close (close_notify). */
   {
      unsigned port;
      const pid_t pid = serve_tls(
         "GET / HTTP/1.1\r\nHost: localhost:%u\r\nConnection: close\r\n\r\n",
         "HTTP/1.1 200 OK\r\n\r\nuntil close_notify", &port);
      snprintf(uri, sizeof uri, "https://localhost:%u", port);
      struct HttpRequest req = http_req_construct_cstr("GET", uri, Vec_construct(sizeof(struct HttpHeader), heap_allocator), 1000);
      req.io_timeout = 2000;
      req.tls = &engine;
      assert(http_retrieve_response(&req, heap_allocator, &res, NULL) == HTTP_CONNECT_OK);
      assert(Bytes_writ(&res.content) == 18 && memcmp(res.content.slice.data, "until close_notify", 18) == 0);
      http_response_destruct(&res);
      assert(served_status(pid) == 0);
   }

   /* Hostname mismatch: the cert is for localhost, not 127.0.0.1. */
   {
      unsigned port;
      const pid_t pid = serve_tls("", "", &port);
      snprintf(uri, sizeof uri, "https://127.0.0.1:%u/", port);
      struct HttpRequest req = http_req_construct_cstr("GET", uri, Vec_construct(sizeof(struct HttpHeader), heap_allocator), 1000);
      req.io_timeout = 2000;
      req.tls = &engine;
      assert(http_retrieve_response(&req, heap_allocator, &res, NULL) == HTTP_CONNECT_TLS_VERIFY_ERR);
      assert(served_status(pid) == 2);
   }

   /* Untrusted: the system bundle doesn't include the self-signed test cert. */
   {
      struct TlsMbedtls* system = tls_mbedtls_create(NULL);
      assert(system != NULL);
      const struct TlsEngine system_engine = tls_mbedtls_engine(system);
      unsigned port;
      const pid_t pid = serve_tls("", "", &port);
      snprintf(uri, sizeof uri, "https://localhost:%u/", port);
      struct HttpRequest req = http_req_construct_cstr("GET", uri, Vec_construct(sizeof(struct HttpHeader), heap_allocator), 1000);
      req.io_timeout = 2000;
      req.tls = &system_engine;
      assert(http_retrieve_response(&req, heap_allocator, &res, NULL) == HTTP_CONNECT_TLS_VERIFY_ERR);
      assert(served_status(pid) == 2);
      tls_mbedtls_destroy(system);
   }

   /* http -> https redirect. */
   {
      unsigned tls_port;
      const pid_t tls_pid = serve_tls(
         "GET /upgraded HTTP/1.1\r\nHost: localhost:%u\r\nConnection: close\r\n\r\n",
         "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", &tls_port);
      char redirect[256];
      snprintf(redirect, sizeof redirect,
               "HTTP/1.1 301 Moved Permanently\r\nLocation: https://localhost:%u/upgraded\r\nContent-Length: 0\r\n\r\n",
               tls_port);
      unsigned port;
      const pid_t pid = serve(PLAIN_REQUEST, redirect, false, &port);
      snprintf(uri, sizeof uri, "http://127.0.0.1:%u/", port);
      struct HttpRequest req = http_req_construct_cstr("GET", uri, Vec_construct(sizeof(struct HttpHeader), heap_allocator), 1000);
      req.io_timeout = 2000;
      req.tls = &engine;
      assert(http_retrieve_response(&req, heap_allocator, &res, NULL) == HTTP_CONNECT_OK);
      assert(res.status.code == HTTP_STATUS_OK && Bytes_writ(&res.content) == 2);
      http_response_destruct(&res);
      assert_served(pid);
      assert(served_status(tls_pid) == 0);
   }

   tls_mbedtls_destroy(trusted);
}

int main(void)
{
   test_tls();
   test_socket();
   test_status_line();
   test_http();
   test_uri();
   test_bytes(heap_allocator);
   test_vec(heap_allocator);
   test_arena();
   puts("all tests passed");
   return 0;
}
