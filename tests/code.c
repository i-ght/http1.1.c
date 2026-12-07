#define _GNU_SOURCE

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <signal.h>
#include <time.h>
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
#include <zlib.h>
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
   size_t response_length;   /* > 0: response_fmt is binary, sent as-is */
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
      static char expected[4096], response[16384];
      snprintf(expected, sizeof expected, exchanges[e].expected_fmt, *port);
      size_t total = 0;
      if (exchanges[e].response_length > 0)
      {
         assert(exchanges[e].response_length <= sizeof response);
         memcpy(response, exchanges[e].response_fmt, exchanges[e].response_length);
         total = exchanges[e].response_length;
      }
      else if (exchanges[e].response_fmt != NULL)
      {
         total = (size_t)snprintf(response, sizeof response, exchanges[e].response_fmt, *port);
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
   const struct Exchange exchange = {expected_fmt, response_fmt, 0};
   return serve_many(&exchange, 1, trickle, port);
}

static void assert_served(const pid_t pid)
{
   int status;
   assert(waitpid(pid, &status, 0) == pid);
   assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static const char* const PLAIN_REQUEST =
   "GET / HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nAccept-Encoding: gzip, deflate\r\nConnection: keep-alive\r\n\r\n";

/* GET http://127.0.0.1:port/ expecting a protocol violation. */
static void test_http_violation(const char* response, const enum ProtocolViolationKind expected)
{
   unsigned port;
   const pid_t pid = serve(PLAIN_REQUEST, response, false, &port);
   char uri[64];
   snprintf(uri, sizeof uri, "http://127.0.0.1:%u/", port);
   const struct HttpRequest req = http_req_construct_cstr("GET", uri, Vec_construct(sizeof(struct HttpHeader), heap_allocator), 1000);

   struct HttpResponse res;
   struct HttpErrorDetail detail;
   assert(http_retrieve_response(&req, heap_allocator, &res, &detail) == HTTP_CONNECT_PROTOCOL_VIOLATION_ERR);
   assert(detail.violation == expected);
   assert_served(pid);
}

/* GET with Content-Length, a folded header, extra bytes after the body, and a trickled response. */
static void test_http_get(const struct Allocator allocator)
{
   unsigned port;
   const pid_t pid = serve(
      "GET /a/b?x=1 HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nAccept: */*\r\nAccept-Encoding: gzip, deflate\r\nConnection: keep-alive\r\n\r\n",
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
         {"GET /a/start HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nAccept-Encoding: gzip, deflate\r\nConnection: keep-alive\r\n\r\n",
          "HTTP/1.1 301 Moved Permanently\r\nLocation: /b/next?x=1\r\nContent-Length: 5\r\n\r\nmoved", 0},
         {"GET /b/next?x=1 HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nAccept-Encoding: gzip, deflate\r\nConnection: keep-alive\r\n\r\n",
          "HTTP/1.1 303 See Other\r\nLocation: ../c/./final\r\n\r\n", 0},
         {"GET /c/final HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nAccept-Encoding: gzip, deflate\r\nConnection: keep-alive\r\n\r\n",
          "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone", 0},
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
         "GET /landing HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nAccept: */*\r\nAccept-Encoding: gzip, deflate\r\nConnection: keep-alive\r\n\r\n",
         "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", false, &to);
      char location[256];
      snprintf(location, sizeof location,
               "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:%u/landing\r\nContent-Length: 0\r\n\r\n", to);
      unsigned from;
      const pid_t from_pid = serve(
         "GET / HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nAuthorization: Basic eDp5\r\nAccept: */*\r\n"
         "Cookie: a=b\r\nAccept-Encoding: gzip, deflate\r\nConnection: keep-alive\r\n\r\n",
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
         {"GET /1 HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nAccept-Encoding: gzip, deflate\r\nConnection: keep-alive\r\n\r\n",
          "HTTP/1.1 307 Temporary Redirect\r\nLocation: /2\r\nContent-Length: 0\r\n\r\n", 0},
         {"GET /2 HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nAccept-Encoding: gzip, deflate\r\nConnection: keep-alive\r\n\r\n",
          "HTTP/1.1 302 Found\r\nLocation: /3\r\nContent-Length: 0\r\n\r\n", 0},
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

/* GET http://127.0.0.1:port/ expecting success; returns the response. */
static void get_ok(const char* response_text, const bool trickle, struct HttpResponse* res)
{
   unsigned port;
   const pid_t pid = serve(PLAIN_REQUEST, response_text, trickle, &port);
   char uri[64];
   snprintf(uri, sizeof uri, "http://127.0.0.1:%u/", port);
   struct HttpRequest req = http_req_construct_cstr("GET", uri, Vec_construct(sizeof(struct HttpHeader), heap_allocator), 1000);
   req.io_timeout = 2000;
   assert(http_retrieve_response(&req, heap_allocator, res, NULL) == HTTP_CONNECT_OK);
   assert_served(pid);
}

static void assert_content(const struct HttpResponse* res, const char* expected)
{
   const size_t length = strlen(expected);
   assert(Bytes_writ(&res->content) == length);
   assert(length == 0 || memcmp(res->content.slice.data, expected, length) == 0);
}

static void test_chunked(void)
{
   struct HttpResponse res;

   /* Extensions, uppercase hex, a trailer (folded), Content-Length ignored, trickled. */
   get_ok("HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\nContent-Length: 3\r\n\r\n"
          "5\r\nhello\r\n"
          "7;name=value;flag\r\n, world\r\n"
          "A \r\n0123456789\r\n"
          "000\r\n"
          "X-Trailer: t1\r\n"
          "X-Folded: a\r\n b\r\n"
          "\r\n",
          true, &res);
   assert_content(&res, "hello, world0123456789");
   assert(Vec_count(&res.headers) == 4);
   const struct OptionSlice trailer = http_headers_find(&res.headers, "x-trailer");
   assert(trailer.some && slice_equal_cstr(trailer.value, "t1"));
   const struct OptionSlice folded = http_headers_find(&res.headers, "X-Folded");
   assert(folded.some && slice_equal_cstr(folded.value, "a\r\n b"));
   http_response_destruct(&res);

   /* Empty body; "identity" entries are ignored. */
   get_ok("HTTP/1.1 200 OK\r\nTransfer-Encoding: identity, chunked\r\n\r\n0\r\n\r\n", false, &res);
   assert_content(&res, "");
   http_response_destruct(&res);

   /* A chunk bigger than the socket buffer. */
   {
      enum { BIG = 0x1400 };
      static char text[BIG + 256];
      int n = snprintf(text, sizeof text, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n", BIG);
      memset(text + n, 'z', BIG);
      strcpy(text + n + BIG, "\r\n0\r\n\r\n");
      get_ok(text, false, &res);
      assert(Bytes_writ(&res.content) == BIG && res.content.slice.data[BIG - 1] == 'z');
      http_response_destruct(&res);
   }

   const char* const base = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
   const struct { const char* body; enum ProtocolViolationKind kind; } bad[] = {
      {"zz\r\nhi\r\n0\r\n\r\n", PROTOCOL_VIOLATION_INVALID_CHUNK},
      {";ext\r\n\r\n", PROTOCOL_VIOLATION_INVALID_CHUNK},
      {"5 x\r\nhello\r\n0\r\n\r\n", PROTOCOL_VIOLATION_INVALID_CHUNK},
      {"5\r\nhelloX\r\n0\r\n\r\n", PROTOCOL_VIOLATION_INVALID_CHUNK},
      {"10000000000000000\r\n", PROTOCOL_VIOLATION_INVALID_CHUNK},
      {"5\r\nhel", PROTOCOL_VIOLATION_BODY_TRUNCATED},
      {"5\r\nhello\r\n", PROTOCOL_VIOLATION_BODY_TRUNCATED},
      {"0\r\n", PROTOCOL_VIOLATION_BODY_TRUNCATED},
      {"0\r\nBad Trailer: x\r\n\r\n", PROTOCOL_VIOLATION_INVALID_HEADER},
   };
   for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
   {
      char text[256];
      snprintf(text, sizeof text, "%s%s", base, bad[i].body);
      test_http_violation(text, bad[i].kind);
   }

   /* chunked must be the last coding, and nothing else is decoded. */
   test_http_violation("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
                       PROTOCOL_VIOLATION_UNSUPPORTED_TRANSFER_ENCODING);
   test_http_violation("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n",
                       PROTOCOL_VIOLATION_UNSUPPORTED_TRANSFER_ENCODING);
}

/* Compresses in with zlib: window_bits 15+16 gzip, 15 zlib, -15 raw deflate. Appends to out. */
static size_t compress_into(const char* in, const int window_bits, char* out, const size_t capacity)
{
   z_stream z = {0};
   assert(deflateInit2(&z, Z_BEST_COMPRESSION, Z_DEFLATED, window_bits, 8, Z_DEFAULT_STRATEGY) == Z_OK);
   z.next_in = (Bytef*)in;
   z.avail_in = (uInt)strlen(in);
   z.next_out = (Bytef*)out;
   z.avail_out = (uInt)capacity;
   assert(deflate(&z, Z_FINISH) == Z_STREAM_END);
   const size_t n = capacity - z.avail_out;
   deflateEnd(&z);
   return n;
}

/* Serves head + body (binary) and GETs it. auto_decompress as given. */
static enum HttpConnectionError get_encoded(
   const char* head, const char* body, const size_t body_length, const bool auto_decompress,
   struct HttpResponse* res, struct HttpErrorDetail* detail)
{
   static char message[16384];
   const size_t head_length = strlen(head);
   assert(head_length + body_length <= sizeof message);
   memcpy(message, head, head_length);
   memcpy(message + head_length, body, body_length);

   const struct Exchange exchange = {
      auto_decompress ? PLAIN_REQUEST : "GET / HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: keep-alive\r\n\r\n",
      message, head_length + body_length};
   unsigned port;
   const pid_t pid = serve_many(&exchange, 1, false, &port);
   char uri[64];
   snprintf(uri, sizeof uri, "http://127.0.0.1:%u/", port);
   struct HttpRequest req = http_req_construct_cstr("GET", uri, Vec_construct(sizeof(struct HttpHeader), heap_allocator), 1000);
   req.io_timeout = 2000;
   req.auto_decompress = auto_decompress;
   const enum HttpConnectionError err = http_retrieve_response(&req, heap_allocator, res, detail);
   assert_served(pid);
   return err;
}

static void test_decompress(void)
{
   const char* const text =
      "The quick brown fox jumps over the lazy dog. The quick brown fox jumps over the lazy dog.";
   char packed[4096], head[256];
   struct HttpResponse res;
   struct HttpErrorDetail detail;

   const struct { const char* coding; int bits; } cases[] = {
      {"gzip", 16 + 15}, {"x-gzip", 16 + 15}, {"deflate", 15}, {"deflate", -15} /* raw */,
   };
   for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++)
   {
      const size_t n = compress_into(text, cases[i].bits, packed, sizeof packed);
      snprintf(head, sizeof head, "HTTP/1.1 200 OK\r\nContent-Encoding: %s\r\nContent-Length: %zu\r\n\r\n", cases[i].coding, n);
      assert(get_encoded(head, packed, n, true, &res, NULL) == HTTP_CONNECT_OK);
      assert_content(&res, text);
      http_response_destruct(&res);
   }

   /* Concatenated gzip members, sent chunked. */
   {
      size_t n = compress_into("first half, ", 16 + 15, packed, sizeof packed);
      n += compress_into("second half", 16 + 15, packed + n, sizeof packed - n);
      char body[4096];
      int k = snprintf(body, sizeof body, "%zx\r\n", n);
      memcpy(body + k, packed, n);
      k += (int)n;
      k += snprintf(body + k, sizeof body - (size_t)k, "\r\n0\r\n\r\n");
      assert(get_encoded("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n",
                         body, (size_t)k, true, &res, NULL) == HTTP_CONNECT_OK);
      assert_content(&res, "first half, second half");
      http_response_destruct(&res);
   }

   /* Two codings: deflate applied first, then gzip; undone in reverse. */
   {
      char inner[4096];
      const size_t inner_length = compress_into(text, 15, inner, sizeof inner - 1);
      inner[inner_length] = '\0';
      /* compress_into takes a C string; zlib output may contain NUL, so do it by hand. */
      z_stream z = {0};
      assert(deflateInit2(&z, 9, Z_DEFLATED, 16 + 15, 8, Z_DEFAULT_STRATEGY) == Z_OK);
      z.next_in = (Bytef*)inner;
      z.avail_in = (uInt)inner_length;
      z.next_out = (Bytef*)packed;
      z.avail_out = sizeof packed;
      assert(deflate(&z, Z_FINISH) == Z_STREAM_END);
      const size_t n = sizeof packed - z.avail_out;
      deflateEnd(&z);
      snprintf(head, sizeof head, "HTTP/1.1 200 OK\r\nContent-Encoding: deflate, gzip\r\nContent-Length: %zu\r\n\r\n", n);
      assert(get_encoded(head, packed, n, true, &res, NULL) == HTTP_CONNECT_OK);
      assert_content(&res, text);
      http_response_destruct(&res);
   }

   /* auto_decompress off: no Accept-Encoding, body returned as sent. */
   {
      const size_t n = compress_into(text, 16 + 15, packed, sizeof packed);
      snprintf(head, sizeof head, "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %zu\r\n\r\n", n);
      assert(get_encoded(head, packed, n, false, &res, NULL) == HTTP_CONNECT_OK);
      assert(Bytes_writ(&res.content) == n && memcmp(res.content.slice.data, packed, n) == 0);
      http_response_destruct(&res);
   }

   /* Empty body with a Content-Encoding is fine. */
   assert(get_encoded("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\n\r\n", "", 0, true, &res, NULL) == HTTP_CONNECT_OK);
   assert_content(&res, "");
   http_response_destruct(&res);

   /* Unsupported, corrupt, truncated. */
   assert(get_encoded("HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Length: 3\r\n\r\n", "abc", 3, true, &res, &detail) ==
          HTTP_CONNECT_PROTOCOL_VIOLATION_ERR);
   assert(detail.violation == PROTOCOL_VIOLATION_UNSUPPORTED_CONTENT_ENCODING);
   assert(get_encoded("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 3\r\n\r\n", "abc", 3, true, &res, &detail) ==
          HTTP_CONNECT_PROTOCOL_VIOLATION_ERR);
   assert(detail.violation == PROTOCOL_VIOLATION_CORRUPT_CONTENT_ENCODING);
   {
      const size_t n = compress_into(text, 16 + 15, packed, sizeof packed) - 10;
      snprintf(head, sizeof head, "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %zu\r\n\r\n", n);
      assert(get_encoded(head, packed, n, true, &res, &detail) == HTTP_CONNECT_PROTOCOL_VIOLATION_ERR);
      assert(detail.violation == PROTOCOL_VIOLATION_CORRUPT_CONTENT_ENCODING);
   }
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
   test_http_violation("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", PROTOCOL_VIOLATION_UNSUPPORTED_TRANSFER_ENCODING);

   test_chunked();
   test_decompress();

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

   /* mbedtls_net_send uses write(): a client that hangs up mid-handshake mustn't kill us. */
   signal(SIGPIPE, SIG_IGN);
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

/* ---- Fake proxy: one process plays every hop (proxy TLS, SOCKS5/CONNECT, origin TLS, origin). ---- */

struct FakeProxy
{
   bool tls;                  /* the proxy itself speaks TLS (https://) */
   bool socks;                /* SOCKS5 handshake */
   const char* socks_auth;    /* "user:pass" the SOCKS proxy demands, or NULL */
   const char* socks_target;  /* expected "ATYP host port", e.g. "3 localhost 4433" */
   int socks_reply;           /* REP to send */
   const char* connect;       /* expected CONNECT head, or NULL */
   const char* connect_reply; /* NULL: 200 Connection established */
   bool origin_tls;           /* TLS to the origin inside the tunnel */
   const char* request;       /* expected request at the origin, NULL: none */
   const char* response;
};

struct ServerTls
{
   mbedtls_ssl_config config;
   mbedtls_x509_crt cert;
   mbedtls_pk_context key;
   mbedtls_entropy_context entropy;
   mbedtls_ctr_drbg_context drbg;
};

static void server_tls_init(struct ServerTls* t)
{
   mbedtls_ssl_config_init(&t->config);
   mbedtls_x509_crt_init(&t->cert);
   mbedtls_pk_init(&t->key);
   mbedtls_entropy_init(&t->entropy);
   mbedtls_ctr_drbg_init(&t->drbg);
   assert(psa_crypto_init() == PSA_SUCCESS);
   assert(mbedtls_ctr_drbg_seed(&t->drbg, mbedtls_entropy_func, &t->entropy, NULL, 0) == 0);
   assert(mbedtls_x509_crt_parse(&t->cert, (const unsigned char*)TEST_CERT, sizeof TEST_CERT) == 0);
   assert(mbedtls_pk_parse_key(&t->key, (const unsigned char*)TEST_KEY, sizeof TEST_KEY, NULL, 0,
                               mbedtls_ctr_drbg_random, &t->drbg) == 0);
   assert(mbedtls_ssl_config_defaults(&t->config, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_STREAM,
                                      MBEDTLS_SSL_PRESET_DEFAULT) == 0);
   mbedtls_ssl_conf_rng(&t->config, mbedtls_ctr_drbg_random, &t->drbg);
   assert(mbedtls_ssl_conf_own_cert(&t->config, &t->cert, &t->key) == 0);
}

/* Plain fd, or up to two TLS layers on top of it. */
struct Stream
{
   mbedtls_net_context net;
   mbedtls_ssl_context ssl[2];
   int depth;
};

static int ssl_bio_send(void* ctx, const unsigned char* b, size_t n) { return mbedtls_ssl_write(ctx, b, n); }
static int ssl_bio_recv(void* ctx, unsigned char* b, size_t n) { return mbedtls_ssl_read(ctx, b, n); }

static bool stream_read(struct Stream* st, void* buffer, const size_t n)
{
   for (size_t got = 0; got < n;)
   {
      const int k = st->depth > 0
         ? mbedtls_ssl_read(&st->ssl[st->depth - 1], (unsigned char*)buffer + got, n - got)
         : mbedtls_net_recv(&st->net, (unsigned char*)buffer + got, n - got);
      if (k <= 0)
      {
         return false;
      }
      got += (size_t)k;
   }
   return true;
}

static bool stream_write(struct Stream* st, const void* buffer, const size_t n)
{
   for (size_t sent = 0; sent < n;)
   {
      const int k = st->depth > 0
         ? mbedtls_ssl_write(&st->ssl[st->depth - 1], (const unsigned char*)buffer + sent, n - sent)
         : mbedtls_net_send(&st->net, (const unsigned char*)buffer + sent, n - sent);
      if (k <= 0)
      {
         return false;
      }
      sent += (size_t)k;
   }
   return true;
}

static void stream_tls(struct Stream* st, struct ServerTls* t)
{
   mbedtls_ssl_context* ssl = &st->ssl[st->depth];
   mbedtls_ssl_init(ssl);
   assert(mbedtls_ssl_setup(ssl, &t->config) == 0);
   if (st->depth == 0)
   {
      mbedtls_ssl_set_bio(ssl, &st->net, mbedtls_net_send, mbedtls_net_recv, NULL);
   }
   else
   {
      mbedtls_ssl_set_bio(ssl, &st->ssl[st->depth - 1], ssl_bio_send, ssl_bio_recv, NULL);
   }
   if (mbedtls_ssl_handshake(ssl) != 0)
   {
      fprintf(stderr, "fake proxy: handshake failed at depth %d\n", st->depth);
      _exit(1);
   }
   st->depth++;
}

static void stream_expect_head(struct Stream* st, const char* expected, const char* what)
{
   char head[4096];
   size_t n = 0;
   while (n < sizeof head - 1 && !(n >= 4 && memcmp(head + n - 4, "\r\n\r\n", 4) == 0) && stream_read(st, head + n, 1))
   {
      n++;
   }
   head[n] = '\0';
   if (strcmp(head, expected) != 0)
   {
      fprintf(stderr, "fake proxy: %s expected\n%s\ngot\n%s\n", what, expected, head);
      _exit(1);
   }
}

static void fake_socks(struct Stream* st, const struct FakeProxy* f)
{
   uint8_t b[512];
   assert(stream_read(st, b, 2) && b[0] == 5 && stream_read(st, b + 2, b[1]));
   const bool offers_password = memchr(b + 2, 2, b[1]) != NULL;
   if (f->socks_auth != NULL && !offers_password)
   {
      stream_write(st, (const uint8_t[]){5, 0xff}, 2);
      _exit(0);
   }
   if (f->socks_auth != NULL)
   {
      stream_write(st, (const uint8_t[]){5, 2}, 2);
      char credentials[600];
      assert(stream_read(st, b, 2) && b[0] == 1 && stream_read(st, b + 2, b[1] + 1u));
      const uint8_t ulen = b[1], plen = b[2 + ulen];
      assert(stream_read(st, b + 3 + ulen, plen));
      snprintf(credentials, sizeof credentials, "%.*s:%.*s", ulen, (char*)b + 2, plen, (char*)b + 3 + ulen);
      const bool ok = strcmp(credentials, f->socks_auth) == 0;
      stream_write(st, (const uint8_t[]){1, ok ? 0 : 1}, 2);
      if (!ok)
      {
         fprintf(stderr, "fake socks: bad credentials %s\n", credentials);
         _exit(1);
      }
   }
   else
   {
      stream_write(st, (const uint8_t[]){5, 0}, 2);
   }

   assert(stream_read(st, b, 4) && b[0] == 5 && b[1] == 1);
   char host[300];
   if (b[3] == 1 || b[3] == 4)
   {
      const size_t length = b[3] == 1 ? 4 : 16;
      assert(stream_read(st, b + 4, length));
      inet_ntop(b[3] == 1 ? AF_INET : AF_INET6, b + 4, host, sizeof host);
   }
   else
   {
      assert(b[3] == 3 && stream_read(st, b + 4, 1) && stream_read(st, host, b[4]));
      host[b[4]] = '\0';
   }
   uint8_t port[2];
   assert(stream_read(st, port, 2));
   char target[400];
   snprintf(target, sizeof target, "%d %s %u", b[3], host, port[0] << 8 | port[1]);
   if (strcmp(target, f->socks_target) != 0)
   {
      fprintf(stderr, "fake socks: expected %s got %s\n", f->socks_target, target);
      _exit(1);
   }
   stream_write(st, (const uint8_t[]){5, (uint8_t)f->socks_reply, 0, 1, 0, 0, 0, 0, 0, 0}, 10);
   if (f->socks_reply != 0)
   {
      _exit(0);
   }
}

static pid_t serve_proxy(const struct FakeProxy* f, unsigned* port)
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

   signal(SIGPIPE, SIG_IGN); /* as in serve_tls */
   struct ServerTls t;
   server_tls_init(&t);
   struct Stream st = {.depth = 0};
   st.net.fd = accept(listener, NULL, NULL);

   if (f->tls)
   {
      stream_tls(&st, &t);
   }
   if (f->socks)
   {
      fake_socks(&st, f);
   }
   if (f->connect != NULL)
   {
      stream_expect_head(&st, f->connect, "CONNECT");
      const char* reply = f->connect_reply != NULL ? f->connect_reply : "HTTP/1.1 200 Connection established\r\n\r\n";
      stream_write(&st, reply, strlen(reply));
      if (strncmp(reply, "HTTP/1.1 2", 10) != 0)
      {
         _exit(0);
      }
   }
   if (f->origin_tls)
   {
      stream_tls(&st, &t);
   }
   if (f->request != NULL)
   {
      stream_expect_head(&st, f->request, "request");
      stream_write(&st, f->response, strlen(f->response));
   }
   while (st.depth > 0)
   {
      mbedtls_ssl_close_notify(&st.ssl[--st.depth]);
   }
   close(st.net.fd);
   _exit(0);
}

/* GET uri through a fake proxy at proxy_fmt (%u = its port). */
static enum HttpConnectionError via_proxy(
   const struct FakeProxy* fake, const char* proxy_fmt, const char* uri, const struct TlsEngine* tls,
   struct HttpResponse* res, struct HttpErrorDetail* detail)
{
   unsigned port;
   const pid_t pid = serve_proxy(fake, &port);
   char proxy[128];
   snprintf(proxy, sizeof proxy, proxy_fmt, port);
   struct HttpRequest req = http_req_construct_cstr("GET", uri, Vec_construct(sizeof(struct HttpHeader), heap_allocator), 1000);
   req.io_timeout = 2000;
   req.tls = tls;
   req.proxy = proxy;
   const enum HttpConnectionError err = http_retrieve_response(&req, heap_allocator, res, detail);
   assert(served_status(pid) == 0);
   return err;
}

#define ORIGIN_TAIL "Accept-Encoding: gzip, deflate\r\nConnection: keep-alive\r\n\r\n"
#define OK_RESPONSE "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"

static void test_proxies(const struct TlsEngine* engine)
{
   struct HttpResponse res;
   struct HttpErrorDetail detail;

   /* HTTP proxy, http target: absolute-form + percent-decoded Basic credentials. */
   {
      const struct FakeProxy f = {
         .request = "GET http://origin.test:8080/path?q=1 HTTP/1.1\r\nHost: origin.test:8080\r\n"
                    "Proxy-Authorization: Basic dUB4OnA6c3M=\r\n" ORIGIN_TAIL,
         .response = OK_RESPONSE};
      assert(via_proxy(&f, "http://u%%40x:p%%3Ass@127.0.0.1:%u", "http://origin.test:8080/path?q=1#frag", NULL, &res, NULL) == HTTP_CONNECT_OK);
      assert_content(&res, "ok");
      http_response_destruct(&res);
   }

   /* HTTP proxy, https target: CONNECT (with credentials) then TLS to the origin; no Proxy-Authorization inside. */
   {
      const struct FakeProxy f = {
         .connect = "CONNECT localhost:4433 HTTP/1.1\r\nHost: localhost:4433\r\nProxy-Authorization: Basic YTpi\r\n\r\n",
         .origin_tls = true,
         .request = "GET /s HTTP/1.1\r\nHost: localhost:4433\r\n" ORIGIN_TAIL,
         .response = OK_RESPONSE};
      assert(via_proxy(&f, "http://a:b@127.0.0.1:%u", "https://localhost:4433/s", engine, &res, NULL) == HTTP_CONNECT_OK);
      assert_content(&res, "ok");
      http_response_destruct(&res);
   }

   /* HTTPS proxy, http target: TLS to the proxy, then absolute-form. */
   {
      const struct FakeProxy f = {
         .tls = true,
         .request = "GET http://origin.test/ HTTP/1.1\r\nHost: origin.test\r\n" ORIGIN_TAIL,
         .response = OK_RESPONSE};
      assert(via_proxy(&f, "https://localhost:%u", "http://origin.test/", engine, &res, NULL) == HTTP_CONNECT_OK);
      assert_content(&res, "ok");
      http_response_destruct(&res);
   }

   /* HTTPS proxy, https target: TLS inside TLS. */
   {
      const struct FakeProxy f = {
         .tls = true,
         .connect = "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n",
         .origin_tls = true,
         .request = "GET /deep HTTP/1.1\r\nHost: localhost\r\n" ORIGIN_TAIL,
         .response = OK_RESPONSE};
      assert(via_proxy(&f, "https://localhost:%u", "https://localhost/deep", engine, &res, NULL) == HTTP_CONNECT_OK);
      assert_content(&res, "ok");
      http_response_destruct(&res);
   }

   /* CONNECT refused. */
   {
      const struct FakeProxy f = {
         .connect = "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n",
         .connect_reply = "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n"};
      assert(via_proxy(&f, "http://127.0.0.1:%u", "https://localhost/", engine, &res, &detail) == HTTP_CONNECT_PROXY_ERR);
      assert(detail.proxy_reply == 407);
   }

   /* SOCKS5h with username/password, https target: the proxy gets the name. */
   {
      const struct FakeProxy f = {
         .socks = true, .socks_auth = "user:pw", .socks_target = "3 localhost 4433",
         .origin_tls = true,
         .request = "GET / HTTP/1.1\r\nHost: localhost:4433\r\n" ORIGIN_TAIL,
         .response = OK_RESPONSE};
      assert(via_proxy(&f, "socks5h://user:pw@127.0.0.1:%u", "https://localhost:4433/", engine, &res, NULL) == HTTP_CONNECT_OK);
      assert_content(&res, "ok");
      http_response_destruct(&res);
   }

   /* SOCKS5, http target given as an IP: sent as IPv4. */
   {
      const struct FakeProxy f = {
         .socks = true, .socks_target = "1 127.0.0.1 80",
         .request = "GET /x HTTP/1.1\r\nHost: 127.0.0.1\r\n" ORIGIN_TAIL,
         .response = OK_RESPONSE};
      assert(via_proxy(&f, "socks5://127.0.0.1:%u", "http://127.0.0.1/x", NULL, &res, NULL) == HTTP_CONNECT_OK);
      assert_content(&res, "ok");
      http_response_destruct(&res);
   }

   /* SOCKS5 resolving locally: "localhost" goes out as an address, not a name. */
   {
      const struct FakeProxy f4 = {.socks = true, .socks_target = "1 127.0.0.1 80", .request = "GET / HTTP/1.1\r\nHost: localhost\r\n" ORIGIN_TAIL, .response = OK_RESPONSE};
      const struct FakeProxy f6 = {.socks = true, .socks_target = "4 ::1 80", .request = "GET / HTTP/1.1\r\nHost: localhost\r\n" ORIGIN_TAIL, .response = OK_RESPONSE};
      const struct addrinfo hints = {.ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM};
      struct addrinfo* first;
      assert(getaddrinfo("localhost", NULL, &hints, &first) == 0);
      const bool v6 = first->ai_family == AF_INET6;
      freeaddrinfo(first);
      assert(via_proxy(v6 ? &f6 : &f4, "socks5://127.0.0.1:%u", "http://localhost/", NULL, &res, NULL) == HTTP_CONNECT_OK);
      http_response_destruct(&res);
   }

   /* SOCKS5 failures: connection refused reply; password required but none given. */
   {
      const struct FakeProxy refused = {.socks = true, .socks_target = "3 origin.test 80", .socks_reply = 5};
      assert(via_proxy(&refused, "socks5h://127.0.0.1:%u", "http://origin.test/", NULL, &res, &detail) == HTTP_CONNECT_PROXY_ERR);
      assert(detail.proxy_reply == SOCKS5_CONNECTION_REFUSED);

      const struct FakeProxy needs_password = {.socks = true, .socks_auth = "u:p"};
      assert(via_proxy(&needs_password, "socks5h://127.0.0.1:%u", "http://origin.test/", NULL, &res, &detail) == HTTP_CONNECT_PROXY_ERR);
      assert(detail.proxy_reply == SOCKS5_NO_ACCEPTABLE_METHOD);
   }

   /* Bad proxy URIs; an https proxy needs a TLS engine. */
   {
      struct HttpRequest req = http_req_construct_cstr("GET", "http://origin.test/", Vec_construct(sizeof(struct HttpHeader), heap_allocator), 1000);
      req.proxy = "ftp://127.0.0.1:1";
      assert(http_retrieve_response(&req, heap_allocator, &res, NULL) == HTTP_CONNECT_URI_ERR);
      req.proxy = "not a uri";
      assert(http_retrieve_response(&req, heap_allocator, &res, NULL) == HTTP_CONNECT_URI_ERR);
      req.proxy = "https://127.0.0.1:1";
      assert(http_retrieve_response(&req, heap_allocator, &res, NULL) == HTTP_CONNECT_TLS_ERR);
   }
}

/* ---- Async ---- */

static int64_t elapsed_ms(const struct timespec* since)
{
   struct timespec now;
   clock_gettime(CLOCK_MONOTONIC, &now);
   return (now.tv_sec - since->tv_sec) * 1000 + (now.tv_nsec - since->tv_nsec) / 1000000;
}

/* Answers one request after delay_ms. */
static pid_t serve_slow(const char* response, const int delay_ms, unsigned* port)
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
   const int fd = accept(listener, NULL, NULL);
   char request[4096];
   size_t n = 0;
   while (n < sizeof request && !(n >= 4 && memcmp(request + n - 4, "\r\n\r\n", 4) == 0) && recv(fd, request + n, 1, 0) == 1)
   {
      n++;
   }
   usleep((useconds_t)delay_ms * 1000);
   send(fd, response, strlen(response), MSG_NOSIGNAL);
   close(fd);
   _exit(0);
}

struct Outcome
{
   bool called;
   enum HttpConnectionError error;
   struct HttpErrorDetail detail;
   int status;
   char body[256];
   size_t body_length;
   /* for chaining */
   struct HttpClient* client;
   const struct HttpRequest* next;
   struct Outcome* next_outcome;
};

static void record(struct HttpResponse* response, const enum HttpConnectionError error,
                   const struct HttpErrorDetail* detail, void* user_data)
{
   struct Outcome* o = user_data;
   assert(!o->called);
   o->called = true;
   o->error = error;
   o->detail = *detail;
   assert((response != NULL) == (error == HTTP_CONNECT_OK));
   if (response != NULL)
   {
      o->status = response->status.code;
      o->body_length = Bytes_writ(&response->content);
      assert(o->body_length < sizeof o->body);
      if (o->body_length > 0)
      {
         memcpy(o->body, response->content.slice.data, o->body_length);
      }
      http_response_destruct(response);
   }
   if (o->next != NULL)
   {
      assert(http_client_send(o->client, o->next, record, o->next_outcome) == HTTP_CONNECT_OK);
   }
}

static bool outcome_body(const struct Outcome* o, const char* expected)
{
   return o->called && o->error == HTTP_CONNECT_OK && o->body_length == strlen(expected) &&
          memcmp(o->body, expected, o->body_length) == 0;
}

static struct HttpRequest async_request(char* uri, const size_t size, const char* fmt, const unsigned port)
{
   snprintf(uri, size, fmt, port);
   struct HttpRequest req = http_req_construct_cstr("GET", uri, Vec_construct(sizeof(struct HttpHeader), heap_allocator), 1000);
   req.io_timeout = 3000;
   return req;
}

static void test_async(const struct TlsEngine* engine)
{
   /* Concurrency: 5 servers that each take 300 ms finish together, not one after another. */
   {
      enum { N = 5 };
      char uris[N][64];
      struct HttpRequest reqs[N];
      struct Outcome outcomes[N] = {0};
      pid_t pids[N];
      struct HttpClient* client = http_client_create(heap_allocator);
      assert(client != NULL);
      for (int i = 0; i < N; i++)
      {
         char response[128];
         snprintf(response, sizeof response, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nr%d", i);
         unsigned port;
         pids[i] = serve_slow(response, 300, &port);
         reqs[i] = async_request(uris[i], sizeof uris[i], "http://127.0.0.1:%u/", port);
         assert(http_client_send(client, &reqs[i], record, &outcomes[i]) == HTTP_CONNECT_OK);
      }
      struct timespec start;
      clock_gettime(CLOCK_MONOTONIC, &start);
      /* Non-blocking: a zero timeout returns at once with everything still pending. */
      assert(http_client_poll(client, 0) == N && elapsed_ms(&start) < 100);
      while (http_client_poll(client, -1) > 0)
      {
      }
      const int64_t took = elapsed_ms(&start);
      assert(took >= 250 && took < 1000);
      for (int i = 0; i < N; i++)
      {
         char expected[16];
         snprintf(expected, sizeof expected, "r%d", i);
         assert(outcome_body(&outcomes[i], expected) && outcomes[i].status == 200);
         assert(served_status(pids[i]) == 0);
      }
      http_client_destroy(client);
   }

   /* A mixed batch on one client: TLS, chunked + trickled, a redirect, refused, unresolvable, timeout. */
   {
      struct HttpClient* client = http_client_create(heap_allocator);
      char u_tls[64], u_chunked[64], u_redirect[64], u_refused[64], u_timeout[64];
      struct Outcome o_tls = {0}, o_chunked = {0}, o_redirect = {0}, o_refused = {0}, o_dns = {0}, o_timeout = {0};

      unsigned tls_port, chunked_port, redirect_port, timeout_port;
      const pid_t tls_pid = serve_tls("GET / HTTP/1.1\r\nHost: localhost:%u\r\n" ORIGIN_TAIL, OK_RESPONSE, &tls_port);
      const pid_t chunked_pid = serve(PLAIN_REQUEST,
         "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n", true, &chunked_port);
      const struct Exchange hops[] = {
         {"GET / HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n" ORIGIN_TAIL, "HTTP/1.1 302 Found\r\nLocation: /there\r\nContent-Length: 0\r\n\r\n", 0},
         {"GET /there HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n" ORIGIN_TAIL, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nthere", 0},
      };
      const pid_t redirect_pid = serve_many(hops, 2, false, &redirect_port);
      const pid_t timeout_pid = serve(PLAIN_REQUEST, NULL, false, &timeout_port);

      /* A port nobody listens on. */
      const int fd = socket(AF_INET, SOCK_STREAM, 0);
      struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
      socklen_t len = sizeof addr;
      assert(bind(fd, (struct sockaddr*)&addr, sizeof addr) == 0 && getsockname(fd, (struct sockaddr*)&addr, &len) == 0);
      close(fd);

      struct HttpRequest r_tls = async_request(u_tls, sizeof u_tls, "https://localhost:%u/", tls_port);
      r_tls.tls = engine;
      const struct HttpRequest r_chunked = async_request(u_chunked, sizeof u_chunked, "http://127.0.0.1:%u/", chunked_port);
      const struct HttpRequest r_redirect = async_request(u_redirect, sizeof u_redirect, "http://127.0.0.1:%u/", redirect_port);
      const struct HttpRequest r_refused = async_request(u_refused, sizeof u_refused, "http://127.0.0.1:%u/", ntohs(addr.sin_port));
      const struct HttpRequest r_dns = http_req_construct_cstr("GET", "http://no-such-host.invalid/", Vec_construct(sizeof(struct HttpHeader), heap_allocator), 3000);
      struct HttpRequest r_timeout = async_request(u_timeout, sizeof u_timeout, "http://127.0.0.1:%u/", timeout_port);
      r_timeout.io_timeout = 100;

      assert(http_client_send(client, &r_tls, record, &o_tls) == HTTP_CONNECT_OK);
      assert(http_client_send(client, &r_chunked, record, &o_chunked) == HTTP_CONNECT_OK);
      assert(http_client_send(client, &r_redirect, record, &o_redirect) == HTTP_CONNECT_OK);
      assert(http_client_send(client, &r_refused, record, &o_refused) == HTTP_CONNECT_OK);
      assert(http_client_send(client, &r_dns, record, &o_dns) == HTTP_CONNECT_OK);
      assert(http_client_send(client, &r_timeout, record, &o_timeout) == HTTP_CONNECT_OK);
      assert(http_client_pending(client) == 6);

      /* Drive it from "our own" event loop. */
      while (http_client_pending(client) > 0)
      {
         struct pollfd fds[8];
         const size_t n = http_client_fds(client, fds, 8);
         assert(n <= 8);
         poll(fds, n, http_client_timeout(client));
         http_client_process(client);
      }

      assert(outcome_body(&o_tls, "ok"));
      assert(outcome_body(&o_chunked, "abcde"));
      assert(outcome_body(&o_redirect, "there"));
      assert(o_refused.called && o_refused.error == HTTP_CONNECT_IO_ERR && o_refused.detail.os_error == ECONNREFUSED);
      assert(o_dns.called && o_dns.error == HTTP_CONNECT_RESOLVE_ERR);
      assert(o_timeout.called && o_timeout.error == HTTP_CONNECT_TIMEOUT_ERR);
      assert(served_status(tls_pid) == 0);
      assert_served(chunked_pid);
      assert_served(redirect_pid);
      assert_served(timeout_pid);
      http_client_destroy(client);
   }

   /* A callback that sends the next request. */
   {
      struct HttpClient* client = http_client_create(heap_allocator);
      char u1[64], u2[64];
      unsigned p1, p2;
      const pid_t pid1 = serve(PLAIN_REQUEST, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst", false, &p1);
      const pid_t pid2 = serve(PLAIN_REQUEST, "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond", false, &p2);
      const struct HttpRequest second = async_request(u2, sizeof u2, "http://127.0.0.1:%u/", p2);
      const struct HttpRequest first = async_request(u1, sizeof u1, "http://127.0.0.1:%u/", p1);
      struct Outcome o2 = {0};
      struct Outcome o1 = {.client = client, .next = &second, .next_outcome = &o2};
      assert(http_client_send(client, &first, record, &o1) == HTTP_CONNECT_OK);
      while (http_client_poll(client, 1000) > 0)
      {
      }
      assert(outcome_body(&o1, "first") && outcome_body(&o2, "second"));
      assert_served(pid1);
      assert_served(pid2);
      http_client_destroy(client);
   }

   /* Destroying the client cancels what's in flight. */
   {
      struct HttpClient* client = http_client_create(heap_allocator);
      char u[64];
      unsigned port;
      const pid_t pid = serve_slow("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 200, &port);
      const struct HttpRequest req = async_request(u, sizeof u, "http://127.0.0.1:%u/", port);
      struct Outcome o = {0};
      assert(http_client_send(client, &req, record, &o) == HTTP_CONNECT_OK);
      assert(http_client_poll(client, 0) == 1);
      http_client_destroy(client);
      assert(o.called && o.error == HTTP_CONNECT_CANCELLED);
      assert(served_status(pid) == 0);
   }

   /* The low-level connection API, and a 100 Continue before the real response. */
   {
      char u[64];
      unsigned port;
      const pid_t pid = serve(PLAIN_REQUEST,
         "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nreal", true, &port);
      const struct HttpRequest req = async_request(u, sizeof u, "http://127.0.0.1:%u/", port);
      struct HttpConnection connection = http_connection_construct(&req, heap_allocator);
      bool done;
      enum HttpConnectionError err;
      int waits = 0;
      while ((err = http_connection_perform(&connection, &done)), !done)
      {
         struct pollfd pfd = http_connection_pollfd(&connection);
         assert(pfd.fd >= 0);
         poll(&pfd, 1, http_connection_timeout(&connection));
         waits++;
      }
      assert(err == HTTP_CONNECT_OK && waits > 0);
      assert(Vec_count(&connection.responses) == 2); /* the 100, then the 200 */
      struct HttpResponse res;
      http_connection_take_response(&connection, &res);
      assert(res.status.code == 200);
      assert_content(&res, "real");
      http_response_destruct(&res);
      http_connection_destruct(&connection);
      assert_served(pid);
   }
}

/* ---- Keep-alive ---- */

/* One accepted connection serving several exchanges in order. response NULL: read the request, then hang up. */
struct ServedConnection
{
   const struct Exchange* exchanges;
   size_t count;
};

/*
   Accepts each connection in turn (TLS if tls) and serves its exchanges.
   Exits 0 iff every request matched and no other connection was opened.
*/
static pid_t serve_connections(const struct ServedConnection* connections, const size_t count, const bool tls, unsigned* port)
{
   const int listener = socket(AF_INET, SOCK_STREAM, 0);
   struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
   socklen_t len = sizeof addr;
   assert(bind(listener, (struct sockaddr*)&addr, sizeof addr) == 0);
   assert(listen(listener, 4) == 0);
   assert(getsockname(listener, (struct sockaddr*)&addr, &len) == 0);
   *port = ntohs(addr.sin_port);
   const pid_t pid = fork();
   assert(pid >= 0);
   if (pid != 0)
   {
      close(listener);
      return pid;
   }
   signal(SIGPIPE, SIG_IGN);
   struct ServerTls t;
   if (tls)
   {
      server_tls_init(&t);
   }
   for (size_t c = 0; c < count; c++)
   {
      struct Stream st = {.depth = 0};
      st.net.fd = accept(listener, NULL, NULL);
      if (tls)
      {
         stream_tls(&st, &t);
      }
      for (size_t e = 0; e < connections[c].count; e++)
      {
         const struct Exchange* x = &connections[c].exchanges[e];
         char expected[1024];
         snprintf(expected, sizeof expected, x->expected_fmt, *port);
         stream_expect_head(&st, expected, "keep-alive request");
         if (x->response_fmt == NULL)
         {
            break;
         }
         char response[1024];
         const int n = snprintf(response, sizeof response, x->response_fmt, *port);
         stream_write(&st, response, (size_t)n);
      }
      while (st.depth > 0)
      {
         mbedtls_ssl_close_notify(&st.ssl[--st.depth]);
      }
      close(st.net.fd);
   }
   /* Reuse means no further connections. */
   struct pollfd pfd = {.fd = listener, .events = POLLIN};
   if (poll(&pfd, 1, 300) != 0)
   {
      fprintf(stderr, "keep-alive server: unexpected extra connection\n");
      _exit(3);
   }
   _exit(0);
}

#define KA_REQUEST(path) "GET " path " HTTP/1.1\r\nHost: %s:%%u\r\n" ORIGIN_TAIL
#define KA_GET(path) "GET " path " HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n" ORIGIN_TAIL

/* GET http://127.0.0.1:port<path> through pool (may be NULL). */
static enum HttpConnectionError ka_get(const unsigned port, const char* path, const char* method,
                                       struct HttpPool* pool, struct HttpResponse* res, struct HttpErrorDetail* detail)
{
   char uri[128];
   snprintf(uri, sizeof uri, "http://127.0.0.1:%u%s", port, path);
   struct HttpRequest req = http_req_construct_cstr(method, uri, Vec_construct(sizeof(struct HttpHeader), heap_allocator), 1000);
   req.io_timeout = 2000;
   req.pool = pool;
   return http_retrieve_response(&req, heap_allocator, res, detail);
}

static void ka_get_ok(const unsigned port, const char* path, struct HttpPool* pool, const char* body)
{
   struct HttpResponse res;
   assert(ka_get(port, path, "GET", pool, &res, NULL) == HTTP_CONNECT_OK);
   assert_content(&res, body);
   http_response_destruct(&res);
}

static void test_keep_alive(const struct TlsEngine* engine)
{
   struct HttpPool pool;
   http_pool_init(&pool, heap_allocator);
   unsigned port;

   /* Three requests, one connection: Content-Length, chunked, and a 204. */
   {
      const struct Exchange x[] = {
         {KA_GET("/1"), "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none", 0},
         {KA_GET("/2"), "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\ntwo\r\n0\r\n\r\n", 0},
         {KA_GET("/3"), "HTTP/1.1 204 No Content\r\n\r\n", 0},
      };
      const struct ServedConnection c[] = {{x, 3}};
      const pid_t pid = serve_connections(c, 1, false, &port);
      ka_get_ok(port, "/1", &pool, "one");
      assert(http_pool_idle(&pool) == 1);
      ka_get_ok(port, "/2", &pool, "two");
      ka_get_ok(port, "/3", &pool, "");
      assert(http_pool_idle(&pool) == 1);
      assert(served_status(pid) == 0);
      http_pool_destruct(&pool);
      http_pool_init(&pool, heap_allocator);
   }

   /* No pool: a same-origin redirect still reuses the connection. */
   {
      const struct Exchange x[] = {
         {KA_GET("/old"), "HTTP/1.1 301 Moved\r\nLocation: /new\r\nContent-Length: 0\r\n\r\n", 0},
         {KA_GET("/new"), "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nnew", 0},
      };
      const struct ServedConnection c[] = {{x, 2}};
      const pid_t pid = serve_connections(c, 1, false, &port);
      ka_get_ok(port, "/old", NULL, "new");
      assert(served_status(pid) == 0);
   }

   /* Not reusable: Connection: close, a body that ends at EOF, HTTP/1.0 without keep-alive, Keep-Alive: timeout=0. */
   {
      const char* const unreusable[] = {
         "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 1\r\n\r\na",
         "HTTP/1.1 200 OK\r\n\r\na",
         "HTTP/1.0 200 OK\r\nContent-Length: 1\r\n\r\na",
         "HTTP/1.1 200 OK\r\nKeep-Alive: timeout=0\r\nContent-Length: 1\r\n\r\na",
      };
      for (size_t i = 0; i < sizeof unreusable / sizeof unreusable[0]; i++)
      {
         const struct Exchange first[] = {{KA_GET("/"), unreusable[i], 0}};
         const struct Exchange second[] = {{KA_GET("/"), "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nb", 0}};
         const struct ServedConnection c[] = {{first, 1}, {second, 1}};
         const pid_t pid = serve_connections(c, 2, false, &port);
         ka_get_ok(port, "/", &pool, "a");
         assert(http_pool_idle(&pool) == 0);
         ka_get_ok(port, "/", &pool, "b");
         assert(served_status(pid) == 0);
         http_pool_destruct(&pool);
         http_pool_init(&pool, heap_allocator);
      }
   }

   /* HTTP/1.0 with Connection: keep-alive is reusable. */
   {
      const struct Exchange x[] = {
         {KA_GET("/"), "HTTP/1.0 200 OK\r\nConnection: Keep-Alive\r\nKeep-Alive: timeout=5, max=10\r\nContent-Length: 1\r\n\r\na", 0},
         {KA_GET("/"), "HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nContent-Length: 1\r\n\r\nb", 0},
      };
      const struct ServedConnection c[] = {{x, 2}};
      const pid_t pid = serve_connections(c, 1, false, &port);
      ka_get_ok(port, "/", &pool, "a");
      ka_get_ok(port, "/", &pool, "b");
      assert(served_status(pid) == 0);
      http_pool_destruct(&pool);
      http_pool_init(&pool, heap_allocator);
   }

   /* An idle connection the server already closed is noticed and replaced. */
   {
      const struct Exchange first[] = {{KA_GET("/"), "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na", 0}};
      const struct Exchange second[] = {{KA_GET("/"), "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nb", 0}};
      const struct ServedConnection c[] = {{first, 1}, {second, 1}};
      const pid_t pid = serve_connections(c, 2, false, &port);
      ka_get_ok(port, "/", &pool, "a");
      usleep(50 * 1000); /* the server has hung up by now */
      ka_get_ok(port, "/", &pool, "b");
      assert(served_status(pid) == 0);
      http_pool_destruct(&pool);
      http_pool_init(&pool, heap_allocator);
   }

   /* The server hangs up only after the request is sent: GET is retried on a new connection... */
   {
      const struct Exchange first[] = {
         {KA_GET("/"), "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na", 0},
         {KA_GET("/"), NULL, 0}};
      const struct Exchange second[] = {{KA_GET("/"), "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nb", 0}};
      const struct ServedConnection c[] = {{first, 2}, {second, 1}};
      const pid_t pid = serve_connections(c, 2, false, &port);
      ka_get_ok(port, "/", &pool, "a");
      ka_get_ok(port, "/", &pool, "b");
      assert(served_status(pid) == 0);
      http_pool_destruct(&pool);
      http_pool_init(&pool, heap_allocator);
   }
   /* ...but POST isn't idempotent, so it isn't. */
   {
      const struct Exchange first[] = {
         {"POST / HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n" ORIGIN_TAIL, "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na", 0},
         {"POST / HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n" ORIGIN_TAIL, NULL, 0}};
      const struct ServedConnection c[] = {{first, 2}};
      const pid_t pid = serve_connections(c, 1, false, &port);
      struct HttpResponse res;
      struct HttpErrorDetail detail;
      assert(ka_get(port, "/", "POST", &pool, &res, NULL) == HTTP_CONNECT_OK);
      http_response_destruct(&res);
      assert(ka_get(port, "/", "POST", &pool, &res, &detail) == HTTP_CONNECT_PROTOCOL_VIOLATION_ERR);
      assert(detail.violation == PROTOCOL_VIOLATION_CRLFCRLF_NOT_FOUND);
      assert(served_status(pid) == 0);
      http_pool_destruct(&pool);
      http_pool_init(&pool, heap_allocator);
   }

   /* Different origins don't share: two servers, two connections, both pooled. */
   {
      const struct Exchange x[] = {{KA_GET("/"), "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na", 0}};
      const struct ServedConnection c[] = {{x, 1}};
      unsigned port2;
      const pid_t pid1 = serve_connections(c, 1, false, &port);
      const pid_t pid2 = serve_connections(c, 1, false, &port2);
      ka_get_ok(port, "/", &pool, "a");
      ka_get_ok(port2, "/", &pool, "a");
      assert(http_pool_idle(&pool) == 2);
      http_pool_destruct(&pool); /* closes both */
      assert(served_status(pid1) == 0 && served_status(pid2) == 0);
      http_pool_init(&pool, heap_allocator);
   }

   /* TLS: the session is reused too (one handshake). The pool's allocator holds its TLS state. */
   {
      char uri[128];
      static char x1[256], x2[256];
      snprintf(x1, sizeof x1, KA_REQUEST("/a"), "localhost");
      snprintf(x2, sizeof x2, KA_REQUEST("/b"), "localhost");
      const struct Exchange x[] = {
         {x1, "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na", 0},
         {x2, "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nb", 0},
      };
      const struct ServedConnection c[] = {{x, 2}};
      const pid_t pid = serve_connections(c, 1, true, &port);
      static _Alignas(16) uint8_t memory[1 << 17];
      for (int i = 0; i < 2; i++)
      {
         /* A fresh arena per request: what's pooled must not live in it. */
         struct Arena arena = arena_construct(memory, sizeof memory);
         snprintf(uri, sizeof uri, "https://localhost:%u/%c", port, 'a' + i);
         struct HttpRequest req = http_req_construct_cstr("GET", uri, Vec_construct(sizeof(struct HttpHeader), arena_allocator(&arena)), 1000);
         req.io_timeout = 2000;
         req.tls = engine;
         req.pool = &pool;
         struct HttpResponse res;
         assert(http_retrieve_response(&req, arena_allocator(&arena), &res, NULL) == HTTP_CONNECT_OK);
         assert(Bytes_writ(&res.content) == 1 && res.content.slice.data[0] == 'a' + i);
         memset(memory, 0xdd, sizeof memory); /* trash the arena */
      }
      assert(http_pool_idle(&pool) == 1);
      http_pool_destruct(&pool);
      assert(served_status(pid) == 0);
      http_pool_init(&pool, heap_allocator);
   }

   /* HttpClient pools by itself: a chained second request reuses the first's connection. */
   {
      const struct Exchange x[] = {
         {KA_GET("/1"), "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst", 0},
         {KA_GET("/2"), "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond", 0},
      };
      const struct ServedConnection c[] = {{x, 2}};
      const pid_t pid = serve_connections(c, 1, false, &port);
      struct HttpClient* client = http_client_create(heap_allocator);
      char u1[64], u2[64];
      const struct HttpRequest second = async_request(u2, sizeof u2, "http://127.0.0.1:%u/2", port);
      const struct HttpRequest first = async_request(u1, sizeof u1, "http://127.0.0.1:%u/1", port);
      struct Outcome o2 = {0};
      struct Outcome o1 = {.client = client, .next = &second, .next_outcome = &o2};
      assert(http_client_send(client, &first, record, &o1) == HTTP_CONNECT_OK);
      while (http_client_poll(client, 1000) > 0)
      {
      }
      assert(outcome_body(&o1, "first") && outcome_body(&o2, "second"));
      http_client_destroy(client);
      assert(served_status(pid) == 0);
   }

   http_pool_destruct(&pool);
}

static void test_tls(void)
{
   /* The engine takes a CA file; write the test cert to one. */
   char ca_path[] = "/tmp/http1.1-test-ca-XXXXXX";
   const int ca_fd = mkstemp(ca_path);
   assert(ca_fd >= 0 && write(ca_fd, TEST_CERT, sizeof TEST_CERT - 1) == (ssize_t)(sizeof TEST_CERT - 1));
   close(ca_fd);
   static struct TlsMbedtls trusted; /* caller-owned: no allocation by the library */
   assert(tls_mbedtls_init(&trusted, ca_path));
   unlink(ca_path);
   const struct TlsEngine engine = tls_mbedtls_engine(&trusted);
   struct TlsMbedtls missing;
   assert(!tls_mbedtls_init(&missing, "/nonexistent/ca.pem"));

   char uri[128];
   struct HttpResponse res;

   /* GET over TLS; Host omits the port only when it's 443. */
   {
      unsigned port;
      const pid_t pid = serve_tls(
         "GET /secure?x=1 HTTP/1.1\r\nHost: localhost:%u\r\nAccept-Encoding: gzip, deflate\r\nConnection: keep-alive\r\n\r\n",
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
         "GET / HTTP/1.1\r\nHost: localhost:%u\r\nAccept-Encoding: gzip, deflate\r\nConnection: keep-alive\r\n\r\n",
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
      struct TlsMbedtls system;
      assert(tls_mbedtls_init(&system, NULL));
      const struct TlsEngine system_engine = tls_mbedtls_engine(&system);
      unsigned port;
      const pid_t pid = serve_tls("", "", &port);
      snprintf(uri, sizeof uri, "https://localhost:%u/", port);
      struct HttpRequest req = http_req_construct_cstr("GET", uri, Vec_construct(sizeof(struct HttpHeader), heap_allocator), 1000);
      req.io_timeout = 2000;
      req.tls = &system_engine;
      assert(http_retrieve_response(&req, heap_allocator, &res, NULL) == HTTP_CONNECT_TLS_VERIFY_ERR);
      assert(served_status(pid) == 2);
      tls_mbedtls_destruct(&system);
   }

   /* http -> https redirect. */
   {
      unsigned tls_port;
      const pid_t tls_pid = serve_tls(
         "GET /upgraded HTTP/1.1\r\nHost: localhost:%u\r\nAccept-Encoding: gzip, deflate\r\nConnection: keep-alive\r\n\r\n",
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

   test_proxies(&engine);
   test_async(&engine);
   test_keep_alive(&engine);
   tls_mbedtls_destruct(&trusted);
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
   mbedtls_psa_crypto_free();
   puts("all tests passed");
   return 0;
}
