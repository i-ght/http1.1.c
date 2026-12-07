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

/*
   Forks a loopback server that accepts one connection, checks the request
   equals expected_fmt (with %u = port), then sends response (one byte at a
   time if trickle) and closes. Exits 0 iff the request matched.
*/
static pid_t serve(const char* expected_fmt, const char* response, bool trickle, unsigned* port)
{
   const int listener = socket(AF_INET, SOCK_STREAM, 0);
   struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
   socklen_t len = sizeof addr;
   assert(bind(listener, (struct sockaddr*)&addr, sizeof addr) == 0);
   assert(listen(listener, 1) == 0);
   assert(getsockname(listener, (struct sockaddr*)&addr, &len) == 0);
   *port = ntohs(addr.sin_port);

   char expected[1024];
   snprintf(expected, sizeof expected, expected_fmt, *port);

   const pid_t pid = fork();
   assert(pid >= 0);
   if (pid == 0)
   {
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
      _exit(strcmp(request, expected) == 0 ? 0 : 1);
   }
   close(listener);
   return pid;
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

   /* Not http://. */
   {
      const struct HttpRequest req = http_req_construct_cstr("GET", "https://example.com/", Vec_construct(sizeof(struct HttpHeader), heap_allocator), 1000);
      struct HttpResponse res;
      assert(http_retrieve_response(&req, heap_allocator, &res, NULL) == HTTP_CONNECT_URI_ERR);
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

int main(void)
{
   test_status_line();
   test_http();
   test_uri();
   test_bytes(heap_allocator);
   test_vec(heap_allocator);
   test_arena();
   puts("all tests passed");
   return 0;
}
