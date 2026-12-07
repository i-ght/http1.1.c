#include <stdio.h>

#include "uri.h"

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
   
   return 0;
}

/* TODO:
structure files:
tests in code.c. code.c in tests folder
.c files n src folder
.h files include folder


Create Tests for bytes, vec

finish URI RFC impl
return URI struct instead of components. (components is internal)
finish test code for URI

VEC BYTES: No realloc? Arena plugin?

ignore auto redirect for now
ignore chunked transfer encoding now

for now, lets not focus on anything too complicated and just focus on getting a GET request down.

TLS Plugin
*/