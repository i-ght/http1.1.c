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