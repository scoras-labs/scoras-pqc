#include <string.h>

#include "digests.h"

void cache_tag(const char *path, unsigned char *out)
{
    MD5((const unsigned char *)path, strlen(path), out);
}
