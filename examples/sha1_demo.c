#include <openssl/sha.h>

int main(void) {
    unsigned char digest[SHA_DIGEST_LENGTH];
    return SHA1((const unsigned char *)"CBOMx demo", 10, digest) == NULL;
}
