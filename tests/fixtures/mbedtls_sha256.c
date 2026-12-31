#include <mbedtls/sha256.h>
#include <mbedtls/version.h>

#if MBEDTLS_VERSION_MAJOR < 3
#define sha256_starts mbedtls_sha256_starts_ret
#define sha256_finish mbedtls_sha256_finish_ret
#else
#define sha256_starts mbedtls_sha256_starts
#define sha256_finish mbedtls_sha256_finish
#endif

int main(void) {
    mbedtls_sha256_context context;
    unsigned char digest[32];
    mbedtls_sha256_init(&context);
    const int failed = sha256_starts(&context, 0) != 0 || sha256_finish(&context, digest) != 0;
    mbedtls_sha256_free(&context);
    return failed;
}
