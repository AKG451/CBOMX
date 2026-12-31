#include <windows.h>
#include <bcrypt.h>

int main() {
  BCRYPT_ALG_HANDLE provider = nullptr;
  if (BCryptOpenAlgorithmProvider(&provider, BCRYPT_SHA256_ALGORITHM, nullptr,
                                  BCRYPT_ALG_HANDLE_HMAC_FLAG) < 0) {
    return 1;
  }

  UCHAR password[] = {'t', 'e', 's', 't'};
  UCHAR salt[] = {'f', 'i', 'x', 't', 'u', 'r', 'e'};
  UCHAR derived_key[32];
  const auto status = BCryptDeriveKeyPBKDF2(provider, password, sizeof(password), salt, sizeof(salt),
                                            1000, derived_key, sizeof(derived_key), 0);
  const auto close_status = BCryptCloseAlgorithmProvider(provider, 0);
  return status < 0 || close_status < 0;
}
