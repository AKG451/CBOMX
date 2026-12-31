# Reproducing the detection matrix

On Linux, install a C compiler, binutils and OpenSSL 3 development headers with the static archive available. Build CBOMx and run the matrix.

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
python3 scripts/benchmark_detection.py --cc gcc --cc clang --lto
```

The matrix checks SHA-1 in programs linked dynamically or statically to OpenSSL. It runs each artifact before and after stripping symbols at two optimization levels, and optionally with link-time optimization. Its negative controls contain ordinary OID strings or a generic OpenSSL KEM API call. The compiler, flags, linking mode and expected and observed findings are recorded in JSON.

Precision and recall describe only the listed fixture and algorithm pairs. Statically linked libcrypto may pull in other implementations through its provider code. Only SHA-1 is scored in those positive fixtures. To fail on any miss or false positive on a known toolchain, add `--require-perfect`.

Install the mbedTLS development package (`libmbedtls-dev` on Ubuntu) to add the [mbedTLS SHA-256 fixture](../tests/fixtures/mbedtls_sha256.c).

```sh
python3 scripts/benchmark_detection.py --cc gcc --cc clang --lto --mbedtls --require-perfect
```

This fixture links to shared `libmbedcrypto` and hashes an empty message. Each variant must report SHA-256 with `external-dependency` evidence before and after stripping. The JSON rows record the expected evidence alongside the expected and observed asset IDs.

The compiler matrix uses the installed OpenSSL libraries. To include real ML-KEM, ML-DSA, and SLH-DSA artifacts, build the tagged [liboqs 0.16.0](https://github.com/open-quantum-safe/liboqs/releases/tag/0.16.0) source and pass the resulting static archive to the benchmark.

```sh
cmake -S /path/to/liboqs -B /tmp/cbomx-oqs -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF \
  '-DOQS_MINIMAL_BUILD=KEM_ml_kem_768;SIG_ml_dsa_65;SIG_slh_dsa_pure_sha2_128s'
cmake --build /tmp/cbomx-oqs
python3 scripts/benchmark_detection.py --pqc-library /tmp/cbomx-oqs/lib/liboqs.a
```

For timing, record wall time and peak memory from the same release build and capture artifact size, architecture, CPU count, and compression type. On Linux, for example:

```sh
/usr/bin/time -f '%e seconds, %M KiB peak RSS' build/cbomx scan image.tar --strict --quiet -o /tmp/image.cbom.json
```

The published matrix should expand to more libraries, architectures and compiler configurations before it is used to set production precision or recall targets.

## Local results

On Ubuntu 22.04 x86-64, GCC 11.4 and Clang 14 exercised 48 executable variants using OpenSSL 3.0.2. A liboqs 0.16.0 static archive supplied three additional PQC checks as one artifact. The 49 artifact cases yielded 27 true-positive detections, zero false positives, and zero false negatives on the selected algorithm pairs.

A static Linux Release build scanned a 500 MiB zero-filled firmware fixture in 3.47 seconds with 517,888 KiB peak RSS on an AMD Ryzen 7 7840HS host with 16 logical CPUs. This is one local run on a synthetic input.

## Windows PE fixture

A Windows build with `BIN_CBOM_BUILD_TESTS=ON` compiles the [CNG PBKDF2 fixture](../tests/fixtures/windows_cng_pbkdf2.cpp) with the project compiler and links it to `bcrypt`. CTest runs the program and checks that scanning its PE executable reports `PBKDF2` from the `BCryptDeriveKeyPBKDF2` import as `external-dependency` evidence.

```powershell
cmake --build build --config RelWithDebInfo
ctest --test-dir build -C RelWithDebInfo --output-on-failure
```
