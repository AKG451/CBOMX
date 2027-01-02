# Inventory cryptography in a shipped OpenSSL executable

This walkthrough uses `/usr/bin/openssl` from Ubuntu 22.04 x86-64, package
`openssl 3.0.2-0ubuntu1.31`. CBOMx analyzes the installed ELF executable
and exports the cryptographic evidence it finds. Other OpenSSL builds can
produce different findings.

## Generate both reports

Download the matching [CBOMx release archive](https://github.com/node451/CBOMX/releases),
verify its checksum using `SHA256SUMS`, and extract it. Run these commands from
the directory containing `cbomx` on Ubuntu. `readelf` comes from `binutils`.

```sh
dpkg-query -W openssl
./cbomx scan /usr/bin/openssl --strict --format both \
  -o openssl.cbom.json --sarif openssl.sarif
```

The example scan exited `0`, reported complete coverage, and inventoried 15
cryptographic assets. Download the captured [CycloneDX 1.7 CBOM](../examples/openssl-inventory.cbom.json)
and [SARIF report](../examples/openssl-inventory.sarif). The terminal summary
appears on stderr with `--format both`.

## Follow the evidence

Find each asset in the CBOM and inspect `evidence.occurrences[].additionalContext`.
The selected results span symmetric encryption, hashing, key derivation,
public-key cryptography, and protocols.

| Finding | Evidence in the executable |
| --- | --- |
| AES-256-CBC | Imported `EVP_aes_256_cbc` |
| SHA-256 | Imported `EVP_sha256` |
| SHA-1 | Imported `EVP_sha1` and a deprecated-crypto policy finding |
| PBKDF2 | Imported `PKCS5_PBKDF2_HMAC` |
| RSA | Imported `PEM_write_bio_RSA_PUBKEY` |
| TLS | Imported `SSL_CTX_new` and other TLS context APIs |
| TLS 1.3 | `TLSv1.3` marker in `.rodata` |

Check the imports independently with `readelf`. `UND` means the executable
references a definition provided by a dependency.

```sh
readelf --dyn-syms --wide /usr/bin/openssl | \
  grep -E 'UND.*(EVP_aes_256_cbc|EVP_sha256|EVP_sha1|PKCS5_PBKDF2_HMAC|PEM_write_bio_RSA_PUBKEY|SSL_CTX_new)@'
readelf -p .rodata /usr/bin/openssl | grep -F 'TLSv1.3'
```

The SARIF report includes the rule ID `CRYPTO-DEPRECATED-001` for SHA-1 and
a migration finding for RSA. Protocol strings show which markers occur in the
binary. Use the deployed service configuration to confirm which versions it
enables. See [what each evidence type means](DETECTION_COVERAGE.md).

To try the policy gate on the saved CBOM, run the following command. The captured
example exits `2` because it contains deprecated cryptography.

```sh
./cbomx check openssl.cbom.json --strict --fail-on-broken
```

## Add certificate and post-quantum evidence

For a certificate example, generate a short-lived local test certificate and scan
the public certificate file. The accompanying private key is temporary and stays
outside the scan input.

```sh
demo_dir=$(mktemp -d)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -nodes -sha256 -days 1 -subj '/CN=cbomx-demo.example' \
  -keyout "$demo_dir/key.pem" -out "$demo_dir/cert.pem"
./cbomx scan "$demo_dir/cert.pem" --strict --format both -o certificate.cbom.json
openssl x509 -in "$demo_dir/cert.pem" -noout -subject -text
rm -f "$demo_dir/key.pem" "$demo_dir/cert.pem"
rmdir "$demo_dir"
```

For actual PQC implementations, follow the [pinned liboqs build in the benchmark
guide](BENCHMARKS.md#reproducing-the-detection-matrix) and scan its compiled archive.
The documented CI fixture verifies ML-KEM-768, ML-DSA-65, and SLH-DSA-SHA2-128s.

```sh
./cbomx scan /tmp/cbomx-oqs/lib/liboqs.a --strict --format both \
  -o liboqs.cbom.json --sarif liboqs.sarif
```

Use the [GitHub Actions guide](CI_QUICKSTART.md) to run the same workflow on your
own build artifact or container archive.
