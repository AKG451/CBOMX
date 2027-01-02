# Contributing to `cbomx`

Thank you for your interest in contributing to `cbomx`! Contributions of bug fixes, parser improvements, cryptographic signatures/OIDs, policy rules, documentation, and tests are welcome.

## Find a first contribution

- [Test a published release](https://github.com/node451/CBOMX/releases) on a platform you use. In an [release feedback issue](https://github.com/node451/CBOMX/issues/new?template=alpha_feedback.yml), include the exact version, OS and architecture, checksum result, command, exit code, and scan coverage.
- [Try the OpenSSL walkthrough](docs/DEMO.md) or the [advisory CI workflow](docs/CI_QUICKSTART.md) and report where setup or interpretation could be clearer.
- Look for [good first issues](https://github.com/node451/CBOMX/labels/good%20first%20issue) or add a source-built fixture to the [detection matrix](docs/BENCHMARKS.md).

For a detection report, include the artifact's version and build flags when available. Share the expected asset and the evidence that supports it, such as a public import or the source of a fixture. Use public artifacts, redacted reports, or small fixtures you can share. Report vulnerabilities privately via the [security policy](SECURITY.md).

## Submit a pull request

1. Fork the repository and start a branch from current `main`.
2. Make a focused change. Include a regression test for a bug fix and update examples when CLI behavior changes.
3. Sign off each commit with `git commit -s` under the [Developer Certificate of Origin](https://developercertificate.org/).
4. Open a pull request against `main`. Describe how to reproduce the behavior, link the relevant issue, and list the checks you ran.

For new detection fixtures, include the source and exact build command. Record where the expected evidence comes from and add a negative control when a pattern could match unrelated data. Keep algorithm identifiers, imported dependencies, and implementation evidence distinct.

For workflow changes, run `actionlint .github/workflows/*.yml examples/github-actions/*.yml` if you have actionlint installed.

## Development Prerequisites

### Core Build Requirements
- **C++20 compiler**: `g++ >= 11`, `clang++ >= 14`, or MSVC 2022 (`cl` with `/std:c++20`)
- **CMake**: `>= 3.20`
- **Build tool**: `ninja` (recommended) or `make` / MSBuild
- **Required libraries**:
  - `nlohmann_json` (`>= 3.9`)
  - `zlib`
- **Optional (recommended) compression & test libraries**:
  - `libzstd` (for `.tar.zst` OCI layers and zstd-compressed SquashFS/streams)
  - `liblzma` / `xz` (for `.tar.xz` layers and xz-compressed SquashFS/streams)
  - `Catch2` (`v2.13+`; fetched automatically via CMake if not installed locally)

### Optional Validation Tooling
- `python3` with `jsonschema>=4.18`, `referencing`, and `PyYAML` for validating generated CycloneDX `1.6` / `1.7` outputs (`scripts/validate_cbom.py`) and GitHub workflow/template YAML files.

## Building and Testing Locally

### Ubuntu / Debian
```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build nlohmann-json3-dev \
  zlib1g-dev libzstd-dev liblzma-dev catch2

cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build
ctest --test-dir build --output-on-failure
```

### macOS (Homebrew)
```bash
brew install cmake ninja nlohmann-json zlib zstd xz

cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build
ctest --test-dir build --output-on-failure
```

### Windows (MSVC + vcpkg)
```powershell
vcpkg install nlohmann-json:x64-windows zlib:x64-windows zstd:x64-windows liblzma:x64-windows
cmake -S . -B build -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake"
cmake --build build --config RelWithDebInfo
ctest --test-dir build -C RelWithDebInfo --output-on-failure
```

### Sanitizers and Static Builds

Run with AddressSanitizer + UndefinedBehaviorSanitizer during development (especially when touching binary/container/firmware parsers):

```bash
cmake -S . -B build-asan -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_CXX_COMPILER=clang++ \
  -DBIN_CBOM_ENABLE_SANITIZERS=ON
cmake --build build-asan
ctest --test-dir build-asan --output-on-failure
```

Test a static Linux release build (`BIN_CBOM_STATIC_LINK=ON`):

```bash
cmake -S . -B build-static -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DBIN_CBOM_STATIC_LINK=ON \
  -DBIN_CBOM_BUILD_TESTS=OFF
cmake --build build-static
```

## Coding Standards & Architecture Rules

1. **C++20 Standard & Warnings**:
   - All C++ code targets ISO C++20 (`CMAKE_CXX_STANDARD 20`, `CMAKE_CXX_EXTENSIONS OFF`).
   - Code must compile cleanly without warnings under `-Wall -Wextra -Wpedantic` (and `-Wshadow -Wconversion -Wsign-conversion -Werror=return-type` on GCC/Clang; `/W4 /permissive-` on MSVC).
2. **Bounds-Checked Parsing**:
   - Never trust offsets, sizes, string lengths, or counts read from binaries, archives, SquashFS filesystems, X.509 certificates, or firmware blobs.
   - Use `std::span<const uint8_t>` and `ByteReader` bounds-checked helpers (`check_overflow`, explicit range checks) for all binary parsing.
   - Enforce decompression and container size limits (`..` path traversal sanitization, size ceilings) to prevent zip-bomb / DoS issues.
3. **Zero External Runtime Dependencies**:
   - Binary/archive parsing, ASN.1 X.509 parsing, SquashFS extraction, SHA-256 hashing, and UUID generation must remain pure C++ without shelling out to external tools at runtime (`objdump`, `openssl`, `unsquashfs`, `docker`, etc.).
4. **Preserve CLI & Policy Compatibility**:
   - Maintain existing defaults (`--spec 1.7`, `--policy all`) and documented exit codes (`0` pass, `1` CLI/usage/I/O/parse error, `2` `--fail-on-broken`, `3` `--fail-on-quantum-vulnerable`).
   - Keep `CycloneDxWriter` outputs compliant with the official CycloneDX `1.6` and `1.7` (ECMA-424) JSON schemas.
5. **Tests**:
   - Every new parser rule, scanner signature, waiver/baseline edge case, or bug fix must include focused Catch2 tests under `tests/`.
   - Ensure tests are portable across Linux, macOS, and Windows (avoid POSIX-only shell assumptions or host-OS-specific `/usr/bin/openssl` format assumptions).

## Pull Request Checklist

Before opening a pull request, verify:

- [ ] Code builds cleanly with `-Wall -Wextra -Wpedantic` (`RelWithDebInfo` or `Release`).
- [ ] All unit and integration tests pass via `ctest --test-dir build --output-on-failure`.
- [ ] Parser/scanner changes pass under `-DBIN_CBOM_ENABLE_SANITIZERS=ON` (ASan + UBSan) where supported.
- [ ] CycloneDX output changes pass `scripts/validate_cbom.py` against CycloneDX `1.6` and `1.7` schemas.
- [ ] Documentation (`README.md`, `docs/`, `CHANGELOG.md`) is updated for user-facing CLI, schema, or policy changes.
- [ ] No temporary build artifacts, test outputs, or editor files are staged in the commit.

## Licensing & Contribution Terms

`cbomx` is licensed under the **Apache License, Version 2.0** (see [LICENSE](LICENSE)).

By submitting a pull request or contribution to this repository, you agree to the terms of Section 5 (*Submission of Contributions*) of the Apache License 2.0: your contribution is intentionally submitted for inclusion in the work under the terms and conditions of the Apache License 2.0, without any additional terms or conditions, and you represent that you have the right to grant those rights.
