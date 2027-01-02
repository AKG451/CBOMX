# Working on CBOMx

Read [CONTRIBUTING.md](CONTRIBUTING.md) for builds, tests, signed-off commits, and pull requests. Follow [SECURITY.md](SECURITY.md) for private vulnerability reports.

## Repository map

- `src/cli/main.cpp` handles CLI options, output formats, and exit codes.
- `src/parsers/`, `src/scanners/`, and `src/containers/` inspect artifacts and record evidence.
- `src/cbom/` builds inventories and evaluates policy.
- `tests/` holds Catch2 regressions and source-built fixtures. `examples/` holds user-facing reports and workflows.
- `action.yml` is the public composite action. `.github/workflows/release.yml` builds, verifies, and publishes the packaged targets.

## Changes and verification

- Keep changes scoped to the issue. Reuse existing parsers, evidence types, and writer APIs where they fit.
- Use `ByteReader` and bounded spans for untrusted bytes. Preserve archive and firmware size limits and keep platform-independent code portable across GCC, Clang, and MSVC.
- Preserve documented defaults and exit codes unless the change explicitly updates the CLI contract. Keep imported symbols, defined symbols, identifiers, and protocol markers distinct. Coverage describes inspection of the selected input. Runtime activation requires deployment evidence.
- Add a fixture for new detection behavior with source, build flags, and expected evidence. Add a negative control for ambiguous patterns. Use public or synthetic inputs.
- Run CMake, the build, and CTest using the commands in [CONTRIBUTING.md](CONTRIBUTING.md). Run sanitizers for parser and scanner changes. For CycloneDX output changes, run `scripts/validate_cbom.py` against the official 1.6 and 1.7 schemas.
- Before preparing a tag, match it to `CBOMX_VERSION` in `CMakeLists.txt`. Update the changelog and verify pinned Action examples and release links. Publish through the existing release workflow so users receive checksums and signatures.
