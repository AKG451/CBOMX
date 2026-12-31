## Summary

<!-- Describe what this pull request changes and why. -->

## Related Issue

<!-- Link any related issue, e.g., Fixes #123 -->

## Type of Change

- [ ] Bug fix (non-breaking change addressing an issue)
- [ ] New feature (non-breaking change adding functionality)
- [ ] Breaking change (CLI flags, exit codes, or output schema change)
- [ ] Documentation / governance / CI update

## Verification

Describe how you verified these changes:

- [ ] Built cleanly with `-Wall -Wextra -Wpedantic` (and `-Wshadow -Wconversion -Wsign-conversion` where supported)
- [ ] Passed unit and integration tests (`ctest --test-dir build --output-on-failure`)
- [ ] Verified under sanitizers (`-DBIN_CBOM_ENABLE_SANITIZERS=ON`, if touching C++ parsers/scanners)
- [ ] Validated CycloneDX `1.6` / `1.7` schema conformance (`scripts/validate_cbom.py`, if touching CBOM output)

## Checklist

- [ ] My changes follow the project's C++20 coding and bounds-checking conventions (`std::span` / `ByteReader`)
- [ ] I have added or updated Catch2 tests covering the new behavior or bug fix
- [ ] I have updated `README.md`, `docs/`, or `CHANGELOG.md` where appropriate
- [ ] My contribution is submitted under the terms of the Apache License 2.0 (`LICENSE`)
