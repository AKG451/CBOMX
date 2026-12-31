# Limitations

CBOMx is in alpha. It reports evidence found in compiled artifacts. For example, a defined symbol can show that an implementation is present in the shipped bytes. Runtime usage depends on configuration, linked dependencies and providers.

- Stripping, inlining, obfuscation and encryption can hide implementations. Shared signatures can be ambiguous at the algorithm or parameter-set level.
- OIDs are algorithm references. They appear in the inventory and can be included in policy with `--include-identifier-references`.
- CBOMx inspects the selected supported inputs. A complete scan means the scanner reported no coverage failure for its selected scope. Empty and symlink-only directories are unsupported.
- Docker and OCI input is currently archive-based. An effective filesystem scan applies layer whiteouts. Use `--all-layers` to inspect distributed layers independently.
- Large inputs and compressed layers can use substantial memory. Archive and firmware parsing enforce format-specific limits.
- CycloneDX 1.6 and 1.7 are validated against official schemas. CycloneDX 2.0 is a preview. Dependency-Track and CBOMkit interoperability still needs end-to-end verification.
- Policy reports aid inventory, triage and migration planning. Compliance conclusions also depend on deployment and organization-specific requirements.

See the [evidence classifications](docs/DETECTION_COVERAGE.md) and the [measured test corpus](docs/BENCHMARKS.md).
