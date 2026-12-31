# Detection coverage

| Evidence | What CBOMx records | Default policy behavior |
| --- | --- | --- |
| ASCII OID | Text naming an algorithm | Inventory only |
| DER OID | Encoded algorithm identifier | Inventory only |
| Data symbol | Algorithm name attached to an ELF data object | Inventory only |
| Imported symbol | Algorithm-specific API dependency | Evaluated by algorithm policy |
| Defined symbol | Algorithm-specific definition in the artifact | Evaluated by algorithm policy |
| Recognized constants | Possible embedded implementation | Evaluated by algorithm policy |
| Parsed certificate | Identifiers and parameters read from an X.509 certificate | Evaluated by certificate and algorithm policy |
| Protocol marker | Recognized version or cipher suite | Evaluated by protocol policy |

CBOMx keeps the evidence method, confidence and location for each occurrence. A name in an algorithm registry, a generic crypto API, and a runtime-loaded provider can each appear in a binary without showing which cryptographic operation the process executes. The PQC presence flag in CBOMx-generated reports uses defined algorithm-specific symbols or parsed certificate evidence. Matching a constant table or importing a PQC function contributes evidence to the CBOM.

Confidence measures the strength of a match within its evidence type. A high-confidence DER OID remains an identifier. Use `--include-identifier-references` when identifiers should trigger policy. Certificate parsing preserves unknown named-curve OIDs. CBOMx recognizes secp192r1 as weak and leaves unsupported algorithm or curve values in namespaced properties when a CycloneDX enum value is unavailable.

Repeat `--policy-evidence` to allow specific evidence kinds in policy. The accepted values are `defined-symbol`, `external-dependency`, `implementation-signature`, `certificate-parameters`, `embedded-key-material`, `protocol-marker`, `encoded-identifier`, `ascii-identifier` and `data-symbol`. When supplied, this selection replaces the default behavior.

## Scope of coverage

- `complete` means the selected, supported scan paths reported no coverage failures. Static analysis still has blind spots, including stripped or inlined implementations without matching signatures, obfuscated or encrypted code, runtime configuration and providers, and code loaded from outside the target.
- `partial` means a known part of the scan could not be inspected. Examples include missing layers, unreadable files, invalid archive data, and size limits.
- `unsupported` means the target format had no applicable scanner. Directory scans skip ordinary unsupported files and symlinks. Container scans target executables, static libraries, and recognized certificate or key files.

Docker and OCI tarballs are supported. Use platform selection to scope the inventory. The default scan reconstructs each effective filesystem by applying whiteouts. `--all-layers` inspects each layer independently. Archive handling has limits on decompression and nesting, and in-memory scans can use substantial RAM with compressed containers. Some algorithms share constants, so a constant match can be ambiguous at the family or parameter-set level. Image authenticity and runtime configuration are outside this scan.

The policy profiles report inventory and migration signals. Applying organizational or regulatory policy also requires context about deployment, key ownership, configuration and applicability. The CLI checks the input structure required for policy evaluation. Use the pinned schema validator for full CycloneDX 1.6 and 1.7 validation.

## Release verification

Local release verification covers Linux x86-64. The workflows define Linux ARM64, macOS ARM64 and Intel, and Windows AMD64 builds. Expanded cross-platform benchmarks, a versioned and verified Homebrew release, consumer interoperability with Dependency-Track and CBOMkit, and independent security review are production-release work.
