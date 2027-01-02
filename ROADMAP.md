# Roadmap

| Milestone | Scope |
| --- | --- |
| `v0.1.0-alpha.1` | First public alpha with strict coverage reporting, verified Linux builds and documented limitations |
| `v0.1.0` | Verified cross-platform distribution, repeatable installation and upgrades, an artifact walkthrough, and advisory CI |
| `v0.2.0` | Clearer terminal reports, direct local container sources and configurable policies |
| `v0.3.0` | A broader public detection corpus across libraries, compilers and architectures |
| `v0.4.0` | Extended firmware support and bounded memory usage |
| `v0.5.0` | Verified interoperability with Dependency-Track, CBOMkit and CI consumers |
| `v0.6.0` | Parser hardening, performance and stability |
| `v0.9.0` | Release candidate, feature freeze and independent review |
| `v1.0.0` | Stable CLI contract, documented compatibility and production release |

## First contributions

- Add an mbedTLS SHA-256 fixture to the detection benchmark with a documented build recipe and expected evidence.
- Exercise the release archive on a fresh machine. Record the platform, installation steps and result.
- Add a small ELF, PE or Mach-O fixture made from source and document which symbols the scanner should report.

Read the [contribution guide](CONTRIBUTING.md) and the [benchmark instructions](docs/BENCHMARKS.md) before submitting a fixture.
