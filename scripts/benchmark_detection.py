#!/usr/bin/env python3
"""Compile Linux/OpenSSL detection fixtures and report measured fixture coverage."""

import argparse
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

SHA1_FIXTURE = """
#include <openssl/sha.h>
int main(void) {
    unsigned char digest[SHA_DIGEST_LENGTH];
    return SHA1((const unsigned char *)"abc", 3, digest) == 0;
}
"""

OID_FIXTURE = """
#include <stdio.h>
int main(void) {
    puts("1.2.840.113549.1.1.1");
    puts("1.3.14.3.2.26");
    puts("2.16.840.1.101.3.4.4.2");
    return 0;
}
"""

PQC_CONTROL = """
#include <openssl/evp.h>
int main(void) {
    EVP_KEM *kem = EVP_KEM_fetch(0, "RSA", 0);
    EVP_KEM_free(kem);
    return 0;
}
"""

TARGET_IDS = {"SHA-1", "RSA", "ML-KEM", "ML-KEM-768"}
PQC_IDS = {"ML-KEM-768", "ML-DSA-65", "SLH-DSA-SHA2-128s"}


def scan(scanner: Path, artifact: Path, measured: set[str]) -> set[str]:
    output = subprocess.check_output([scanner, "scan", artifact, "--strict", "--quiet"])
    findings = set()
    for component in json.loads(output)["components"]:
        props = {p["name"]: p["value"] for p in component.get("properties", [])}
        if props.get("bin-cbom:reference-only") != "true" and "bin-cbom:asset-id" in props:
            findings.add(props["bin-cbom:asset-id"])
    return findings & measured


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scanner", type=Path, default=Path("build/cbomx"))
    parser.add_argument("--cc", action="append", help="C compiler to exercise (repeatable)")
    parser.add_argument("--lto", action="store_true", help="Also compile and link an LTO variant")
    parser.add_argument("--pqc-library", type=Path,
                        help="Minimal liboqs archive containing the three documented PQC variants")
    parser.add_argument("--require-perfect", action="store_true", help="Fail on an incorrect result")
    args = parser.parse_args()

    scanner = args.scanner.resolve()
    rows = []
    with tempfile.TemporaryDirectory(prefix="cbomx-detection-") as directory:
        work = Path(directory)
        for cc in args.cc or ["cc"]:
            for mode, source, expected, flags in [
                ("sha1/dynamic", SHA1_FIXTURE, {"SHA-1"}, ["-lcrypto"]),
                ("sha1/static-libcrypto", SHA1_FIXTURE, {"SHA-1"},
                 ["-Wl,-Bstatic", "-lcrypto", "-Wl,-Bdynamic"]),
                ("oid-only", OID_FIXTURE, set(), []),
                ("generic-kem", PQC_CONTROL, set(), ["-lcrypto"]),
            ]:
                # Static OpenSSL can pull in unrelated implementations through its
                # provider and initialization code. Measure SHA-1 alone in this case.
                measured = {"SHA-1"} if mode.startswith("sha1/") else TARGET_IDS
                settings = [("-O0",), ("-O2",)]
                if args.lto:
                    settings.append(("-O2", "-flto"))
                for options in settings:
                    source_file = work / "fixture.c"
                    executable = work / "fixture"
                    stripped = work / "stripped"
                    source_file.write_text(source, encoding="utf-8")
                    subprocess.run([cc, *options, source_file, "-o", executable, *flags], check=True)
                    shutil.copyfile(executable, stripped)
                    subprocess.run(["strip", stripped], check=True)
                    for artifact in (executable, stripped):
                        observed = scan(scanner, artifact, measured)
                        rows.append({
                            "compiler": cc,
                            "fixture": mode,
                            "flags": list(options),
                            "stripped": artifact == stripped,
                            "expected": sorted(expected),
                            "observed": sorted(observed),
                        })

    if args.pqc_library:
        rows.append({
            "fixture": "liboqs/minimal",
            "expected": sorted(PQC_IDS),
            "observed": sorted(scan(scanner, args.pqc_library.resolve(), PQC_IDS)),
        })

    tp = fp = fn = 0
    for row in rows:
        expected = set(row["expected"])
        observed = set(row["observed"])
        tp += len(expected & observed)
        fp += len(observed - expected)
        fn += len(expected - observed)
    print(json.dumps({
        "cases": rows,
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
    }, indent=2))
    return int(args.require_perfect and (fp > 0 or fn > 0))


if __name__ == "__main__":
    raise SystemExit(main())
