#!/usr/bin/env python3
"""Official CycloneDX 1.6 / 1.7 CBOM JSON schema validator for cbomx."""

from __future__ import annotations

import argparse
import datetime as dt
import inspect
import json
import os
import re
import sys
import tempfile
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

SCHEMA_REVISION = "52dc6af1178c975df9b4e880ed34fee682daa7de"
SCHEMA_BASE_URL = (
    f"https://raw.githubusercontent.com/CycloneDX/specification/{SCHEMA_REVISION}/schema"
)

CORE_SCHEMAS_BY_SPEC = {
    "1.6": (
        "bom-1.6.schema.json",
        "spdx.schema.json",
        "jsf-0.82.schema.json",
    ),
    "1.7": (
        "bom-1.7.schema.json",
        "cryptography-defs.schema.json",
        "spdx.schema.json",
        "jsf-0.82.schema.json",
    ),
}

UUID_URN_RE = re.compile(
    r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
RFC3339_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})$"
)
HEX_HASH_RE = re.compile(r"^[a-fA-F0-9]+$")
HASH_ALG_LENGTHS = {
    "MD5": 32,
    "SHA-1": 40,
    "SHA-256": 64,
    "SHA-384": 96,
    "SHA-512": 128,
    "SHA3-256": 64,
    "SHA3-384": 96,
    "SHA3-512": 128,
}


def is_valid_rfc3339_datetime(value: str) -> bool:
    if not isinstance(value, str) or not RFC3339_RE.match(value):
        return False
    norm = value[:-1] + "+00:00" if value[-1] in ("Z", "z") else value
    try:
        dt.datetime.fromisoformat(norm)
        return True
    except ValueError:
        return False


def build_format_checker() -> Any:
    import jsonschema

    checker = jsonschema.FormatChecker()
    if "date-time" not in checker.checkers:

        @checker.checks("date-time", ValueError)
        def _check_datetime(instance: object) -> bool:
            if not isinstance(instance, str):
                return True
            return is_valid_rfc3339_datetime(instance)

    return checker


def collect_referenced_schema_files(schema_obj: Any, found: set[str]) -> None:
    if isinstance(schema_obj, dict):
        ref = schema_obj.get("$ref")
        if isinstance(ref, str):
            base = ref.split("#", 1)[0]
            if base:
                parsed = urlparse(base)
                name = Path(parsed.path if parsed.scheme else base).name
                if name.endswith(".schema.json"):
                    found.add(name)
        for val in schema_obj.values():
            collect_referenced_schema_files(val, found)
    elif isinstance(schema_obj, list):
        for item in schema_obj:
            collect_referenced_schema_files(item, found)


def default_cache_dir() -> Path:
    env_dir = os.environ.get("BIN_CBOM_SCHEMA_CACHE")
    if env_dir:
        return Path(env_dir)
    try:
        return Path.home() / ".cache" / "cbomx" / "schemas"
    except RuntimeError:
        return Path(tempfile.gettempdir()) / "cbomx-schemas"


def download_schema_file(filename: str, dest: Path) -> None:
    url = f"{SCHEMA_BASE_URL}/{filename}"
    request = urllib.request.Request(url, headers={"User-Agent": "cbomx-validate/0.1.0"})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            data = response.read()
        if not isinstance(json.loads(data), dict):
            raise ValueError("Schema must be a JSON object")
        dest.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=dest.parent, delete=False) as temp:
            temp.write(data)
        Path(temp.name).replace(dest)
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"Failed to download official CycloneDX schema {url}: {exc}") from exc


def ensure_official_schemas(spec: str, cache_dir: Path) -> Path:
    spec_dir = cache_dir / SCHEMA_REVISION / spec
    queue = list(CORE_SCHEMAS_BY_SPEC[spec])
    visited: set[str] = set()

    while queue:
        filename = queue.pop(0)
        if filename in visited:
            continue
        visited.add(filename)
        target = spec_dir / filename
        if not target.is_file():
            download_schema_file(filename, target)
        schema_data = json.loads(target.read_text(encoding="utf-8"))
        discovered: set[str] = set()
        collect_referenced_schema_files(schema_data, discovered)
        for dep in sorted(discovered):
            if dep not in visited:
                queue.append(dep)

    return spec_dir


def load_schema_registry(spec: str, schema_dir: Path) -> tuple[dict[str, Any], Any]:
    from referencing import Registry, Resource

    root_name = f"bom-{spec}.schema.json"
    root_path = schema_dir / root_name
    if not root_path.is_file():
        raise FileNotFoundError(
            f"Required CycloneDX {spec} schema '{root_name}' not found in '{schema_dir}'"
        )

    resources: list[tuple[str, Resource[Any]]] = []
    root_schema: dict[str, Any] | None = None

    for json_file in sorted(schema_dir.glob("*.json")):
        schema_obj = json.loads(json_file.read_text(encoding="utf-8"))
        if not isinstance(schema_obj, dict):
            continue
        if json_file.name == root_name:
            root_schema = schema_obj
        resource = Resource.from_contents(schema_obj)
        aliases = {
            json_file.name,
            f"http://cyclonedx.org/schema/{json_file.name}",
            f"https://cyclonedx.org/schema/{json_file.name}",
            json_file.resolve().as_uri(),
        }
        schema_id = schema_obj.get("$id")
        if isinstance(schema_id, str) and schema_id:
            aliases.add(schema_id)
        for uri in aliases:
            resources.append((uri, resource))

    assert root_schema is not None
    registry = Registry().with_resources(resources)
    return root_schema, registry


def validate_strict(
    files: list[Path],
    spec: str,
    schema_dir: Path | None,
) -> int:
    try:
        import jsonschema.validators
    except ImportError as exc:
        print(f"error: jsonschema package is required for schema validation: {exc}", file=sys.stderr)
        return 1

    try:
        resolved_dir = (
            schema_dir if schema_dir is not None else ensure_official_schemas(spec, default_cache_dir())
        )
        root_schema, registry = load_schema_registry(spec, resolved_dir)
    except Exception as exc:
        print(
            f"error: unable to load official CycloneDX {spec} schemas: {exc}\n"
            "hint: provide --schema-dir <dir> with official CycloneDX schemas, or use --structural-only for offline sanity checks.",
            file=sys.stderr,
        )
        return 1

    validator_cls = jsonschema.validators.validator_for(root_schema)
    if "registry" not in inspect.signature(validator_cls).parameters:
        print("error: schema validation requires jsonschema >= 4.18", file=sys.stderr)
        return 1
    validator_cls.check_schema(root_schema)
    validator = validator_cls(
        root_schema,
        registry=registry,
        format_checker=build_format_checker(),
    )

    overall_rc = 0
    for path in files:
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"FAIL {path}: invalid JSON ({exc})", file=sys.stderr)
            overall_rc = 1
            continue

        errors = sorted(validator.iter_errors(doc), key=lambda e: [str(p) for p in e.absolute_path])
        if not errors:
            print(f"OK   {path} (CycloneDX {spec} official schema)")
        else:
            overall_rc = 1
            print(f"FAIL {path}: {len(errors)} schema validation error(s):", file=sys.stderr)
            for err in errors[:50]:
                jpath = "/" + "/".join(str(p) for p in err.absolute_path) if err.absolute_path else "/"
                print(f"  - path: {jpath} | message: {err.message}", file=sys.stderr)
            if len(errors) > 50:
                print(f"  ... ({len(errors) - 50} more errors omitted)", file=sys.stderr)

    return overall_rc


def structural_check_doc(doc: Any, spec: str) -> list[str]:
    errors: list[str] = []
    if not isinstance(doc, dict):
        return ["/: root JSON value must be an object"]

    if doc.get("bomFormat") != "CycloneDX":
        errors.append(f"/bomFormat: expected 'CycloneDX', got {doc.get('bomFormat')!r}")
    if doc.get("specVersion") != spec:
        errors.append(f"/specVersion: expected {spec!r}, got {doc.get('specVersion')!r}")

    serial = doc.get("serialNumber")
    if serial is not None and (not isinstance(serial, str) or not UUID_URN_RE.match(serial)):
        errors.append(f"/serialNumber: invalid urn:uuid format ({serial!r})")

    version = doc.get("version")
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        errors.append(f"/version: expected integer >= 1, got {version!r}")

    metadata = doc.get("metadata")
    target_bom_ref: str | None = None
    if not isinstance(metadata, dict):
        errors.append("/metadata: expected object")
    else:
        ts = metadata.get("timestamp")
        if ts is not None and not is_valid_rfc3339_datetime(ts):
            errors.append(f"/metadata/timestamp: invalid RFC 3339 date-time ({ts!r})")
        mcomp = metadata.get("component")
        if mcomp is not None:
            if not isinstance(mcomp, dict):
                errors.append("/metadata/component: expected object")
            else:
                ref = mcomp.get("bom-ref")
                if isinstance(ref, str) and ref:
                    target_bom_ref = ref

    components = doc.get("components")
    if not isinstance(components, list):
        errors.append("/components: expected array")
        return errors

    seen_refs: set[str] = set()
    if target_bom_ref:
        seen_refs.add(target_bom_ref)
    component_refs: set[str] = set()

    for idx, comp in enumerate(components):
        cpath = f"/components/{idx}"
        if not isinstance(comp, dict):
            errors.append(f"{cpath}: expected object")
            continue
        ctype = comp.get("type")
        cname = comp.get("name")
        if not isinstance(ctype, str) or not ctype:
            errors.append(f"{cpath}/type: expected non-empty string")
        if not isinstance(cname, str) or not cname:
            errors.append(f"{cpath}/name: expected non-empty string")

        bref = comp.get("bom-ref")
        if bref is not None:
            if not isinstance(bref, str) or not bref:
                errors.append(f"{cpath}/bom-ref: expected non-empty string")
            elif bref in seen_refs:
                errors.append(f"{cpath}/bom-ref: duplicate bom-ref {bref!r}")
            else:
                seen_refs.add(bref)
                component_refs.add(bref)

        hashes = comp.get("hashes")
        if hashes is not None:
            if not isinstance(hashes, list):
                errors.append(f"{cpath}/hashes: expected array")
            else:
                for hidx, h in enumerate(hashes):
                    hpath = f"{cpath}/hashes/{hidx}"
                    if not isinstance(h, dict):
                        errors.append(f"{hpath}: expected object")
                        continue
                    alg = h.get("alg")
                    content = h.get("content")
                    if not isinstance(alg, str) or not isinstance(content, str):
                        errors.append(f"{hpath}: expected string alg and content")
                        continue
                    if not HEX_HASH_RE.match(content):
                        errors.append(f"{hpath}/content: expected hexadecimal string")
                    elif alg in HASH_ALG_LENGTHS and len(content) != HASH_ALG_LENGTHS[alg]:
                        errors.append(
                            f"{hpath}/content: expected {HASH_ALG_LENGTHS[alg]} hex chars for {alg}, got {len(content)}"
                        )

    # Second pass: cryptoProperties + ref integrity
    valid_refs = component_refs | ({target_bom_ref} if target_bom_ref else set())
    for idx, comp in enumerate(components):
        if not isinstance(comp, dict) or comp.get("type") != "cryptographic-asset":
            continue
        cpath = f"/components/{idx}"
        if not comp.get("bom-ref"):
            errors.append(f"{cpath}/bom-ref: required for cryptographic-asset components")
        cp = comp.get("cryptoProperties")
        if not isinstance(cp, dict):
            errors.append(f"{cpath}/cryptoProperties: expected object")
            continue
        atype = cp.get("assetType")
        if atype not in ("algorithm", "certificate", "protocol", "related-crypto-material"):
            errors.append(f"{cpath}/cryptoProperties/assetType: invalid value {atype!r}")
            continue

        if atype == "algorithm":
            ap = cp.get("algorithmProperties")
            if not isinstance(ap, dict):
                errors.append(f"{cpath}/cryptoProperties/algorithmProperties: expected object")
            else:
                if spec == "1.6":
                    for bad in ("ellipticCurve", "algorithmFamily"):
                        if bad in ap:
                            errors.append(f"{cpath}/cryptoProperties/algorithmProperties/{bad}: not valid in 1.6")
                else:
                    if "curve" in ap:
                        errors.append(f"{cpath}/cryptoProperties/algorithmProperties/curve: deprecated/replaced by ellipticCurve in 1.7")
        elif atype == "certificate":
            certp = cp.get("certificateProperties")
            if not isinstance(certp, dict):
                errors.append(f"{cpath}/cryptoProperties/certificateProperties: expected object")
            else:
                for df in ("notValidBefore", "notValidAfter"):
                    if df in certp and not is_valid_rfc3339_datetime(certp[df]):
                        errors.append(f"{cpath}/cryptoProperties/certificateProperties/{df}: invalid RFC 3339 date-time")
                if spec == "1.6":
                    if "relatedCryptographicAssets" in certp:
                        errors.append(f"{cpath}/cryptoProperties/certificateProperties/relatedCryptographicAssets: requires spec >= 1.7")
                    for rf in ("signatureAlgorithmRef", "subjectPublicKeyRef"):
                        if rf in certp and certp[rf] not in component_refs:
                            errors.append(f"{cpath}/cryptoProperties/certificateProperties/{rf}: dangling ref {certp[rf]!r}")
                else:
                    for rf in ("signatureAlgorithmRef", "subjectPublicKeyRef"):
                        if rf in certp:
                            errors.append(f"{cpath}/cryptoProperties/certificateProperties/{rf}: deprecated in 1.7; use relatedCryptographicAssets")
                    rel = certp.get("relatedCryptographicAssets")
                    if rel is not None:
                        if not isinstance(rel, list):
                            errors.append(f"{cpath}/cryptoProperties/certificateProperties/relatedCryptographicAssets: expected array")
                        else:
                            for ridx, item in enumerate(rel):
                                if not isinstance(item, dict) or item.get("ref") not in component_refs:
                                    errors.append(
                                        f"{cpath}/cryptoProperties/certificateProperties/relatedCryptographicAssets/{ridx}: invalid or dangling ref"
                                    )
        elif atype == "related-crypto-material":
            rcmp = cp.get("relatedCryptoMaterialProperties")
            if not isinstance(rcmp, dict):
                errors.append(f"{cpath}/cryptoProperties/relatedCryptoMaterialProperties: expected object")
            else:
                if spec == "1.6":
                    if "relatedCryptographicAssets" in rcmp:
                        errors.append(f"{cpath}/cryptoProperties/relatedCryptoMaterialProperties/relatedCryptographicAssets: requires spec >= 1.7")
                    if "algorithmRef" in rcmp and rcmp["algorithmRef"] not in component_refs:
                        errors.append(f"{cpath}/cryptoProperties/relatedCryptoMaterialProperties/algorithmRef: dangling ref")
                else:
                    if "algorithmRef" in rcmp:
                        errors.append(f"{cpath}/cryptoProperties/relatedCryptoMaterialProperties/algorithmRef: deprecated in 1.7; use relatedCryptographicAssets")
                    rel = rcmp.get("relatedCryptographicAssets")
                    if rel is not None:
                        if not isinstance(rel, list):
                            errors.append(f"{cpath}/cryptoProperties/relatedCryptoMaterialProperties/relatedCryptographicAssets: expected array")
                        else:
                            for ridx, item in enumerate(rel):
                                if not isinstance(item, dict) or item.get("ref") not in component_refs:
                                    errors.append(
                                        f"{cpath}/cryptoProperties/relatedCryptoMaterialProperties/relatedCryptographicAssets/{ridx}: invalid or dangling ref"
                                    )
        elif atype == "protocol":
            pp = cp.get("protocolProperties")
            if not isinstance(pp, dict):
                errors.append(f"{cpath}/cryptoProperties/protocolProperties: expected object")

    deps = doc.get("dependencies")
    if deps is not None:
        if not isinstance(deps, list):
            errors.append("/dependencies: expected array")
        else:
            for didx, dep in enumerate(deps):
                dpath = f"/dependencies/{didx}"
                if not isinstance(dep, dict):
                    errors.append(f"{dpath}: expected object")
                    continue
                dref = dep.get("ref")
                if not isinstance(dref, str) or dref not in valid_refs:
                    errors.append(f"{dpath}/ref: dangling dependency ref {dref!r}")
                depends_on = dep.get("dependsOn")
                if depends_on is not None:
                    if not isinstance(depends_on, list):
                        errors.append(f"{dpath}/dependsOn: expected array")
                    else:
                        for tidx, tref in enumerate(depends_on):
                            if not isinstance(tref, str) or tref not in component_refs:
                                errors.append(f"{dpath}/dependsOn/{tidx}: dangling ref {tref!r}")

    return errors


def validate_structural(files: list[Path], spec: str) -> int:
    overall_rc = 0
    for path in files:
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"FAIL {path}: invalid JSON ({exc})", file=sys.stderr)
            overall_rc = 1
            continue

        errors = structural_check_doc(doc, spec)
        if not errors:
            print(f"OK   {path} (CycloneDX {spec} structural check)")
        else:
            overall_rc = 1
            print(f"FAIL {path}: {len(errors)} structural error(s):", file=sys.stderr)
            for err in errors:
                print(f"  - {err}", file=sys.stderr)
    return overall_rc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate CycloneDX 1.6 / 1.7 CBOM JSON files against official schemas."
    )
    parser.add_argument(
        "--spec",
        required=True,
        choices=("1.6", "1.7"),
        help="Target CycloneDX specification version (1.6 or 1.7)",
    )
    parser.add_argument(
        "--schema-dir",
        type=Path,
        default=None,
        help="Directory containing official CycloneDX JSON schemas (bom-1.6.schema.json / bom-1.7.schema.json + sub-schemas)",
    )
    parser.add_argument(
        "--structural-only",
        action="store_true",
        help="Offline structural sanity check only (skips official JSON Schema validation)",
    )
    parser.add_argument(
        "files",
        nargs="+",
        type=Path,
        help="CBOM JSON file(s) to validate",
    )

    args = parser.parse_args(argv)
    for f in args.files:
        if not f.is_file():
            print(f"error: input file not found: {f}", file=sys.stderr)
            return 1

    if args.structural_only:
        return validate_structural(args.files, args.spec)
    return validate_strict(args.files, args.spec, args.schema_dir)


if __name__ == "__main__":
    sys.exit(main())
