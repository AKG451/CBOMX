#include "bin_cbom/cbom/cyclonedx_writer.hpp"

#include <algorithm>
#include <optional>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

namespace bin_cbom {

namespace {

std::string map_primitive_for_spec(const std::string& primitive, CycloneDxSpec spec) {
  if (spec == CycloneDxSpec::V1_6 && primitive == "key-wrap") {
    return "other";
  }
  return primitive.empty() ? "unknown" : primitive;
}

std::string map_mode_for_spec(const std::string& mode) {
  if (mode == "cbc" || mode == "ecb" || mode == "ccm" || mode == "gcm" ||
      mode == "cfb" || mode == "ofb" || mode == "ctr" || mode == "other" ||
      mode == "unknown") {
    return mode;
  }
  // CycloneDX 1.6 / 1.7 / 2.0 mode enum omits "kw" and "xts"
  return "other";
}

std::string map_implementation_platform(std::string_view raw) {
  if (raw == "x86" || raw == "x86_32") return "x86_32";
  if (raw == "x86_64") return "x86_64";
  if (raw == "arm32" || raw == "armv7-a") return "armv7-a";
  if (raw == "aarch64" || raw == "armv8-a") return "armv8-a";
  if (raw == "s390x") return "s390x";
  if (raw == "ppc64") return "ppc64";
  if (raw == "riscv32" || raw == "riscv64" || raw == "mips" || raw == "mips64" ||
      raw == "ppc" || raw == "universal" || raw == "other") {
    return "other";
  }
  return "unknown";
}

std::optional<std::string> map_algorithm_family_1_7(std::string_view family) {
  static const std::unordered_set<std::string_view> kAllowedFamilies = {
      "AES",      "ChaCha20", "Salsa20", "Camellia", "SM4",    "DES",      "3DES",
      "RC4",      "Blowfish", "MD5",     "SHA-1",    "SHA-2",  "SHA-3",    "BLAKE2",
      "SM3",      "HMAC",     "Poly1305","HKDF",     "PBKDF2", "Argon2",   "scrypt",
      "RSA",      "DSA",      "DH",      "ECDSA",    "ECDH",   "EdDSA",    "X25519",
      "X448",     "SM2",      "ML-KEM",  "ML-DSA",   "SLH-DSA","FN-DSA",   "LMS",
      "XMSS",
  };
  if (kAllowedFamilies.find(family) != kAllowedFamilies.end()) {
    return std::string(family);
  }
  return std::nullopt;
}

std::optional<std::string> map_elliptic_curve_1_7(std::string_view curve) {
  static const std::unordered_map<std::string_view, std::string_view> kCurveMap = {
      {"secp224r1", "nist/P-224"},
      {"secp256r1", "nist/P-256"},
      {"P-256", "nist/P-256"},
      {"prime256v1", "nist/P-256"},
      {"secp384r1", "nist/P-384"},
      {"P-384", "nist/P-384"},
      {"secp521r1", "nist/P-521"},
      {"P-521", "nist/P-521"},
      {"secp256k1", "secg/secp256k1"},
      {"edwards25519", "other/ed25519"},
      {"edwards448", "other/ed448"},
      {"curve25519", "other/curve25519"},
      {"curve448", "other/curve448"},
      {"sm2p256v1", "other/sm2p256v1"},
      {"brainpoolP256r1", "brainpool/brainpoolP256r1"},
      {"brainpoolP384r1", "brainpool/brainpoolP384r1"},
      {"brainpoolP512r1", "brainpool/brainpoolP512r1"},
  };
  const auto it = kCurveMap.find(curve);
  if (it != kCurveMap.end()) {
    return std::string(it->second);
  }
  return std::nullopt;
}

std::vector<std::string> map_crypto_functions(const std::vector<std::string>& funcs) {
  std::vector<std::string> out;
  out.reserve(funcs.size());
  for (const auto& fn : funcs) {
    if (fn == "derive") {
      out.emplace_back("keyderive");
    } else {
      out.push_back(fn);
    }
  }
  return out;
}

nlohmann::json build_occurrence_json(const DetectionOccurrence& occ) {
  nlohmann::json j;
  j["location"] = occ.location;
  if (occ.offset > 0) {
    j["offset"] = occ.offset;
  }
  if (!occ.symbol.empty()) {
    j["symbol"] = occ.symbol;
  }
  std::string ctx = "method=" + to_string(occ.method) + "; confidence=" + to_string(occ.confidence);
  if (!occ.section.empty()) {
    ctx += "; section=" + occ.section;
  }
  if (!occ.context.empty()) {
    ctx += "; " + occ.context;
  }
  j["additionalContext"] = ctx;
  return j;
}

}  // namespace

nlohmann::json CycloneDxWriter::to_json(const CbomDocument& doc, CycloneDxSpec spec) {
  std::string spec_ver = "1.7";
  std::string schema_url = "http://cyclonedx.org/schema/bom-1.7.schema.json";
  if (spec == CycloneDxSpec::V1_6) {
    spec_ver = "1.6";
    schema_url = "http://cyclonedx.org/schema/bom-1.6.schema.json";
  } else if (spec == CycloneDxSpec::V2_0) {
    spec_ver = "2.0";
    schema_url = "http://cyclonedx.org/schema/bom-2.0.schema.json";
  }

  const bool is_1_7_plus = (spec == CycloneDxSpec::V1_7 || spec == CycloneDxSpec::V2_0);

  nlohmann::json root;
  root["$schema"] = schema_url;
  root["bomFormat"] = "CycloneDX";
  root["specVersion"] = spec_ver;
  root["serialNumber"] = doc.serial_number;
  root["version"] = 1;

  nlohmann::json metadata;
  metadata["timestamp"] = doc.timestamp;
  metadata["tools"] = {
      {"components",
       {{{"type", "application"},
         {"name", "bin-cbom"},
         {"version", BIN_CBOM_VERSION},
         {"description", "Open-source binary, container, and firmware CBOM generator"}}}}};
  metadata["component"] = {
      {"type", doc.target_type},
      {"bom-ref", doc.target_bom_ref},
      {"name", doc.target_name},
  };
  root["metadata"] = std::move(metadata);

  // Collect all valid component bom-refs so no reference is ever dangling
  std::unordered_set<std::string> valid_refs;
  valid_refs.reserve(doc.artifacts.size() + doc.crypto_assets.size());
  for (const auto& art : doc.artifacts) {
    valid_refs.insert(art.bom_ref);
  }
  for (const auto& cc : doc.crypto_assets) {
    valid_refs.insert(cc.bom_ref);
  }

  nlohmann::json components = nlohmann::json::array();
  nlohmann::json dependencies = nlohmann::json::array();
  nlohmann::json target_deps = nlohmann::json::array();

  // 1. Artifact components (ELF/PE/Mach-O/Archive/Firmware/Cert files)
  for (const auto& art : doc.artifacts) {
    nlohmann::json comp;
    comp["type"] = art.component_type;
    comp["bom-ref"] = art.bom_ref;
    comp["name"] = art.name;

    if (!art.sha256.empty()) {
      comp["hashes"] = nlohmann::json::array({{{"alg", "SHA-256"}, {"content", art.sha256}}});
    }

    nlohmann::json props = nlohmann::json::array();
    props.push_back({{"name", "bin-cbom:path"}, {"value", art.path}});
    if (art.format != BinaryFormat::Unknown) {
      props.push_back({{"name", "bin-cbom:format"}, {"value", to_string(art.format)}});
    }
    if (art.arch != Architecture::Unknown) {
      props.push_back({{"name", "bin-cbom:arch"}, {"value", to_string(art.arch)}});
    }
    if (art.size_bytes > 0) {
      props.push_back({{"name", "bin-cbom:size_bytes"}, {"value", std::to_string(art.size_bytes)}});
    }
    for (const auto& dep_lib : art.library_dependencies) {
      props.push_back({{"name", "bin-cbom:shared-library-dependency"}, {"value", dep_lib}});
    }
    comp["properties"] = std::move(props);
    components.push_back(std::move(comp));

    target_deps.push_back(art.bom_ref);

    if (!art.crypto_refs.empty()) {
      std::vector<std::string> filtered_deps;
      filtered_deps.reserve(art.crypto_refs.size());
      for (const auto& cref : art.crypto_refs) {
        if (valid_refs.find(cref) != valid_refs.end()) {
          filtered_deps.push_back(cref);
        }
      }
      if (!filtered_deps.empty()) {
        dependencies.push_back({{"ref", art.bom_ref}, {"dependsOn", std::move(filtered_deps)}});
      }
    }
  }

  // 2. Cryptographic-asset components
  for (const auto& cc : doc.crypto_assets) {
    nlohmann::json comp;
    comp["type"] = "cryptographic-asset";
    comp["bom-ref"] = cc.bom_ref;
    comp["name"] = cc.name;

    // Deduplicate identical occurrences by (location, offset, symbol, context)
    nlohmann::json occ_arr = nlohmann::json::array();
    std::unordered_set<std::string> seen_occ;
    for (const auto& occ : cc.occurrences) {
      const std::string ok =
          occ.location + "|" + std::to_string(occ.offset) + "|" + occ.symbol + "|" + occ.context;
      if (seen_occ.insert(ok).second) {
        occ_arr.push_back(build_occurrence_json(occ));
      }
    }
    comp["evidence"] = {{"occurrences", std::move(occ_arr)}};

    nlohmann::json crypto_props;
    crypto_props["assetType"] = to_string(cc.asset_type);
    if (!cc.oid.empty()) {
      crypto_props["oid"] = cc.oid;
    }

    nlohmann::json custom_props = nlohmann::json::array();
    custom_props.push_back({{"name", "bin-cbom:asset-id"}, {"value", cc.asset_id}});
    custom_props.push_back({{"name", "bin-cbom:confidence"}, {"value", to_string(cc.max_confidence)}});

    if (cc.asset_type == CryptoAssetType::Algorithm) {
      nlohmann::json alg;
      if (cc.algorithm_info.has_value()) {
        const auto& info = *cc.algorithm_info;
        alg["primitive"] = map_primitive_for_spec(info.primitive, spec);
        if (is_1_7_plus && !info.family.empty()) {
          if (auto mapped_family = map_algorithm_family_1_7(info.family)) {
            alg["algorithmFamily"] = *mapped_family;
          }
        }
        if (!info.parameter_set.empty()) {
          alg["parameterSetIdentifier"] = info.parameter_set;
        }
        if (!info.curve.empty()) {
          if (spec == CycloneDxSpec::V1_6) {
            alg["curve"] = info.curve;
          } else if (auto mapped_curve = map_elliptic_curve_1_7(info.curve)) {
            alg["ellipticCurve"] = *mapped_curve;
          }
        }
        if (!info.mode.empty()) {
          alg["mode"] = map_mode_for_spec(info.mode);
        }
        if (!info.padding.empty()) {
          alg["padding"] = info.padding;
        }
        if (!cc.platforms.empty()) {
          alg["implementationPlatform"] = map_implementation_platform(cc.platforms.front());
        }
        if (!info.functions.empty()) {
          alg["cryptoFunctions"] = map_crypto_functions(info.functions);
        }
        alg["classicalSecurityLevel"] = info.classical_security_bits;
        alg["nistQuantumSecurityLevel"] = info.nist_quantum_level;

        custom_props.push_back(
            {{"name", "bin-cbom:quantum-safety"}, {"value", to_string(info.quantum_safety)}});
        custom_props.push_back(
            {{"name", "bin-cbom:deprecated"}, {"value", info.deprecated ? "true" : "false"}});
      } else {
        alg["primitive"] = "unknown";
      }
      crypto_props["algorithmProperties"] = std::move(alg);
    } else if (cc.asset_type == CryptoAssetType::Certificate && cc.certificate.has_value()) {
      const auto& cert = *cc.certificate;
      nlohmann::json cp;
      if (!cert.subject.empty()) cp["subjectName"] = cert.subject;
      if (!cert.issuer.empty()) cp["issuerName"] = cert.issuer;
      if (!cert.serial_hex.empty()) cp["serialNumber"] = cert.serial_hex;
      if (!cert.not_before.empty()) cp["notValidBefore"] = cert.not_before;
      if (!cert.not_after.empty()) cp["notValidAfter"] = cert.not_after;
      cp["certificateFormat"] = "X.509";

      const bool has_sig_ref =
          !cc.cert_sig_algo_ref.empty() && valid_refs.find(cc.cert_sig_algo_ref) != valid_refs.end();
      const bool has_pk_ref =
          !cc.cert_pk_algo_ref.empty() && valid_refs.find(cc.cert_pk_algo_ref) != valid_refs.end();
      const bool has_pubkey_ref =
          !cc.cert_pubkey_ref.empty() && valid_refs.find(cc.cert_pubkey_ref) != valid_refs.end();

      if (spec == CycloneDxSpec::V1_6) {
        if (has_sig_ref) {
          cp["signatureAlgorithmRef"] = cc.cert_sig_algo_ref;
        }
        if (has_pubkey_ref) {
          cp["subjectPublicKeyRef"] = cc.cert_pubkey_ref;
        } else if (has_pk_ref) {
          cp["subjectPublicKeyRef"] = cc.cert_pk_algo_ref;
        }
      } else {
        nlohmann::json related = nlohmann::json::array();
        if (has_sig_ref) {
          related.push_back({{"type", "algorithm"}, {"ref", cc.cert_sig_algo_ref}});
        }
        if (has_pubkey_ref) {
          related.push_back({{"type", "publicKey"}, {"ref", cc.cert_pubkey_ref}});
        } else if (has_pk_ref) {
          related.push_back({{"type", "algorithm"}, {"ref", cc.cert_pk_algo_ref}});
        }
        if (!related.empty()) {
          cp["relatedCryptographicAssets"] = std::move(related);
        }
      }

      crypto_props["certificateProperties"] = std::move(cp);

      if (!cert.sha256_fingerprint.empty()) {
        comp["hashes"] =
            nlohmann::json::array({{{"alg", "SHA-256"}, {"content", cert.sha256_fingerprint}}});
      }
      if (!cert.signature_algorithm.empty()) {
        custom_props.push_back(
            {{"name", "bin-cbom:signature-algorithm"}, {"value", cert.signature_algorithm}});
      }
      if (!cert.public_key_algorithm.empty()) {
        custom_props.push_back(
            {{"name", "bin-cbom:public-key-algorithm"}, {"value", cert.public_key_algorithm}});
      }
      if (cert.public_key_bits > 0) {
        custom_props.push_back(
            {{"name", "bin-cbom:public-key-bits"}, {"value", std::to_string(cert.public_key_bits)}});
      }
    } else if (cc.asset_type == CryptoAssetType::RelatedCryptoMaterial &&
               cc.key_material.has_value()) {
      const auto& km = *cc.key_material;
      nlohmann::json rcmp = {
          {"type", km.type},
          {"format", km.format},
          {"state", "active"},
      };
      if (!cc.key_material_algo_ref.empty() &&
          valid_refs.find(cc.key_material_algo_ref) != valid_refs.end()) {
        rcmp["algorithmRef"] = cc.key_material_algo_ref;
      }
      crypto_props["relatedCryptoMaterialProperties"] = std::move(rcmp);
    } else if (cc.asset_type == CryptoAssetType::Protocol) {
      nlohmann::json pp;
      pp["type"] = cc.asset_id.rfind("SSH", 0) == 0 ? "ssh" : "tls";
      if (cc.protocol_version.has_value()) {
        pp["version"] = *cc.protocol_version;
      }
      if (!cc.cipher_suites.empty()) {
        nlohmann::json suites = nlohmann::json::array();
        for (const auto& cs : cc.cipher_suites) {
          suites.push_back({{"name", cs}});
        }
        pp["cipherSuites"] = std::move(suites);
      }
      crypto_props["protocolProperties"] = std::move(pp);
    }

    comp["cryptoProperties"] = std::move(crypto_props);
    comp["properties"] = std::move(custom_props);
    components.push_back(std::move(comp));
  }

  dependencies.push_back({{"ref", doc.target_bom_ref}, {"dependsOn", target_deps}});

  root["components"] = std::move(components);
  root["dependencies"] = std::move(dependencies);
  return root;
}

std::string CycloneDxWriter::serialize(const CbomDocument& doc, CycloneDxSpec spec, int indent) {
  return to_json(doc, spec).dump(indent);
}

}  // namespace bin_cbom
