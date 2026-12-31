#include "bin_cbom/cbom/cyclonedx_writer.hpp"
#include "bin_cbom/core/uuid.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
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
  // CycloneDX 1.7 registers individual RSA schemes. A generic RSA finding
  // does not identify a scheme. X25519 and X448 are XDH families.
  if (family == "DH") return "FFDH";
  if (family == "Camellia") return "CAMELLIA";
  static const std::unordered_set<std::string_view> kAllowedFamilies = {
      "AES",      "ChaCha20", "Salsa20", "SM4",     "DES",    "3DES",
      "RC4",      "Blowfish", "MD5",     "SHA-1",    "SHA-2",  "SHA-3",    "BLAKE2",
      "SM3",      "HMAC",     "Poly1305","HKDF",     "PBKDF2", "Argon2",   "scrypt",
      "DSA",      "ECDSA",    "ECDH",    "EdDSA",   "SM2",   "ML-KEM",
      "ML-DSA",   "SLH-DSA", "LMS", "RSAES-OAEP", "RSASSA-PKCS1", "RSASSA-PSS",
      "XMSS",
  };
  if (kAllowedFamilies.find(family) != kAllowedFamilies.end()) {
    return std::string(family);
  }
  return std::nullopt;
}

std::optional<std::string> map_elliptic_curve_1_7(std::string_view curve) {
  static const std::unordered_map<std::string_view, std::string_view> kCurveMap = {
      {"secp192r1", "nist/P-192"},
      {"secp224r1", "nist/P-224"},
      {"secp256r1", "nist/P-256"},
      {"P-256", "nist/P-256"},
      {"prime256v1", "nist/P-256"},
      {"secp384r1", "nist/P-384"},
      {"P-384", "nist/P-384"},
      {"secp521r1", "nist/P-521"},
      {"P-521", "nist/P-521"},
      {"secp256k1", "secg/secp256k1"},
      {"edwards25519", "other/Ed25519"},
      {"edwards448", "other/Ed448"},
      {"curve25519", "other/Curve25519"},
      {"curve448", "other/Curve448"},
      {"sm2p256v1", "oscaa/SM2"},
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
  ctx += "; evidence=" + evidence_kind(occ.method);
  if (!occ.section.empty()) {
    ctx += "; section=" + occ.section;
  }
  if (!occ.context.empty()) {
    ctx += "; " + occ.context;
  }
  j["additionalContext"] = ctx;
  return j;
}

bool is_hex_char(char c) {
  return std::isxdigit(static_cast<unsigned char>(c)) != 0;
}

bool is_valid_sha256_hex(std::string_view s) {
  if (s.size() != 64) return false;
  return std::all_of(s.begin(), s.end(), is_hex_char);
}

bool is_valid_urn_uuid(std::string_view s) {
  // urn:uuid:xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx (9 + 36 = 45 chars)
  constexpr std::string_view kPrefix = "urn:uuid:";
  if (s.size() != 45 || s.substr(0, kPrefix.size()) != kPrefix) return false;
  const std::string_view u = s.substr(kPrefix.size());
  for (size_t i = 0; i < u.size(); ++i) {
    if (i == 8 || i == 13 || i == 18 || i == 23) {
      if (u[i] != '-') return false;
    } else if (!is_hex_char(u[i])) {
      return false;
    }
  }
  return true;
}

bool parse_uint_field(std::string_view sv, int& out) {
  if (sv.empty()) return false;
  for (char c : sv) {
    if (!std::isdigit(static_cast<unsigned char>(c))) return false;
  }
  auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), out);
  return ec == std::errc{} && ptr == sv.data() + sv.size();
}

bool is_valid_rfc3339_datetime(std::string_view s) {
  // Minimum "YYYY-MM-DDTHH:MM:SSZ" (20 chars)
  if (s.size() < 20) return false;
  if (s[4] != '-' || s[7] != '-' || (s[10] != 'T' && s[10] != 't') ||
      s[13] != ':' || s[16] != ':') {
    return false;
  }
  int year = 0, month = 0, day = 0, hour = 0, minute = 0, second = 0;
  if (!parse_uint_field(s.substr(0, 4), year) ||
      !parse_uint_field(s.substr(5, 2), month) ||
      !parse_uint_field(s.substr(8, 2), day) ||
      !parse_uint_field(s.substr(11, 2), hour) ||
      !parse_uint_field(s.substr(14, 2), minute) ||
      !parse_uint_field(s.substr(17, 2), second)) {
    return false;
  }
  if (month < 1 || month > 12 || hour > 23 || minute > 59 || second > 60) {
    return false;
  }
  static constexpr int kDays[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
  int max_day = kDays[month - 1];
  if (month == 2 && ((year % 4 == 0 && year % 100 != 0) || (year % 400 == 0))) {
    max_day = 29;
  }
  if (day < 1 || day > max_day) return false;

  size_t pos = 19;
  if (pos < s.size() && s[pos] == '.') {
    ++pos;
    size_t frac_digits = 0;
    while (pos < s.size() && std::isdigit(static_cast<unsigned char>(s[pos]))) {
      ++pos;
      ++frac_digits;
    }
    if (frac_digits == 0) return false;
  }
  if (pos >= s.size()) return false;
  if (s[pos] == 'Z' || s[pos] == 'z') {
    return pos + 1 == s.size();
  }
  if ((s[pos] == '+' || s[pos] == '-') && pos + 6 == s.size() && s[pos + 3] == ':') {
    int oh = 0, om = 0;
    return parse_uint_field(s.substr(pos + 1, 2), oh) &&
           parse_uint_field(s.substr(pos + 4, 2), om) &&
           oh <= 23 && om <= 59;
  }
  return false;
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
  root["serialNumber"] =
      is_valid_urn_uuid(doc.serial_number) ? doc.serial_number : ("urn:uuid:" + generate_uuid_v4());
  root["version"] = 1;

  nlohmann::json metadata;
  metadata["timestamp"] =
      is_valid_rfc3339_datetime(doc.timestamp) ? doc.timestamp : current_iso8601_utc();
  metadata["tools"] = {
      {"components",
       {{{"type", "application"},
         {"name", "cbomx"},
         {"version", BIN_CBOM_VERSION},
         {"description", "Open-source binary, container, and firmware CBOM generator"}}}}};
  metadata["component"] = {
      {"type", doc.target_type},
      {"bom-ref", doc.target_bom_ref},
      {"name", doc.target_name},
  };
  metadata["properties"] = nlohmann::json::array(
      {{{"name", "bin-cbom:scan-coverage"}, {"value", to_string(doc.coverage)}}});
  for (const auto& warning : doc.warnings) {
    metadata["properties"].push_back({{"name", "bin-cbom:scan-warning"}, {"value", warning}});
  }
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

    if (is_valid_sha256_hex(art.sha256)) {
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
          occ.location + "|" + std::to_string(occ.offset) + "|" + occ.symbol + "|" +
          to_string(occ.method) + "|" + occ.context;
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
    std::unordered_set<DetectionMethod> evidence_methods;
    for (const auto& occ : cc.occurrences) {
      if (evidence_methods.insert(occ.method).second) {
        custom_props.push_back({{"name", "bin-cbom:evidence-kind"},
                                {"value", evidence_kind(occ.method)}});
      }
    }

    if (cc.asset_type == CryptoAssetType::Algorithm) {
      nlohmann::json alg;
      const bool reference_only = cc.reference_only();
      if (reference_only) {
        custom_props.push_back({{"name", "bin-cbom:reference-only"}, {"value", "true"}});
      }
      if (cc.algorithm_info.has_value()) {
        const auto& info = *cc.algorithm_info;
        alg["primitive"] = map_primitive_for_spec(info.primitive, spec);
        if (is_1_7_plus && !info.family.empty()) {
          if (auto mapped_family = map_algorithm_family_1_7(info.family)) {
            alg["algorithmFamily"] = *mapped_family;
          } else {
            custom_props.push_back({{"name", "bin-cbom:algorithm-family"}, {"value", info.family}});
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
          } else {
            custom_props.push_back({{"name", "bin-cbom:elliptic-curve"}, {"value", info.curve}});
          }
        }
        if (!info.mode.empty()) {
          alg["mode"] = map_mode_for_spec(info.mode);
        }
        if (!reference_only && cc.platforms.size() == 1 &&
            evidence_methods.contains(DetectionMethod::Symbol)) {
          alg["implementationPlatform"] = map_implementation_platform(cc.platforms.front());
        }
        if (!reference_only && info.functions.size() == 1 &&
            (evidence_methods.contains(DetectionMethod::Symbol) ||
             evidence_methods.contains(DetectionMethod::ImportedSymbol))) {
          alg["cryptoFunctions"] = map_crypto_functions(info.functions);
        }
        if (!reference_only) {
          const bool unknown_strength =
              info.parameter_set.empty() && (info.family == "RSA" || info.family == "AES" ||
              info.family == "DH" || info.family == "ECDSA" || info.family == "ECDH" ||
              info.family == "ML-KEM" || info.family == "ML-DSA" || info.family == "SLH-DSA");
          if (!unknown_strength && info.classical_security_bits > 0) {
            alg["classicalSecurityLevel"] = info.classical_security_bits;
          }
          if (!unknown_strength || info.quantum_safety == QuantumSafety::Vulnerable) {
            alg["nistQuantumSecurityLevel"] = info.nist_quantum_level;
          }

          custom_props.push_back(
              {{"name", "bin-cbom:quantum-safety"}, {"value", to_string(info.quantum_safety)}});
          custom_props.push_back(
              {{"name", "bin-cbom:deprecated"}, {"value", info.deprecated ? "true" : "false"}});
        }
      } else {
        alg["primitive"] = "unknown";
      }
      crypto_props["algorithmProperties"] = std::move(alg);
    } else if (cc.asset_type == CryptoAssetType::Certificate && cc.certificate.has_value()) {
      const auto& cert = *cc.certificate;
      nlohmann::json cp;
      if (!cert.subject.empty()) cp["subjectName"] = cert.subject;
      if (!cert.issuer.empty()) cp["issuerName"] = cert.issuer;
      if (!cert.serial_hex.empty()) {
        if (is_1_7_plus) {
          cp["serialNumber"] = cert.serial_hex;
        } else {
          custom_props.push_back(
              {{"name", "bin-cbom:certificate-serial-number"}, {"value", cert.serial_hex}});
        }
      }
      if (is_valid_rfc3339_datetime(cert.not_before)) cp["notValidBefore"] = cert.not_before;
      if (is_valid_rfc3339_datetime(cert.not_after)) cp["notValidAfter"] = cert.not_after;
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
          related.push_back({{"type", "signature"}, {"ref", cc.cert_sig_algo_ref}});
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

      if (is_valid_sha256_hex(cert.sha256_fingerprint)) {
        comp["hashes"] =
            nlohmann::json::array({{{"alg", "SHA-256"}, {"content", cert.sha256_fingerprint}}});
      }
      if (!cert.signature_algorithm.empty()) {
        custom_props.push_back(
            {{"name", "bin-cbom:signature-algorithm"}, {"value", cert.signature_algorithm}});
      }
      if (!cert.signature_algorithm_oid.empty()) {
        custom_props.push_back(
            {{"name", "bin-cbom:signature-oid"}, {"value", cert.signature_algorithm_oid}});
      }
      if (!cert.public_key_algorithm.empty()) {
        custom_props.push_back(
            {{"name", "bin-cbom:public-key-algorithm"}, {"value", cert.public_key_algorithm}});
      }
      if (cert.public_key_bits > 0) {
        custom_props.push_back(
            {{"name", "bin-cbom:public-key-bits"}, {"value", std::to_string(cert.public_key_bits)}});
      }
      if (!cert.public_key_curve_oid.empty()) {
        custom_props.push_back(
            {{"name", "bin-cbom:public-key-curve-oid"}, {"value", cert.public_key_curve_oid}});
      }
    } else if (cc.asset_type == CryptoAssetType::RelatedCryptoMaterial &&
               cc.key_material.has_value()) {
      const auto& km = *cc.key_material;
      nlohmann::json rcmp = {
          {"type", km.type.empty() ? "other" : km.type},
          {"state", "active"},
      };
      if (!km.format.empty()) {
        rcmp["format"] = km.format;
      }
      if (km.size_bits > 0) {
        rcmp["size"] = km.size_bits;
      }
      if (!cc.key_material_algo_ref.empty() &&
          valid_refs.find(cc.key_material_algo_ref) != valid_refs.end()) {
        if (spec == CycloneDxSpec::V1_6) {
          rcmp["algorithmRef"] = cc.key_material_algo_ref;
        } else {
          rcmp["relatedCryptographicAssets"] = nlohmann::json::array(
              {{{"type", "algorithm"}, {"ref", cc.key_material_algo_ref}}});
        }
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
  return to_json(doc, spec).dump(indent, ' ', false, nlohmann::json::error_handler_t::replace);
}

}  // namespace bin_cbom
