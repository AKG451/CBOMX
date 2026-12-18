#include "bin_cbom/cbom/cyclonedx_writer.hpp"

#include <algorithm>
#include <unordered_set>

namespace bin_cbom {

namespace {

std::string map_primitive_for_spec(const std::string& primitive, CycloneDxSpec spec) {
  if (spec == CycloneDxSpec::V1_6 && primitive == "key-wrap") {
    return "other";
  }
  return primitive.empty() ? "unknown" : primitive;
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
  const std::string spec_ver = (spec == CycloneDxSpec::V1_7) ? "1.7" : "1.6";
  const std::string schema_url =
      (spec == CycloneDxSpec::V1_7)
          ? "http://cyclonedx.org/schema/bom-1.7.schema.json"
          : "http://cyclonedx.org/schema/bom-1.6.schema.json";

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

  nlohmann::json components = nlohmann::json::array();
  nlohmann::json dependencies = nlohmann::json::array();
  nlohmann::json target_deps = nlohmann::json::array();

  // 1. Artifact components (ELF/PE/Mach-O/Firmware/Cert files)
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
      dependencies.push_back({{"ref", art.bom_ref}, {"dependsOn", art.crypto_refs}});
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
        if (spec == CycloneDxSpec::V1_7 && !info.family.empty()) {
          alg["algorithmFamily"] = info.family;
        }
        if (!info.parameter_set.empty()) {
          alg["parameterSetIdentifier"] = info.parameter_set;
        }
        if (!info.curve.empty()) {
          alg["curve"] = info.curve;
        }
        if (!info.mode.empty()) {
          alg["mode"] = info.mode;
        }
        if (!info.padding.empty()) {
          alg["padding"] = info.padding;
        }
        if (!cc.platforms.empty()) {
          alg["implementationPlatform"] = cc.platforms.front();
        }
        if (!info.functions.empty()) {
          alg["cryptoFunctions"] = info.functions;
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
      if (!cert.not_before.empty()) cp["notValidBefore"] = cert.not_before;
      if (!cert.not_after.empty()) cp["notValidAfter"] = cert.not_after;
      cp["certificateFormat"] = "X.509";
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
      crypto_props["relatedCryptoMaterialProperties"] = {
          {"type", km.type},
          {"format", km.format},
          {"state", "active"},
      };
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
