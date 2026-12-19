#pragma once

#include "bin_cbom/cbom/cbom_builder.hpp"

#include <nlohmann/json.hpp>
#include <string>

namespace bin_cbom {

enum class CycloneDxSpec {
  V1_6,
  V1_7,
  V2_0
};

class CycloneDxWriter {
 public:
  static nlohmann::json to_json(const CbomDocument& doc, CycloneDxSpec spec = CycloneDxSpec::V1_7);
  static std::string serialize(const CbomDocument& doc, CycloneDxSpec spec = CycloneDxSpec::V1_7,
                               int indent = 2);
};

}  // namespace bin_cbom
