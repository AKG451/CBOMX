#pragma once

#include "bin_cbom/core/types.hpp"

#include <string>

namespace bin_cbom::detail {

inline std::string find_section_for_offset(const ParsedBinary* binary, uint64_t offset) {
  if (binary == nullptr) return "";
  for (const auto& sec : binary->sections) {
    if (!sec.has_file_data) continue;
    if (sec.size > 0 && offset >= sec.file_offset && (offset - sec.file_offset) < sec.size) {
      return sec.name;
    }
  }
  return "";
}

}  // namespace bin_cbom::detail
