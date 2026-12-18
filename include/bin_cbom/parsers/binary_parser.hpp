#pragma once

#include "bin_cbom/core/types.hpp"

#include <span>
#include <string_view>
#include <vector>

namespace bin_cbom {

class BinaryParser {
 public:
  /**
   * Sniffs the top-level binary/container format from magic bytes.
   */
  static BinaryFormat sniff_format(std::span<const uint8_t> data);

  /**
   * Parses a binary buffer (ELF, PE, Mach-O, or Fat Mach-O) into one or more
   * ParsedBinary records. Returns empty vector if not a recognized executable format.
   */
  static std::vector<ParsedBinary> parse(std::span<const uint8_t> data,
                                         std::string_view virtual_path);
};

}  // namespace bin_cbom
