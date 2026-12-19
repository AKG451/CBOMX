#include "bin_cbom/parsers/binary_parser.hpp"
#include "bin_cbom/parsers/ar_parser.hpp"
#include "bin_cbom/parsers/elf_parser.hpp"
#include "bin_cbom/parsers/macho_parser.hpp"
#include "bin_cbom/parsers/pe_parser.hpp"

namespace bin_cbom {

BinaryFormat BinaryParser::sniff_format(std::span<const uint8_t> data) {
  if (ArParser::is_ar(data)) return BinaryFormat::Archive;
  if (ElfParser::is_elf(data)) return BinaryFormat::Elf;
  if (PeParser::is_pe(data)) return BinaryFormat::Pe;
  if (MachoParser::is_macho_fat(data)) return BinaryFormat::MachOFat;
  if (MachoParser::is_macho_thin(data)) return BinaryFormat::MachO;
  return BinaryFormat::Unknown;
}

std::vector<ParsedBinary> BinaryParser::parse(std::span<const uint8_t> data,
                                              std::string_view virtual_path) {
  const auto fmt = sniff_format(data);
  if (fmt == BinaryFormat::Elf) {
    if (auto res = ElfParser::parse(data, virtual_path)) {
      return {std::move(*res)};
    }
  } else if (fmt == BinaryFormat::Pe) {
    if (auto res = PeParser::parse(data, virtual_path)) {
      return {std::move(*res)};
    }
  } else if (fmt == BinaryFormat::MachO || fmt == BinaryFormat::MachOFat) {
    return MachoParser::parse(data, virtual_path);
  }
  return {};
}

}  // namespace bin_cbom
