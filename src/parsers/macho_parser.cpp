#include "bin_cbom/parsers/macho_parser.hpp"
#include "bin_cbom/core/byte_reader.hpp"
#include "bin_cbom/core/sha256.hpp"

#include <iomanip>
#include <sstream>

namespace bin_cbom {

namespace {

constexpr uint32_t MH_MAGIC = 0xFEEDFACEU;
constexpr uint32_t MH_CIGAM = 0xCEFAEDFEU;
constexpr uint32_t MH_MAGIC_64 = 0xFEEDFACFU;
constexpr uint32_t MH_CIGAM_64 = 0xCFFAEDFEU;

constexpr uint32_t FAT_MAGIC = 0xCAFEBABEU;
constexpr uint32_t FAT_CIGAM = 0xBEBAFECAU;
constexpr uint32_t FAT_MAGIC_64 = 0xCAFEBABFU;
constexpr uint32_t FAT_CIGAM_64 = 0xBFBAFECAU;

constexpr uint32_t MH_TWOLEVEL = 0x80U;
constexpr uint32_t MH_PIE = 0x00200000U;

constexpr uint32_t CPU_ARCH_ABI64 = 0x01000000U;
constexpr uint32_t CPU_TYPE_X86 = 7;
constexpr uint32_t CPU_TYPE_X86_64 = CPU_TYPE_X86 | CPU_ARCH_ABI64;
constexpr uint32_t CPU_TYPE_ARM = 12;
constexpr uint32_t CPU_TYPE_ARM64 = CPU_TYPE_ARM | CPU_ARCH_ABI64;
constexpr uint32_t CPU_TYPE_POWERPC = 18;
constexpr uint32_t CPU_TYPE_POWERPC64 = CPU_TYPE_POWERPC | CPU_ARCH_ABI64;

constexpr uint32_t LC_REQ_DYLD = 0x80000000U;
constexpr uint32_t LC_SEGMENT = 0x1;
constexpr uint32_t LC_SYMTAB = 0x2;
constexpr uint32_t LC_LOAD_DYLIB = 0xC;
constexpr uint32_t LC_LOAD_WEAK_DYLIB = 0x18 | LC_REQ_DYLD;
constexpr uint32_t LC_SEGMENT_64 = 0x19;
constexpr uint32_t LC_UUID = 0x1B;
constexpr uint32_t LC_REEXPORT_DYLIB = 0x1F | LC_REQ_DYLD;
constexpr uint32_t LC_LAZY_LOAD_DYLIB = 0x20;
constexpr uint32_t LC_CODE_SIGNATURE = 0x1D;
constexpr uint32_t LC_LOAD_UPWARD_DYLIB = 0x23 | LC_REQ_DYLD;

constexpr uint8_t N_TYPE = 0x0e;
constexpr uint8_t N_UNDF = 0x0;
constexpr uint8_t N_EXT = 0x01;

Architecture map_macho_cpu(uint32_t cputype) {
  switch (cputype) {
    case CPU_TYPE_X86: return Architecture::X86;
    case CPU_TYPE_X86_64: return Architecture::X86_64;
    case CPU_TYPE_ARM: return Architecture::Arm32;
    case CPU_TYPE_ARM64: return Architecture::Arm64;
    case CPU_TYPE_POWERPC: return Architecture::PowerPc;
    case CPU_TYPE_POWERPC64: return Architecture::PowerPc64;
    default: return Architecture::Unknown;
  }
}

std::optional<ParsedBinary> parse_thin(std::span<const uint8_t> data,
                                       std::string_view virtual_path) {
  if (data.size() < 28) return std::nullopt;
  ByteReader probe(data, Endianness::Little);
  const uint32_t magic_le = probe.read_u32_le(0).value_or(0);

  bool is64 = false;
  Endianness endian = Endianness::Little;
  if (magic_le == MH_MAGIC) {
    is64 = false;
    endian = Endianness::Little;
  } else if (magic_le == MH_CIGAM) {
    is64 = false;
    endian = Endianness::Big;
  } else if (magic_le == MH_MAGIC_64) {
    is64 = true;
    endian = Endianness::Little;
  } else if (magic_le == MH_CIGAM_64) {
    is64 = true;
    endian = Endianness::Big;
  } else {
    return std::nullopt;
  }

  const size_t hdr_size = is64 ? 32 : 28;
  if (data.size() < hdr_size) return std::nullopt;

  ByteReader r(data, endian);
  const uint32_t cputype = r.read_u32(4).value_or(0);
  const uint32_t ncmds = r.read_u32(16).value_or(0);
  const uint32_t sizeofcmds = r.read_u32(20).value_or(0);
  const uint32_t flags = r.read_u32(24).value_or(0);

  if (ncmds > 8192 || !r.in_bounds(hdr_size, sizeofcmds)) {
    return std::nullopt;
  }

  ParsedBinary bin;
  bin.path = std::string(virtual_path);
  bin.format = BinaryFormat::MachO;
  bin.endian = endian;
  bin.bitness = is64 ? 64 : 32;
  bin.arch = map_macho_cpu(cputype);
  bin.is_pie = (flags & MH_PIE) != 0;
  bin.file_size = data.size();
  bin.sha256 = Sha256::hex_digest(data);

  bool has_symtab = false;
  const bool twolevel = (flags & MH_TWOLEVEL) != 0;
  std::vector<std::pair<size_t, uint8_t>> sym_ordinals;
  size_t lc_off = hdr_size;
  const size_t lc_end = hdr_size + sizeofcmds;

  for (uint32_t i = 0; i < ncmds && lc_off + 8 <= lc_end; ++i) {
    const uint32_t cmd = r.read_u32(lc_off).value_or(0);
    const uint32_t cmdsize = r.read_u32(lc_off + 4).value_or(0);
    if (cmdsize < 8 || lc_off + cmdsize > lc_end) break;

    if (cmd == LC_SEGMENT && cmdsize >= 56) {
      const uint32_t nsects = r.read_u32(lc_off + 48).value_or(0);
      size_t sec_off = lc_off + 56;
      for (uint32_t s = 0; s < nsects && sec_off + 68 <= lc_off + cmdsize; ++s, sec_off += 68) {
        SectionInfo sec;
        const std::string sectname = r.read_fixed_str(sec_off, 16);
        const std::string segname = r.read_fixed_str(sec_off + 16, 16);
        sec.name = segname + "," + sectname;
        sec.virtual_address = r.read_u32(sec_off + 32).value_or(0);
        sec.size = r.read_u32(sec_off + 36).value_or(0);
        sec.file_offset = r.read_u32(sec_off + 40).value_or(0);
        sec.executable = (segname == "__TEXT");
        sec.writable = (segname == "__DATA");
        bin.sections.push_back(std::move(sec));
      }
    } else if (cmd == LC_SEGMENT_64 && cmdsize >= 72) {
      const uint32_t nsects = r.read_u32(lc_off + 64).value_or(0);
      size_t sec_off = lc_off + 72;
      for (uint32_t s = 0; s < nsects && sec_off + 80 <= lc_off + cmdsize; ++s, sec_off += 80) {
        SectionInfo sec;
        const std::string sectname = r.read_fixed_str(sec_off, 16);
        const std::string segname = r.read_fixed_str(sec_off + 16, 16);
        sec.name = segname + "," + sectname;
        sec.virtual_address = r.read_u64(sec_off + 32).value_or(0);
        sec.size = r.read_u64(sec_off + 40).value_or(0);
        sec.file_offset = r.read_u32(sec_off + 48).value_or(0);
        sec.executable = (segname == "__TEXT");
        sec.writable = (segname == "__DATA");
        bin.sections.push_back(std::move(sec));
      }
    } else if (cmd == LC_SYMTAB && cmdsize >= 24) {
      const uint32_t symoff = r.read_u32(lc_off + 8).value_or(0);
      const uint32_t nsyms = r.read_u32(lc_off + 12).value_or(0);
      const uint32_t stroff = r.read_u32(lc_off + 16).value_or(0);
      const uint32_t strsize = r.read_u32(lc_off + 20).value_or(0);
      const size_t nlist_sz = is64 ? 16 : 12;

      if (nsyms > 0 && nsyms < 500000 && r.in_bounds(symoff, static_cast<size_t>(nsyms) * nlist_sz) &&
          r.in_bounds(stroff, strsize)) {
        has_symtab = true;
        const auto str_span = *r.slice(stroff, strsize);
        ByteReader str_r(str_span, endian);
        for (uint32_t s = 0; s < nsyms; ++s) {
          const size_t n_off = symoff + static_cast<size_t>(s) * nlist_sz;
          const uint32_t strx = r.read_u32(n_off).value_or(0);
          if (strx == 0 || strx >= strsize) continue;
          const uint8_t n_type = r.read_u8(n_off + 4).value_or(0);
          if ((n_type & 0xE0U) != 0) continue;  // Skip STAB debug entries

          std::string name = str_r.read_cstr(strx, 1024);
          if (name.empty()) continue;

          SymbolInfo sym;
          sym.name = std::move(name);
          sym.address = is64 ? r.read_u64(n_off + 8).value_or(0) : r.read_u32(n_off + 8).value_or(0);
          sym.is_import = ((n_type & N_TYPE) == N_UNDF) && ((n_type & N_EXT) != 0);
          sym.is_export = ((n_type & N_TYPE) != N_UNDF) && ((n_type & N_EXT) != 0);
          if (twolevel && sym.is_import) {
            const uint16_t n_desc = r.read_u16(n_off + 6).value_or(0);
            const uint8_t ord = static_cast<uint8_t>((n_desc >> 8) & 0xFFU);
            if (ord >= 1 && ord < 0xFEU) {
              sym_ordinals.emplace_back(bin.symbols.size(), ord);
            }
          }
          bin.symbols.push_back(std::move(sym));
        }
      }
    } else if ((cmd == LC_LOAD_DYLIB || cmd == LC_LOAD_WEAK_DYLIB || cmd == LC_REEXPORT_DYLIB ||
                cmd == LC_LOAD_UPWARD_DYLIB || cmd == LC_LAZY_LOAD_DYLIB) &&
               cmdsize >= 24) {
      const uint32_t name_off = r.read_u32(lc_off + 8).value_or(0);
      if (name_off >= 24 && name_off < cmdsize) {
        std::string dylib = r.read_cstr(lc_off + name_off, cmdsize - name_off);
        if (!dylib.empty()) {
          bin.dependencies.push_back(std::move(dylib));
        }
      }
    } else if (cmd == LC_UUID && cmdsize >= 24) {
      std::ostringstream oss;
      oss << std::hex << std::setfill('0');
      for (size_t b = 0; b < 16; ++b) {
        oss << std::setw(2) << static_cast<unsigned>(r.read_u8(lc_off + 8 + b).value_or(0));
      }
      bin.build_id = oss.str();
    } else if (cmd == LC_CODE_SIGNATURE && cmdsize >= 16) {
      const uint32_t dataoff = r.read_u32(lc_off + 8).value_or(0);
      const uint32_t datasize = r.read_u32(lc_off + 12).value_or(0);
      if (datasize > 0 && r.in_bounds(dataoff, datasize)) {
        EmbeddedBlob blob;
        blob.kind = "macho-code-signature";
        blob.file_offset = dataoff;
        const auto slice = *r.slice(dataoff, datasize);
        blob.data.assign(slice.begin(), slice.end());
        bin.embedded_blobs.push_back(std::move(blob));
      }
    }

    lc_off += cmdsize;
  }

  if (twolevel) {
    for (const auto& [sym_idx, ord] : sym_ordinals) {
      if (ord >= 1 && static_cast<size_t>(ord) <= bin.dependencies.size()) {
        bin.symbols[sym_idx].library = bin.dependencies[static_cast<size_t>(ord) - 1];
      }
    }
  }

  bin.is_stripped = !has_symtab;
  return bin;
}

}  // namespace

bool MachoParser::is_macho_thin(std::span<const uint8_t> data) {
  if (data.size() < 28) return false;
  ByteReader r(data, Endianness::Little);
  const uint32_t m = r.read_u32_le(0).value_or(0);
  return m == MH_MAGIC || m == MH_CIGAM || m == MH_MAGIC_64 || m == MH_CIGAM_64;
}

bool MachoParser::is_macho_fat(std::span<const uint8_t> data) {
  if (data.size() < 28) return false;
  ByteReader r(data, Endianness::Big);
  const uint32_t m = r.read_u32_be(0).value_or(0);
  if (m != FAT_MAGIC && m != FAT_CIGAM && m != FAT_MAGIC_64 && m != FAT_CIGAM_64) {
    return false;
  }
  const bool is64 = (m == FAT_MAGIC_64 || m == FAT_CIGAM_64);
  const bool swap = (m == FAT_CIGAM || m == FAT_CIGAM_64);
  ByteReader fr(data, swap ? Endianness::Little : Endianness::Big);
  const uint32_t nfat = fr.read_u32(4).value_or(0);
  if (nfat == 0 || nfat > 16) return false;  // Rules out Java class files where bytes 4..7 are minor/major version (>= 45)
  const size_t arch_sz = is64 ? 32 : 20;
  if (!fr.in_bounds(8, static_cast<size_t>(nfat) * arch_sz)) return false;
  const uint64_t first_off = is64 ? fr.read_u64(16).value_or(0) : fr.read_u32(16).value_or(0);
  const uint64_t first_sz = is64 ? fr.read_u64(24).value_or(0) : fr.read_u32(20).value_or(0);
  if (first_sz < 28 || !fr.in_bounds(first_off, first_sz)) return false;
  return is_macho_thin(data.subspan(static_cast<size_t>(first_off), static_cast<size_t>(first_sz)));
}

bool MachoParser::is_macho(std::span<const uint8_t> data) {
  return is_macho_thin(data) || is_macho_fat(data);
}

std::vector<ParsedBinary> MachoParser::parse(std::span<const uint8_t> data,
                                             std::string_view virtual_path) {
  std::vector<ParsedBinary> results;
  if (is_macho_thin(data)) {
    if (auto bin = parse_thin(data, virtual_path)) {
      results.push_back(std::move(*bin));
    }
    return results;
  }

  if (!is_macho_fat(data)) return results;

  ByteReader probe(data, Endianness::Big);
  const uint32_t m = probe.read_u32_be(0).value_or(0);
  const bool is64 = (m == FAT_MAGIC_64 || m == FAT_CIGAM_64);
  const bool swap = (m == FAT_CIGAM || m == FAT_CIGAM_64);
  ByteReader fr(data, swap ? Endianness::Little : Endianness::Big);

  const uint32_t nfat = fr.read_u32(4).value_or(0);
  const size_t arch_sz = is64 ? 32 : 20;

  for (uint32_t i = 0; i < nfat; ++i) {
    const size_t off = 8 + static_cast<size_t>(i) * arch_sz;
    if (!fr.in_bounds(off, arch_sz)) break;
    const uint32_t cputype = fr.read_u32(off).value_or(0);
    const uint64_t slice_off = is64 ? fr.read_u64(off + 8).value_or(0) : fr.read_u32(off + 8).value_or(0);
    const uint64_t slice_sz = is64 ? fr.read_u64(off + 16).value_or(0) : fr.read_u32(off + 12).value_or(0);
    if (!fr.in_bounds(slice_off, slice_sz)) continue;

    const std::string slice_path =
        std::string(virtual_path) + "#" + to_string(map_macho_cpu(cputype));
    if (auto bin = parse_thin(data.subspan(static_cast<size_t>(slice_off), static_cast<size_t>(slice_sz)),
                              slice_path)) {
      bin->slice_offset = slice_off;
      bin->slice_size = slice_sz;
      results.push_back(std::move(*bin));
    }
  }
  if (!results.empty() && results.size() != nfat) {
    results.front().warnings.push_back("Unable to parse every Mach-O slice: " +
                                       std::string(virtual_path));
  }
  return results;
}

}  // namespace bin_cbom
