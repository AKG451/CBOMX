#include "bin_cbom/parsers/elf_parser.hpp"
#include "bin_cbom/core/byte_reader.hpp"
#include "bin_cbom/core/sha256.hpp"

#include <algorithm>
#include <iomanip>
#include <sstream>

namespace bin_cbom {

namespace {

// ELF Identification constants
constexpr uint8_t EI_CLASS = 4;
constexpr uint8_t EI_DATA = 5;
constexpr uint8_t ELFCLASS32 = 1;
constexpr uint8_t ELFCLASS64 = 2;
constexpr uint8_t ELFDATA2LSB = 1;
constexpr uint8_t ELFDATA2MSB = 2;

// ELF Types
constexpr uint16_t ET_DYN = 3;

// Machine types
constexpr uint16_t EM_386 = 3;
constexpr uint16_t EM_PPC = 20;
constexpr uint16_t EM_PPC64 = 21;
constexpr uint16_t EM_S390 = 22;
constexpr uint16_t EM_ARM = 40;
constexpr uint16_t EM_X86_64 = 62;
constexpr uint16_t EM_MIPS = 8;
constexpr uint16_t EM_AARCH64 = 183;
constexpr uint16_t EM_RISCV = 243;

// Section types
constexpr uint32_t SHT_SYMTAB = 2;
constexpr uint32_t SHT_STRTAB = 3;
constexpr uint32_t SHT_DYNAMIC = 6;
constexpr uint32_t SHT_NOTE = 7;
constexpr uint32_t SHT_NOBITS = 8;
constexpr uint32_t SHT_DYNSYM = 11;

// Section flags
constexpr uint64_t SHF_WRITE = 0x1;
constexpr uint64_t SHF_ALLOC = 0x2;
constexpr uint64_t SHF_EXECINSTR = 0x4;

// Program header types
constexpr uint32_t PT_LOAD = 1;
constexpr uint32_t PT_DYNAMIC = 2;

// Dynamic tags
constexpr uint64_t DT_NULL = 0;
constexpr uint64_t DT_NEEDED = 1;
constexpr uint64_t DT_STRTAB = 5;
constexpr uint64_t DT_STRSZ = 10;

// Symbol bindings
constexpr uint8_t STB_GLOBAL = 1;
constexpr uint8_t STB_WEAK = 2;

Architecture map_elf_machine(uint16_t e_machine, uint8_t bitness) {
  switch (e_machine) {
    case EM_386: return Architecture::X86;
    case EM_X86_64: return Architecture::X86_64;
    case EM_ARM: return Architecture::Arm32;
    case EM_AARCH64: return Architecture::Arm64;
    case EM_RISCV: return bitness == 64 ? Architecture::RiscV64 : Architecture::RiscV32;
    case EM_MIPS: return bitness == 64 ? Architecture::Mips64 : Architecture::Mips;
    case EM_PPC: return Architecture::PowerPc;
    case EM_PPC64: return Architecture::PowerPc64;
    case EM_S390: return Architecture::S390x;
    default: return Architecture::Unknown;
  }
}

struct LoadSegment {
  uint64_t vaddr = 0;
  uint64_t memsz = 0;
  uint64_t offset = 0;
  uint64_t filesz = 0;
};

std::optional<uint64_t> vaddr_to_offset(uint64_t vaddr, const std::vector<LoadSegment>& loads,
                                        const std::vector<SectionInfo>& sections) {
  for (const auto& seg : loads) {
    if (vaddr >= seg.vaddr && seg.filesz > 0 && (vaddr - seg.vaddr) < seg.filesz) {
      return seg.offset + (vaddr - seg.vaddr);
    }
  }
  for (const auto& sec : sections) {
    if (sec.has_file_data && sec.virtual_address != 0 && sec.size > 0 &&
        vaddr >= sec.virtual_address && (vaddr - sec.virtual_address) < sec.size) {
      return sec.file_offset + (vaddr - sec.virtual_address);
    }
  }
  return std::nullopt;
}

std::string hex_bytes(std::span<const uint8_t> bytes) {
  std::ostringstream oss;
  oss << std::hex << std::setfill('0');
  for (uint8_t b : bytes) {
    oss << std::setw(2) << static_cast<unsigned>(b);
  }
  return oss.str();
}

}  // namespace

bool ElfParser::is_elf(std::span<const uint8_t> data) {
  return data.size() >= 16 && data[0] == 0x7f && data[1] == 'E' && data[2] == 'L' &&
         data[3] == 'F';
}

std::optional<ParsedBinary> ElfParser::parse(std::span<const uint8_t> data,
                                             std::string_view virtual_path) {
  if (!is_elf(data)) return std::nullopt;

  const uint8_t ei_class = data[EI_CLASS];
  const uint8_t ei_data = data[EI_DATA];
  if ((ei_class != ELFCLASS32 && ei_class != ELFCLASS64) ||
      (ei_data != ELFDATA2LSB && ei_data != ELFDATA2MSB)) {
    return std::nullopt;
  }

  const bool is64 = (ei_class == ELFCLASS64);
  const Endianness endian = (ei_data == ELFDATA2MSB) ? Endianness::Big : Endianness::Little;
  ByteReader reader(data, endian);

  if ((is64 && data.size() < 64) || (!is64 && data.size() < 52)) {
    return std::nullopt;
  }

  ParsedBinary bin;
  bin.path = std::string(virtual_path);
  bin.format = BinaryFormat::Elf;
  bin.endian = endian;
  bin.bitness = is64 ? 64 : 32;
  bin.file_size = data.size();
  bin.sha256 = Sha256::hex_digest(data);

  const uint16_t e_type = reader.read_u16(16).value_or(0);
  const uint16_t e_machine = reader.read_u16(18).value_or(0);
  bin.is_pie = (e_type == ET_DYN);
  bin.arch = map_elf_machine(e_machine, bin.bitness);

  const uint64_t e_phoff = is64 ? reader.read_u64(32).value_or(0) : reader.read_u32(28).value_or(0);
  const uint64_t e_shoff = is64 ? reader.read_u64(40).value_or(0) : reader.read_u32(32).value_or(0);
  const uint16_t e_phentsize = reader.read_u16(is64 ? 54 : 42).value_or(0);
  const uint16_t e_phnum = reader.read_u16(is64 ? 56 : 44).value_or(0);
  const uint16_t e_shentsize = reader.read_u16(is64 ? 58 : 46).value_or(0);
  const uint16_t e_shnum = reader.read_u16(is64 ? 60 : 48).value_or(0);
  const uint16_t e_shstrndx = reader.read_u16(is64 ? 62 : 50).value_or(0);

  // Parse program headers for PT_LOAD and PT_DYNAMIC
  std::vector<LoadSegment> load_segments;
  std::optional<std::pair<uint64_t, uint64_t>> pt_dynamic;
  const uint16_t min_phent = is64 ? 56 : 32;
  if (e_phnum != 0 &&
      (e_phoff == 0 || e_phentsize < min_phent || e_phnum >= 4096 ||
       !reader.in_bounds(e_phoff, static_cast<uint64_t>(e_phnum) * e_phentsize))) {
    bin.warnings.push_back("Incomplete ELF program header table: " + bin.path);
  }
  if (e_phoff > 0 && e_phoff <= data.size() && e_phnum > 0 && e_phentsize >= min_phent &&
      e_phnum < 4096) {
    for (uint16_t i = 0; i < e_phnum; ++i) {
      const uint64_t rel = static_cast<uint64_t>(i) * e_phentsize;
      if (rel > data.size() - e_phoff) break;
      const size_t off = static_cast<size_t>(e_phoff + rel);
      if (!reader.in_bounds(off, min_phent)) break;
      const uint32_t p_type = reader.read_u32(off).value_or(0);
      uint64_t p_offset = 0, p_vaddr = 0, p_filesz = 0, p_memsz = 0;
      if (is64) {
        p_offset = reader.read_u64(off + 8).value_or(0);
        p_vaddr = reader.read_u64(off + 16).value_or(0);
        p_filesz = reader.read_u64(off + 32).value_or(0);
        p_memsz = reader.read_u64(off + 40).value_or(0);
      } else {
        p_offset = reader.read_u32(off + 4).value_or(0);
        p_vaddr = reader.read_u32(off + 8).value_or(0);
        p_filesz = reader.read_u32(off + 16).value_or(0);
        p_memsz = reader.read_u32(off + 20).value_or(0);
      }
      if (p_type == PT_LOAD) {
        load_segments.push_back({p_vaddr, p_memsz, p_offset, p_filesz});
      } else if (p_type == PT_DYNAMIC && !pt_dynamic.has_value()) {
        pt_dynamic = {p_offset, p_filesz};
      }
    }
  }

  // Raw section header records
  struct RawShdr {
    uint32_t sh_name = 0;
    uint32_t sh_type = 0;
    uint64_t sh_flags = 0;
    uint64_t sh_addr = 0;
    uint64_t sh_offset = 0;
    uint64_t sh_size = 0;
    uint32_t sh_link = 0;
    uint64_t sh_entsize = 0;
  };
  std::vector<RawShdr> raw_sections;

  const uint16_t min_shent = is64 ? 64 : 40;
  if ((e_shnum != 0 || e_shoff != 0) &&
      (e_shoff == 0 || e_shnum == 0 || e_shentsize < min_shent || e_shnum >= 16384 ||
       !reader.in_bounds(e_shoff, static_cast<uint64_t>(e_shnum) * e_shentsize))) {
    bin.warnings.push_back("Incomplete or unsupported ELF section header table: " + bin.path);
  }
  if (e_shoff > 0 && e_shoff <= data.size() && e_shnum > 0 && e_shentsize >= min_shent &&
      e_shnum < 16384) {
    raw_sections.reserve(e_shnum);
    for (uint16_t i = 0; i < e_shnum; ++i) {
      const uint64_t rel = static_cast<uint64_t>(i) * e_shentsize;
      if (rel > data.size() - e_shoff) break;
      const size_t off = static_cast<size_t>(e_shoff + rel);
      if (!reader.in_bounds(off, min_shent)) break;
      RawShdr sh;
      sh.sh_name = reader.read_u32(off).value_or(0);
      sh.sh_type = reader.read_u32(off + 4).value_or(0);
      if (is64) {
        sh.sh_flags = reader.read_u64(off + 8).value_or(0);
        sh.sh_addr = reader.read_u64(off + 16).value_or(0);
        sh.sh_offset = reader.read_u64(off + 24).value_or(0);
        sh.sh_size = reader.read_u64(off + 32).value_or(0);
        sh.sh_link = reader.read_u32(off + 40).value_or(0);
        sh.sh_entsize = reader.read_u64(off + 56).value_or(0);
      } else {
        sh.sh_flags = reader.read_u32(off + 8).value_or(0);
        sh.sh_addr = reader.read_u32(off + 12).value_or(0);
        sh.sh_offset = reader.read_u32(off + 16).value_or(0);
        sh.sh_size = reader.read_u32(off + 20).value_or(0);
        sh.sh_link = reader.read_u32(off + 24).value_or(0);
        sh.sh_entsize = reader.read_u32(off + 36).value_or(0);
      }
      raw_sections.push_back(sh);
    }
  }

  // Locate .shstrtab
  std::optional<std::span<const uint8_t>> shstrtab;
  if (e_shstrndx < raw_sections.size()) {
    const auto& shstr = raw_sections[e_shstrndx];
    if (shstr.sh_type == SHT_STRTAB && reader.in_bounds(shstr.sh_offset, shstr.sh_size)) {
      shstrtab = reader.slice(shstr.sh_offset, shstr.sh_size);
    }
  }

  bool has_symtab = false;
  std::optional<std::pair<uint64_t, uint64_t>> sh_dynamic;
  std::optional<uint32_t> sh_dynamic_link;

  for (const auto& sh : raw_sections) {
    SectionInfo info;
    if (shstrtab.has_value() && sh.sh_name < shstrtab->size()) {
      ByteReader str_reader(*shstrtab, endian);
      info.name = str_reader.read_cstr(sh.sh_name, 512);
    }
    info.virtual_address = sh.sh_addr;
    info.file_offset = sh.sh_offset;
    info.size = sh.sh_size;
    info.executable = (sh.sh_flags & SHF_EXECINSTR) != 0;
    info.writable = (sh.sh_flags & SHF_WRITE) != 0;
    info.readable = (sh.sh_flags & SHF_ALLOC) != 0 || !info.name.empty();
    info.has_file_data = (sh.sh_type != SHT_NOBITS);
    bin.sections.push_back(info);

    if (sh.sh_type == SHT_SYMTAB) {
      has_symtab = true;
    } else if (sh.sh_type == SHT_DYNAMIC && !sh_dynamic.has_value()) {
      sh_dynamic = {sh.sh_offset, sh.sh_size};
      sh_dynamic_link = sh.sh_link;
    } else if (sh.sh_type == SHT_NOTE && info.name == ".note.gnu.build-id" &&
               reader.in_bounds(sh.sh_offset, sh.sh_size) && sh.sh_size >= 16) {
      const uint32_t namesz = reader.read_u32(sh.sh_offset).value_or(0);
      const uint32_t descsz = reader.read_u32(sh.sh_offset + 4).value_or(0);
      const uint32_t note_type = reader.read_u32(sh.sh_offset + 8).value_or(0);
      const uint64_t aligned_name = (static_cast<uint64_t>(namesz) + 3ULL) & ~3ULL;
      const uint64_t desc_off = sh.sh_offset + 12 + aligned_name;
      if (note_type == 3 && descsz > 0 && descsz <= 64 && reader.in_bounds(desc_off, descsz)) {
        bin.build_id = hex_bytes(*reader.slice(desc_off, descsz));
      }
    }
  }
  bin.is_stripped = !has_symtab;

  // Parse symbol tables (.symtab and .dynsym)
  for (const auto& sh : raw_sections) {
    if (sh.sh_type != SHT_SYMTAB && sh.sh_type != SHT_DYNSYM) continue;
    if (sh.sh_link >= raw_sections.size()) continue;

    const auto& str_sh = raw_sections[sh.sh_link];
    if (!reader.in_bounds(sh.sh_offset, sh.sh_size) ||
        !reader.in_bounds(str_sh.sh_offset, str_sh.sh_size)) {
      continue;
    }
    const auto str_span = *reader.slice(str_sh.sh_offset, str_sh.sh_size);
    ByteReader str_reader(str_span, endian);

    const size_t entry_size = sh.sh_entsize > 0 ? static_cast<size_t>(sh.sh_entsize) : (is64 ? 24 : 16);
    if (entry_size < (is64 ? 24u : 16u)) continue;

    const size_t count = static_cast<size_t>(sh.sh_size) / entry_size;
    for (size_t i = 0; i < count; ++i) {
      const size_t off = static_cast<size_t>(sh.sh_offset) + i * entry_size;
      if (!reader.in_bounds(off, entry_size)) break;

      const uint32_t st_name = reader.read_u32(off).value_or(0);
      if (st_name == 0 || st_name >= str_span.size()) continue;
      std::string sym_name = str_reader.read_cstr(st_name, 1024);
      if (sym_name.empty()) continue;

      uint8_t st_info = 0;
      uint16_t st_shndx = 0;
      uint64_t st_value = 0;
      uint64_t st_size = 0;

      if (is64) {
        st_info = reader.read_u8(off + 4).value_or(0);
        st_shndx = reader.read_u16(off + 6).value_or(0);
        st_value = reader.read_u64(off + 8).value_or(0);
        st_size = reader.read_u64(off + 16).value_or(0);
      } else {
        st_value = reader.read_u32(off + 4).value_or(0);
        st_size = reader.read_u32(off + 8).value_or(0);
        st_info = reader.read_u8(off + 12).value_or(0);
        st_shndx = reader.read_u16(off + 14).value_or(0);
      }

      const uint8_t bind = static_cast<uint8_t>(st_info >> 4);
      const uint8_t type = st_info & 0x0fU;
      SymbolInfo sym;
      sym.name = std::move(sym_name);
      sym.address = st_value;
      sym.size = st_size;
      sym.is_import = (st_shndx == 0);
      sym.is_export = (st_shndx != 0) && (bind == STB_GLOBAL || bind == STB_WEAK);
      sym.is_data = (type == 1 || type == 3 || type == 4 || type == 5 || type == 6);
      bin.symbols.push_back(std::move(sym));
    }
  }

  // Parse DT_NEEDED from .dynamic / PT_DYNAMIC
  auto dyn_region = sh_dynamic.has_value() ? sh_dynamic : pt_dynamic;
  if (dyn_region.has_value() && reader.in_bounds(dyn_region->first, dyn_region->second)) {
    const size_t dyn_off = static_cast<size_t>(dyn_region->first);
    const size_t dyn_size = static_cast<size_t>(dyn_region->second);
    const size_t dyn_entsize = is64 ? 16 : 8;

    std::optional<uint64_t> dt_strtab_vaddr;
    uint64_t dt_strsz = 0;
    std::vector<uint64_t> needed_offsets;

    for (size_t pos = 0; pos + dyn_entsize <= dyn_size; pos += dyn_entsize) {
      const uint64_t tag =
          is64 ? reader.read_u64(dyn_off + pos).value_or(0) : reader.read_u32(dyn_off + pos).value_or(0);
      const uint64_t val = is64 ? reader.read_u64(dyn_off + pos + 8).value_or(0)
                                : reader.read_u32(dyn_off + pos + 4).value_or(0);
      if (tag == DT_NULL) break;
      if (tag == DT_NEEDED) {
        needed_offsets.push_back(val);
      } else if (tag == DT_STRTAB) {
        dt_strtab_vaddr = val;
      } else if (tag == DT_STRSZ) {
        dt_strsz = val;
      }
    }

    std::optional<std::span<const uint8_t>> dynstr_span;
    if (sh_dynamic_link.has_value() && *sh_dynamic_link < raw_sections.size()) {
      const auto& ds = raw_sections[*sh_dynamic_link];
      if (reader.in_bounds(ds.sh_offset, ds.sh_size)) {
        dynstr_span = reader.slice(ds.sh_offset, ds.sh_size);
      }
    }
    if (!dynstr_span.has_value() && dt_strtab_vaddr.has_value()) {
      if (auto str_off = vaddr_to_offset(*dt_strtab_vaddr, load_segments, bin.sections)) {
        const size_t avail = data.size() - *str_off;
        const size_t len = dt_strsz > 0 ? std::min<size_t>(avail, static_cast<size_t>(dt_strsz)) : avail;
        dynstr_span = reader.slice(*str_off, len);
      }
    }

    if (dynstr_span.has_value()) {
      ByteReader dynstr_reader(*dynstr_span, endian);
      for (uint64_t str_off : needed_offsets) {
        if (str_off < dynstr_span->size()) {
          std::string dep = dynstr_reader.read_cstr(static_cast<size_t>(str_off), 512);
          if (!dep.empty()) {
            bin.dependencies.push_back(std::move(dep));
          }
        }
      }
    }
  }

  return bin;
}

}  // namespace bin_cbom
