#include "bin_cbom/parsers/pe_parser.hpp"
#include "bin_cbom/core/byte_reader.hpp"
#include "bin_cbom/core/sha256.hpp"

#include <algorithm>
#include <unordered_set>

namespace bin_cbom {

namespace {

constexpr uint16_t IMAGE_DOS_SIGNATURE = 0x5A4D;      // "MZ"
constexpr uint32_t IMAGE_NT_SIGNATURE = 0x00004550;   // "PE\0\0"
constexpr uint16_t PE32_MAGIC = 0x010B;
constexpr uint16_t PE32PLUS_MAGIC = 0x020B;

constexpr uint16_t IMAGE_FILE_MACHINE_I386 = 0x014C;
constexpr uint16_t IMAGE_FILE_MACHINE_AMD64 = 0x8664;
constexpr uint16_t IMAGE_FILE_MACHINE_ARM = 0x01C0;
constexpr uint16_t IMAGE_FILE_MACHINE_ARMNT = 0x01C4;
constexpr uint16_t IMAGE_FILE_MACHINE_ARM64 = 0xAA64;

constexpr uint16_t IMAGE_FILE_DEBUG_STRIPPED = 0x0200;
constexpr uint16_t IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040;

constexpr uint32_t IMAGE_SCN_CNT_CODE = 0x00000020;
constexpr uint32_t IMAGE_SCN_MEM_EXECUTE = 0x20000000;
constexpr uint32_t IMAGE_SCN_MEM_READ = 0x40000000;
constexpr uint32_t IMAGE_SCN_MEM_WRITE = 0x80000000;

constexpr size_t DIR_EXPORT = 0;
constexpr size_t DIR_IMPORT = 1;
constexpr size_t DIR_SECURITY = 4;
constexpr size_t DIR_DEBUG = 6;
constexpr size_t DIR_DELAY_IMPORT = 13;

Architecture map_pe_machine(uint16_t machine) {
  switch (machine) {
    case IMAGE_FILE_MACHINE_I386: return Architecture::X86;
    case IMAGE_FILE_MACHINE_AMD64: return Architecture::X86_64;
    case IMAGE_FILE_MACHINE_ARM:
    case IMAGE_FILE_MACHINE_ARMNT: return Architecture::Arm32;
    case IMAGE_FILE_MACHINE_ARM64: return Architecture::Arm64;
    default: return Architecture::Unknown;
  }
}

struct PeSection {
  uint32_t virtual_size = 0;
  uint32_t virtual_address = 0;
  uint32_t raw_size = 0;
  uint32_t raw_offset = 0;
};

std::optional<uint32_t> rva_to_offset(uint32_t rva, const std::vector<PeSection>& sections,
                                      uint32_t size_of_headers) {
  if (rva < size_of_headers) {
    return rva;
  }
  for (const auto& s : sections) {
    const uint32_t span = std::max(s.virtual_size, s.raw_size);
    if (span == 0) continue;
    if (rva >= s.virtual_address && (rva - s.virtual_address) < span) {
      const uint32_t delta = rva - s.virtual_address;
      if (delta < s.raw_size) {
        return s.raw_offset + delta;
      }
      return std::nullopt;
    }
  }
  return std::nullopt;
}

}  // namespace

bool PeParser::is_pe(std::span<const uint8_t> data) {
  if (data.size() < 64) return false;
  ByteReader r(data, Endianness::Little);
  if (r.read_u16(0).value_or(0) != IMAGE_DOS_SIGNATURE) return false;
  const uint32_t lfanew = r.read_u32(60).value_or(0);
  if (lfanew < 64 || !r.in_bounds(lfanew, 24)) return false;
  return r.read_u32(lfanew).value_or(0) == IMAGE_NT_SIGNATURE;
}

std::optional<ParsedBinary> PeParser::parse(std::span<const uint8_t> data,
                                            std::string_view virtual_path) {
  if (!is_pe(data)) return std::nullopt;
  ByteReader r(data, Endianness::Little);

  const uint32_t nt_off = r.read_u32(60).value_or(0);
  const size_t file_hdr_off = static_cast<size_t>(nt_off) + 4;
  if (!r.in_bounds(file_hdr_off, 20)) return std::nullopt;

  const uint16_t machine = r.read_u16(file_hdr_off).value_or(0);
  const uint16_t num_sections = r.read_u16(file_hdr_off + 2).value_or(0);
  const uint32_t symtab_ptr = r.read_u32(file_hdr_off + 8).value_or(0);
  const uint32_t num_syms = r.read_u32(file_hdr_off + 12).value_or(0);
  const uint16_t opt_hdr_size = r.read_u16(file_hdr_off + 16).value_or(0);
  const uint16_t characteristics = r.read_u16(file_hdr_off + 18).value_or(0);

  const size_t opt_off = file_hdr_off + 20;
  if (opt_hdr_size < 24 || !r.in_bounds(opt_off, opt_hdr_size)) return std::nullopt;

  const uint16_t opt_magic = r.read_u16(opt_off).value_or(0);
  if (opt_magic != PE32_MAGIC && opt_magic != PE32PLUS_MAGIC) return std::nullopt;
  const bool is64 = (opt_magic == PE32PLUS_MAGIC);

  ParsedBinary bin;
  bin.path = std::string(virtual_path);
  bin.format = BinaryFormat::Pe;
  bin.endian = Endianness::Little;
  bin.bitness = is64 ? 64 : 32;
  bin.arch = map_pe_machine(machine);
  bin.file_size = data.size();
  bin.sha256 = Sha256::hex_digest(data);

  const uint64_t image_base =
      is64 ? r.read_u64(opt_off + 24).value_or(0) : r.read_u32(opt_off + 28).value_or(0);
  const uint32_t size_of_headers = r.read_u32(opt_off + 60).value_or(0);
  const uint16_t dll_chars = r.read_u16(opt_off + 70).value_or(0);
  bin.is_pie = (dll_chars & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) != 0;

  const size_t num_rva_off = opt_off + (is64 ? 108 : 92);
  const size_t data_dir_off = opt_off + (is64 ? 112 : 96);
  uint32_t num_dirs = 0;
  if (opt_off + opt_hdr_size >= num_rva_off + 4) {
    num_dirs = std::min<uint32_t>(r.read_u32(num_rva_off).value_or(0), 16);
  }

  auto get_data_dir = [&](size_t idx) -> std::pair<uint32_t, uint32_t> {
    if (idx >= num_dirs) return {0, 0};
    const size_t off = data_dir_off + idx * 8;
    if (off + 8 > opt_off + opt_hdr_size || !r.in_bounds(off, 8)) return {0, 0};
    return {r.read_u32(off).value_or(0), r.read_u32(off + 4).value_or(0)};
  };

  bin.is_stripped = (num_syms == 0) &&
                    ((characteristics & IMAGE_FILE_DEBUG_STRIPPED) != 0 ||
                     get_data_dir(DIR_DEBUG).second == 0);

  // Parse Section Headers
  const size_t sec_table_off = opt_off + opt_hdr_size;
  std::vector<PeSection> pe_sections;
  const uint16_t capped_secs = std::min<uint16_t>(num_sections, 1024);
  for (uint16_t i = 0; i < capped_secs; ++i) {
    const size_t off = sec_table_off + static_cast<size_t>(i) * 40;
    if (!r.in_bounds(off, 40)) break;

    SectionInfo sec;
    sec.name = r.read_fixed_str(off, 8);
    const uint32_t vsize = r.read_u32(off + 8).value_or(0);
    const uint32_t vaddr = r.read_u32(off + 12).value_or(0);
    const uint32_t rsize = r.read_u32(off + 16).value_or(0);
    const uint32_t roff = r.read_u32(off + 20).value_or(0);
    const uint32_t schars = r.read_u32(off + 36).value_or(0);

    sec.virtual_address = vaddr;
    sec.file_offset = roff;
    sec.size = rsize;
    sec.executable = (schars & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE)) != 0;
    sec.readable = (schars & IMAGE_SCN_MEM_READ) != 0;
    sec.writable = (schars & IMAGE_SCN_MEM_WRITE) != 0;
    bin.sections.push_back(sec);

    pe_sections.push_back({vsize, vaddr, rsize, roff});
  }

  std::unordered_set<std::string> seen_deps;
  auto add_dep = [&](const std::string& dll) {
    if (!dll.empty() && seen_deps.insert(dll).second) {
      bin.dependencies.push_back(dll);
    }
  };

  auto read_thunk_imports = [&](uint32_t thunk_rva, const std::string& dll_name,
                                bool entries_are_va = false) {
    auto thunk_off_opt = rva_to_offset(thunk_rva, pe_sections, size_of_headers);
    if (!thunk_off_opt.has_value()) return;
    size_t thunk_off = *thunk_off_opt;
    const size_t entry_sz = is64 ? 8 : 4;

    for (size_t count = 0; count < 65536 && r.in_bounds(thunk_off, entry_sz);
         ++count, thunk_off += entry_sz) {
      const uint64_t val =
          is64 ? r.read_u64(thunk_off).value_or(0) : r.read_u32(thunk_off).value_or(0);
      if (val == 0) break;

      const uint64_t ord_flag = is64 ? (1ULL << 63) : (1ULL << 31);
      SymbolInfo sym;
      sym.library = dll_name;
      sym.is_import = true;

      if ((val & ord_flag) != 0) {
        const uint16_t ord = static_cast<uint16_t>(val & 0xFFFFULL);
        sym.name = dll_name + "!#" + std::to_string(ord);
        bin.symbols.push_back(std::move(sym));
      } else {
        uint32_t hint_name_rva = 0;
        if (entries_are_va) {
          if (val < image_base || (val - image_base) > 0x7FFFFFFFULL) continue;
          hint_name_rva = static_cast<uint32_t>(val - image_base);
        } else {
          hint_name_rva = static_cast<uint32_t>(val & 0x7FFFFFFFULL);
        }
        auto hn_off = rva_to_offset(hint_name_rva, pe_sections, size_of_headers);
        if (hn_off.has_value() && r.in_bounds(*hn_off, 3)) {
          sym.name = r.read_cstr(*hn_off + 2, 1024);
          if (!sym.name.empty()) {
            bin.symbols.push_back(std::move(sym));
          }
        }
      }
    }
  };

  // Standard Import Directory
  const auto [imp_rva, imp_size] = get_data_dir(DIR_IMPORT);
  if (imp_rva != 0 && imp_size >= 20) {
    if (auto imp_off_opt = rva_to_offset(imp_rva, pe_sections, size_of_headers)) {
      size_t off = *imp_off_opt;
      for (size_t i = 0; i < 4096 && r.in_bounds(off, 20); ++i, off += 20) {
        const uint32_t ilt_rva = r.read_u32(off).value_or(0);
        const uint32_t name_rva = r.read_u32(off + 12).value_or(0);
        const uint32_t iat_rva = r.read_u32(off + 16).value_or(0);
        if (ilt_rva == 0 && name_rva == 0 && iat_rva == 0) break;

        std::string dll_name;
        if (auto name_off = rva_to_offset(name_rva, pe_sections, size_of_headers)) {
          dll_name = r.read_cstr(*name_off, 512);
        }
        add_dep(dll_name);
        const uint32_t thunk = ilt_rva != 0 ? ilt_rva : iat_rva;
        if (thunk != 0) {
          read_thunk_imports(thunk, dll_name);
        }
      }
    }
  }

  // Delay-Load Import Directory
  const auto [dimp_rva, dimp_size] = get_data_dir(DIR_DELAY_IMPORT);
  if (dimp_rva != 0 && dimp_size >= 32) {
    if (auto dimp_off_opt = rva_to_offset(dimp_rva, pe_sections, size_of_headers)) {
      size_t off = *dimp_off_opt;
      for (size_t i = 0; i < 4096 && r.in_bounds(off, 32); ++i, off += 32) {
        const uint32_t attrs = r.read_u32(off).value_or(0);
        const uint32_t name_addr = r.read_u32(off + 4).value_or(0);
        const uint32_t int_addr = r.read_u32(off + 16).value_or(0);
        if (name_addr == 0 && int_addr == 0) break;

        const bool is_rva = (attrs & 1U) != 0;
        auto to_rva = [&](uint32_t addr) -> std::optional<uint32_t> {
          if (addr == 0) return uint32_t{0};
          if (is_rva) return addr;
          const uint64_t va = static_cast<uint64_t>(addr);
          if (va >= image_base && (va - image_base) <= 0xFFFFFFFFULL) {
            return static_cast<uint32_t>(va - image_base);
          }
          return std::nullopt;
        };

        const auto name_rva_opt = to_rva(name_addr);
        const auto int_rva_opt = to_rva(int_addr);

        std::string dll_name;
        if (name_rva_opt.has_value() && *name_rva_opt != 0) {
          if (auto name_off = rva_to_offset(*name_rva_opt, pe_sections, size_of_headers)) {
            dll_name = r.read_cstr(*name_off, 512);
          }
        }
        add_dep(dll_name);
        if (int_rva_opt.has_value() && *int_rva_opt != 0) {
          read_thunk_imports(*int_rva_opt, dll_name, !is_rva);
        }
      }
    }
  }

  // Export Directory
  const auto [exp_rva, exp_size] = get_data_dir(DIR_EXPORT);
  if (exp_rva != 0 && exp_size >= 40) {
    if (auto exp_off_opt = rva_to_offset(exp_rva, pe_sections, size_of_headers)) {
      const size_t exp_off = *exp_off_opt;
      if (r.in_bounds(exp_off, 40)) {
        const uint32_t num_names = std::min<uint32_t>(r.read_u32(exp_off + 24).value_or(0), 65536);
        const uint32_t names_rva = r.read_u32(exp_off + 32).value_or(0);
        if (auto names_off = rva_to_offset(names_rva, pe_sections, size_of_headers)) {
          for (uint32_t i = 0; i < num_names; ++i) {
            const size_t entry_off = *names_off + static_cast<size_t>(i) * 4;
            if (!r.in_bounds(entry_off, 4)) break;
            const uint32_t fn_name_rva = r.read_u32(entry_off).value_or(0);
            if (auto fn_off = rva_to_offset(fn_name_rva, pe_sections, size_of_headers)) {
              SymbolInfo sym;
              sym.name = r.read_cstr(*fn_off, 1024);
              sym.is_export = true;
              if (!sym.name.empty()) {
                bin.symbols.push_back(std::move(sym));
              }
            }
          }
        }
      }
    }
  }

  // Authenticode / Security Directory (file offset, NOT RVA!)
  const auto [sec_file_off, sec_size] = get_data_dir(DIR_SECURITY);
  if (sec_file_off != 0 && sec_size >= 8 && r.in_bounds(sec_file_off, sec_size)) {
    size_t pos = sec_file_off;
    const size_t end = sec_file_off + sec_size;
    while (pos + 8 <= end) {
      const uint32_t dw_len = r.read_u32(pos).value_or(0);
      const uint16_t cert_type = r.read_u16(pos + 6).value_or(0);
      if (dw_len < 8 || pos + dw_len > end) break;
      if (cert_type == 0x0002 && dw_len > 8) {  // WIN_CERT_TYPE_PKCS_SIGNED_DATA
        EmbeddedBlob blob;
        blob.kind = "authenticode-pkcs7";
        blob.file_offset = pos + 8;
        const auto slice = *r.slice(pos + 8, dw_len - 8);
        blob.data.assign(slice.begin(), slice.end());
        bin.embedded_blobs.push_back(std::move(blob));
      }
      const size_t aligned = (static_cast<size_t>(dw_len) + 7ULL) & ~7ULL;
      pos += aligned;
    }
  }

  // Optional COFF Symbol Table (e.g., unstripped MinGW PE)
  if (symtab_ptr > 0 && num_syms > 0 && num_syms < 200000) {
    const size_t strtab_off = static_cast<size_t>(symtab_ptr) + static_cast<size_t>(num_syms) * 18;
    if (r.in_bounds(strtab_off, 4)) {
      const uint32_t strtab_size = r.read_u32(strtab_off).value_or(0);
      if (strtab_size >= 4 && r.in_bounds(strtab_off, strtab_size)) {
        uint32_t idx = 0;
        while (idx < num_syms) {
          const size_t sym_off = static_cast<size_t>(symtab_ptr) + static_cast<size_t>(idx) * 18;
          if (!r.in_bounds(sym_off, 18)) break;
          const uint32_t zeros = r.read_u32(sym_off).value_or(0);
          std::string name;
          if (zeros == 0) {
            const uint32_t str_offset = r.read_u32(sym_off + 4).value_or(0);
            if (str_offset >= 4 && str_offset < strtab_size) {
              name = r.read_cstr(strtab_off + str_offset, 1024);
            }
          } else {
            name = r.read_fixed_str(sym_off, 8);
          }
          const uint8_t aux = r.read_u8(sym_off + 17).value_or(0);
          if (!name.empty() && name[0] != '.') {
            SymbolInfo sym;
            sym.name = std::move(name);
            sym.address = r.read_u32(sym_off + 8).value_or(0);
            bin.symbols.push_back(std::move(sym));
          }
          idx += 1 + aux;
        }
      }
    }
  }

  return bin;
}

}  // namespace bin_cbom
