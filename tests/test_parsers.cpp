#include <catch2/catch.hpp>

#include "bin_cbom/parsers/ar_parser.hpp"
#include "bin_cbom/parsers/binary_parser.hpp"
#include "bin_cbom/parsers/elf_parser.hpp"
#include "bin_cbom/parsers/macho_parser.hpp"
#include "bin_cbom/parsers/pe_parser.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string_view>
#include <vector>

using namespace bin_cbom;

namespace {

void put_u16_le(std::vector<uint8_t>& buf, size_t off, uint16_t v) {
  buf[off] = static_cast<uint8_t>(v & 0xffU);
  buf[off + 1] = static_cast<uint8_t>((v >> 8) & 0xffU);
}

void put_u32_le(std::vector<uint8_t>& buf, size_t off, uint32_t v) {
  buf[off] = static_cast<uint8_t>(v & 0xffU);
  buf[off + 1] = static_cast<uint8_t>((v >> 8) & 0xffU);
  buf[off + 2] = static_cast<uint8_t>((v >> 16) & 0xffU);
  buf[off + 3] = static_cast<uint8_t>((v >> 24) & 0xffU);
}

void put_u64_le(std::vector<uint8_t>& buf, size_t off, uint64_t v) {
  for (size_t i = 0; i < 8; ++i) {
    buf[off + i] = static_cast<uint8_t>((v >> (i * 8)) & 0xffU);
  }
}

void put_u32_be(std::vector<uint8_t>& buf, size_t off, uint32_t v) {
  buf[off] = static_cast<uint8_t>((v >> 24) & 0xffU);
  buf[off + 1] = static_cast<uint8_t>((v >> 16) & 0xffU);
  buf[off + 2] = static_cast<uint8_t>((v >> 8) & 0xffU);
  buf[off + 3] = static_cast<uint8_t>(v & 0xffU);
}

std::vector<uint8_t> build_synthetic_elf64() {
  // Layout:
  // 0x000: Elf64_Ehdr (64 bytes)
  // 0x040: .shstrtab (32 bytes): "\0.shstrtab\0.dynsym\0.dynstr\0.dynamic\0"
  // 0x060: .dynstr (64 bytes): "\0libcrypto.so.3\0EVP_aes_256_gcm\0"
  // 0x0a0: .dynsym (2 * 24 = 48 bytes)
  // 0x0d0: .dynamic (3 * 16 = 48 bytes): DT_NEEDED, DT_STRTAB, DT_NULL
  // 0x100: 5 Elf64_Shdr (5 * 64 = 320 bytes)
  std::vector<uint8_t> buf(0x240, 0);

  // ELF magic
  buf[0] = 0x7f;
  buf[1] = 'E';
  buf[2] = 'L';
  buf[3] = 'F';
  buf[4] = 2;  // ELFCLASS64
  buf[5] = 1;  // ELFDATA2LSB
  buf[6] = 1;  // EV_CURRENT
  put_u16_le(buf, 16, 3);      // ET_DYN
  put_u16_le(buf, 18, 62);     // EM_X86_64
  put_u32_le(buf, 20, 1);      // EV_CURRENT
  put_u64_le(buf, 40, 0x100);  // e_shoff
  put_u16_le(buf, 52, 64);     // e_ehsize
  put_u16_le(buf, 58, 64);     // e_shentsize
  put_u16_le(buf, 60, 5);      // e_shnum
  put_u16_le(buf, 62, 1);      // e_shstrndx = 1

  const char shstr[] = "\0.shstrtab\0.dynsym\0.dynstr\0.dynamic";
  std::memcpy(buf.data() + 0x40, shstr, sizeof(shstr));

  const char dynstr[] = "\0libcrypto.so.3\0EVP_aes_256_gcm";
  std::memcpy(buf.data() + 0x60, dynstr, sizeof(dynstr));

  // .dynsym entry 1: EVP_aes_256_gcm (offset 16 in .dynstr), undef import
  put_u32_le(buf, 0xA0 + 24, 16);
  buf[0xA0 + 24 + 4] = (1 << 4) | 2;  // STB_GLOBAL, STT_FUNC
  put_u16_le(buf, 0xA0 + 24 + 6, 0);  // SHN_UNDEF

  // .dynamic: DT_NEEDED(1) -> offset 1 ("libcrypto.so.3"), DT_NULL(0)
  put_u64_le(buf, 0xD0, 1);
  put_u64_le(buf, 0xD8, 1);
  put_u64_le(buf, 0xE0, 0);

  auto write_shdr = [&](size_t idx, uint32_t name, uint32_t type, uint64_t off, uint64_t sz,
                        uint32_t link, uint64_t entsz) {
    const size_t base = 0x100 + idx * 64;
    put_u32_le(buf, base + 0, name);
    put_u32_le(buf, base + 4, type);
    put_u64_le(buf, base + 24, off);
    put_u64_le(buf, base + 32, sz);
    put_u32_le(buf, base + 40, link);
    put_u64_le(buf, base + 56, entsz);
  };

  // 0: NULL
  // 1: .shstrtab (name=1)
  write_shdr(1, 1, 3, 0x40, sizeof(shstr), 0, 0);
  // 2: .dynsym (name=11, link=3 -> .dynstr)
  write_shdr(2, 11, 11, 0xA0, 48, 3, 24);
  // 3: .dynstr (name=19)
  write_shdr(3, 19, 3, 0x60, sizeof(dynstr), 0, 0);
  // 4: .dynamic (name=27, link=3 -> .dynstr)
  write_shdr(4, 27, 6, 0xD0, 48, 3, 16);

  return buf;
}

std::vector<uint8_t> build_synthetic_pe64() {
  // Layout:
  // 0x000: DOS header (e_lfanew = 0x80)
  // 0x080: "PE\0\0" + FileHeader (20) + OptionalHeader64 (240) + 1 SectionHeader ".rdata" (40)
  //        Header total ends at 0x80 + 4 + 20 + 240 + 40 = 0x1A8 (pad to 0x200)
  // 0x200: .rdata section (VA = 0x1000, RawOffset = 0x200, Size = 0x200)
  //        - Import Descriptor at RVA 0x1000 (offset 0x200, 40 bytes)
  //        - ILT at RVA 0x1030 (offset 0x230, 16 bytes): Hint/Name RVA 0x1050, null
  //        - DLL name "bcrypt.dll\0" at RVA 0x1040 (offset 0x240)
  //        - Hint/Name {0, "BCryptEncrypt\0"} at RVA 0x1050 (offset 0x250)
  // 0x400: WIN_CERTIFICATE Authenticode blob (file offset 0x400, size 24)
  std::vector<uint8_t> buf(0x420, 0);
  put_u16_le(buf, 0, 0x5A4D);     // MZ
  put_u32_le(buf, 60, 0x80);      // e_lfanew
  put_u32_le(buf, 0x80, 0x4550);  // PE\0\0

  // COFF FileHeader @ 0x84
  put_u16_le(buf, 0x84, 0x8664);  // AMD64
  put_u16_le(buf, 0x86, 1);       // NumberOfSections
  put_u16_le(buf, 0x94, 240);     // SizeOfOptionalHeader
  put_u16_le(buf, 0x96, 0x0022);  // Characteristics

  // OptionalHeader64 @ 0x98
  put_u16_le(buf, 0x98, 0x020B);      // PE32+
  put_u32_le(buf, 0x98 + 60, 0x200);  // SizeOfHeaders
  put_u16_le(buf, 0x98 + 70, 0x0040); // DYNAMIC_BASE
  put_u32_le(buf, 0x98 + 108, 16);    // NumberOfRvaAndSizes
  // DataDirectory[1] = IMPORT @ 0x98 + 112 + 8 = 0x110
  put_u32_le(buf, 0x110, 0x1000);
  put_u32_le(buf, 0x114, 40);
  // DataDirectory[4] = SECURITY @ 0x98 + 112 + 32 = 0x128 (file offset!)
  put_u32_le(buf, 0x128, 0x400);
  put_u32_le(buf, 0x12C, 24);

  // Section Header ".rdata" @ 0x188
  std::memcpy(buf.data() + 0x188, ".rdata\0\0", 8);
  put_u32_le(buf, 0x188 + 8, 0x200);   // VirtualSize
  put_u32_le(buf, 0x188 + 12, 0x1000); // VirtualAddress
  put_u32_le(buf, 0x188 + 16, 0x200);  // SizeOfRawData
  put_u32_le(buf, 0x188 + 20, 0x200);  // PointerToRawData
  put_u32_le(buf, 0x188 + 36, 0x40000040);

  // Import Descriptor @ 0x200
  put_u32_le(buf, 0x200, 0x1030);      // OriginalFirstThunk
  put_u32_le(buf, 0x200 + 12, 0x1040); // Name RVA
  put_u32_le(buf, 0x200 + 16, 0x1030); // FirstThunk

  // ILT @ 0x230
  put_u64_le(buf, 0x230, 0x1050);

  // DLL Name @ 0x240
  std::memcpy(buf.data() + 0x240, "bcrypt.dll", 11);

  // Hint/Name @ 0x250
  std::memcpy(buf.data() + 0x252, "BCryptEncrypt", 14);

  // WIN_CERTIFICATE @ 0x400
  put_u32_le(buf, 0x400, 24);      // dwLength
  put_u16_le(buf, 0x404, 0x0200);  // wRevision
  put_u16_le(buf, 0x406, 0x0002);  // WIN_CERT_TYPE_PKCS_SIGNED_DATA
  std::memcpy(buf.data() + 0x408, "\x30\x82\x00\x0c", 4);

  return buf;
}

std::vector<uint8_t> build_synthetic_macho64(uint32_t cputype) {
  // Header (32) + LC_SEGMENT_64 w/ 1 section (72 + 80 = 152) + LC_LOAD_DYLIB (56) + LC_SYMTAB (24) = 264
  // Symbols @ 0x120 (1 * 16 bytes), Strings @ 0x130 ("\0_CCCrypt\0")
  std::vector<uint8_t> buf(0x160, 0);
  put_u32_le(buf, 0, 0xFEEDFACF);   // MH_MAGIC_64
  put_u32_le(buf, 4, cputype);
  put_u32_le(buf, 12, 2);           // MH_EXECUTE
  put_u32_le(buf, 16, 3);           // ncmds
  put_u32_le(buf, 20, 152 + 56 + 24);
  put_u32_le(buf, 24, 0x00200000);  // MH_PIE

  // LC_SEGMENT_64 @ 32 (size 152)
  put_u32_le(buf, 32, 0x19);
  put_u32_le(buf, 36, 152);
  std::memcpy(buf.data() + 40, "__TEXT", 6);
  put_u32_le(buf, 32 + 64, 1);  // nsects
  std::memcpy(buf.data() + 104, "__cstring", 9);
  std::memcpy(buf.data() + 120, "__TEXT", 6);
  put_u64_le(buf, 104 + 40, 16);
  put_u32_le(buf, 104 + 48, 0x140);

  // LC_LOAD_DYLIB @ 184 (size 56)
  put_u32_le(buf, 184, 0xC);
  put_u32_le(buf, 188, 56);
  put_u32_le(buf, 192, 24);  // name offset inside cmd
  std::memcpy(buf.data() + 184 + 24, "/usr/lib/libSystem.B.dylib", 27);

  // LC_SYMTAB @ 240 (size 24)
  put_u32_le(buf, 240, 0x2);
  put_u32_le(buf, 244, 24);
  put_u32_le(buf, 248, 0x120);  // symoff
  put_u32_le(buf, 252, 1);      // nsyms
  put_u32_le(buf, 256, 0x130);  // stroff
  put_u32_le(buf, 260, 16);     // strsize

  // nlist_64 @ 0x120: strx=1, N_EXT|N_UNDF
  put_u32_le(buf, 0x120, 1);
  buf[0x124] = 0x01;  // N_EXT, N_UNDF
  std::memcpy(buf.data() + 0x130, "\0_CCCrypt", 10);

  return buf;
}

}  // namespace

TEST_CASE("ElfParser extracts arch, sections, dynsym symbols, and DT_NEEDED", "[parsers][elf]") {
  const auto elf = build_synthetic_elf64();
  REQUIRE(BinaryParser::sniff_format(elf) == BinaryFormat::Elf);

  const auto parsed = BinaryParser::parse(elf, "synthetic.elf");
  REQUIRE(parsed.size() == 1);
  const auto& bin = parsed[0];

  REQUIRE(bin.format == BinaryFormat::Elf);
  REQUIRE(bin.arch == Architecture::X86_64);
  REQUIRE(bin.bitness == 64);
  REQUIRE(bin.is_pie);
  REQUIRE(bin.is_stripped);  // No .symtab
  REQUIRE(bin.dependencies == std::vector<std::string>{"libcrypto.so.3"});
  REQUIRE(bin.symbols.size() == 1);
  REQUIRE(bin.symbols[0].name == "EVP_aes_256_gcm");
  REQUIRE(bin.symbols[0].is_import);
}

TEST_CASE("PeParser extracts PE32+ imports, DLL deps, and Authenticode blob", "[parsers][pe]") {
  const auto pe = build_synthetic_pe64();
  REQUIRE(BinaryParser::sniff_format(pe) == BinaryFormat::Pe);

  const auto parsed = BinaryParser::parse(pe, "app.exe");
  REQUIRE(parsed.size() == 1);
  const auto& bin = parsed[0];

  REQUIRE(bin.format == BinaryFormat::Pe);
  REQUIRE(bin.arch == Architecture::X86_64);
  REQUIRE(bin.bitness == 64);
  REQUIRE(bin.dependencies == std::vector<std::string>{"bcrypt.dll"});
  REQUIRE(bin.symbols.size() == 1);
  REQUIRE(bin.symbols[0].name == "BCryptEncrypt");
  REQUIRE(bin.symbols[0].library == "bcrypt.dll");
  REQUIRE(bin.embedded_blobs.size() == 1);
  REQUIRE(bin.embedded_blobs[0].kind == "authenticode-pkcs7");
}

TEST_CASE("MachoParser handles thin and Fat Universal binaries and ignores Java .class", "[parsers][macho]") {
  const auto arm_slice = build_synthetic_macho64(0x0100000C);  // CPU_TYPE_ARM64
  const auto x86_slice = build_synthetic_macho64(0x01000007);  // CPU_TYPE_X86_64

  const auto thin = BinaryParser::parse(arm_slice, "tool");
  REQUIRE(thin.size() == 1);
  REQUIRE(thin[0].format == BinaryFormat::MachO);
  REQUIRE(thin[0].arch == Architecture::Arm64);
  REQUIRE(thin[0].dependencies == std::vector<std::string>{"/usr/lib/libSystem.B.dylib"});
  REQUIRE(thin[0].symbols.size() == 1);
  REQUIRE(thin[0].symbols[0].name == "_CCCrypt");

  // Build Universal Fat binary combining both slices
  std::vector<uint8_t> fat(48 + x86_slice.size() + arm_slice.size(), 0);
  put_u32_be(fat, 0, 0xCAFEBABEU);
  put_u32_be(fat, 4, 2);  // nfat_arch
  // Slice 0: x86_64 at offset 48
  put_u32_be(fat, 8, 0x01000007U);
  put_u32_be(fat, 16, 48);
  put_u32_be(fat, 20, static_cast<uint32_t>(x86_slice.size()));
  // Slice 1: arm64 at offset 48 + x86_slice.size()
  const uint32_t arm_off = 48 + static_cast<uint32_t>(x86_slice.size());
  put_u32_be(fat, 28, 0x0100000CU);
  put_u32_be(fat, 36, arm_off);
  put_u32_be(fat, 40, static_cast<uint32_t>(arm_slice.size()));
  std::memcpy(fat.data() + 48, x86_slice.data(), x86_slice.size());
  std::memcpy(fat.data() + arm_off, arm_slice.data(), arm_slice.size());

  REQUIRE(BinaryParser::sniff_format(fat) == BinaryFormat::MachOFat);
  const auto slices = BinaryParser::parse(fat, "universal_tool");
  REQUIRE(slices.size() == 2);
  REQUIRE(slices[0].arch == Architecture::X86_64);
  REQUIRE(slices[1].arch == Architecture::Arm64);

  // Java class file (CAFEBABE + version 0x00000034 = 52) must NOT match Mach-O Fat
  std::vector<uint8_t> java_class(64, 0);
  put_u32_be(java_class, 0, 0xCAFEBABEU);
  put_u32_be(java_class, 4, 0x00000034U);
  REQUIRE(BinaryParser::sniff_format(java_class) == BinaryFormat::Unknown);
}

TEST_CASE("ElfParser parses real host OpenSSL binary if present", "[parsers][elf][real]") {
  const std::string path = "/usr/bin/openssl";
  if (!std::filesystem::exists(path)) {
    SUCCEED("Skipping host /usr/bin/openssl test (not present)");
    return;
  }
  std::ifstream ifs(path, std::ios::binary);
  std::vector<uint8_t> data((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
  if (BinaryParser::sniff_format(data) != BinaryFormat::Elf) {
    SUCCEED("Skipping host /usr/bin/openssl test (not an ELF binary)");
    return;
  }
  const auto parsed = BinaryParser::parse(data, path);
  REQUIRE(parsed.size() == 1);
  REQUIRE(parsed[0].format == BinaryFormat::Elf);
  REQUIRE(!parsed[0].sections.empty());
  REQUIRE(!parsed[0].dependencies.empty());
  const bool has_crypto_dep = std::any_of(
      parsed[0].dependencies.begin(), parsed[0].dependencies.end(),
      [](const std::string& d) { return d.find("libcrypto") != std::string::npos; });
  REQUIRE(has_crypto_dep);
}

namespace {

void append_ar_member(std::vector<uint8_t>& ar, std::string_view raw_name,
                      std::span<const uint8_t> payload) {
  char hdr[60];
  std::memset(hdr, ' ', sizeof(hdr));
  const size_t nlen = std::min<size_t>(raw_name.size(), 16);
  std::memcpy(hdr, raw_name.data(), nlen);
  char field[32];
  std::snprintf(field, sizeof(field), "%-12d", 0);
  std::memcpy(hdr + 16, field, 12);
  std::snprintf(field, sizeof(field), "%-6d", 0);
  std::memcpy(hdr + 28, field, 6);
  std::memcpy(hdr + 34, field, 6);
  std::snprintf(field, sizeof(field), "%-8o", 0100644);
  std::memcpy(hdr + 40, field, 8);
  std::snprintf(field, sizeof(field), "%-10zu", payload.size());
  std::memcpy(hdr + 48, field, 10);
  hdr[58] = 0x60;
  hdr[59] = '\n';

  ar.insert(ar.end(), reinterpret_cast<const uint8_t*>(hdr),
            reinterpret_cast<const uint8_t*>(hdr) + 60);
  ar.insert(ar.end(), payload.begin(), payload.end());
  if ((payload.size() & 1U) != 0) {
    ar.push_back('\n');
  }
}

std::vector<uint8_t> build_macho64_twolevel(bool enable_twolevel) {
  // Header (32) + 2x LC_LOAD_DYLIB (56 each = 112) + LC_SYMTAB (24) = 168 (0xA8)
  // Symbols @ 0xB0 (4 * 16 = 64 bytes -> 0xF0), Strings @ 0xF0 (64 bytes)
  std::vector<uint8_t> buf(0x140, 0);
  put_u32_le(buf, 0, 0xFEEDFACF);   // MH_MAGIC_64
  put_u32_le(buf, 4, 0x0100000C);   // CPU_TYPE_ARM64
  put_u32_le(buf, 12, 2);           // MH_EXECUTE
  put_u32_le(buf, 16, 3);           // ncmds
  put_u32_le(buf, 20, 56 + 56 + 24);
  put_u32_le(buf, 24, enable_twolevel ? (0x80U | 0x00200000U) : 0x00200000U);

  // LC_LOAD_DYLIB #1 @ 32 (size 56)
  put_u32_le(buf, 32, 0xC);
  put_u32_le(buf, 36, 56);
  put_u32_le(buf, 40, 24);
  std::memcpy(buf.data() + 32 + 24, "/usr/lib/libA.dylib", 20);

  // LC_LOAD_DYLIB #2 @ 88 (size 56)
  put_u32_le(buf, 88, 0xC);
  put_u32_le(buf, 92, 56);
  put_u32_le(buf, 96, 24);
  std::memcpy(buf.data() + 88 + 24, "/usr/lib/libB.dylib", 20);

  // LC_SYMTAB @ 144 (size 24)
  put_u32_le(buf, 144, 0x2);
  put_u32_le(buf, 148, 24);
  put_u32_le(buf, 152, 0xB0);  // symoff
  put_u32_le(buf, 156, 4);     // nsyms
  put_u32_le(buf, 160, 0xF0);  // stroff
  put_u32_le(buf, 164, 64);    // strsize

  const char strs[] = "\0_symA\0_symB\0_dynSym\0_expSym";
  std::memcpy(buf.data() + 0xF0, strs, sizeof(strs));

  // sym 0: _symA (strx=1), import (N_EXT|N_UNDF=0x01), ordinal 1
  put_u32_le(buf, 0xB0 + 0, 1);
  buf[0xB0 + 4] = 0x01;
  put_u16_le(buf, 0xB0 + 6, static_cast<uint16_t>(1U << 8));

  // sym 1: _symB (strx=7), import, ordinal 2
  put_u32_le(buf, 0xB0 + 16, 7);
  buf[0xB0 + 16 + 4] = 0x01;
  put_u16_le(buf, 0xB0 + 16 + 6, static_cast<uint16_t>(2U << 8));

  // sym 2: _dynSym (strx=13), import, dynamic lookup ordinal 0xFE
  put_u32_le(buf, 0xB0 + 32, 13);
  buf[0xB0 + 32 + 4] = 0x01;
  put_u16_le(buf, 0xB0 + 32 + 6, static_cast<uint16_t>(0xFEU << 8));

  // sym 3: _expSym (strx=21), export (N_SECT|N_EXT=0x0F), ordinal bits 1 (must stay empty)
  put_u32_le(buf, 0xB0 + 48, 21);
  buf[0xB0 + 48 + 4] = 0x0F;
  put_u16_le(buf, 0xB0 + 48 + 6, static_cast<uint16_t>(1U << 8));

  return buf;
}

}  // namespace

TEST_CASE("ArParser parses SysV and BSD static archives and rejects malformed inputs",
          "[parsers][ar]") {
  // 1. Synthetic SysV archive: "/" symtab, "//" long names, odd-length "aes.o/", and "/0"
  std::vector<uint8_t> sysv;
  const char magic[] = "!<arch>\n";
  sysv.insert(sysv.end(), magic, magic + 8);

  const std::vector<uint8_t> sym_idx = {0x00, 0x00, 0x00, 0x00};
  append_ar_member(sysv, "/", sym_idx);

  const std::string strtab = "very_long_crypto_object_name.o/\n";
  append_ar_member(sysv, "//",
                   std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(strtab.data()),
                                            strtab.size()));

  const std::vector<uint8_t> odd_payload = {0x7f, 'E', 'L', 'F', 0x01};  // 5 bytes (odd!)
  append_ar_member(sysv, "aes.o/", odd_payload);

  const std::vector<uint8_t> long_payload = {'O', 'B', 'J', '2'};
  append_ar_member(sysv, "/0", long_payload);

  REQUIRE(ArParser::is_ar(sysv));
  REQUIRE(BinaryParser::sniff_format(sysv) == BinaryFormat::Archive);
  const auto sysv_members = ArParser::parse(sysv);
  REQUIRE(sysv_members.size() == 2);
  REQUIRE(sysv_members[0].name == "aes.o");
  REQUIRE(std::vector<uint8_t>(sysv_members[0].data.begin(), sysv_members[0].data.end()) ==
          odd_payload);
  REQUIRE(sysv_members[1].name == "very_long_crypto_object_name.o");
  REQUIRE(std::vector<uint8_t>(sysv_members[1].data.begin(), sysv_members[1].data.end()) ==
          long_payload);

  // 2. Synthetic BSD archive: "#1/16" -> "__.SYMDEF SORTED" (skipped) + "#1/20" long name
  std::vector<uint8_t> bsd;
  bsd.insert(bsd.end(), magic, magic + 8);

  std::vector<uint8_t> bsd_symdef = {'_', '_', '.', 'S', 'Y', 'M', 'D', 'E',
                                     'F', ' ', 'S', 'O', 'R', 'T', 'E', 'D',
                                     0, 0, 0, 0};
  append_ar_member(bsd, "#1/16", bsd_symdef);

  std::vector<uint8_t> bsd_member;
  const std::string bsd_name = "bsd_long_crypto_obj";
  bsd_member.insert(bsd_member.end(), bsd_name.begin(), bsd_name.end());
  bsd_member.push_back(0);  // 20 bytes total
  bsd_member.push_back(0xAA);
  bsd_member.push_back(0xBB);
  append_ar_member(bsd, "#1/20", bsd_member);

  const auto bsd_members = ArParser::parse(bsd);
  REQUIRE(bsd_members.size() == 1);
  REQUIRE(bsd_members[0].name == "bsd_long_crypto_obj");
  REQUIRE(bsd_members[0].data.size() == 2);
  REQUIRE(bsd_members[0].data[0] == 0xAA);
  REQUIRE(bsd_members[0].data[1] == 0xBB);

  // 3. Malformed / truncated inputs
  const std::vector<uint8_t> bad_magic = {'n', 'o', 't', '-', 'a', 'r', '!', '\n'};
  REQUIRE_FALSE(ArParser::is_ar(bad_magic));
  REQUIRE(ArParser::parse(bad_magic).empty());

  std::vector<uint8_t> truncated = sysv;
  truncated.resize(truncated.size() - 2);  // Truncate last member payload
  const auto trunc_members = ArParser::parse(truncated);
  REQUIRE(trunc_members.size() == 1);      // First valid member survives, truncated tail rejected
  REQUIRE(trunc_members[0].name == "aes.o");

  std::vector<uint8_t> bad_hdr(sysv.begin(), sysv.begin() + 68);
  bad_hdr[66] = 'X';  // Corrupt header trailer (`\n -> X\n)
  REQUIRE(ArParser::parse(bad_hdr).empty());

  // 4. Real host /usr/lib/x86_64-linux-gnu/libcrypto.a if present
  const std::string host_ar = "/usr/lib/x86_64-linux-gnu/libcrypto.a";
  if (std::filesystem::exists(host_ar)) {
    std::ifstream ifs(host_ar, std::ios::binary | std::ios::ate);
    const auto sz = static_cast<size_t>(ifs.tellg());
    ifs.seekg(0);
    std::vector<uint8_t> ar_data(sz);
    ifs.read(reinterpret_cast<char*>(ar_data.data()), static_cast<std::streamsize>(sz));
    REQUIRE(ArParser::is_ar(ar_data));
    const auto host_members = ArParser::parse(ar_data);
    REQUIRE(!host_members.empty());
    const auto first_obj = BinaryParser::parse(host_members[0].data, host_members[0].name);
    REQUIRE(first_obj.size() == 1);
    REQUIRE(first_obj[0].format == BinaryFormat::Elf);
  }
}

TEST_CASE("ElfParser marks SHT_NOBITS has_file_data=false and skips it in vaddr_to_offset",
          "[parsers][elf][nobits]") {
  // Layout:
  // 0x000: Elf64_Ehdr (64 bytes, no PT_LOAD so DT_STRTAB uses section vaddr_to_offset)
  // 0x040: .shstrtab (40 bytes)
  // 0x068: .dynstr (32 bytes): "\0libcrypto.so.3"
  // 0x088: .dynamic (48 bytes): DT_STRTAB(5)=0x4000, DT_NEEDED(1)=1, DT_NULL(0)
  // 0x0c0: 5 Elf64_Shdr (320 bytes): NULL, .shstrtab, .bss (SHT_NOBITS), .dynstr, .dynamic
  std::vector<uint8_t> buf(0x200, 0);
  buf[0] = 0x7f;
  buf[1] = 'E';
  buf[2] = 'L';
  buf[3] = 'F';
  buf[4] = 2;
  buf[5] = 1;
  buf[6] = 1;
  put_u16_le(buf, 16, 3);
  put_u16_le(buf, 18, 62);
  put_u32_le(buf, 20, 1);
  put_u64_le(buf, 40, 0xC0);  // e_shoff
  put_u16_le(buf, 52, 64);
  put_u16_le(buf, 58, 64);
  put_u16_le(buf, 60, 5);
  put_u16_le(buf, 62, 1);     // e_shstrndx

  const char shstr[] = "\0.shstrtab\0.bss\0.dynstr\0.dynamic";
  std::memcpy(buf.data() + 0x40, shstr, sizeof(shstr));

  const char dynstr[] = "\0libcrypto.so.3";
  std::memcpy(buf.data() + 0x68, dynstr, sizeof(dynstr));

  // .dynamic: DT_STRTAB(5)=0x4000, DT_NEEDED(1)=1, DT_NULL(0)
  put_u64_le(buf, 0x88, 5);
  put_u64_le(buf, 0x90, 0x4000);
  put_u64_le(buf, 0x98, 1);
  put_u64_le(buf, 0xA0, 1);
  put_u64_le(buf, 0xA8, 0);

  auto write_shdr = [&](size_t idx, uint32_t name, uint32_t type, uint64_t addr, uint64_t off,
                        uint64_t sz, uint32_t link, uint64_t entsz) {
    const size_t base = 0xC0 + idx * 64;
    put_u32_le(buf, base + 0, name);
    put_u32_le(buf, base + 4, type);
    put_u64_le(buf, base + 16, addr);
    put_u64_le(buf, base + 24, off);
    put_u64_le(buf, base + 32, sz);
    put_u32_le(buf, base + 40, link);
    put_u64_le(buf, base + 56, entsz);
  };

  write_shdr(1, 1, 3, 0, 0x40, sizeof(shstr), 0, 0);          // .shstrtab
  write_shdr(2, 11, 8, 0x4000, 0x1E0, 0x100, 0, 0);           // .bss (SHT_NOBITS, same vaddr!)
  write_shdr(3, 16, 3, 0x4000, 0x68, sizeof(dynstr), 0, 0);   // .dynstr (SHT_STRTAB, real vaddr)
  write_shdr(4, 24, 6, 0x5000, 0x88, 48, 99, 16);             // .dynamic (invalid sh_link -> forces DT_STRTAB via vaddr_to_offset)

  const auto parsed = BinaryParser::parse(buf, "nobits.elf");
  REQUIRE(parsed.size() == 1);
  const auto& bin = parsed[0];

  const auto bss_it = std::find_if(bin.sections.begin(), bin.sections.end(),
                                   [](const SectionInfo& s) { return s.name == ".bss"; });
  REQUIRE(bss_it != bin.sections.end());
  REQUIRE_FALSE(bss_it->has_file_data);

  const auto dynstr_it = std::find_if(bin.sections.begin(), bin.sections.end(),
                                      [](const SectionInfo& s) { return s.name == ".dynstr"; });
  REQUIRE(dynstr_it != bin.sections.end());
  REQUIRE(dynstr_it->has_file_data);

  // DT_NEEDED resolved through DT_STRTAB (0x4000), which proves vaddr_to_offset skipped .bss!
  REQUIRE(bin.dependencies == std::vector<std::string>{"libcrypto.so.3"});
}

TEST_CASE("MachoParser records Fat slice bounds and resolves MH_TWOLEVEL library ordinals",
          "[parsers][macho][twolevel]") {
  const auto s0 = build_macho64_twolevel(true);
  const auto s1 = build_macho64_twolevel(false);

  const auto thin = MachoParser::parse(s0, "thin_twolevel");
  REQUIRE(thin.size() == 1);
  REQUIRE(thin[0].slice_offset == 0);
  REQUIRE(thin[0].slice_size == 0);
  REQUIRE(thin[0].symbols.size() == 4);
  REQUIRE(thin[0].symbols[0].name == "_symA");
  REQUIRE(thin[0].symbols[0].library == "/usr/lib/libA.dylib");
  REQUIRE(thin[0].symbols[1].name == "_symB");
  REQUIRE(thin[0].symbols[1].library == "/usr/lib/libB.dylib");
  REQUIRE(thin[0].symbols[2].name == "_dynSym");
  REQUIRE(thin[0].symbols[2].library.empty());
  REQUIRE(thin[0].symbols[3].name == "_expSym");
  REQUIRE_FALSE(thin[0].symbols[3].is_import);
  REQUIRE(thin[0].symbols[3].library.empty());

  const auto thin_flat = MachoParser::parse(s1, "thin_flat");
  REQUIRE(thin_flat.size() == 1);
  for (const auto& sym : thin_flat[0].symbols) {
    REQUIRE(sym.library.empty());
  }

  // Combine into Fat Mach-O
  const uint32_t off0 = 48;
  const uint32_t off1 = off0 + static_cast<uint32_t>(s0.size());
  std::vector<uint8_t> fat(off1 + s1.size(), 0);
  put_u32_be(fat, 0, 0xCAFEBABEU);
  put_u32_be(fat, 4, 2);
  put_u32_be(fat, 8, 0x0100000CU);
  put_u32_be(fat, 16, off0);
  put_u32_be(fat, 20, static_cast<uint32_t>(s0.size()));
  put_u32_be(fat, 28, 0x0100000CU);
  put_u32_be(fat, 36, off1);
  put_u32_be(fat, 40, static_cast<uint32_t>(s1.size()));
  std::memcpy(fat.data() + off0, s0.data(), s0.size());
  std::memcpy(fat.data() + off1, s1.data(), s1.size());

  const auto slices = MachoParser::parse(fat, "fat_tool");
  REQUIRE(slices.size() == 2);
  REQUIRE(slices[0].slice_offset == off0);
  REQUIRE(slices[0].slice_size == s0.size());
  REQUIRE(slices[1].slice_offset == off1);
  REQUIRE(slices[1].slice_size == s1.size());
  REQUIRE(slices[0].symbols[0].library == "/usr/lib/libA.dylib");
  REQUIRE(slices[1].symbols[0].library.empty());
}

TEST_CASE("PeParser extracts legacy VA-based delay-load import descriptors (attrs == 0)",
          "[parsers][pe][delay_import]") {
  // Layout:
  // 0x000: DOS header (e_lfanew = 0x80)
  // 0x080: PE\0\0 + FileHeader (20) + OptionalHeader64 (240) + Section ".rdata" (40)
  // 0x200: .rdata (VA = 0x1000, ImageBase = 0x10000000)
  //        - Delay Import Descriptor @ RVA 0x1000 (offset 0x200, 64 bytes w/ null terminator)
  //          attrs=0, szName=0x10001040, pINT=0x10001050
  //        - "ncrypt.dll\0" @ RVA 0x1040 (offset 0x240)
  //        - Delay INT @ RVA 0x1050 (offset 0x250): VA 0x10001060, 0
  //        - Hint/Name {0, "NCryptSignHash\0"} @ RVA 0x1060 (offset 0x260)
  std::vector<uint8_t> buf(0x300, 0);
  put_u16_le(buf, 0, 0x5A4D);
  put_u32_le(buf, 60, 0x80);
  put_u32_le(buf, 0x80, 0x4550);

  put_u16_le(buf, 0x84, 0x8664);  // AMD64
  put_u16_le(buf, 0x86, 1);       // NumberOfSections
  put_u16_le(buf, 0x94, 240);     // SizeOfOptionalHeader
  put_u16_le(buf, 0x96, 0x0022);

  put_u16_le(buf, 0x98, 0x020B);          // PE32+
  put_u64_le(buf, 0x98 + 24, 0x10000000); // ImageBase (fits 32-bit VA for legacy delay-load)
  put_u32_le(buf, 0x98 + 60, 0x200);      // SizeOfHeaders
  put_u32_le(buf, 0x98 + 108, 16);        // NumberOfRvaAndSizes
  // DataDirectory[13] = DELAY_IMPORT @ 0x98 + 112 + 13*8 = 0x170
  put_u32_le(buf, 0x170, 0x1000);
  put_u32_le(buf, 0x174, 64);

  // Section Header ".rdata" @ 0x188
  std::memcpy(buf.data() + 0x188, ".rdata\0\0", 8);
  put_u32_le(buf, 0x188 + 8, 0x200);
  put_u32_le(buf, 0x188 + 12, 0x1000);
  put_u32_le(buf, 0x188 + 16, 0x100);
  put_u32_le(buf, 0x188 + 20, 0x200);
  put_u32_le(buf, 0x188 + 36, 0x40000040);

  // Delay Import Descriptor @ 0x200 (attrs = 0 => legacy VA mode)
  put_u32_le(buf, 0x200 + 0, 0);           // grAttrs = 0
  put_u32_le(buf, 0x200 + 4, 0x10001040);  // szName VA
  put_u32_le(buf, 0x200 + 16, 0x10001050); // pINT VA

  std::memcpy(buf.data() + 0x240, "ncrypt.dll", 11);
  put_u64_le(buf, 0x250, 0x10001060ULL);
  std::memcpy(buf.data() + 0x262, "NCryptSignHash", 15);

  const auto parsed = PeParser::parse(buf, "delay_va.exe");
  REQUIRE(parsed.has_value());
  REQUIRE(parsed->dependencies == std::vector<std::string>{"ncrypt.dll"});
  REQUIRE(parsed->symbols.size() == 1);
  REQUIRE(parsed->symbols[0].name == "NCryptSignHash");
  REQUIRE(parsed->symbols[0].library == "ncrypt.dll");
  REQUIRE(parsed->symbols[0].is_import);
}

TEST_CASE("ElfParser handles near-UINT64_MAX e_phoff/e_shoff wraparound safely",
          "[parsers][elf][adversarial]") {
  std::vector<uint8_t> buf(64, 0);
  buf[0] = 0x7f;
  buf[1] = 'E';
  buf[2] = 'L';
  buf[3] = 'F';
  buf[4] = 2;  // ELFCLASS64
  buf[5] = 1;  // ELFDATA2LSB
  buf[6] = 1;  // EV_CURRENT
  put_u16_le(buf, 16, 3);                        // ET_DYN
  put_u16_le(buf, 18, 62);                       // EM_X86_64
  put_u32_le(buf, 20, 1);                        // EV_CURRENT
  put_u64_le(buf, 32, 0xffffffffffffffe0ULL);    // e_phoff near UINT64_MAX
  put_u64_le(buf, 40, 0xffffffffffffffe0ULL);    // e_shoff near UINT64_MAX
  put_u16_le(buf, 52, 64);                       // e_ehsize
  put_u16_le(buf, 54, 56);                       // e_phentsize
  put_u16_le(buf, 56, 4);                        // e_phnum
  put_u16_le(buf, 58, 64);                       // e_shentsize
  put_u16_le(buf, 60, 4);                        // e_shnum
  put_u16_le(buf, 62, 0);                        // e_shstrndx

  const auto parsed = ElfParser::parse(buf, "wraparound.elf");
  REQUIRE(parsed.has_value());
  REQUIRE(parsed->format == BinaryFormat::Elf);
  REQUIRE(parsed->sections.empty());
  REQUIRE(parsed->symbols.empty());
  REQUIRE(parsed->dependencies.empty());
}
