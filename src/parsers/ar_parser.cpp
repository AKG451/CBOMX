#include "bin_cbom/parsers/ar_parser.hpp"

#include <cctype>
#include <charconv>
#include <cstring>
#include <optional>
#include <string_view>

namespace bin_cbom {

namespace {

constexpr std::string_view kArMagic = "!<arch>\n";
constexpr size_t kArHeaderSize = 60;

std::string_view trim_right_spaces(std::string_view sv) {
  while (!sv.empty() && sv.back() == ' ') {
    sv.remove_suffix(1);
  }
  return sv;
}

std::optional<size_t> parse_decimal_size(std::string_view sv) {
  while (!sv.empty() && sv.front() == ' ') {
    sv.remove_prefix(1);
  }
  sv = trim_right_spaces(sv);
  if (sv.empty()) {
    return std::nullopt;
  }
  for (char c : sv) {
    if (!std::isdigit(static_cast<unsigned char>(c))) {
      return std::nullopt;
    }
  }
  size_t val = 0;
  const char* begin = sv.data();
  const char* end = sv.data() + sv.size();
  auto [ptr, ec] = std::from_chars(begin, end, val, 10);
  if (ec != std::errc{} || ptr != end) {
    return std::nullopt;
  }
  return val;
}

bool is_symdef_name(std::string_view name) {
  return name.rfind("__.SYMDEF", 0) == 0;
}

std::string resolve_sysv_long_name(std::span<const uint8_t> strtab, size_t offset) {
  if (offset >= strtab.size()) {
    return {};
  }
  size_t end = offset;
  while (end < strtab.size() && strtab[end] != '\n' && strtab[end] != '\0') {
    ++end;
  }
  std::string name(reinterpret_cast<const char*>(strtab.data() + offset), end - offset);
  if (!name.empty() && name.back() == '/') {
    name.pop_back();
  }
  return name;
}

}  // namespace

bool ArParser::is_ar(std::span<const uint8_t> data) {
  return data.size() >= kArMagic.size() &&
         std::memcmp(data.data(), kArMagic.data(), kArMagic.size()) == 0;
}

std::vector<ArMember> ArParser::parse(std::span<const uint8_t> data, bool* complete) {
  std::vector<ArMember> members;
  if (complete) *complete = false;
  if (!is_ar(data)) {
    return members;
  }

  std::span<const uint8_t> strtab;
  size_t offset = kArMagic.size();

  while (offset + kArHeaderSize <= data.size()) {
    const uint8_t* hdr = data.data() + offset;
    if (hdr[58] != 0x60 || hdr[59] != '\n') {
      break;
    }

    const std::string_view size_field(reinterpret_cast<const char*>(hdr + 48), 10);
    const auto member_size_opt = parse_decimal_size(size_field);
    if (!member_size_opt.has_value()) {
      break;
    }
    const size_t member_size = *member_size_opt;
    const size_t data_offset = offset + kArHeaderSize;
    if (member_size > data.size() - data_offset) {
      break;
    }

    std::span<const uint8_t> payload = data.subspan(data_offset, member_size);
    const std::string_view raw_name =
        trim_right_spaces(std::string_view(reinterpret_cast<const char*>(hdr), 16));

    bool skip = false;
    std::string member_name;

    if (raw_name == "//") {
      strtab = payload;
      skip = true;
    } else if (raw_name == "/" || raw_name == "/SYM64/") {
      skip = true;
    } else if (raw_name.size() >= 2 && raw_name[0] == '/' &&
               std::isdigit(static_cast<unsigned char>(raw_name[1]))) {
      const auto str_off = parse_decimal_size(raw_name.substr(1));
      if (!str_off.has_value()) {
        skip = true;
      } else {
        member_name = resolve_sysv_long_name(strtab, *str_off);
        if (member_name.empty() || is_symdef_name(member_name)) {
          skip = true;
        }
      }
    } else if (raw_name.size() > 3 && raw_name.substr(0, 3) == "#1/") {
      const auto name_len_opt = parse_decimal_size(raw_name.substr(3));
      if (!name_len_opt.has_value() || *name_len_opt > payload.size()) {
        break;
      }
      const size_t name_len = *name_len_opt;
      const auto name_bytes = payload.subspan(0, name_len);
      size_t actual_len = name_len;
      while (actual_len > 0 && name_bytes[actual_len - 1] == 0) {
        --actual_len;
      }
      member_name.assign(reinterpret_cast<const char*>(name_bytes.data()), actual_len);
      payload = payload.subspan(name_len);
      if (member_name.empty() || is_symdef_name(member_name)) {
        skip = true;
      }
    } else {
      member_name = std::string(raw_name);
      if (!member_name.empty() && member_name.back() == '/') {
        member_name.pop_back();
      }
      if (member_name.empty() || is_symdef_name(member_name)) {
        skip = true;
      }
    }

    if (!skip) {
      members.push_back(ArMember{std::move(member_name), payload});
    }

    offset = data_offset + member_size;
    if ((offset & 1U) != 0 && offset < data.size()) {
      ++offset;
    }
  }

  if (complete) *complete = (offset == data.size());
  return members;
}

}  // namespace bin_cbom
