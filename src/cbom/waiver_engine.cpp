#include "bin_cbom/cbom/waiver_engine.hpp"
#include "bin_cbom/core/uuid.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <fstream>
#include <stdexcept>

namespace bin_cbom {

namespace {

std::string trim_copy(std::string_view sv) {
  size_t start = 0;
  while (start < sv.size() && std::isspace(static_cast<unsigned char>(sv[start])) != 0) {
    ++start;
  }
  size_t end = sv.size();
  while (end > start && std::isspace(static_cast<unsigned char>(sv[end - 1])) != 0) {
    --end;
  }
  return std::string(sv.substr(start, end - start));
}

bool is_digit_char(char c) {
  return c >= '0' && c <= '9';
}

int parse_fixed_digits(std::string_view s, size_t offset, size_t len) {
  int val = 0;
  for (size_t i = 0; i < len; ++i) {
    const char c = s[offset + i];
    if (!is_digit_char(c)) {
      throw std::invalid_argument("Invalid digit in date/timestamp: " + std::string(s));
    }
    val = val * 10 + (c - '0');
  }
  return val;
}

bool is_leap_year(int year) {
  return (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
}

int days_in_month(int year, int month) {
  static constexpr int kDays[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
  if (month == 2 && is_leap_year(year)) {
    return 29;
  }
  return kDays[month - 1];
}

std::string read_optional_string(const nlohmann::json& obj, const char* key) {
  if (!obj.contains(key) || obj[key].is_null()) {
    return {};
  }
  if (!obj[key].is_string()) {
    throw std::invalid_argument(std::string("Waiver field '") + key + "' must be a string");
  }
  return obj[key].get<std::string>();
}

bool glob_match_impl(std::string_view pattern,
                     std::string_view text,
                     size_t pi,
                     size_t ti,
                     std::vector<int8_t>& memo) {
  const size_t P = pattern.size();
  const size_t T = text.size();
  if (pi == P && ti == T) {
    return true;
  }

  const size_t idx = pi * (T + 1) + ti;
  if (memo[idx] != -1) {
    return memo[idx] == 1;
  }

  bool ok = false;
  if (pi < P) {
    if (pi + 2 < P && pattern[pi] == '*' && pattern[pi + 1] == '*' && pattern[pi + 2] == '/') {
      // "**/" matches zero or more whole directory segments.
      ok = glob_match_impl(pattern, text, pi + 3, ti, memo);
      if (!ok && ti < T) {
        const size_t slash = text.find('/', ti);
        if (slash != std::string_view::npos) {
          ok = glob_match_impl(pattern, text, pi, slash + 1, memo);
        }
      }
    } else if (pi + 1 < P && pattern[pi] == '*' && pattern[pi + 1] == '*') {
      // "**" (not followed by '/') matches zero or more characters across '/'.
      ok = glob_match_impl(pattern, text, pi + 2, ti, memo);
      if (!ok && ti < T) {
        ok = glob_match_impl(pattern, text, pi, ti + 1, memo);
      }
    } else if (pattern[pi] == '*') {
      ok = glob_match_impl(pattern, text, pi + 1, ti, memo);
      if (!ok && ti < T && text[ti] != '/') {
        ok = glob_match_impl(pattern, text, pi, ti + 1, memo);
      }
    } else if (pattern[pi] == '?') {
      if (ti < T && text[ti] != '/') {
        ok = glob_match_impl(pattern, text, pi + 1, ti + 1, memo);
      }
    } else {
      if (ti < T && pattern[pi] == text[ti]) {
        ok = glob_match_impl(pattern, text, pi + 1, ti + 1, memo);
      }
    }
  }

  memo[idx] = ok ? 1 : 0;
  return ok;
}

}  // namespace

bool WaiverRule::is_expired(std::string_view as_of_date) const {
  if (expires.empty()) {
    return false;
  }

  const std::string effective =
      as_of_date.empty() ? current_iso8601_utc() : std::string(as_of_date);
  WaiverEngine::validate_date_or_timestamp(effective);

  if (expires.size() == 10) {
    // Date-only expiration (YYYY-MM-DD): active through the entire expiration date in UTC.
    const std::string effective_date = effective.substr(0, 10);
    return effective_date > expires;
  }

  // Timestamp expiration (YYYY-MM-DDTHH:MM:SSZ).
  const std::string effective_ts =
      (effective.size() == 10) ? (effective + "T00:00:00Z") : effective;
  return effective_ts > expires;
}

void WaiverSet::merge(const WaiverSet& other) {
  waivers.insert(waivers.end(), other.waivers.begin(), other.waivers.end());
}

void WaiverEngine::validate_date_or_timestamp(std::string_view s) {
  const bool is_date_only = (s.size() == 10);
  const bool is_timestamp = (s.size() == 20);
  if (!is_date_only && !is_timestamp) {
    throw std::invalid_argument(
        "Invalid waiver date/timestamp (expected YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ): " +
        std::string(s));
  }

  if (s[4] != '-' || s[7] != '-') {
    throw std::invalid_argument("Invalid date separator in waiver expires: " + std::string(s));
  }
  const int year = parse_fixed_digits(s, 0, 4);
  const int month = parse_fixed_digits(s, 5, 2);
  const int day = parse_fixed_digits(s, 8, 2);

  if (year < 1 || month < 1 || month > 12) {
    throw std::invalid_argument("Invalid calendar month/year in waiver expires: " + std::string(s));
  }
  const int max_day = days_in_month(year, month);
  if (day < 1 || day > max_day) {
    throw std::invalid_argument("Invalid calendar day in waiver expires: " + std::string(s));
  }

  if (is_timestamp) {
    if (s[10] != 'T' || s[13] != ':' || s[16] != ':' || s[19] != 'Z') {
      throw std::invalid_argument("Invalid timestamp format in waiver expires: " + std::string(s));
    }
    const int hour = parse_fixed_digits(s, 11, 2);
    const int minute = parse_fixed_digits(s, 14, 2);
    const int second = parse_fixed_digits(s, 17, 2);
    if (hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 59) {
      throw std::invalid_argument("Invalid time component in waiver expires: " + std::string(s));
    }
  }
}

std::string WaiverEngine::normalize_path(std::string_view path) {
  std::string out(path);
  std::replace(out.begin(), out.end(), '\\', '/');
  return out;
}

bool WaiverEngine::glob_match(std::string_view pattern, std::string_view text) {
  std::vector<int8_t> memo((pattern.size() + 1) * (text.size() + 1), -1);
  return glob_match_impl(pattern, text, 0, 0, memo);
}

WaiverSet WaiverEngine::load_file(const std::filesystem::path& path) {
  std::ifstream ifs(path);
  if (!ifs) {
    throw std::invalid_argument("Cannot open waiver file: " + path.string());
  }
  nlohmann::json j;
  try {
    j = nlohmann::json::parse(ifs);
  } catch (const nlohmann::json::parse_error& e) {
    throw std::invalid_argument("Malformed waiver JSON in " + path.string() + ": " + e.what());
  }
  return parse_json(j);
}

WaiverSet WaiverEngine::parse_json(const nlohmann::json& j) {
  if (!j.is_object()) {
    throw std::invalid_argument("Waiver file root must be a JSON object");
  }

  WaiverSet set;
  if (j.contains("version")) {
    if (!j["version"].is_string()) {
      throw std::invalid_argument("Waiver file 'version' must be a string");
    }
    set.version = j["version"].get<std::string>();
    if (set.version != "1") {
      throw std::invalid_argument("Unsupported waiver file version: " + set.version);
    }
  }

  if (!j.contains("waivers") || !j["waivers"].is_array()) {
    throw std::invalid_argument("Waiver file must contain a 'waivers' array");
  }

  set.waivers.reserve(j["waivers"].size());
  for (size_t idx = 0; idx < j["waivers"].size(); ++idx) {
    const auto& item = j["waivers"][idx];
    if (!item.is_object()) {
      throw std::invalid_argument("Waiver entry at index " + std::to_string(idx) +
                                  " must be a JSON object");
    }

    WaiverRule rule;
    rule.id = trim_copy(read_optional_string(item, "id"));
    rule.rule_id = trim_copy(read_optional_string(item, "rule_id"));
    rule.asset_id = trim_copy(read_optional_string(item, "asset_id"));
    rule.asset_name = trim_copy(read_optional_string(item, "asset_name"));
    rule.artifact_path = normalize_path(trim_copy(read_optional_string(item, "artifact_path")));
    rule.justification = trim_copy(read_optional_string(item, "justification"));

    const std::string expires_val = trim_copy(read_optional_string(item, "expires"));
    const std::string expiration_val = trim_copy(read_optional_string(item, "expiration"));
    if (!expires_val.empty() && !expiration_val.empty() && expires_val != expiration_val) {
      throw std::invalid_argument(
          "Waiver entry has conflicting 'expires' and 'expiration' values");
    }
    rule.expires = !expires_val.empty() ? expires_val : expiration_val;

    if (rule.justification.empty()) {
      throw std::invalid_argument("Waiver entry at index " + std::to_string(idx) +
                                  " is missing required non-empty 'justification'");
    }
    if (rule.rule_id.empty() && rule.asset_id.empty() && rule.asset_name.empty() &&
        rule.artifact_path.empty()) {
      throw std::invalid_argument(
          "Waiver entry at index " + std::to_string(idx) +
          " must specify at least one selector (rule_id, asset_id, asset_name, or artifact_path)");
    }
    if (!rule.expires.empty()) {
      validate_date_or_timestamp(rule.expires);
    }

    set.waivers.push_back(std::move(rule));
  }

  return set;
}

bool WaiverEngine::matches_non_path_selectors(const WaiverRule& waiver,
                                              std::string_view rule_id,
                                              std::string_view prop_asset_id,
                                              std::string_view asset_name,
                                              std::string_view bom_ref) {
  if (!waiver.rule_id.empty() && waiver.rule_id != "*" && waiver.rule_id != rule_id) {
    return false;
  }
  if (!waiver.asset_id.empty()) {
    if (!prop_asset_id.empty()) {
      if (waiver.asset_id != prop_asset_id) {
        return false;
      }
    } else {
      if (waiver.asset_id != asset_name && waiver.asset_id != bom_ref) {
        return false;
      }
    }
  }
  if (!waiver.asset_name.empty()) {
    if (!glob_match(waiver.asset_name, asset_name)) {
      return false;
    }
  }
  return true;
}

bool WaiverEngine::matches_occurrence(const WaiverRule& waiver,
                                        std::string_view rule_id,
                                        std::string_view prop_asset_id,
                                        std::string_view asset_name,
                                        std::string_view bom_ref,
                                        std::string_view normalized_location,
                                        bool has_occurrences) {
  if (!matches_non_path_selectors(waiver, rule_id, prop_asset_id, asset_name, bom_ref)) {
    return false;
  }
  if (!waiver.artifact_path.empty()) {
    if (!has_occurrences) {
      return false;
    }
    return glob_match(waiver.artifact_path, normalized_location);
  }
  return true;
}

}  // namespace bin_cbom
