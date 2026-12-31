#pragma once

#include <cstddef>
#include <filesystem>
#include <nlohmann/json.hpp>
#include <string>
#include <string_view>
#include <vector>

namespace bin_cbom {

struct WaiverRule {
  std::string id;
  std::string rule_id;
  std::string asset_id;
  std::string asset_name;
  std::string artifact_path;
  std::string expires;
  std::string justification;

  bool is_expired(std::string_view as_of_date) const;
};

struct WaiverSet {
  std::string version = "1";
  std::vector<WaiverRule> waivers;

  bool empty() const noexcept { return waivers.empty(); }
  void merge(const WaiverSet& other);
};

class WaiverEngine {
 public:
  static WaiverSet load_file(const std::filesystem::path& path);
  static WaiverSet parse_json(const nlohmann::json& j);

  static void validate_date_or_timestamp(std::string_view s);
  static std::string normalize_path(std::string_view path);
  static bool glob_match(std::string_view pattern, std::string_view text);

  // Checks non-path selectors (expiration is NOT checked here; caller checks !is_expired).
  static bool matches_non_path_selectors(const WaiverRule& waiver,
                                         std::string_view rule_id,
                                         std::string_view prop_asset_id,
                                         std::string_view asset_name,
                                         std::string_view bom_ref);

  // Checks whether `waiver` matches a specific occurrence (or empty locations when `location` is empty).
  static bool matches_occurrence(const WaiverRule& waiver,
                                 std::string_view rule_id,
                                 std::string_view prop_asset_id,
                                 std::string_view asset_name,
                                 std::string_view bom_ref,
                                 std::string_view normalized_location,
                                 bool has_occurrences);
};

}  // namespace bin_cbom
