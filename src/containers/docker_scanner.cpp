#include "bin_cbom/containers/docker_scanner.hpp"
#include "bin_cbom/core/sha256.hpp"
#include "bin_cbom/parsers/binary_parser.hpp"
#include "bin_cbom/scanners/cert_scanner.hpp"

#include <algorithm>
#include <cctype>
#include <map>
#include <nlohmann/json.hpp>
#include <unordered_map>

namespace bin_cbom {

namespace {

std::string to_lower(std::string_view s) {
  std::string out(s);
  for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return out;
}

bool is_cert_or_key_filename(std::string_view path) {
  const std::string low = to_lower(path);
  static const char* exts[] = {".pem", ".crt", ".cer", ".der", ".key", ".pub", ".p7b", ".pkcs7"};
  for (const char* ext : exts) {
    const size_t elen = std::strlen(ext);
    if (low.size() >= elen && low.compare(low.size() - elen, elen, ext) == 0) {
      return true;
    }
  }
  return low.find("ca-certificates") != std::string::npos;
}

const ArchiveEntry* find_entry(const std::unordered_map<std::string, size_t>& index,
                               const std::vector<ArchiveEntry>& entries,
                               std::string_view path) {
  auto it = index.find(ArchiveReader::sanitize_archive_path(path));
  if (it == index.end()) return nullptr;
  return &entries[it->second];
}

std::string strip_sha256_prefix(std::string_view digest) {
  constexpr std::string_view kPrefix = "sha256:";
  if (digest.rfind(kPrefix, 0) == 0) {
    return std::string(digest.substr(kPrefix.size()));
  }
  return std::string(digest);
}

struct LayerFile {
  size_t layer_index = 0;
  std::string layer_id;
  std::vector<uint8_t> data;
};

void apply_layer_entries(const std::vector<ArchiveEntry>& layer_entries, size_t layer_idx,
                         const std::string& layer_id,
                         std::map<std::string, LayerFile>& filesystem) {
  // Handle opaque whiteouts first: dir/.wh..wh..opq clears dir/*
  for (const auto& entry : layer_entries) {
    const auto slash = entry.path.rfind('/');
    const std::string dir = (slash == std::string::npos) ? "" : entry.path.substr(0, slash);
    const std::string base = (slash == std::string::npos) ? entry.path : entry.path.substr(slash + 1);

    if (base == ".wh..wh..opq") {
      const std::string prefix = dir.empty() ? "" : (dir + "/");
      for (auto it = filesystem.begin(); it != filesystem.end();) {
        if (prefix.empty() || it->first.rfind(prefix, 0) == 0) {
          it = filesystem.erase(it);
        } else {
          ++it;
        }
      }
    } else if (base.rfind(".wh.", 0) == 0) {
      const std::string target_name = base.substr(4);
      const std::string target_path = dir.empty() ? target_name : (dir + "/" + target_name);
      filesystem.erase(target_path);
      const std::string dir_prefix = target_path + "/";
      for (auto it = filesystem.begin(); it != filesystem.end();) {
        if (it->first.rfind(dir_prefix, 0) == 0) {
          it = filesystem.erase(it);
        } else {
          ++it;
        }
      }
    }
  }

  for (const auto& entry : layer_entries) {
    if (entry.typeflag != '0') continue;
    const auto slash = entry.path.rfind('/');
    const std::string base = (slash == std::string::npos) ? entry.path : entry.path.substr(slash + 1);
    if (base.rfind(".wh.", 0) == 0) continue;

    filesystem[entry.path] = LayerFile{layer_idx, layer_id, entry.data};
  }
}

}  // namespace

bool DockerScanner::is_container_image(const std::vector<ArchiveEntry>& entries) {
  bool has_manifest = false;
  bool has_oci_layout = false;
  bool has_index = false;
  for (const auto& e : entries) {
    if (e.path == "manifest.json") has_manifest = true;
    if (e.path == "oci-layout") has_oci_layout = true;
    if (e.path == "index.json") has_index = true;
  }
  return has_manifest || (has_oci_layout && has_index);
}

ContainerScanOutput DockerScanner::scan_tarball(std::span<const uint8_t> tarball_data,
                                                std::string_view source_name,
                                                const BinaryScanner& scanner) {
  ContainerScanOutput output;
  output.image_name = std::string(source_name);

  auto top_entries_opt = ArchiveReader::read_tar(tarball_data);
  if (!top_entries_opt) {
    output.warnings.push_back("Failed to read container tarball: " + std::string(source_name));
    return output;
  }
  const auto& top_entries = *top_entries_opt;

  std::unordered_map<std::string, size_t> index;
  for (size_t i = 0; i < top_entries.size(); ++i) {
    index[top_entries[i].path] = i;
  }

  std::vector<std::pair<std::string, std::span<const uint8_t>>> layers;

  // 1. Docker `docker save` manifest.json
  if (const auto* manifest_entry = find_entry(index, top_entries, "manifest.json")) {
    try {
      const auto j = nlohmann::json::parse(manifest_entry->data.begin(), manifest_entry->data.end());
      if (j.is_array() && !j.empty()) {
        const auto& img = j[0];
        if (img.contains("RepoTags") && img["RepoTags"].is_array() && !img["RepoTags"].empty()) {
          output.image_name = img["RepoTags"][0].get<std::string>();
        }
        if (img.contains("Layers") && img["Layers"].is_array()) {
          for (const auto& l : img["Layers"]) {
            const std::string lpath = l.get<std::string>();
            if (const auto* lentry = find_entry(index, top_entries, lpath)) {
              layers.emplace_back(lpath, std::span<const uint8_t>(lentry->data));
            } else {
              output.warnings.push_back("Missing layer in tarball: " + lpath);
            }
          }
        }
      }
    } catch (const std::exception& ex) {
      output.warnings.push_back(std::string("Failed to parse manifest.json: ") + ex.what());
    }
  } else if (const auto* idx_entry = find_entry(index, top_entries, "index.json")) {
    // 2. OCI Image Layout (oci-layout + index.json -> blobs/sha256/<hex>)
    try {
      const auto idx_json = nlohmann::json::parse(idx_entry->data.begin(), idx_entry->data.end());
      if (idx_json.contains("manifests") && idx_json["manifests"].is_array() &&
          !idx_json["manifests"].empty()) {
        const auto& mdesc = idx_json["manifests"][0];
        if (mdesc.contains("annotations") &&
            mdesc["annotations"].contains("org.opencontainers.image.ref.name")) {
          output.image_name =
              mdesc["annotations"]["org.opencontainers.image.ref.name"].get<std::string>();
        }
        const std::string mdigest = strip_sha256_prefix(mdesc.value("digest", ""));
        if (const auto* mblob = find_entry(index, top_entries, "blobs/sha256/" + mdigest)) {
          const auto mjson = nlohmann::json::parse(mblob->data.begin(), mblob->data.end());
          if (mjson.contains("layers") && mjson["layers"].is_array()) {
            for (const auto& ldesc : mjson["layers"]) {
              const std::string ldigest = strip_sha256_prefix(ldesc.value("digest", ""));
              const std::string blob_path = "blobs/sha256/" + ldigest;
              if (const auto* lentry = find_entry(index, top_entries, blob_path)) {
                layers.emplace_back("sha256:" + ldigest.substr(0, 12),
                                    std::span<const uint8_t>(lentry->data));
              } else {
                output.warnings.push_back("Missing OCI layer blob: " + blob_path);
              }
            }
          }
        }
      }
    } catch (const std::exception& ex) {
      output.warnings.push_back(std::string("Failed to parse OCI index/manifest: ") + ex.what());
    }
  } else {
    // Fallback: plain tar archive treated as a single layer
    layers.emplace_back("archive", tarball_data);
  }

  // Reconstruct effective container filesystem across layers (honoring whiteouts)
  std::map<std::string, LayerFile> effective_fs;
  for (size_t i = 0; i < layers.size(); ++i) {
    output.layer_ids.push_back(layers[i].first);
    auto layer_entries = ArchiveReader::read_tar(layers[i].second);
    if (!layer_entries) {
      output.warnings.push_back("Could not unpack layer: " + layers[i].first);
      continue;
    }
    apply_layer_entries(*layer_entries, i, layers[i].first, effective_fs);
  }

  CertScanner cert_scanner;
  for (const auto& [path, lfile] : effective_fs) {
    const std::string virtual_path =
        "layer[" + std::to_string(lfile.layer_index) + "]:/" + path;

    if (BinaryParser::sniff_format(lfile.data) != BinaryFormat::Unknown) {
      auto res = scanner.scan_buffer(lfile.data, virtual_path, false);
      for (auto& r : res) {
        if (!r.findings.empty() || !r.library_dependencies.empty()) {
          output.artifacts.push_back(std::move(r));
        }
      }
    } else if (is_cert_or_key_filename(path)) {
      auto cert_findings = cert_scanner.scan(lfile.data, nullptr, virtual_path);
      if (!cert_findings.empty()) {
        ArtifactScanResult res;
        res.target_id = virtual_path;
        res.display_name = path;
        res.component_type = "data";
        res.sha256 = Sha256::hex_digest(lfile.data);
        res.size_bytes = lfile.data.size();
        res.findings = std::move(cert_findings);
        output.artifacts.push_back(std::move(res));
      }
    }
  }

  return output;
}

}  // namespace bin_cbom
