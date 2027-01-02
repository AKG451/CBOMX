class Cbomx < Formula
  desc "Generate cryptographic bills of materials from binaries, containers, and firmware"
  homepage "https://github.com/node451/CBOMX"
  license "Apache-2.0"
  head "https://github.com/node451/CBOMX.git", branch: "main"

  depends_on "cmake" => :build
  depends_on "ninja" => :build
  depends_on "nlohmann-json" => :build
  depends_on "xz"
  depends_on "zlib"
  depends_on "zstd"

  def install
    system "cmake", "-S", ".", "-B", "build", "-G", "Ninja", *std_cmake_args,
                    "-DBIN_CBOM_BUILD_TESTS=OFF", "-DZLIB_ROOT=#{Formula["zlib"].opt_prefix}"
    system "cmake", "--build", "build"
    system "cmake", "--install", "build"
  end

  test do
    assert_match "cbomx", shell_output("#{bin}/cbomx --version")
    system bin/"cbomx", "scan", bin/"cbomx", "--strict", "-o", "self.json"
    assert_match '"bomFormat": "CycloneDX"', (testpath/"self.json").read
  end
end
