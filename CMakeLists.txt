cmake_minimum_required(VERSION 3.20)
project(bin_cbom
  VERSION 0.1.0
  DESCRIPTION "Fast C++ Binary, Container & Firmware Cryptographic Bill of Materials (CBOM) Generator"
  LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(BIN_CBOM_BUILD_TESTS "Build unit and integration tests" ON)
option(BIN_CBOM_ENABLE_SANITIZERS "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(BIN_CBOM_STATIC_LINK "Link executable statically where supported" OFF)

# Dependencies
find_package(nlohmann_json 3.9 REQUIRED)
find_package(Threads REQUIRED)
find_package(ZLIB REQUIRED)
find_package(PkgConfig QUIET)

if(PkgConfig_FOUND)
  pkg_check_modules(ZSTD IMPORTED_TARGET libzstd)
  pkg_check_modules(LZMA IMPORTED_TARGET liblzma)
endif()

set(BIN_CBOM_CORE_SOURCES
  src/core/types.cpp
  src/core/sha256.cpp
  src/core/uuid.cpp
  src/core/crypto_catalog.cpp
  src/parsers/ar_parser.cpp
  src/parsers/elf_parser.cpp
  src/parsers/pe_parser.cpp
  src/parsers/macho_parser.cpp
  src/parsers/binary_parser.cpp
  src/scanners/symbol_scanner.cpp
  src/scanners/oid_scanner.cpp
  src/scanners/constant_scanner.cpp
  src/scanners/cert_scanner.cpp
  src/scanners/protocol_scanner.cpp
  src/scanners/binary_scanner.cpp
  src/scanners/target_scanner.cpp
  src/containers/archive_reader.cpp
  src/containers/docker_scanner.cpp
  src/containers/firmware_scanner.cpp
  src/cbom/cbom_builder.cpp
  src/cbom/cyclonedx_writer.cpp
  src/cbom/policy_engine.cpp
)

add_library(bin_cbom_lib STATIC ${BIN_CBOM_CORE_SOURCES})

target_include_directories(bin_cbom_lib
  PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)

target_link_libraries(bin_cbom_lib
  PUBLIC
    nlohmann_json::nlohmann_json
    Threads::Threads
    ZLIB::ZLIB
)

if(TARGET PkgConfig::ZSTD)
  target_link_libraries(bin_cbom_lib PUBLIC PkgConfig::ZSTD)
  target_compile_definitions(bin_cbom_lib PUBLIC BIN_CBOM_HAS_ZSTD=1)
endif()

if(TARGET PkgConfig::LZMA)
  target_link_libraries(bin_cbom_lib PUBLIC PkgConfig::LZMA)
  target_compile_definitions(bin_cbom_lib PUBLIC BIN_CBOM_HAS_LZMA=1)
endif()

target_compile_definitions(bin_cbom_lib
  PUBLIC
    BIN_CBOM_VERSION="${PROJECT_VERSION}"
)

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(bin_cbom_lib PRIVATE
    -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Werror=return-type
  )
  if(BIN_CBOM_ENABLE_SANITIZERS)
    target_compile_options(bin_cbom_lib PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer)
    target_link_options(bin_cbom_lib PUBLIC -fsanitize=address,undefined)
  endif()
endif()

add_executable(bin-cbom src/cli/main.cpp)
target_link_libraries(bin-cbom PRIVATE bin_cbom_lib)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(bin-cbom PRIVATE
    -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Werror=return-type
  )
  if(BIN_CBOM_STATIC_LINK AND NOT APPLE)
    target_link_options(bin-cbom PRIVATE -static-libgcc -static-libstdc++)
  endif()
endif()

install(TARGETS bin-cbom RUNTIME DESTINATION bin)

if(BIN_CBOM_BUILD_TESTS)
  enable_testing()
  find_package(Catch2 2.13 REQUIRED)

  add_executable(bin_cbom_tests
    tests/test_main.cpp
    tests/test_core.cpp
    tests/test_parsers.cpp
    tests/test_scanners.cpp
    tests/test_containers_firmware.cpp
    tests/test_cbom_cli.cpp
  )

  target_link_libraries(bin_cbom_tests
    PRIVATE
      bin_cbom_lib
      Catch2::Catch2
  )

  target_compile_definitions(bin_cbom_tests
    PRIVATE
      BIN_CBOM_EXE_PATH="$<TARGET_FILE:bin-cbom>"
  )

  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(bin_cbom_tests PRIVATE -Wall -Wextra -Wpedantic)
  endif()

  add_test(NAME bin_cbom_unit_tests COMMAND bin_cbom_tests)
endif()
