cmake_minimum_required(VERSION 3.20)
set(CBOMX_VERSION "0.1.0-alpha.1")
string(REGEX MATCH "^[0-9]+[.][0-9]+[.][0-9]+" CBOMX_CORE_VERSION "${CBOMX_VERSION}")
project(cbomx
  VERSION ${CBOMX_CORE_VERSION}
  DESCRIPTION "Fast C++ Binary, Container & Firmware Cryptographic Bill of Materials (CBOM) Generator"
  LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(BIN_CBOM_BUILD_TESTS "Build unit and integration tests" ON)
option(BIN_CBOM_ENABLE_SANITIZERS "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(BIN_CBOM_STATIC_LINK "Link static dependencies (and static libc on Linux)" OFF)

if(MSVC AND BIN_CBOM_STATIC_LINK)
  set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

# Dependencies
find_package(nlohmann_json 3.9 REQUIRED)
find_package(Threads REQUIRED)

if(BIN_CBOM_STATIC_LINK)
  set(ZLIB_USE_STATIC_LIBS ON)
  if(APPLE)
    find_package(ZLIB QUIET)
    if(NOT ZLIB_FOUND)
      # macOS SDK provides system libz when Homebrew zlib is not targeted via ZLIB_ROOT
      set(ZLIB_USE_STATIC_LIBS OFF)
      find_package(ZLIB REQUIRED)
    endif()
  else()
    find_package(ZLIB REQUIRED)
  endif()
else()
  find_package(ZLIB REQUIRED)
endif()

find_package(PkgConfig QUIET)

# ZSTD discovery (prefer static archive when BIN_CBOM_STATIC_LINK is ON)
set(BIN_CBOM_ZSTD_TARGET "")
if(BIN_CBOM_STATIC_LINK)
  find_package(zstd CONFIG QUIET)
  if(TARGET zstd::libzstd_static)
    set(BIN_CBOM_ZSTD_TARGET zstd::libzstd_static)
  else()
    if(PkgConfig_FOUND)
      pkg_check_modules(ZSTD_PKG QUIET libzstd)
    endif()
    find_library(BIN_CBOM_ZSTD_STATIC_LIB
      NAMES libzstd.a zstd_static
      HINTS ${ZSTD_PKG_LIBRARY_DIRS} /opt/homebrew/opt/zstd/lib /usr/local/opt/zstd/lib
    )
    find_path(BIN_CBOM_ZSTD_INCLUDE_DIR
      NAMES zstd.h
      HINTS ${ZSTD_PKG_INCLUDE_DIRS} /opt/homebrew/opt/zstd/include /usr/local/opt/zstd/include
    )
    if(BIN_CBOM_ZSTD_STATIC_LIB)
      add_library(bin_cbom_zstd STATIC IMPORTED)
      set_target_properties(bin_cbom_zstd PROPERTIES
        IMPORTED_LOCATION "${BIN_CBOM_ZSTD_STATIC_LIB}"
      )
      if(BIN_CBOM_ZSTD_INCLUDE_DIR)
        set_target_properties(bin_cbom_zstd PROPERTIES
          INTERFACE_INCLUDE_DIRECTORIES "${BIN_CBOM_ZSTD_INCLUDE_DIR}"
        )
      endif()
      set(BIN_CBOM_ZSTD_TARGET bin_cbom_zstd)
    elseif(TARGET zstd::libzstd_shared)
      set(BIN_CBOM_ZSTD_TARGET zstd::libzstd_shared)
    elseif(PkgConfig_FOUND)
      pkg_check_modules(ZSTD QUIET IMPORTED_TARGET libzstd)
      if(TARGET PkgConfig::ZSTD)
        set(BIN_CBOM_ZSTD_TARGET PkgConfig::ZSTD)
      endif()
    endif()
  endif()
else()
  if(PkgConfig_FOUND)
    pkg_check_modules(ZSTD QUIET IMPORTED_TARGET libzstd)
  endif()
  if(TARGET PkgConfig::ZSTD)
    set(BIN_CBOM_ZSTD_TARGET PkgConfig::ZSTD)
  else()
    find_package(zstd CONFIG QUIET)
    if(TARGET zstd::libzstd_shared)
      set(BIN_CBOM_ZSTD_TARGET zstd::libzstd_shared)
    elseif(TARGET zstd::libzstd_static)
      set(BIN_CBOM_ZSTD_TARGET zstd::libzstd_static)
    else()
      find_library(BIN_CBOM_ZSTD_LIB NAMES zstd)
      find_path(BIN_CBOM_ZSTD_INCLUDE_DIR NAMES zstd.h)
      if(BIN_CBOM_ZSTD_LIB)
        add_library(bin_cbom_zstd UNKNOWN IMPORTED)
        set_target_properties(bin_cbom_zstd PROPERTIES
          IMPORTED_LOCATION "${BIN_CBOM_ZSTD_LIB}"
        )
        if(BIN_CBOM_ZSTD_INCLUDE_DIR)
          set_target_properties(bin_cbom_zstd PROPERTIES
            INTERFACE_INCLUDE_DIRECTORIES "${BIN_CBOM_ZSTD_INCLUDE_DIR}"
          )
        endif()
        set(BIN_CBOM_ZSTD_TARGET bin_cbom_zstd)
      endif()
    endif()
  endif()
endif()

# LibLZMA discovery (prefer static archive when BIN_CBOM_STATIC_LINK is ON)
set(BIN_CBOM_LZMA_TARGET "")
set(BIN_CBOM_LZMA_IS_STATIC OFF)
if(BIN_CBOM_STATIC_LINK)
  if(UNIX)
    if(PkgConfig_FOUND)
      pkg_check_modules(LZMA_PKG QUIET liblzma)
    endif()
    find_library(BIN_CBOM_LZMA_STATIC_LIB
      NAMES liblzma.a
      HINTS ${LZMA_PKG_LIBRARY_DIRS} /opt/homebrew/opt/xz/lib /usr/local/opt/xz/lib
    )
    find_path(BIN_CBOM_LZMA_INCLUDE_DIR
      NAMES lzma.h
      HINTS ${LZMA_PKG_INCLUDE_DIRS} /opt/homebrew/opt/xz/include /usr/local/opt/xz/include
    )
    if(BIN_CBOM_LZMA_STATIC_LIB)
      add_library(bin_cbom_lzma STATIC IMPORTED)
      set_target_properties(bin_cbom_lzma PROPERTIES
        IMPORTED_LOCATION "${BIN_CBOM_LZMA_STATIC_LIB}"
      )
      if(BIN_CBOM_LZMA_INCLUDE_DIR)
        set_target_properties(bin_cbom_lzma PROPERTIES
          INTERFACE_INCLUDE_DIRECTORIES "${BIN_CBOM_LZMA_INCLUDE_DIR}"
        )
      endif()
      set(BIN_CBOM_LZMA_TARGET bin_cbom_lzma)
      set(BIN_CBOM_LZMA_IS_STATIC ON)
    endif()
  endif()
  if(NOT BIN_CBOM_LZMA_TARGET)
    find_package(LibLZMA QUIET)
    if(TARGET LibLZMA::LibLZMA)
      set(BIN_CBOM_LZMA_TARGET LibLZMA::LibLZMA)
      set(BIN_CBOM_LZMA_IS_STATIC ON)
    elseif(PkgConfig_FOUND)
      pkg_check_modules(LZMA QUIET IMPORTED_TARGET liblzma)
      if(TARGET PkgConfig::LZMA)
        set(BIN_CBOM_LZMA_TARGET PkgConfig::LZMA)
      endif()
    endif()
  endif()
else()
  if(PkgConfig_FOUND)
    pkg_check_modules(LZMA QUIET IMPORTED_TARGET liblzma)
  endif()
  if(TARGET PkgConfig::LZMA)
    set(BIN_CBOM_LZMA_TARGET PkgConfig::LZMA)
  else()
    find_package(LibLZMA QUIET)
    if(TARGET LibLZMA::LibLZMA)
      set(BIN_CBOM_LZMA_TARGET LibLZMA::LibLZMA)
    endif()
  endif()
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
  src/cbom/waiver_engine.cpp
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
    ZLIB::ZLIB
)

if(BIN_CBOM_ZSTD_TARGET)
  target_link_libraries(bin_cbom_lib PUBLIC ${BIN_CBOM_ZSTD_TARGET})
  target_compile_definitions(bin_cbom_lib PUBLIC BIN_CBOM_HAS_ZSTD=1)
endif()

if(BIN_CBOM_LZMA_TARGET)
  target_link_libraries(bin_cbom_lib PUBLIC ${BIN_CBOM_LZMA_TARGET})
  target_compile_definitions(bin_cbom_lib PUBLIC BIN_CBOM_HAS_LZMA=1)
  if(MSVC AND BIN_CBOM_LZMA_IS_STATIC)
    get_target_property(_bin_cbom_lzma_defs ${BIN_CBOM_LZMA_TARGET} INTERFACE_COMPILE_DEFINITIONS)
    if(NOT _bin_cbom_lzma_defs OR NOT _bin_cbom_lzma_defs MATCHES "LZMA_API_STATIC")
      target_compile_definitions(bin_cbom_lib PUBLIC LZMA_API_STATIC)
    endif()
  endif()
endif()

# Link Threads::Threads after compression archives so static liblzma/libzstd resolve pthread symbols
target_link_libraries(bin_cbom_lib PUBLIC Threads::Threads)

target_compile_definitions(bin_cbom_lib
  PUBLIC
    BIN_CBOM_VERSION="${CBOMX_VERSION}"
)

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(bin_cbom_lib PRIVATE
    -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Werror=return-type
  )
  if(BIN_CBOM_ENABLE_SANITIZERS)
    target_compile_options(bin_cbom_lib PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer)
    target_link_options(bin_cbom_lib PUBLIC -fsanitize=address,undefined)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
      # Use stable executable addresses for Linux sanitizer runs.
      target_link_options(bin_cbom_lib INTERFACE -no-pie)
    endif()
  endif()
elseif(MSVC)
  target_compile_options(bin_cbom_lib PRIVATE /W4 /permissive- /utf-8 /EHsc)
  target_compile_definitions(bin_cbom_lib PUBLIC _CRT_SECURE_NO_WARNINGS NOMINMAX)
endif()

add_executable(cbomx src/cli/main.cpp)
target_link_libraries(cbomx PRIVATE bin_cbom_lib)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(cbomx PRIVATE
    -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Werror=return-type
  )
  if(BIN_CBOM_STATIC_LINK AND UNIX AND NOT APPLE AND NOT BIN_CBOM_ENABLE_SANITIZERS)
    target_link_options(cbomx PRIVATE -static -static-libgcc -static-libstdc++)
  endif()
elseif(MSVC)
  target_compile_options(cbomx PRIVATE /W4 /permissive- /utf-8 /EHsc)
endif()

install(TARGETS cbomx RUNTIME DESTINATION bin)

if(BIN_CBOM_BUILD_TESTS)
  enable_testing()
  find_package(Catch2 2.13 QUIET)
  if(NOT Catch2_FOUND)
    include(FetchContent)
    set(CATCH_BUILD_TESTING OFF CACHE BOOL "" FORCE)
    set(CATCH_INSTALL_DOCS OFF CACHE BOOL "" FORCE)
    set(CATCH_INSTALL_EXTRAS OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(
      Catch2
      GIT_REPOSITORY https://github.com/catchorg/Catch2.git
      GIT_TAG v2.13.10
    )
    FetchContent_MakeAvailable(Catch2)
  endif()

  add_executable(bin_cbom_tests
    tests/test_main.cpp
    tests/test_core.cpp
    tests/test_parsers.cpp
    tests/test_scanners.cpp
    tests/test_containers_firmware.cpp
    tests/test_cbom_cli.cpp
    tests/test_waivers_diff.cpp
  )

  target_link_libraries(bin_cbom_tests
    PRIVATE
      bin_cbom_lib
      Catch2::Catch2
  )

  target_compile_definitions(bin_cbom_tests
    PRIVATE
      BIN_CBOM_EXE_PATH="$<TARGET_FILE:cbomx>"
  )

  if(WIN32)
    add_executable(cbomx_pe_cng_fixture tests/fixtures/windows_cng_pbkdf2.cpp)
    target_link_libraries(cbomx_pe_cng_fixture PRIVATE bcrypt)
    add_dependencies(bin_cbom_tests cbomx_pe_cng_fixture)
    target_compile_definitions(bin_cbom_tests PRIVATE
      CBOMX_PE_FIXTURE_PATH="$<TARGET_FILE:cbomx_pe_cng_fixture>"
    )
    add_test(NAME cbomx_pe_cng_fixture_runs COMMAND cbomx_pe_cng_fixture)
  endif()

  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(bin_cbom_tests PRIVATE -Wall -Wextra -Wpedantic)
    if(BIN_CBOM_STATIC_LINK AND UNIX AND NOT APPLE AND NOT BIN_CBOM_ENABLE_SANITIZERS)
      target_link_options(bin_cbom_tests PRIVATE -static -static-libgcc -static-libstdc++)
    endif()
  elseif(MSVC)
    target_compile_options(bin_cbom_tests PRIVATE /W4 /permissive- /utf-8 /EHsc)
  endif()

  add_test(NAME bin_cbom_unit_tests COMMAND bin_cbom_tests)
endif()
