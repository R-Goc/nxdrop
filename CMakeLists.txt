# SPDX-License-Identifier: BSD-3-Clause
cmake_minimum_required(VERSION 4.0)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")

include(cmake/PlatformToolchain.cmake)

project(nxdrop VERSION 0.2.0 LANGUAGES CXX)

set(NXDROP_VERSION_STRING "" CACHE STRING "Version string baked into the nxdrop binary; empty uses PROJECT_VERSION")
if(NXDROP_VERSION_STRING STREQUAL "")
    set(NXDROP_VERSION_STRING "${PROJECT_VERSION}")
endif()

set(NXDROP_SELF_UPDATE_TARGET "auto" CACHE STRING "Self-update release artifact target (e.g. linux-x86_64); empty disables self-updates, auto detects")
set(NXDROP_RELEASE_KEYS_HEADER "" CACHE FILEPATH "Optional path to ReleaseKeys.hpp defining kDefaultTrustedReleaseKeys")

include(cmake/Ccache.cmake)

option(NXDROP_ENABLE_SANITIZERS "Enable runtime sanitizers (ASan + UBSan)" OFF)
option(NXDROP_ENABLE_TSAN "Enable ThreadSanitizer (TSan)" OFF)
option(NXDROP_ENABLE_TRACY "Enable Tracy profiler instrumentation" OFF)
option(NXDROP_BUILD_TESTS "Build unit tests" ON)
option(NXDROP_BUILD_FUZZERS "Build Clang LibFuzzer targets (with ASan + UBSan)" OFF)
option(NXDROP_ENABLE_LTO "Enable Link-Time Optimization (ThinLTO on Clang, LTO on GCC) for Release builds" ON)
option(NXDROP_ENABLE_HARDENING "Enable binary hardening flags for Release builds" ON)
option(NXDROP_ENABLE_CFI "Enable Clang forward-edge CFI (vcall, icall, mfcall) for Release ThinLTO builds" ON)
set(NXDROP_GLOBAL_ALLOCATOR "auto" CACHE STRING "Global allocator: auto, system, or mimalloc")
set_property(CACHE NXDROP_GLOBAL_ALLOCATOR PROPERTY STRINGS auto system mimalloc)

if(UNIX AND NOT APPLE)
    include(CheckCXXSourceCompiles)
    set(_nxdrop_had_try_compile_type FALSE)
    if(DEFINED CMAKE_TRY_COMPILE_TARGET_TYPE)
        set(_nxdrop_had_try_compile_type TRUE)
        set(_nxdrop_saved_try_compile_type "${CMAKE_TRY_COMPILE_TARGET_TYPE}")
    endif()
    set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
    check_cxx_source_compiles("
        #if __has_include(<features.h>)
        #include <features.h>
        #endif
        #if !defined(__GLIBC__)
        #error not glibc
        #endif
        int main() { return 0; }
    " NXDROP_HAS_GLIBC)
    if(_nxdrop_had_try_compile_type)
        set(CMAKE_TRY_COMPILE_TARGET_TYPE "${_nxdrop_saved_try_compile_type}")
    else()
        unset(CMAKE_TRY_COMPILE_TARGET_TYPE)
    endif()
    if(NOT NXDROP_HAS_GLIBC)
        message(STATUS "nxdrop: non-glibc Linux detected (musl); setting default thread stack size to 2 MiB")
        add_link_options(-Wl,-z,stack-size=2097152)
    endif()
endif()

if(NXDROP_SELF_UPDATE_TARGET STREQUAL "auto")
    if(UNIX AND NOT APPLE)
        string(TOLOWER "${CMAKE_SYSTEM_PROCESSOR}" _nxdrop_proc_lower)
        if(_nxdrop_proc_lower STREQUAL "x86_64" OR _nxdrop_proc_lower STREQUAL "amd64")
            set(_nxdrop_update_arch "x86_64")
        elseif(_nxdrop_proc_lower STREQUAL "aarch64" OR _nxdrop_proc_lower STREQUAL "arm64")
            set(_nxdrop_update_arch "arm64")
        else()
            set(_nxdrop_update_arch "")
        endif()
        if(_nxdrop_update_arch STREQUAL "")
            set(NXDROP_SELF_UPDATE_TARGET_RESOLVED "")
        elseif(NXDROP_HAS_GLIBC)
            set(NXDROP_SELF_UPDATE_TARGET_RESOLVED "linux-${_nxdrop_update_arch}")
        else()
            set(NXDROP_SELF_UPDATE_TARGET_RESOLVED "linux-musl-${_nxdrop_update_arch}")
        endif()
    else()
        set(NXDROP_SELF_UPDATE_TARGET_RESOLVED "")
    endif()
else()
    set(NXDROP_SELF_UPDATE_TARGET_RESOLVED "${NXDROP_SELF_UPDATE_TARGET}")
endif()
message(STATUS "nxdrop self-update target: '${NXDROP_SELF_UPDATE_TARGET_RESOLVED}' (requested: '${NXDROP_SELF_UPDATE_TARGET}')")

if(NXDROP_BUILD_FUZZERS)
    if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
        message(FATAL_ERROR "NXDROP_BUILD_FUZZERS=ON requires Clang (LibFuzzer)")
    endif()
    set(NXDROP_ENABLE_SANITIZERS ON CACHE BOOL "Enable runtime sanitizers (ASan + UBSan)" FORCE)
endif()

if(NXDROP_ENABLE_TSAN AND NXDROP_ENABLE_SANITIZERS)
    message(FATAL_ERROR "NXDROP_ENABLE_TSAN and NXDROP_ENABLE_SANITIZERS/NXDROP_BUILD_FUZZERS are mutually exclusive")
endif()

if(NOT NXDROP_GLOBAL_ALLOCATOR MATCHES "^(auto|system|mimalloc)$")
    message(FATAL_ERROR "Invalid NXDROP_GLOBAL_ALLOCATOR='${NXDROP_GLOBAL_ALLOCATOR}' (expected: auto, system, or mimalloc)")
endif()

if(NXDROP_ENABLE_SANITIZERS)
    string(APPEND CMAKE_C_FLAGS " -fsanitize=address,undefined -fno-omit-frame-pointer")
    string(APPEND CMAKE_CXX_FLAGS " -fsanitize=address,undefined -fno-omit-frame-pointer")
    if(NXDROP_BUILD_FUZZERS)
        string(APPEND CMAKE_C_FLAGS " -fsanitize=fuzzer-no-link")
        string(APPEND CMAKE_CXX_FLAGS " -fsanitize=fuzzer-no-link")
    endif()
    if(NXDROP_GLOBAL_ALLOCATOR STREQUAL "mimalloc")
        message(STATUS "NXDROP_ENABLE_SANITIZERS=ON: forcing global allocator to system")
    endif()
    set(NXDROP_RESOLVED_ALLOCATOR "system")
elseif(NXDROP_ENABLE_TSAN)
    string(APPEND CMAKE_C_FLAGS " -fsanitize=thread -fno-omit-frame-pointer")
    string(APPEND CMAKE_CXX_FLAGS " -fsanitize=thread -fno-omit-frame-pointer")
    if(NXDROP_GLOBAL_ALLOCATOR STREQUAL "mimalloc")
        message(STATUS "NXDROP_ENABLE_TSAN=ON: forcing global allocator to system")
    endif()
    set(NXDROP_RESOLVED_ALLOCATOR "system")
elseif(NXDROP_GLOBAL_ALLOCATOR STREQUAL "auto")
    if(CMAKE_BUILD_TYPE STREQUAL "Release" AND NOT NXDROP_ENABLE_TRACY)
        set(NXDROP_RESOLVED_ALLOCATOR "mimalloc")
    else()
        set(NXDROP_RESOLVED_ALLOCATOR "system")
    endif()
else()
    set(NXDROP_RESOLVED_ALLOCATOR "${NXDROP_GLOBAL_ALLOCATOR}")
endif()
message(STATUS "nxdrop global allocator: ${NXDROP_RESOLVED_ALLOCATOR} (requested: ${NXDROP_GLOBAL_ALLOCATOR})")

if(UNIX AND NOT APPLE AND NOT CMAKE_CROSSCOMPILING)
    add_compile_options(-gz=zstd)
    add_link_options(-Xlinker --compress-debug-sections=zstd)
    if(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
        add_compile_options(-gsplit-dwarf=single)
        add_compile_options($<$<CONFIG:RelWithDebInfo>:-gline-tables-only>)
    endif()
endif()

include(cmake/Hardening.cmake)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(Threads REQUIRED)
find_package(Python3 REQUIRED COMPONENTS Interpreter)
find_package(OpenSSL 3.5 REQUIRED)
find_package(Pcre2 REQUIRED)
find_package(Zstd REQUIRED)
find_package(Nghttp2 REQUIRED)
find_package(Nghttp3 REQUIRED)
find_package(Ngtcp2 REQUIRED)
find_package(Uring QUIET)

include(FetchContent)

find_package(tomlplusplus CONFIG QUIET)
if(NOT tomlplusplus_FOUND)
    FetchContent_Declare(
        tomlplusplus
        GIT_REPOSITORY https://github.com/marzer/tomlplusplus.git
        GIT_TAG v3.4.0
        GIT_SHALLOW TRUE
        SYSTEM
    )
    FetchContent_MakeAvailable(tomlplusplus)
endif()

find_package(httplib CONFIG QUIET)
if(NOT httplib_FOUND)
    set(HTTPLIB_COMPILE OFF CACHE BOOL "" FORCE)
    set(HTTPLIB_USE_OPENSSL_IF_AVAILABLE OFF CACHE BOOL "" FORCE)
    set(HTTPLIB_USE_ZLIB_IF_AVAILABLE OFF CACHE BOOL "" FORCE)
    set(HTTPLIB_USE_BROTLI_IF_AVAILABLE OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(
        httplib
        GIT_REPOSITORY https://github.com/yhirose/cpp-httplib.git
        GIT_TAG v0.18.3
        GIT_SHALLOW TRUE
        SYSTEM
    )
    FetchContent_MakeAvailable(httplib)
endif()

if(NXDROP_RESOLVED_ALLOCATOR STREQUAL "mimalloc")
    find_package(mimalloc QUIET)
    if(NOT mimalloc_FOUND)
        set(MI_BUILD_TESTS OFF CACHE BOOL "" FORCE)
        set(MI_BUILD_SHARED OFF CACHE BOOL "" FORCE)
        set(MI_OVERRIDE ON CACHE BOOL "" FORCE)
        FetchContent_Declare(
            mimalloc
            GIT_REPOSITORY https://github.com/microsoft/mimalloc.git
            GIT_TAG v2.2.7
            GIT_SHALLOW TRUE
            SYSTEM
        )
        FetchContent_MakeAvailable(mimalloc)
    endif()
endif()

if(NXDROP_ENABLE_TRACY)
    find_package(Tracy QUIET)
    if(NOT Tracy_FOUND)
        set(TRACY_ENABLE ON CACHE BOOL "" FORCE)
        set(TRACY_ON_DEMAND ON CACHE BOOL "" FORCE)
        set(TRACY_NO_SYSTEM_TRACING ON CACHE BOOL "" FORCE)
        FetchContent_Declare(
            tracy
            GIT_REPOSITORY https://github.com/wolfpld/tracy.git
            GIT_TAG v0.11.1
            GIT_SHALLOW TRUE
            SYSTEM
        )
        FetchContent_MakeAvailable(tracy)
    endif()
endif()

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

add_subdirectory(src)

if(NXDROP_BUILD_FUZZERS)
    add_subdirectory(verification/dns-hotpath)
endif()

if(NXDROP_BUILD_TESTS)
    find_package(Catch2 3 CONFIG QUIET)
    if(NOT Catch2_FOUND)
        include(FetchContent)
        FetchContent_Declare(
            Catch2
            GIT_REPOSITORY https://github.com/catchorg/Catch2.git
            GIT_TAG v3.8.1
            GIT_SHALLOW TRUE
        )
        FetchContent_MakeAvailable(Catch2)
        list(APPEND CMAKE_MODULE_PATH "${catch2_SOURCE_DIR}/extras")
    endif()

    set(CMAKE_SKIP_TEST_ALL_DEPENDENCY FALSE)
    enable_testing()
    add_subdirectory(tests)

    find_package(Python3 COMPONENTS Interpreter)
    if(Python3_FOUND)
        add_test(NAME Hygiene.self_test COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/.githooks/check_hygiene.py --self-test)
        add_test(NAME Hygiene.repo_checks COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/.githooks/check_hygiene.py)
    endif()

    find_program(NODE_EXECUTABLE node)
    if(NODE_EXECUTABLE)
        add_test(NAME WebUi.behavior COMMAND ${NODE_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/test_web_ui.mjs)
    endif()

    find_program(SH_EXECUTABLE sh)
    if(SH_EXECUTABLE)
        add_test(NAME DockerEntrypoint.behavior COMMAND ${SH_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/test_docker_entrypoint.sh)
    endif()
endif()
