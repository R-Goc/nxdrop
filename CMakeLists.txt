cmake_minimum_required(VERSION 4.0)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")

include(cmake/PlatformToolchain.cmake)

project(nxdrop VERSION 0.1.0 LANGUAGES CXX)

include(cmake/Ccache.cmake)

option(NXDROP_ENABLE_SANITIZERS "Enable runtime sanitizers" OFF)
option(NXDROP_BUILD_TESTS "Build unit tests" ON)

if(NXDROP_ENABLE_SANITIZERS)
    string(APPEND CMAKE_C_FLAGS " -fsanitize=address,undefined -fno-omit-frame-pointer")
    string(APPEND CMAKE_CXX_FLAGS " -fsanitize=address,undefined -fno-omit-frame-pointer")
endif()

if(UNIX AND NOT APPLE)
    add_compile_options(-gz=zstd)
    add_link_options(-Xlinker --compress-debug-sections=zstd)
    if(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
        add_compile_options(-gsplit-dwarf=single)
        add_compile_options($<$<CONFIG:RelWithDebInfo>:-gline-tables-only>)
    endif()
endif()

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(Pcre2 REQUIRED)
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

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

add_subdirectory(src)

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
endif()
