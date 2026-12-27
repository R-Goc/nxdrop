# SPDX-License-Identifier: BSD-3-Clause
set(NXDROP_VERSION_STRING_ESCAPED "${NXDROP_VERSION_STRING}")
string(REPLACE "\\" "\\\\" NXDROP_VERSION_STRING_ESCAPED "${NXDROP_VERSION_STRING_ESCAPED}")
string(REPLACE "\"" "\\\"" NXDROP_VERSION_STRING_ESCAPED "${NXDROP_VERSION_STRING_ESCAPED}")
string(REPLACE "\r" "\\r" NXDROP_VERSION_STRING_ESCAPED "${NXDROP_VERSION_STRING_ESCAPED}")
string(REPLACE "\n" "\\n" NXDROP_VERSION_STRING_ESCAPED "${NXDROP_VERSION_STRING_ESCAPED}")
string(REPLACE "\t" "\\t" NXDROP_VERSION_STRING_ESCAPED "${NXDROP_VERSION_STRING_ESCAPED}")

set(NXDROP_SELF_UPDATE_TARGET_ESCAPED "${NXDROP_SELF_UPDATE_TARGET_RESOLVED}")
string(REPLACE "\\" "\\\\" NXDROP_SELF_UPDATE_TARGET_ESCAPED "${NXDROP_SELF_UPDATE_TARGET_ESCAPED}")
string(REPLACE "\"" "\\\"" NXDROP_SELF_UPDATE_TARGET_ESCAPED "${NXDROP_SELF_UPDATE_TARGET_ESCAPED}")
string(REPLACE "\r" "\\r" NXDROP_SELF_UPDATE_TARGET_ESCAPED "${NXDROP_SELF_UPDATE_TARGET_ESCAPED}")
string(REPLACE "\n" "\\n" NXDROP_SELF_UPDATE_TARGET_ESCAPED "${NXDROP_SELF_UPDATE_TARGET_ESCAPED}")
string(REPLACE "\t" "\\t" NXDROP_SELF_UPDATE_TARGET_ESCAPED "${NXDROP_SELF_UPDATE_TARGET_ESCAPED}")

configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/common/Version.hpp.in"
    "${CMAKE_CURRENT_BINARY_DIR}/generated/common/Version.hpp"
    @ONLY
)

set(_nxdrop_release_keys_src "${CMAKE_CURRENT_SOURCE_DIR}/update/DefaultReleaseKeys.hpp")
if(NOT NXDROP_RELEASE_KEYS_HEADER STREQUAL "")
    set(_nxdrop_release_keys_src "${NXDROP_RELEASE_KEYS_HEADER}")
endif()
configure_file(
    "${_nxdrop_release_keys_src}"
    "${CMAKE_CURRENT_BINARY_DIR}/generated/update/ReleaseKeys.hpp"
    COPYONLY
)

set(WEB_UI_GENERATED_HEADER "${CMAKE_CURRENT_BINARY_DIR}/generated/admin/WebUiAssets.hpp")
add_custom_command(
    OUTPUT "${WEB_UI_GENERATED_HEADER}"
    COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/scripts/embed_web_ui.py"
        --html "${CMAKE_SOURCE_DIR}/web/index.html"
        --vendor-css "${CMAKE_SOURCE_DIR}/web/vendor/uplot/uPlot.min.css"
        --css "${CMAKE_SOURCE_DIR}/web/styles.css"
        --vendor-js "${CMAKE_SOURCE_DIR}/web/vendor/uplot/uPlot.iife.min.js"
        --vendor-license "${CMAKE_SOURCE_DIR}/web/vendor/uplot/LICENSE"
        --js "${CMAKE_SOURCE_DIR}/web/app.js"
        --out "${WEB_UI_GENERATED_HEADER}"
    DEPENDS
        "${CMAKE_SOURCE_DIR}/scripts/embed_web_ui.py"
        "${CMAKE_SOURCE_DIR}/web/index.html"
        "${CMAKE_SOURCE_DIR}/web/vendor/uplot/uPlot.min.css"
        "${CMAKE_SOURCE_DIR}/web/styles.css"
        "${CMAKE_SOURCE_DIR}/web/vendor/uplot/uPlot.iife.min.js"
        "${CMAKE_SOURCE_DIR}/web/vendor/uplot/LICENSE"
        "${CMAKE_SOURCE_DIR}/web/app.js"
    COMMENT "Embedding pre-gzipped web UI assets"
    VERBATIM
)

add_library(nxdrop_core STATIC
    "${WEB_UI_GENERATED_HEADER}"
    admin/AdminServer.cpp
    admin/PasswordHash.cpp
    common/FileUtil.cpp
    config/Config.cpp
    config/ConfigManager.cpp
    daemon/Daemon.cpp
    dns/DnsCache.cpp
    dns/DnsMessage.cpp
    dns/DnsServer.cpp
    io/BufferPool.cpp
    io/EpollBackend.cpp
    io/IoBackend.cpp
    io/IoUringBackend.cpp
    io/SocketUtil.cpp
    obs/Metrics.cpp
    obs/QueryLog.cpp
    obs/StatsCollector.cpp
    resolver/ForwardingResolver.cpp
    rules/BinaryFuseFilter.cpp
    rules/ClientMatcher.cpp
    rules/ListFetcher.cpp
    rules/RuleAnnotator.cpp
    rules/RuleEngine.cpp
    rules/RuleManager.cpp
    rules/RuleParser.cpp
    rules/ServiceCatalog.cpp
    sandbox/Sandbox.cpp
    transport/ConnectionPool.cpp
    transport/DnsTransport.cpp
    transport/EncryptedListener.cpp
    transport/QuicTransport.cpp
    transport/UpstreamEndpoint.cpp
    update/ReleaseSignature.cpp
    update/SelfUpdater.cpp
    update/Supervisor.cpp
)

target_include_directories(nxdrop_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_BINARY_DIR}/generated
)
target_precompile_headers(nxdrop_core PRIVATE Pch.hpp)
target_link_libraries(nxdrop_core PUBLIC
    Threads::Threads
    OpenSSL::SSL
    OpenSSL::Crypto
    Pcre2::Pcre2
    Zstd::Zstd
    Nghttp2::Nghttp2
    Nghttp3::Nghttp3
    Ngtcp2::Ngtcp2
    Ngtcp2::CryptoOssl
    tomlplusplus::tomlplusplus
    httplib::httplib
)
target_compile_definitions(nxdrop_core PRIVATE PCRE2_CODE_UNIT_WIDTH=8)
target_compile_definitions(nxdrop_core PUBLIC CPPHTTPLIB_OPENSSL_SUPPORT)
target_compile_definitions(nxdrop_core PUBLIC $<$<NOT:$<CONFIG:Release>>:NXDROP_ENABLE_SLAB_STATS=1>)

if(Uring_FOUND)
    target_link_libraries(nxdrop_core PUBLIC Uring::Uring)
    target_compile_definitions(nxdrop_core PUBLIC NXDROP_HAS_LIBURING=1)
endif()

if(NXDROP_ENABLE_TRACY)
    target_link_libraries(nxdrop_core PUBLIC Tracy::TracyClient)
    target_compile_definitions(nxdrop_core PUBLIC NXDROP_ENABLE_TRACY=1)
    if(NOT NXDROP_ENABLE_SANITIZERS AND NOT NXDROP_ENABLE_TSAN AND NXDROP_RESOLVED_ALLOCATOR STREQUAL "system")
        target_sources(nxdrop_core PRIVATE common/TraceAlloc.cpp)
        set_source_files_properties(common/TraceAlloc.cpp PROPERTIES SKIP_UNITY_BUILD_INCLUSION ON)
        target_compile_definitions(nxdrop_core PRIVATE NXDROP_ENABLE_TRACY_ALLOC_HOOKS=1)
    endif()
endif()

add_executable(nxdrop
    main.cpp
)
target_link_libraries(nxdrop PRIVATE nxdrop_core)
if(NXDROP_RESOLVED_ALLOCATOR STREQUAL "mimalloc")
    target_link_libraries(nxdrop PRIVATE mimalloc-static)
endif()
target_precompile_headers(nxdrop REUSE_FROM nxdrop_core)

set_target_properties(nxdrop_core PROPERTIES
    UNITY_BUILD ON
    UNITY_BUILD_BATCH_SIZE 4
    UNITY_BUILD_UNIQUE_ID "NXDROP_TU"
)
set_source_files_properties(io/IoUringBackend.cpp PROPERTIES SKIP_UNITY_BUILD_INCLUSION ON)
set_source_files_properties(sandbox/Sandbox.cpp PROPERTIES SKIP_UNITY_BUILD_INCLUSION ON)
target_compile_definitions(nxdrop_core PRIVATE
    $<$<NOT:$<BOOL:$<TARGET_PROPERTY:UNITY_BUILD>>>:NXDROP_TU=nxdrop_local_detail>
)

if(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
    # Keep PCH deterministic so ccache can cache both PCH creation and -include-pch consumers.
    target_compile_options(nxdrop_core PRIVATE "SHELL:-Xclang -fno-pch-timestamp")
    target_compile_options(nxdrop PRIVATE "SHELL:-Xclang -fno-pch-timestamp")
endif()

target_compile_options(nxdrop_core PRIVATE -Wall -Wextra)
target_compile_options(nxdrop PRIVATE -Wall -Wextra)

install(TARGETS nxdrop RUNTIME DESTINATION bin)
