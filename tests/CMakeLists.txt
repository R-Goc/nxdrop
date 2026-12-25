# SPDX-License-Identifier: BSD-3-Clause
add_executable(nxdrop_tests
    TestConcurrency.cpp
    TestDns.cpp
    TestObservabilityAndAdmin.cpp
    TestRules.cpp
    TestSandbox.cpp
    TestSelfUpdate.cpp
    TestSkeleton.cpp
    TestTransports.cpp
)

target_link_libraries(nxdrop_tests PRIVATE nxdrop_core Catch2::Catch2WithMain)
target_precompile_headers(nxdrop_tests PRIVATE ${CMAKE_SOURCE_DIR}/src/Pch.hpp)
add_dependencies(nxdrop_tests nxdrop)

set_target_properties(nxdrop_tests PROPERTIES
    UNITY_BUILD ON
    UNITY_BUILD_BATCH_SIZE 4
    UNITY_BUILD_UNIQUE_ID "NXDROP_TU"
)
target_compile_definitions(nxdrop_tests PRIVATE
    $<$<NOT:$<BOOL:$<TARGET_PROPERTY:UNITY_BUILD>>>:NXDROP_TU=nxdrop_local_detail>
)

if(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
    target_compile_options(nxdrop_tests PRIVATE "SHELL:-Xclang -fno-pch-timestamp")
endif()

target_compile_options(nxdrop_tests PRIVATE -Wall -Wextra $<$<CONFIG:RelWithDebInfo>:-O0>)

add_executable(nxdrop_bench
    BenchRules.cpp
)
target_link_libraries(nxdrop_bench PRIVATE nxdrop_core)
target_precompile_headers(nxdrop_bench PRIVATE ${CMAKE_SOURCE_DIR}/src/Pch.hpp)

if(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
    target_compile_options(nxdrop_bench PRIVATE "SHELL:-Xclang -fno-pch-timestamp")
endif()

target_compile_options(nxdrop_bench PRIVATE -Wall -Wextra)

add_executable(nxdrop_bench_net
    BenchNet.cpp
)
target_link_libraries(nxdrop_bench_net PRIVATE nxdrop_core)
target_precompile_headers(nxdrop_bench_net PRIVATE ${CMAKE_SOURCE_DIR}/src/Pch.hpp)

if(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
    target_compile_options(nxdrop_bench_net PRIVATE "SHELL:-Xclang -fno-pch-timestamp")
endif()

target_compile_options(nxdrop_bench_net PRIVATE -Wall -Wextra)

include(Catch)
catch_discover_tests(nxdrop_tests)
