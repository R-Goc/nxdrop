add_executable(nxdrop_tests
    TestDns.cpp
    TestObservabilityAndAdmin.cpp
    TestRules.cpp
    TestSkeleton.cpp
    TestTransports.cpp
)

target_link_libraries(nxdrop_tests PRIVATE nxdrop_core Catch2::Catch2WithMain)
target_precompile_headers(nxdrop_tests PRIVATE ${CMAKE_SOURCE_DIR}/src/Pch.hpp)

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

include(Catch)
catch_discover_tests(nxdrop_tests)
