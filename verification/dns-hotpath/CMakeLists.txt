# SPDX-License-Identifier: BSD-3-Clause
foreach(fuzzer IN ITEMS fuzz_dns_hotpath fuzz_rule_engine fuzz_list_fetcher fuzz_transport_and_stats fuzz_self_update)
    add_executable(${fuzzer} ${fuzzer}.cpp)
    target_link_libraries(${fuzzer} PRIVATE nxdrop_core)
    target_compile_options(${fuzzer} PRIVATE -Wall -Wextra -Werror)
    target_link_options(${fuzzer} PRIVATE -fsanitize=fuzzer)
endforeach()
