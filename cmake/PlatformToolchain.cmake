# SPDX-License-Identifier: BSD-3-Clause
# Only default to clang++/mold on Linux host builds when no compiler/toolchain is already configured,
# so OpenWrt cross-toolchains (CMAKE_TOOLCHAIN_FILE or explicit CMAKE_CXX_COMPILER) work unmodified.
if(NOT DEFINED CMAKE_TOOLCHAIN_FILE
   AND NOT DEFINED CMAKE_C_COMPILER
   AND NOT DEFINED CMAKE_CXX_COMPILER
   AND CMAKE_HOST_SYSTEM_NAME STREQUAL "Linux")
    find_program(_nxdrop_clang clang)
    find_program(_nxdrop_clangxx clang++)
    if(_nxdrop_clang AND _nxdrop_clangxx)
        set(CMAKE_C_COMPILER "${_nxdrop_clang}" CACHE STRING "C compiler")
        set(CMAKE_CXX_COMPILER "${_nxdrop_clangxx}" CACHE STRING "C++ compiler")
    endif()

    # Clang ThinLTO + forward-edge CFI on Release builds requires lld; keep mold elsewhere.
    set(_nxdrop_linker_flag "")
    if(CMAKE_BUILD_TYPE STREQUAL "Release" AND (NOT DEFINED NXDROP_ENABLE_LTO OR NXDROP_ENABLE_LTO))
        find_program(_nxdrop_lld NAMES ld.lld lld)
        if(_nxdrop_lld)
            set(_nxdrop_linker_flag "-fuse-ld=lld")
        endif()
    endif()
    if(NOT _nxdrop_linker_flag)
        find_program(_nxdrop_mold mold)
        if(_nxdrop_mold)
            set(_nxdrop_linker_flag "-fuse-ld=mold")
        endif()
    endif()
    if(_nxdrop_linker_flag)
        if(NOT DEFINED CMAKE_EXE_LINKER_FLAGS_INIT)
            set(CMAKE_EXE_LINKER_FLAGS_INIT "${_nxdrop_linker_flag}")
        endif()
        if(NOT DEFINED CMAKE_SHARED_LINKER_FLAGS_INIT)
            set(CMAKE_SHARED_LINKER_FLAGS_INIT "${_nxdrop_linker_flag}")
        endif()
    endif()
endif()
