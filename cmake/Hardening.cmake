# SPDX-License-Identifier: BSD-3-Clause
if(UNIX AND NOT APPLE AND CMAKE_BUILD_TYPE STREQUAL "Release"
   AND NOT NXDROP_ENABLE_SANITIZERS AND NOT NXDROP_ENABLE_TSAN AND NOT NXDROP_BUILD_FUZZERS)
    include(CheckCXXCompilerFlag)

    # Probe compiler flags as static libraries so linker flags do not break flag detection.
    set(_nxdrop_had_try_compile_type FALSE)
    if(DEFINED CMAKE_TRY_COMPILE_TARGET_TYPE)
        set(_nxdrop_had_try_compile_type TRUE)
        set(_nxdrop_saved_try_compile_type "${CMAKE_TRY_COMPILE_TARGET_TYPE}")
    endif()
    set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)

    if(NXDROP_ENABLE_HARDENING)
        check_cxx_compiler_flag("-fstack-clash-protection" NXDROP_HAS_STACK_CLASH_PROTECTION)
        check_cxx_compiler_flag("-ftrivial-auto-var-init=zero" NXDROP_HAS_TRIVIAL_AUTO_VAR_INIT_ZERO)
        if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
            check_cxx_compiler_flag("-fcf-protection=full" NXDROP_HAS_CF_PROTECTION_FULL)
        elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$")
            check_cxx_compiler_flag("-mbranch-protection=standard" NXDROP_HAS_BRANCH_PROTECTION_STANDARD)
        endif()
    endif()

    if(_nxdrop_had_try_compile_type)
        set(CMAKE_TRY_COMPILE_TARGET_TYPE "${_nxdrop_saved_try_compile_type}")
    else()
        unset(CMAKE_TRY_COMPILE_TARGET_TYPE)
    endif()

    set(_nxdrop_hardening_summary "off")
    if(NXDROP_ENABLE_HARDENING)
        # Use explicit -fPIE instead of CMAKE_POSITION_INDEPENDENT_CODE so nxdrop_core and nxdrop
        # share identical compile flags and REUSE_FROM PCH remains valid.
        add_compile_options(
            -fPIE
            -fstack-protector-strong
            -Wformat
            -Werror=format-security
            -U_FORTIFY_SOURCE
            -D_FORTIFY_SOURCE=3
            "$<$<COMPILE_LANGUAGE:CXX>:-D_GLIBCXX_ASSERTIONS>"
            "$<$<COMPILE_LANGUAGE:CXX>:-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST>"
        )
        set(_nxdrop_hardening_summary "PIE,SSP,format-security,FORTIFY=3,stdlib-hardening,RELRO,BIND_NOW,noexecstack")

        if(NXDROP_HAS_STACK_CLASH_PROTECTION)
            add_compile_options(-fstack-clash-protection)
            string(APPEND _nxdrop_hardening_summary ",stack-clash")
        endif()
        if(NXDROP_HAS_TRIVIAL_AUTO_VAR_INIT_ZERO)
            add_compile_options(-ftrivial-auto-var-init=zero)
            string(APPEND _nxdrop_hardening_summary ",auto-var-init=zero")
        endif()
        if(NXDROP_HAS_CF_PROTECTION_FULL)
            add_compile_options(-fcf-protection=full)
            string(APPEND _nxdrop_hardening_summary ",cf-protection=full")
        endif()
        if(NXDROP_HAS_BRANCH_PROTECTION_STANDARD)
            add_compile_options(-mbranch-protection=standard)
            string(APPEND _nxdrop_hardening_summary ",branch-protection=standard")
        endif()

        add_link_options(
            -pie
            -Wl,-z,relro
            -Wl,-z,now
            -Wl,-z,noexecstack
        )
    endif()

    set(_nxdrop_lto_summary "off")
    set(_nxdrop_cfi_summary "off")
    set(_nxdrop_lld_path "")
    set(_nxdrop_lld_flag "")

    if(NXDROP_ENABLE_LTO)
        if(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
            string(REGEX MATCH "^[0-9]+" _clang_major "${CMAKE_CXX_COMPILER_VERSION}")
            if(_clang_major)
                find_program(_nxdrop_lld_versioned NAMES "ld.lld-${_clang_major}" "lld-${_clang_major}")
            endif()
            find_program(_nxdrop_lld_default NAMES ld.lld lld)

            if(_nxdrop_lld_versioned)
                set(_nxdrop_lld_path "${_nxdrop_lld_versioned}")
                set(_nxdrop_lld_flag "lld-${_clang_major}")
            elseif(_nxdrop_lld_default)
                set(_nxdrop_lld_path "${_nxdrop_lld_default}")
                set(_nxdrop_lld_flag "lld")
            endif()

            if(NOT CMAKE_CROSSCOMPILING)
                find_program(_nxdrop_llvm_ar NAMES "llvm-ar-${_clang_major}" llvm-ar)
                find_program(_nxdrop_llvm_ranlib NAMES "llvm-ranlib-${_clang_major}" llvm-ranlib)
                if(_nxdrop_llvm_ar AND (NOT CMAKE_AR OR CMAKE_AR MATCHES "/(gcc-)?ar$"))
                    set(CMAKE_AR "${_nxdrop_llvm_ar}" CACHE FILEPATH "Archiver" FORCE)
                endif()
                if(_nxdrop_llvm_ranlib AND (NOT CMAKE_RANLIB OR CMAKE_RANLIB MATCHES "/(gcc-)?ranlib$"))
                    set(CMAKE_RANLIB "${_nxdrop_llvm_ranlib}" CACHE FILEPATH "Ranlib" FORCE)
                endif()
            endif()

            if(_nxdrop_lld_path)
                foreach(_flag_var CMAKE_EXE_LINKER_FLAGS CMAKE_SHARED_LINKER_FLAGS)
                    if(DEFINED ${_flag_var})
                        string(REPLACE "-fuse-ld=mold" "" ${_flag_var} "${${_flag_var}}")
                        string(STRIP "${${_flag_var}}" ${_flag_var})
                    endif()
                endforeach()
                add_link_options("-fuse-ld=${_nxdrop_lld_flag}")
                add_compile_options(-flto=thin)
                add_link_options(-flto=thin)
                set(_nxdrop_lto_summary "thin (${_nxdrop_lld_flag})")
            else()
                message(STATUS "nxdrop: lld not found; enabling -flto=thin without lld and skipping Clang CFI")
                add_compile_options(-flto=thin)
                add_link_options(-flto=thin)
                set(_nxdrop_lto_summary "thin (default linker)")
            endif()
        elseif(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
            add_compile_options(-flto=auto)
            add_link_options(-flto=auto)
            set(_nxdrop_lto_summary "gcc-auto")
        endif()
    endif()

    if(NXDROP_ENABLE_CFI AND NXDROP_ENABLE_LTO
       AND CMAKE_CXX_COMPILER_ID STREQUAL "Clang"
       AND NOT CMAKE_CROSSCOMPILING
       AND _nxdrop_lld_path)
        add_compile_options(
            -fvisibility=hidden
            -fsplit-lto-unit
            "$<$<COMPILE_LANGUAGE:CXX>:-fsanitize=cfi-vcall,cfi-icall,cfi-mfcall>"
        )
        add_link_options(-fsanitize=cfi-vcall,cfi-icall,cfi-mfcall)
        set(_nxdrop_cfi_summary "vcall,icall,mfcall")
    endif()

    message(STATUS "nxdrop Release protections: LTO=${_nxdrop_lto_summary}, CFI=${_nxdrop_cfi_summary}, hardening=${_nxdrop_hardening_summary}")
endif()
