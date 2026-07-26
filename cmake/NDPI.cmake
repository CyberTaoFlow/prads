# -------------------------------------------------------------------
# nDPI integration
# -------------------------------------------------------------------
#
# Included (not add_subdirectory'd) from the top-level CMakeLists.txt, so
# everything set here lands directly in the caller's scope.
#
# Provides the imported target `prads::ndpi`.  Two orthogonal knobs:
#
#   PRADS_NDPI_PROVIDER = BUNDLED | SYSTEM
#       BUNDLED  fetch and build nDPI from upstream git (default)
#       SYSTEM   use an nDPI already installed on the machine
#
#   PRADS_NDPI_LINK     = STATIC | SHARED
#       STATIC   link libndpi.a into the prads binary (default, self-contained)
#       SHARED   link against libndpi.so
#
# The default (BUNDLED + STATIC) produces a prads binary with nDPI compiled
# in, requiring no nDPI installation on the target host.
#
# When BUNDLED, nDPI is built with `--with-only-libndpi` so its examples and
# test suite (which pull in libpcap, libjson-c, ...) are skipped.

include(ExternalProject)
include(ProcessorCount)

set(PRADS_NDPI_GIT_REPOSITORY "https://github.com/ntop/nDPI.git"
    CACHE STRING "Upstream nDPI git repository (PRADS_NDPI_PROVIDER=BUNDLED)")
set(PRADS_NDPI_GIT_TAG "5.0"
    CACHE STRING "nDPI git tag/branch/commit to build (PRADS_NDPI_PROVIDER=BUNDLED)")
set(PRADS_NDPI_CONFIGURE_ARGS ""
    CACHE STRING "Extra arguments passed to nDPI's ./configure")

# --- validate the option values ------------------------------------------
set(_ndpi_providers BUNDLED SYSTEM)
if(NOT PRADS_NDPI_PROVIDER IN_LIST _ndpi_providers)
    message(FATAL_ERROR
        "PRADS_NDPI_PROVIDER must be one of: ${_ndpi_providers} "
        "(got '${PRADS_NDPI_PROVIDER}')")
endif()

set(_ndpi_links STATIC SHARED)
if(NOT PRADS_NDPI_LINK IN_LIST _ndpi_links)
    message(FATAL_ERROR
        "PRADS_NDPI_LINK must be one of: ${_ndpi_links} "
        "(got '${PRADS_NDPI_LINK}')")
endif()

# nDPI's global-context support uses pthreads; the library also needs libm.
find_package(Threads REQUIRED)

# Target that must finish before prads compiles.  Empty for SYSTEM.
set(PRADS_NDPI_EXTERNAL_TARGET "")
set(PRADS_NDPI_BUNDLED_LIBDIR "")
set(_ndpi_extra_libs "")

# =========================================================================
# SYSTEM: use an already-installed nDPI
# =========================================================================
if(PRADS_NDPI_PROVIDER STREQUAL "SYSTEM")

    pkg_check_modules(NDPI_PC QUIET libndpi)

    if(PRADS_NDPI_LINK STREQUAL "STATIC")
        set(_ndpi_libnames libndpi.a ndpi)
    else()
        set(_ndpi_libnames ndpi)
    endif()

    find_library(NDPI_LIBRARY
        NAMES ${_ndpi_libnames}
        HINTS ${NDPI_PC_LIBRARY_DIRS} ${NDPI_PC_LIBDIR})

    # libndpi.pc advertises `-I${includedir}/ndpi`, so ndpi_api.h sits at the
    # root of that directory.
    find_path(NDPI_INCLUDE_DIR
        NAMES ndpi_api.h
        HINTS ${NDPI_PC_INCLUDE_DIRS}
        PATH_SUFFIXES ndpi)

    if(NOT NDPI_LIBRARY OR NOT NDPI_INCLUDE_DIR)
        message(FATAL_ERROR
            "PRADS_NDPI_PROVIDER=SYSTEM but nDPI was not found.\n"
            "  library: ${NDPI_LIBRARY}\n"
            "  headers: ${NDPI_INCLUDE_DIR}\n"
            "Install libndpi-dev, or use -DPRADS_NDPI_PROVIDER=BUNDLED to "
            "build nDPI from upstream, or -DPRADS_ENABLE_NDPI=OFF.")
    endif()

    add_library(prads::ndpi UNKNOWN IMPORTED GLOBAL)
    set_target_properties(prads::ndpi PROPERTIES
        IMPORTED_LOCATION "${NDPI_LIBRARY}"
        INTERFACE_INCLUDE_DIRECTORIES "${NDPI_INCLUDE_DIR}")

    # A statically linked libndpi needs whatever libndpi.pc lists as its own
    # dependencies (ADDITIONAL_LIBS: gcrypt, maxminddb, pcre2, ...).
    if(PRADS_NDPI_LINK STREQUAL "STATIC" AND NDPI_PC_STATIC_LIBRARIES)
        foreach(_lib IN LISTS NDPI_PC_STATIC_LIBRARIES)
            if(NOT _lib STREQUAL "ndpi")
                list(APPEND _ndpi_extra_libs ${_lib})
            endif()
        endforeach()
    endif()

    message(STATUS "nDPI: SYSTEM (${PRADS_NDPI_LINK}) -> ${NDPI_LIBRARY}")

# =========================================================================
# BUNDLED: fetch + build nDPI from upstream
# =========================================================================
else()

    # nDPI's autogen.sh hard-requires these; fail early with a clear message
    # rather than deep inside the ExternalProject build.
    foreach(_tool autoreconf automake libtoolize)
        find_program(_ndpi_prog_${_tool} ${_tool})
        if(NOT _ndpi_prog_${_tool})
            message(FATAL_ERROR
                "Building bundled nDPI requires '${_tool}', which was not found.\n"
                "Install the autotools chain, e.g.:\n"
                "  Debian/Ubuntu: apt install autoconf automake libtool pkg-config\n"
                "  RHEL/Fedora:   dnf install autoconf automake libtool pkgconfig\n"
                "Alternatively use -DPRADS_NDPI_PROVIDER=SYSTEM or "
                "-DPRADS_ENABLE_NDPI=OFF.")
        endif()
    endforeach()

    set(_ndpi_prefix  "${CMAKE_BINARY_DIR}/ndpi")
    set(_ndpi_install "${_ndpi_prefix}/install")
    set(NDPI_INCLUDE_DIR "${_ndpi_install}/include/ndpi")

    if(PRADS_NDPI_LINK STREQUAL "STATIC")
        set(_ndpi_shared_args --enable-static --disable-shared --with-pic)
        set(NDPI_LIBRARY
            "${_ndpi_install}/lib/${CMAKE_STATIC_LIBRARY_PREFIX}ndpi${CMAKE_STATIC_LIBRARY_SUFFIX}")
        set(_ndpi_imported_type STATIC)
    else()
        set(_ndpi_shared_args --enable-shared --disable-static --with-pic)
        set(NDPI_LIBRARY
            "${_ndpi_install}/lib/${CMAKE_SHARED_LIBRARY_PREFIX}ndpi${CMAKE_SHARED_LIBRARY_SUFFIX}")
        set(_ndpi_imported_type SHARED)
    endif()

    ProcessorCount(_ndpi_nproc)
    if(_ndpi_nproc EQUAL 0)
        set(_ndpi_nproc 1)
    endif()

    # autogen.sh only runs autoreconf (it deliberately does not call
    # configure), so configure is a separate step.
    ExternalProject_Add(ndpi_external
        GIT_REPOSITORY   "${PRADS_NDPI_GIT_REPOSITORY}"
        GIT_TAG          "${PRADS_NDPI_GIT_TAG}"
        GIT_SHALLOW      TRUE
        GIT_PROGRESS     TRUE
        PREFIX           "${_ndpi_prefix}"
        UPDATE_COMMAND   ""
        BUILD_IN_SOURCE  TRUE
        CONFIGURE_COMMAND ./autogen.sh
                  COMMAND ./configure --prefix=<INSTALL_DIR>
                                      --with-only-libndpi
                                      ${_ndpi_shared_args}
                                      ${PRADS_NDPI_CONFIGURE_ARGS}
        BUILD_COMMAND    make -j${_ndpi_nproc}
        INSTALL_COMMAND  make install
        INSTALL_DIR      "${_ndpi_install}"
        BUILD_BYPRODUCTS "${NDPI_LIBRARY}"
        LOG_DOWNLOAD     TRUE
        LOG_CONFIGURE    TRUE
        LOG_BUILD        TRUE
        LOG_INSTALL      TRUE
        LOG_OUTPUT_ON_FAILURE TRUE)

    # INTERFACE_INCLUDE_DIRECTORIES must exist at configure time, but nDPI
    # is not built until build time.
    file(MAKE_DIRECTORY "${NDPI_INCLUDE_DIR}")

    add_library(prads::ndpi ${_ndpi_imported_type} IMPORTED GLOBAL)
    set_target_properties(prads::ndpi PROPERTIES
        IMPORTED_LOCATION "${NDPI_LIBRARY}"
        INTERFACE_INCLUDE_DIRECTORIES "${NDPI_INCLUDE_DIR}")

    set(PRADS_NDPI_EXTERNAL_TARGET ndpi_external)
    set(PRADS_NDPI_BUNDLED_LIBDIR "${_ndpi_install}/lib")

    message(STATUS
        "nDPI: BUNDLED (${PRADS_NDPI_LINK}) ${PRADS_NDPI_GIT_REPOSITORY}@${PRADS_NDPI_GIT_TAG}")
endif()

# nDPI uses pthreads (global context) and libm; it also contains C++ objects,
# which the top-level target already covers by linking stdc++.
set_property(TARGET prads::ndpi APPEND PROPERTY
    INTERFACE_LINK_LIBRARIES ${_ndpi_extra_libs} Threads::Threads m)

set(PRADS_NDPI_LIBRARY     "${NDPI_LIBRARY}")
set(PRADS_NDPI_INCLUDE_DIR "${NDPI_INCLUDE_DIR}")
