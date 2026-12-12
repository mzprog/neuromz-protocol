# neuromz-protocol — the NeuroMZ protocol (PROTOCOL.md), its wire format in
# C (the nmzp library), the shared test vectors and the conformance suite.
#
#   cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
#   cmake --build build                  libnmzp, nmz-conformance, the tests
#   ctest --test-dir build               unit tests, the vectors, a short fuzz run
#   build/nmz-conformance --host 127.0.0.1:6769 --token TOKEN
#
# Used by neuromz-server and neuromz-cli through FetchContent (or a local
# checkout): they link nmzp::nmzp; the tests and the conformance program are
# built only when this is the top project or NMZP_BUILD_CONFORMANCE is on.
cmake_minimum_required(VERSION 3.21)
project(neuromz_protocol VERSION 1.1.0 DESCRIPTION "The NeuroMZ protocol: spec, C wire library, test vectors, conformance suite"
        LANGUAGES C)

# The version string: CMake's VERSION holds numbers only, so the whole string
# (with a -dev suffix until the release; see docs/DESIGN.md) is here and in
# include/nmzp.h (NMZP_VERSION, NMZP_VERSION_MAJOR/MINOR/PATCH); they must
# agree with each other and with the VERSION above, and the MAJOR is the
# protocol's number (NMZP_PROTOCOL_MAJOR, 1).
set(NMZP_VERSION_STRING "1.1.0-dev")
file(STRINGS "${PROJECT_SOURCE_DIR}/include/nmzp.h" _nmzp_h REGEX "^#define NMZP_VERSION(_MAJOR|_MINOR|_PATCH)? ")
if(NOT _nmzp_h STREQUAL "#define NMZP_VERSION \"${NMZP_VERSION_STRING}\";#define NMZP_VERSION_MAJOR ${PROJECT_VERSION_MAJOR};#define NMZP_VERSION_MINOR ${PROJECT_VERSION_MINOR};#define NMZP_VERSION_PATCH ${PROJECT_VERSION_PATCH}"
   OR NOT NMZP_VERSION_STRING MATCHES "^${PROJECT_VERSION}(-|$)")
  message(FATAL_ERROR "include/nmzp.h (${_nmzp_h}) does not match the version here (${PROJECT_VERSION}, ${NMZP_VERSION_STRING})")
endif()
file(STRINGS "${PROJECT_SOURCE_DIR}/include/nmzp.h" _nmzp_major REGEX "^#define NMZP_PROTOCOL_MAJOR ")
if(NOT _nmzp_major STREQUAL "#define NMZP_PROTOCOL_MAJOR ${PROJECT_VERSION_MAJOR}")
  message(FATAL_ERROR "the MAJOR (${PROJECT_VERSION_MAJOR}) is not the protocol's number (${_nmzp_major})")
endif()

# warnings are errors here, not in a project that fetches nmzp: a newer
# compiler's new warning must not break someone's build from the pinned commits
option(NMZP_WERROR "Treat compiler warnings as errors (default: only when this is the top-level project)"
       ${PROJECT_IS_TOP_LEVEL})
option(NMZP_SANITIZE "AddressSanitizer + UndefinedBehaviorSanitizer (GCC/Clang)" OFF)
option(NMZP_BUILD_TESTS "Build the unit and fuzz tests" ${PROJECT_IS_TOP_LEVEL})
option(NMZP_BUILD_CONFORMANCE "Build nmz-conformance" ${PROJECT_IS_TOP_LEVEL})

if(PROJECT_IS_TOP_LEVEL AND NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

add_library(nmzp_warnings INTERFACE)
if(MSVC)
  target_compile_options(nmzp_warnings INTERFACE /W4 /wd4244 /wd4267 /utf-8 $<$<BOOL:${NMZP_WERROR}>:/WX>)
  target_compile_definitions(nmzp_warnings INTERFACE _CRT_SECURE_NO_WARNINGS)
else()
  target_compile_options(nmzp_warnings INTERFACE -Wall -Wextra -pedantic -Wshadow -Wstrict-prototypes
                                                 -Wmissing-prototypes -Wvla $<$<BOOL:${NMZP_WERROR}>:-Werror>)
endif()
if(NMZP_SANITIZE)
  if(MSVC)
    message(FATAL_ERROR "NMZP_SANITIZE is for GCC/Clang")
  endif()
  # -O1, with the debug information and the frame pointers kept: the sanitizers' usual level, several times faster
  # than none, with whole stacks
  target_compile_options(nmzp_warnings INTERFACE -fsanitize=address,undefined -fno-omit-frame-pointer
                                                 -fno-sanitize-recover=all -O1 -g)
  target_link_options(nmzp_warnings INTERFACE -fsanitize=address,undefined)
endif()

# zstd 1.5.7, vendored (third_party/zstd/VENDORED.md): the compression of uploads. Its own target with
# no warnings of ours (our -Werror and /W4 /WX are for NeuroMZ's code), the same C code on every platform
# (ZSTD_DISABLE_ASM: MSVC cannot build its x86-64 assembly), one thread, no legacy formats.
file(GLOB NMZP_ZSTD_SOURCES CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/third_party/zstd/lib/common/*.c
     ${CMAKE_CURRENT_SOURCE_DIR}/third_party/zstd/lib/compress/*.c ${CMAKE_CURRENT_SOURCE_DIR}/third_party/zstd/lib/decompress/*.c)
add_library(nmzp_zstd STATIC ${NMZP_ZSTD_SOURCES})
target_include_directories(nmzp_zstd PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/third_party/zstd/lib)
target_compile_definitions(nmzp_zstd PRIVATE ZSTD_DISABLE_ASM ZSTD_LEGACY_SUPPORT=0)
target_compile_options(nmzp_zstd PRIVATE $<IF:$<C_COMPILER_ID:MSVC>,/W0,-w>)
set_target_properties(nmzp_zstd PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF POSITION_INDEPENDENT_CODE ON)

add_library(nmzp STATIC src/buf.c src/mpack.c src/frame.c src/sock.c src/client.c src/util.c src/json.c src/build_id.c
            src/zstd_wrap.c)
add_library(nmzp::nmzp ALIAS nmzp)
target_include_directories(nmzp PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
# The build id (nmzp_build_id): the source's git short SHA and the build date, written at every
# build into a generated header (rewritten only when it changes); "unknown" without git.
find_package(Git QUIET)
set(NMZP_BUILD_ID_H ${CMAKE_CURRENT_BINARY_DIR}/generated/nmzp_build_id.h)
add_custom_target(nmzp_build_id
  COMMAND ${CMAKE_COMMAND} -DSRC=${CMAKE_CURRENT_SOURCE_DIR} -DOUT=${NMZP_BUILD_ID_H} -DPREFIX=NMZP "-DGIT=${GIT_EXECUTABLE}"
          -P ${CMAKE_CURRENT_SOURCE_DIR}/cmake/build_id.cmake
  BYPRODUCTS ${NMZP_BUILD_ID_H} VERBATIM)
add_dependencies(nmzp nmzp_build_id)
target_include_directories(nmzp PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/generated)
set_target_properties(nmzp PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF POSITION_INDEPENDENT_CODE ON)
target_link_libraries(nmzp PRIVATE nmzp_warnings nmzp_zstd)
if(WIN32)
  target_link_libraries(nmzp PUBLIC ws2_32 bcrypt)
else()
  target_link_libraries(nmzp PUBLIC m)
endif()

if(NMZP_BUILD_CONFORMANCE)
  add_executable(nmz-conformance conformance/conformance.c)
  set_target_properties(nmz-conformance PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
  target_link_libraries(nmz-conformance PRIVATE nmzp nmzp_warnings)
endif()

if(NMZP_BUILD_TESTS)
  enable_testing()
  add_executable(test_wire tests/test_wire.c)
  add_executable(fuzz_wire tests/fuzz.c)
  add_executable(nmz-vectors tests/vectors.c)
  foreach(t test_wire fuzz_wire nmz-vectors)
    set_target_properties(${t} PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
    target_link_libraries(${t} PRIVATE nmzp nmzp_warnings)
  endforeach()
  add_test(NAME wire COMMAND test_wire)
  # the committed vectors pass, and this implementation writes exactly them
  add_test(NAME vectors COMMAND nmz-vectors check ${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors)
  add_test(NAME vectors-written COMMAND ${CMAKE_COMMAND} -DVECTORS=$<TARGET_FILE:nmz-vectors>
           -DSRC=${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors -DOUT=${CMAKE_CURRENT_BINARY_DIR}/vectors-fresh
           -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors_same.cmake)
  add_test(NAME fuzz COMMAND fuzz_wire 200000 12345)
endif()
