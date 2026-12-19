cmake_minimum_required(VERSION 3.16)
project(yog VERSION 1.0.0 LANGUAGES C)

# The C header is the single source of the version string; fail early if the
# CMake project version drifts from it.
file(READ ${CMAKE_CURRENT_SOURCE_DIR}/include/api/yog.h YOG_HEADER_TEXT)
string(REGEX MATCH "#define YOG_VERSION_STRING \"([0-9]+[.][0-9]+[.][0-9]+)" _yog_ver_match "${YOG_HEADER_TEXT}")
if(NOT CMAKE_MATCH_1 STREQUAL PROJECT_VERSION)
  message(FATAL_ERROR "yog.h YOG_VERSION_STRING (${CMAKE_MATCH_1}) does not match project version ${PROJECT_VERSION}")
endif()

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

# NFR-2: warnings are errors.  Add -DYOG_SANITIZE=ON to run with ASan + UBSan
# (NFR-3).  Sanitizers are GCC/Clang only; MSVC gets /W4 /WX instead.
option(YOG_SANITIZE "Build with AddressSanitizer + UndefinedBehaviorSanitizer" OFF)

if(MSVC)
  add_compile_options(/W4 /WX)
else()
  add_compile_options(-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Werror)
endif()

# MSVC's CRT marks fopen/tmpfile as deprecated; the portable ISO C functions
# are exactly what we want to use on every platform.
if(WIN32)
  add_compile_definitions(_CRT_SECURE_NO_WARNINGS)
endif()

if(YOG_SANITIZE)
  if(MSVC)
    message(WARNING "YOG_SANITIZE is ignored for MSVC; use GCC or Clang")
  else()
    add_compile_options(-g -fsanitize=address,undefined -fno-sanitize-recover=all)
    add_link_options(-fsanitize=address,undefined)
  endif()
endif()

# Every module is included as  #include "lexer/lexer.h"  (relative to src/).
# The public API lives in include/api/yog.h.
set(YOG_SRC_DIR ${CMAKE_CURRENT_SOURCE_DIR}/src)
set(YOG_INCLUDE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/include)

# ---- libraries, one per compiler stage (single responsibility per target) ----
add_library(yog_lexer STATIC src/lexer/lexer.c)
target_include_directories(yog_lexer PUBLIC ${YOG_SRC_DIR})

add_library(yog_builtin STATIC src/builtin/builtin.c)
target_include_directories(yog_builtin PUBLIC ${YOG_SRC_DIR})

add_library(yog_parser STATIC src/parser/ast.c src/parser/parser.c)
target_link_libraries(yog_parser PUBLIC yog_lexer)

add_library(yog_sema STATIC src/sema/symbol_table.c src/sema/sema.c)
target_link_libraries(yog_sema PUBLIC yog_parser yog_builtin)

add_library(yog_ir STATIC src/ir/ir_build.c src/ir/ir_dump.c)
target_link_libraries(yog_ir PUBLIC yog_sema)

add_library(yog_vm STATIC src/vm/unify.c src/vm/engine.c)
target_link_libraries(yog_vm PUBLIC yog_ir)

add_library(yog_api STATIC src/api/yog.c src/api/json.c src/api/request.c)
target_include_directories(yog_api PUBLIC ${YOG_INCLUDE_DIR} ${YOG_SRC_DIR})
target_link_libraries(yog_api PUBLIC yog_vm)

# ---- WebAssembly (UNVERIFIED until the CI `wasm` job passes) ----
# Configure with:  emcmake cmake -S yog -B yog/build-wasm -DYOG_WASM=ON
# Produces yog.js + yog.wasm for bindings/wasm.  Only the module is built (no tests, tools or shared library).
option(YOG_WASM "Build only the WebAssembly module (use with emcmake)" OFF)
if(YOG_WASM)
  if(NOT EMSCRIPTEN)
    message(FATAL_ERROR "YOG_WASM needs the Emscripten toolchain: run cmake through emcmake")
  endif()
  add_executable(yog_wasm src/api/wasm.c)
  target_link_libraries(yog_wasm PRIVATE yog_api)
  set_target_properties(yog_wasm PROPERTIES OUTPUT_NAME yog SUFFIX ".js")
  target_link_options(yog_wasm PRIVATE
    --no-entry
    -sMODULARIZE=1 -sEXPORT_ES6=1 -sEXPORT_NAME=createYog -sENVIRONMENT=web,node
    -sALLOW_MEMORY_GROWTH=1 -sFILESYSTEM=0
    "-sEXPORTED_FUNCTIONS=['_yog_wasm_compile','_yog_wasm_check_json','_yog_wasm_free_string','_yog_free','_yog_policy_version','_yog_version','_malloc','_free']"
    "-sEXPORTED_RUNTIME_METHODS=['UTF8ToString','stringToUTF8','lengthBytesUTF8','getValue','setValue']")
  return()
endif()

# ---- shared library for language bindings (Python ctypes, Rust, Go, ...) ----
# The same public ABI as yog_api, built as a DLL/shared object.  Sources are
# compiled directly so the exported symbols are exactly those marked YOG_API.
add_library(yog_shared SHARED
  src/lexer/lexer.c
  src/builtin/builtin.c
  src/parser/ast.c
  src/parser/parser.c
  src/sema/symbol_table.c
  src/sema/sema.c
  src/ir/ir_build.c
  src/ir/ir_dump.c
  src/vm/unify.c
  src/vm/engine.c
  src/api/yog.c
  src/api/json.c
  src/api/request.c
)
target_include_directories(yog_shared PUBLIC ${YOG_INCLUDE_DIR} ${YOG_SRC_DIR})
target_compile_definitions(yog_shared PRIVATE YOG_SHARED_EXPORTS)
set_target_properties(yog_shared PROPERTIES
  OUTPUT_NAME yog
  VERSION ${PROJECT_VERSION}
  SOVERSION ${PROJECT_VERSION_MAJOR}
  POSITION_INDEPENDENT_CODE ON
  C_VISIBILITY_PRESET hidden
)
if(WIN32)
  # Keep the import library next to the DLL so Rust/Go linkers can find it.
  set_target_properties(yog_shared PROPERTIES ARCHIVE_OUTPUT_DIRECTORY
    ${CMAKE_BINARY_DIR})
endif()

# ---- install rules for language bindings ----
# The shared library is installed into the package root so Python wheels and
# other bindings can ship a self-contained libyog without a separate install step.
install(TARGETS yog_shared
  RUNTIME DESTINATION .
  LIBRARY DESTINATION .
  ARCHIVE DESTINATION .
  OPTIONAL)


# ---- tests ----
enable_testing()
find_package(Threads REQUIRED)

function(yog_test name source library)
  add_executable(${name} ${source})
  target_link_libraries(${name} PRIVATE ${library})
  add_test(NAME ${name} COMMAND ${name})
endfunction()

yog_test(test_lexer  tests/lexer/test_lexer.c   yog_lexer)
yog_test(test_builtin tests/builtin/test_builtin.c yog_builtin)
yog_test(test_parser tests/parser/test_parser.c yog_parser)
yog_test(test_sema   tests/sema/test_sema.c     yog_sema)
yog_test(test_ir     tests/ir/test_ir.c         yog_ir)
yog_test(test_vm     tests/vm/test_vm.c         yog_api)
yog_test(test_api    tests/api/test_api.c       yog_api)
yog_test(test_v2     tests/api/test_v2.c        yog_api)
yog_test(test_json   tests/api/test_json.c      yog_api)

add_executable(test_security tests/security/test_security.c)
target_link_libraries(test_security PRIVATE yog_api Threads::Threads)
add_test(NAME test_security COMMAND test_security)

yog_test(test_fuzz_smoke tests/fuzz/fuzz_smoke.c yog_api)

# Coverage-guided fuzzing is opt-in: it needs Clang's -fsanitize=fuzzer.
# Configure with -DYOG_FUZZ=ON -DYOG_SANITIZE=ON to get a runnable harness.
option(YOG_FUZZ "Build the libFuzzer harness (Clang only)" OFF)
if(YOG_FUZZ)
  if(MSVC)
    message(WARNING "YOG_FUZZ is ignored for MSVC; use Clang")
  else()
    add_executable(fuzz_compile tests/fuzz/fuzz_compile.c)
    target_link_libraries(fuzz_compile PRIVATE yog_api)
    target_compile_options(fuzz_compile PRIVATE -fsanitize=fuzzer)
    target_link_options(fuzz_compile PRIVATE -fsanitize=fuzzer)

    add_executable(fuzz_builtin tests/fuzz/fuzz_builtin.c)
    target_link_libraries(fuzz_builtin PRIVATE yog_builtin)
    target_compile_options(fuzz_builtin PRIVATE -fsanitize=fuzzer)
    target_link_options(fuzz_builtin PRIVATE -fsanitize=fuzzer)
  endif()
endif()

# ---- tools ----
add_executable(lexdump tools/lexdump.c)
target_link_libraries(lexdump PRIVATE yog_lexer)

add_executable(yogc tools/yogc.c)
target_link_libraries(yogc PRIVATE yog_api)

# Benchmark harness (not part of ctest; driven by benchmarks/run_benchmarks.py).
add_executable(bench_yog tests/bench/bench_yog.c)
target_link_libraries(bench_yog PRIVATE yog_api)
if(WIN32)
  target_link_libraries(bench_yog PRIVATE psapi)
endif()
