cmake_minimum_required(VERSION 3.20)
project(shieldcore CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(shieldcore SHARED src/shieldcore.cpp src/system.cpp)
target_include_directories(shieldcore PUBLIC include)
target_compile_definitions(shieldcore PRIVATE SC_BUILD_SHARED)

add_library(shieldcore_static STATIC src/shieldcore.cpp src/system.cpp)
target_include_directories(shieldcore_static PUBLIC include)

add_executable(shieldcore-cli src/main.cpp)
target_link_libraries(shieldcore-cli PRIVATE shieldcore_static)

if(WIN32)
  target_link_libraries(shieldcore PRIVATE bcrypt)
  target_link_libraries(shieldcore_static PRIVATE bcrypt)
  # Static CRT: single-file friendly, no VC++ redistributable needed.
  set_property(TARGET shieldcore shieldcore_static shieldcore-cli
               PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
else()
  find_package(OpenSSL REQUIRED)
  target_link_libraries(shieldcore PRIVATE OpenSSL::Crypto)
  target_link_libraries(shieldcore_static PRIVATE OpenSSL::Crypto)
  find_package(Threads REQUIRED)
  target_link_libraries(shieldcore PRIVATE Threads::Threads ${CMAKE_DL_LIBS})
  target_link_libraries(shieldcore_static PRIVATE Threads::Threads ${CMAKE_DL_LIBS})
endif()

# PE-parser fuzzing (fuzz/fuzz_pe.cpp). Standalone mutational harness
# by default; with clang + -DSHIELDCLEAN_LIBFUZZER=ON it builds a
# libFuzzer binary instead. Sanitizers on for the fuzz target only.
option(SHIELDCLEAN_FUZZ "Build PE-parser fuzz harness" OFF)
option(SHIELDCLEAN_LIBFUZZER "Build fuzz_pe as libFuzzer binary (clang)" OFF)
if(SHIELDCLEAN_FUZZ)
  add_executable(fuzz_pe fuzz/fuzz_pe.cpp)
  target_link_libraries(fuzz_pe PRIVATE shieldcore_static)
  if(SHIELDCLEAN_LIBFUZZER)
    target_compile_definitions(fuzz_pe PRIVATE SHIELDCLEAN_LIBFUZZER)
    target_compile_options(fuzz_pe PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_options(fuzz_pe PRIVATE -fsanitize=fuzzer,address,undefined)
  elseif(NOT WIN32)
    target_compile_options(fuzz_pe PRIVATE -fsanitize=address,undefined
                                           -fno-sanitize-recover=all)
    target_link_options(fuzz_pe PRIVATE -fsanitize=address,undefined)
    # The core objects under test need sanitizers too.
    target_compile_options(shieldcore_static PRIVATE
                           -fsanitize=address,undefined -fno-sanitize-recover=all)
  endif()
endif()

enable_testing()
add_executable(shieldcore-tests tests/test_core.cpp)
target_link_libraries(shieldcore-tests PRIVATE shieldcore_static)
add_test(NAME shieldcore-tests COMMAND shieldcore-tests)
if(WIN32)
  set_property(TARGET shieldcore-tests
               PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()
