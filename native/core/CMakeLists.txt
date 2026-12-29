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

enable_testing()
add_executable(shieldcore-tests tests/test_core.cpp)
target_link_libraries(shieldcore-tests PRIVATE shieldcore_static)
add_test(NAME shieldcore-tests COMMAND shieldcore-tests)
if(WIN32)
  set_property(TARGET shieldcore-tests
               PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()
