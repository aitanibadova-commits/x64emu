cmake_minimum_required(VERSION 3.16)
project(x64emu VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(X64EMU_SANITIZE "Build with AddressSanitizer and UBSan" OFF)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()
if(X64EMU_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()

# The decoder comes from x64dis. Use -DFETCHCONTENT_SOURCE_DIR_X64DIS=/path/to/x64dis to build
# against a local checkout.
include(FetchContent)
FetchContent_Declare(x64dis
  GIT_REPOSITORY https://github.com/aitanibadova-commits/x64dis.git
  GIT_TAG v1.0.0)
FetchContent_MakeAvailable(x64dis)

add_library(x64emu src/memory.cpp src/emulator.cpp src/syscalls.cpp src/loader.cpp)
target_include_directories(x64emu PUBLIC include)
target_link_libraries(x64emu PUBLIC x64dis::x64dis)
target_compile_options(x64emu PRIVATE -Wall -Wextra -Wpedantic -Wshadow -Wno-pedantic)

add_executable(x64emu-cli tools/main.cpp)
set_target_properties(x64emu-cli PROPERTIES OUTPUT_NAME x64emu)
target_link_libraries(x64emu-cli PRIVATE x64emu)

enable_testing()
add_executable(x64emu-tests tests/test_main.cpp tests/test_semantics.cpp tests/test_differential.cpp tests/test_programs.cpp)
target_link_libraries(x64emu-tests PRIVATE x64emu)
target_compile_definitions(x64emu-tests PRIVATE X64EMU_EXAMPLES="${CMAKE_CURRENT_SOURCE_DIR}/examples")
add_test(NAME x64emu-tests COMMAND x64emu-tests)
