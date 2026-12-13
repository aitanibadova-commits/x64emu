cmake_minimum_required(VERSION 3.16)
project(x64emu VERSION 1.1.0 LANGUAGES CXX)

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
  GIT_TAG v1.1.0)
FetchContent_MakeAvailable(x64dis)

add_library(x64emu src/memory.cpp src/emulator.cpp src/syscalls.cpp src/loader.cpp src/windows.cpp)
target_include_directories(x64emu PUBLIC include)
target_link_libraries(x64emu PUBLIC x64dis::x64dis)
target_compile_options(x64emu PRIVATE -Wall -Wextra -Wpedantic -Wshadow -Wno-pedantic)

add_executable(x64emu-cli tools/main.cpp)
set_target_properties(x64emu-cli PROPERTIES OUTPUT_NAME x64emu)
target_link_libraries(x64emu-cli PRIVATE x64emu)

enable_testing()
add_executable(x64emu-tests tests/test_main.cpp tests/test_semantics.cpp tests/test_differential.cpp tests/test_programs.cpp tests/test_windows.cpp)
target_link_libraries(x64emu-tests PRIVATE x64emu)
target_compile_definitions(x64emu-tests PRIVATE X64EMU_EXAMPLES="${CMAKE_CURRENT_SOURCE_DIR}/examples" X64EMU_WIN_FIXTURES="${CMAKE_CURRENT_BINARY_DIR}/win")
add_test(NAME x64emu-tests COMMAND x64emu-tests)

# Windows test fixtures, built only when a MinGW-w64 cross compiler is installed; the Windows
# tests are skipped without them.
find_program(X64EMU_MINGW_CC x86_64-w64-mingw32-gcc)
find_program(X64EMU_MINGW_OBJCOPY x86_64-w64-mingw32-objcopy)
set(WIN_DIR ${CMAKE_CURRENT_BINARY_DIR}/win)
if(X64EMU_MINGW_CC AND X64EMU_MINGW_OBJCOPY)
    set(WIN_SRC ${CMAKE_CURRENT_SOURCE_DIR}/tests/windows)
    set(WIN_CFLAGS -O2 -s -D__USE_MINGW_ANSI_STDIO=0)
    add_custom_command(OUTPUT ${WIN_DIR}/hello.exe
        COMMAND ${CMAKE_COMMAND} -E make_directory ${WIN_DIR}
        COMMAND ${X64EMU_MINGW_CC} ${WIN_CFLAGS} ${WIN_SRC}/hello.c -o ${WIN_DIR}/hello.exe
        DEPENDS ${WIN_SRC}/hello.c)
    add_custom_command(OUTPUT ${WIN_DIR}/behavior.exe
        COMMAND ${CMAKE_COMMAND} -E make_directory ${WIN_DIR}
        COMMAND ${X64EMU_MINGW_CC} ${WIN_CFLAGS} ${WIN_SRC}/behavior.c -o ${WIN_DIR}/behavior.exe -lws2_32 -lurlmon
        DEPENDS ${WIN_SRC}/behavior.c)
    add_custom_command(OUTPUT ${WIN_DIR}/peb_walk.bin
        COMMAND ${CMAKE_COMMAND} -E make_directory ${WIN_DIR}
        COMMAND ${X64EMU_MINGW_CC} -c ${WIN_SRC}/peb_walk.S -o ${WIN_DIR}/peb_walk.o
        COMMAND ${X64EMU_MINGW_OBJCOPY} -O binary -j .text ${WIN_DIR}/peb_walk.o ${WIN_DIR}/peb_walk.bin
        DEPENDS ${WIN_SRC}/peb_walk.S)
    add_custom_target(windows-fixtures ALL DEPENDS ${WIN_DIR}/hello.exe ${WIN_DIR}/behavior.exe ${WIN_DIR}/peb_walk.bin)
    add_dependencies(x64emu-tests windows-fixtures)
endif()
