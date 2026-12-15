cmake_minimum_required(VERSION 3.22)
project(sfrotate)


set(CMAKE_SYSTEM_NAME Android)
set(CMAKE_ANDROID_ARCH_ABI arm64-v8a)
set(CMAKE_ANDROID_NDK $ENV{ANDROID_NDK})
set(CMAKE_ANDROID_STL c++_static)
set(CMAKE_ANDROID_API 29)

# (Optional) If C++ standard wasn’t set:
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

option(SFROTATE_DEBUG "Enable sfrotate verbose logging" OFF)

# xzdec (Used for parsing ELF sections, for resolving functions)

add_library(xzdec STATIC
  third_party/xz/xz_crc32.c
  third_party/xz/xz_crc64.c
  third_party/xz/xz_dec_lzma2.c
  third_party/xz/xz_dec_stream.c
)

target_include_directories(xzdec PUBLIC third_party/xz)

# hook library
add_library(and64inlinehook STATIC
  third_party/and64inlinehook/And64InlineHook.cpp
)

target_include_directories(and64inlinehook PUBLIC third_party/and64inlinehook)

# sf_rotate
add_library(sf_rotate SHARED
    src/sf_rotate.cpp
    src/gnu_debugdata_resolver.cpp
)

target_compile_options(sf_rotate PRIVATE 
  -mbranch-protection=standard
)

target_compile_definitions(sf_rotate PRIVATE
    $<$<CONFIG:Debug>:SFROTATE_DEBUG>
)

target_link_libraries(sf_rotate PRIVATE xzdec log dl and64inlinehook)

# Support devices with 16 KB memory pages (Android 15+): align ELF LOAD segments to 16 KB.
# Works unchanged on 4 KB devices.
target_link_options(sf_rotate PRIVATE -Wl,-z,max-page-size=16384)

target_compile_definitions(sf_rotate PRIVATE XZ_DEC_ANY_CHECK XZ_USE_CRC64)

# injector

add_executable(dlopen64 src/dlopen64.cpp)
target_link_libraries(dlopen64 PRIVATE dl)
target_link_options(dlopen64 PRIVATE -Wl,-z,max-page-size=16384)

if (SFROTATE_DEBUG)
  target_compile_definitions(sf_rotate PRIVATE SFROTATE_DEBUG=1)
endif()
