cmake_minimum_required(VERSION 3.20)

#-----------------------------------------------------------------------------
# KRYPT - Windows Kernel Driver Command-Line Toolkit
#
# Single delivered artifact: a statically linked, dependency free console tool.
#-----------------------------------------------------------------------------
project(
    KRYPT
    VERSION 1.0.0
    DESCRIPTION "Windows kernel driver inspection and Authenticode verification toolkit"
    LANGUAGES CXX)

# Guard the platform: KRYPT talks to Win32, wintrust and crypt32.
if(NOT WIN32)
  message(FATAL_ERROR "KRYPT targets Windows only. Aborting on ${CMAKE_SYSTEM_NAME}.")
endif()

option(KRYPT_BUILD_TESTS "Build the CTest unit tests" ON)
option(KRYPT_WERROR "Treat compiler warnings as errors" OFF)

include(GNUInstallDirs)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# The build stamp is embedded in `krypt version` output so issue reports can
# pin the exact binary.
if(NOT DEFINED KRYPT_BUILD_STAMP)
  string(TIMESTAMP KRYPT_BUILD_STAMP "%Y-%m-%d %H:%M:%S UTC")
endif()

set(KRYPT_INCLUDE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/include/krypt)
file(GLOB_RECURSE KRYPT_HEADERS CONFIGURE_DEPENDS ${KRYPT_INCLUDE_DIR}/*.hpp)
file(GLOB_RECURSE KRYPT_SOURCES CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/src/*.cpp)

list(REMOVE_ITEM KRYPT_SOURCES ${CMAKE_CURRENT_SOURCE_DIR}/src/main.cpp)

add_library(krypt_core STATIC ${KRYPT_SOURCES} ${KRYPT_HEADERS})
add_library(krypt::core ALIAS krypt_core)

target_include_directories(
    krypt_core
    PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
           $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)

target_compile_definitions(
    krypt_core
    PRIVATE KRYPT_BUILD_STAMP="${KRYPT_BUILD_STAMP}"
              KryptCore_STATIC_DEFINE=1
              UNICODE=1
              _UNICODE=1
              WIN32_LEAN_AND_MEAN
              NOMINMAX)

target_compile_options(
    krypt_core
    PRIVATE /W4 /permissive- /Zc:__cplusplus /Zc:inline /Zc:preprocessor
              /EHsc /utf-8)

if(KRYPT_WERROR)
  target_compile_options(krypt_core PRIVATE /WX)
endif()

target_link_libraries(
    krypt_core
    PUBLIC advapi32
           crypt32
           wintrust
           bcrypt
           user32
           version
           ole32)

# Statically bind the CRT so the published binary runs on a bare Windows
# 10/11 install without a redistributable.
set_property(TARGET krypt_core PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded")

add_executable(krypt src/main.cpp)
target_link_libraries(krypt PRIVATE krypt::core)

# Statically bind the CRT here too, so the tool runs on a bare install.
set_property(TARGET krypt PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded")
target_compile_options(krypt PRIVATE /W4 /permissive-)

#-----------------------------------------------------------------------------
# Tests
#-----------------------------------------------------------------------------
if(KRYPT_BUILD_TESTS)
  enable_testing()
  file(GLOB KRYPT_TEST_SOURCES CONFIGURE_DEPENDS
       ${CMAKE_CURRENT_SOURCE_DIR}/tests/*.cpp)
  add_executable(krypt_tests ${KRYPT_TEST_SOURCES})
  target_link_libraries(krypt_tests PRIVATE krypt::core)
  target_include_directories(krypt_tests
                             PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
  # Match the library's runtime so every object links cleanly.
  set_property(TARGET krypt_tests PROPERTY MSVC_RUNTIME_LIBRARY
                                            "MultiThreaded")
  add_test(NAME unit_tests COMMAND krypt_tests)
endif()

#-----------------------------------------------------------------------------
# Install
#-----------------------------------------------------------------------------
install(TARGETS krypt RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(TARGETS krypt_core ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
install(DIRECTORY include/krypt DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(FILES README.md LICENSE DESTINATION ${CMAKE_INSTALL_DOCDIR})
