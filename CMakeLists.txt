cmake_minimum_required(VERSION 3.15)

if(POLICY CMP0065)
  # do not export symbols from executables
  # affects compiler checks in project(), so must be set before it
  cmake_policy(SET CMP0065 NEW)
endif()

project(redc LANGUAGES CXX C)

if(NOT DEFINED CMAKE_MODULE_PATH)
  set(CMAKE_MODULE_PATH "")
endif()

set(CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/CMake" "${CMAKE_MODULE_PATH}")

if(POLICY CMP0054)
  # do not expand quoted arguments
  cmake_policy(SET CMP0054 NEW)
endif()

if(POLICY CMP0074)
  # use environment variables to find libraries
  cmake_policy(SET CMP0074 NEW)
endif()

include(PreventInSourceBuild)
prevent_in_source_build()

find_package(CURL 8.6 REQUIRED)

if (CMAKE_VERSION VERSION_LESS 3.18)
    set(DEV_MODULE Development)
else()
    set(DEV_MODULE Development.Module)
endif()

find_package(Python COMPONENTS Interpreter ${DEV_MODULE} REQUIRED)
find_package(nanobind CONFIG REQUIRED)

if (NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Choose the type of build." FORCE)
    set_property(CACHE CMAKE_BUILD_TYPE PROPERTY STRINGS "Debug" "Release" "MinSizeRel" "RelWithDebInfo")
endif()

nanobind_add_module(
  redc_ext
  FREE_THREADED
  LTO
  NOMINSIZE
  redc/ext/redc.cpp
  redc/ext/request_builder.cpp
  redc/ext/websocket.cpp
)
nanobind_add_module(
  redc_ext_url
  FREE_THREADED
  LTO
  NOMINSIZE
  redc/ext/url.cpp
)

target_link_libraries(redc_ext PRIVATE CURL::libcurl)
target_link_libraries(redc_ext_url PRIVATE CURL::libcurl)

if(WIN32)
  # windows.h defines min and max macros, which break std::min and std::max
  target_compile_definitions(redc_ext PRIVATE NOMINMAX)
  target_compile_definitions(redc_ext_url PRIVATE NOMINMAX)
  # for closesocket
  target_link_libraries(redc_ext PRIVATE ws2_32)
endif()

if(APPLE)
  # These CPython symbols are absent from nanobind's Darwin linker response file.
  target_link_options(redc_ext PRIVATE
    "LINKER:-U,_PyUnicode_New"
    "LINKER:-U,__PyByteArray_empty_string"
    "LINKER:-U,__PyBytes_Resize"
  )
endif()

install(TARGETS redc_ext LIBRARY DESTINATION redc/)
install(TARGETS redc_ext_url LIBRARY DESTINATION redc/)

if(REDC_LIBPSL_LICENSE)
  install(FILES "${REDC_LIBPSL_LICENSE}" DESTINATION "${SKBUILD_METADATA_DIR}/licenses" RENAME libpsl.txt)
endif()

# Importing the extension at build time needs curl's DLLs on PATH, which
# the isolated Windows build does not have. Linux/macOS use rpath.
if(NOT WIN32)
  nanobind_add_stub(
    redc_ext_stub
    MODULE redc_ext
    OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/redc_ext.pyi
    PYTHON_PATH $<TARGET_FILE_DIR:redc_ext>
    DEPENDS redc_ext
  )
  nanobind_add_stub(
    redc_ext_url_stub
    MODULE redc_ext_url
    OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/redc_ext_url.pyi
    PYTHON_PATH $<TARGET_FILE_DIR:redc_ext_url>
    DEPENDS redc_ext_url
  )
  install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/redc_ext.pyi
    ${CMAKE_CURRENT_BINARY_DIR}/redc_ext_url.pyi
    DESTINATION redc/)
endif()

install(FILES redc/py.typed DESTINATION redc/)
