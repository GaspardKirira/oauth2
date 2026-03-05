cmake_minimum_required(VERSION 3.20)
project(oauth2 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(oauth2 INTERFACE)
add_library(oauth2::oauth2 ALIAS oauth2)

target_include_directories(oauth2 INTERFACE
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
  $<INSTALL_INTERFACE:include>
)

if (MSVC)
  target_compile_options(oauth2 INTERFACE /W4 /permissive-)
else()
  target_compile_options(oauth2 INTERFACE -Wall -Wextra -Wpedantic)
endif()

include(CTest)
enable_testing()

add_executable(oauth2_basic_test tests/test_basic.cpp)
target_link_libraries(oauth2_basic_test PRIVATE oauth2::oauth2)
add_test(NAME oauth2.basic COMMAND oauth2_basic_test)
