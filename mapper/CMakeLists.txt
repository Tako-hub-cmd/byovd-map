cmake_minimum_required(VERSION 3.28)
project(byovd_mapper LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# phnt — Windows NT headers (clone to vendor/phnt or set PHNT_DIR)
if(NOT DEFINED PHNT_DIR)
  set(PHNT_DIR "${CMAKE_SOURCE_DIR}/../vendor/phnt")
endif()

add_library(byovd_mapper STATIC
  src/pe_map.cpp
  src/nt.cpp
)

target_include_directories(byovd_mapper PUBLIC
  src/
  ${PHNT_DIR}/
)

# Suppress warnings from phnt headers
target_compile_options(byovd_mapper PRIVATE /W3 /WX-)

# Adapters — add one source file per supported driver here
# target_sources(byovd_mapper PRIVATE src/adapters/xxxxxxxx_drivername.cpp)

# Probe binary (used by harness/probe.cpp)
add_executable(probe ../harness/probe.cpp)
target_link_libraries(probe PRIVATE byovd_mapper)
target_include_directories(probe PRIVATE src/)
