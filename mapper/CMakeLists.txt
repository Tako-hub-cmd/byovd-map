cmake_minimum_required(VERSION 3.28)
project(byovd_mapper LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# phnt — Windows NT headers.
# Clone: git clone https://github.com/winsiderss/systeminformer vendor/phnt
# and point PHNT_DIR here, or set via -DPHNT_DIR= on cmake command line.
if(NOT DEFINED PHNT_DIR)
  set(PHNT_DIR "${CMAKE_SOURCE_DIR}/../vendor/phnt")
endif()

# Suppress noisy phnt/MSVC warnings
add_compile_options(/W3 /WX- /wd4200 /wd4201 /wd4214)
# Deterministic builds, security flags
add_compile_options(/GS /sdl- /Gy)
add_link_options(/DYNAMICBASE /NXCOMPAT)

# ----------------------------------------------------------------
# byovd_mapper — static library (primitive interface + implementations)
# ----------------------------------------------------------------
add_library(byovd_mapper STATIC
  src/pe_map.cpp
  src/stealth.cpp
  src/nt.cpp
  src/make_adapter.cpp
)

target_include_directories(byovd_mapper PUBLIC
  src/
  ${PHNT_DIR}/
)

target_link_libraries(byovd_mapper PUBLIC
  psapi.lib
)

# ----------------------------------------------------------------
# probe — P8 acceptance test binary
# ----------------------------------------------------------------
add_executable(probe ../harness/probe.cpp)
target_link_libraries(probe PRIVATE byovd_mapper)
target_include_directories(probe PRIVATE src/)

# ----------------------------------------------------------------
# p6_ioctl_poc — P6 IOCTL discovery binary (run on VM with snapshot)
# ----------------------------------------------------------------
add_executable(p6_ioctl_poc ../harness/p6_ioctl_poc.cpp)
target_link_libraries(p6_ioctl_poc PRIVATE advapi32.lib)
target_include_directories(p6_ioctl_poc PRIVATE src/)
