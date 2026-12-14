cmake_minimum_required(VERSION 3.20)
project(byovd_detector LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(scan scan.cpp)

target_compile_options(scan PRIVATE /W3 /EHsc)
target_compile_definitions(scan PRIVATE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    _WIN32_WINNT=0x0A00  # Windows 10+
)

target_link_libraries(scan PRIVATE
    ntdll.lib
    psapi.lib
    advapi32.lib
)

install(TARGETS scan DESTINATION bin)
install(FILES scan.ps1 DESTINATION bin)
