cmake_minimum_required(VERSION 3.16)
project(kali_win_core_bridge LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(kali_bridge kali_bridge.cpp)
target_compile_options(kali_bridge PRIVATE -Wall -Wextra -Werror)
