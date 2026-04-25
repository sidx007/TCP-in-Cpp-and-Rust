cmake_minimum_required(VERSION 3.22)
project(tcp_from_scratch CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Compiler flags
set(COMMON_FLAGS "-Wall -Wextra -Wpedantic")
set(CMAKE_CXX_FLAGS_DEBUG   "${COMMON_FLAGS} -g -fsanitize=address,undefined -fno-omit-frame-pointer")
set(CMAKE_CXX_FLAGS_RELEASE "${COMMON_FLAGS} -O2")

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Debug)
endif()

# ─── Sources ───────────────────────────────────────────────────────────────
set(TCP_SOURCES
    src/ip.cpp
    src/tcp_buffer.cpp
    src/tcp_header.cpp
    src/raw_socket.cpp
    src/tcp_connection.cpp
    src/tcp_listener.cpp
    src/tcp_stream.cpp
)

# ─── Library ───────────────────────────────────────────────────────────────
add_library(tcp_lib STATIC ${TCP_SOURCES})
target_include_directories(tcp_lib PUBLIC src)
target_link_libraries(tcp_lib PUBLIC pthread)

# ─── Echo server ───────────────────────────────────────────────────────────
add_executable(echo_server src/main.cpp)
target_include_directories(echo_server PRIVATE src)
target_link_libraries(echo_server PRIVATE tcp_lib)

# ─── Unit tests ────────────────────────────────────────────────────────────
enable_testing()

add_executable(checksum_test tests/checksum_test.cpp)
target_include_directories(checksum_test PRIVATE src)
target_link_libraries(checksum_test PRIVATE tcp_lib)
add_test(NAME checksum COMMAND checksum_test)

add_executable(buffer_test tests/buffer_test.cpp)
target_include_directories(buffer_test PRIVATE src)
target_link_libraries(buffer_test PRIVATE tcp_lib)
add_test(NAME buffer COMMAND buffer_test)

add_executable(integration_test tests/integration_test.cpp)
target_include_directories(integration_test PRIVATE src)
target_link_libraries(integration_test PRIVATE tcp_lib)
add_test(NAME integration COMMAND integration_test)
