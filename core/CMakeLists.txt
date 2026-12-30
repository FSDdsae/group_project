cmake_minimum_required(VERSION 3.20)
project(auth_server LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(ada CONFIG REQUIRED)
find_package(mongocxx REQUIRED)
find_package(bsoncxx REQUIRED)

add_executable(auth_server
    main.cpp
    src/cimd_client.cpp
    src/login_client.cpp
    src/mongodb_handler.cpp
    src/resolve_client.cpp
    src/url_utils.cpp
)

target_include_directories(auth_server PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(auth_server PRIVATE
    ada::ada
    mongo::mongocxx_shared
    mongo::bsoncxx_shared
)