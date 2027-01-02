cmake_minimum_required(VERSION 3.20)
project(auth_server LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(ada CONFIG REQUIRED)
find_package(mongocxx REQUIRED)
find_package(bsoncxx REQUIRED)
find_package(CURL REQUIRED)
find_package(nlohmann_json CONFIG REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(jwt-cpp CONFIG REQUIRED)
find_package(httplib CONFIG REQUIRED)

add_executable(auth_server
main.cpp
src/client.cpp
src/cimd_client.cpp
src/login_client.cpp
src/mongodb_handler.cpp
src/resolve_client.cpp
src/http_handler.cpp
src/key.cpp
src/key_utils.cpp
src/user.cpp
src/get_tokens.cpp
src/device_flow_service.cpp
src/auth_code_flow.cpp
src/metadata.cpp
src/auth_utils.cpp
src/endpoint_handlers.cpp
src/timezone.cpp
src/user_service.cpp
)

target_compile_definitions(auth_server PRIVATE NOMINMAX)
# target_compile_options(auth_server PRIVATE /FS)

target_include_directories(auth_server PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(auth_server PRIVATE
    ada::ada
    mongo::mongocxx_shared
    mongo::bsoncxx_shared
    CURL::libcurl
    nlohmann_json::nlohmann_json
    OpenSSL::Crypto
    jwt-cpp::jwt-cpp
)