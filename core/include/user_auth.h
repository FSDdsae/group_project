#pragma once
#include "client.h"
#include "auth_request.h"
#include <chrono>


constexpr auto USER_AUTH_TTL = std::chrono::minutes(5);

struct UserAuth {
    std::string client_id;
    std::string redirect_uri;
    ResponseTypes response_type = ResponseTypes::code;
    std::string state;
    std::string s;
};