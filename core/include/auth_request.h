#pragma once
#include "client.h"


struct AuthRequest {
    std::string client_id;
    std::string redirect_uri;
    ResponseTypes response_type = ResponseTypes::code;
    std::string code_challenge;
    std::string code_challenge_method = "S256";
    std::string resource;
    std::vector<std::string> scope;
    std::string state;
};