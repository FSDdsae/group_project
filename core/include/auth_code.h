#pragma once
#include "user.h"
#include <vector>

struct AuthCode {
    Idp idp;
    std::string idp_user_id;
    std::string client_id;
    std::string redirect_uri;
    std::string code_challenge;
    std::string code_challenge_method = "S256";
    std::string resource;
    std::vector<std::string> scope;
};