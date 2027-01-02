#pragma once
#include <httplib.h>
#include "mongodb_handler.h"
#include <string>
#include <vector>

struct AuthContext {
    std::string user_id;
    std::vector<std::string> scopes;
};

void send_401(httplib::Response& res, const std::string& www_auth);

bool verifyAdminToken(const std::string& token, MongoDBHandler& db, AuthContext& out, httplib::Response& res);

bool verifyUserToken(const std::string& token, MongoDBHandler& db, AuthContext& out, httplib::Response& res);