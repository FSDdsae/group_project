#pragma once
#include "client.h"
#include <nlohmann/json.hpp>
#include <httplib.h>
#include <string>


bool is_loopback_host(const std::string& host);

void bad_request(httplib::Response& res, const std::string& msg);

bool validateCreateClientBody(const nlohmann::json& j, Client& out, std::string& err);