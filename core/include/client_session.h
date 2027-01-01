#pragma once
#include <chrono>
#include <string>
#include <optional>
#include <vector>

struct ClientSession
{
    std::string token_hash;
    std::string client_id;
    std::string user_id;
    std::string resource;
    std::vector<std::string> scope;
    std::chrono::system_clock::time_point created_at{};
    std::chrono::system_clock::time_point expires_at{};
};
