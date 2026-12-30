#pragma once
#include <chrono>
#include <string>
#include <optional>

enum class Algorithm {
    RS256
};

std::string to_string_algorithm(const Algorithm& algorithm);
Algorithm parse_algorithm(const std::string& s);

struct Key
{
    std::string kid;
    Algorithm algorithm;
    std::string private_key;
    std::string public_key;
    bool is_active = false;
    std::chrono::system_clock::time_point created_at{};
    std::optional<std::chrono::system_clock::time_point> deactivated_at;
};
