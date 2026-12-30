#pragma once
#include <chrono>
#include <string>
#include <optional>

enum class Idp {
    yandex,
    github
};

std::string to_string_idp(const Idp& idp);
std::optional<Idp> parse_idp(const std::string& s);

enum class SystemRole {
    user,
    admin
};

std::string to_string_system_role(const SystemRole& systemRole);
std::optional<SystemRole> parse_system_role(const std::string& s);

struct User
{
    std::string user_id;
    Idp idp;
    std::string idp_user_id;
    std::string display_name;
    SystemRole system_role = SystemRole::user;
    bool active = true;
    std::chrono::system_clock::time_point created_at{};
    std::chrono::system_clock::time_point updated_at{};
};
