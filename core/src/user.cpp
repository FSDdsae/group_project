#include "../include/user.h"

std::string to_string_idp(const Idp& idp) {
    switch (idp)
    {
    case Idp::github: return "github";
    case Idp::yandex: return "yandex";
    default: return "";
    }
}

std::string to_string_system_role(const SystemRole& systemRole) {
    switch (systemRole)
    {
    case SystemRole::user: return "user";
    case SystemRole::admin: return "admin";
    default: return "";
    }
}

std::optional<SystemRole> parse_system_role(const std::string& s) {
    if (s == "user") return SystemRole::user;
    if (s == "admin") return SystemRole::admin;
    return std::nullopt;
}

std::optional<Idp> parse_idp(const std::string& s) {
    if (s == "github") return Idp::github;
    if (s == "yandex") return Idp::yandex;
    return std::nullopt;
}