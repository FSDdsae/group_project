#pragma once

#include <optional>
#include <string>
#include <string_view>

struct ParsedUrl {
    std::string scheme;
    std::string host;
    std::string path;
    std::optional<std::string> query;
    std::optional<std::string> fragment;
    std::optional<std::string> userinfo;
    bool is_loopback = false;
};

std::optional<ParsedUrl> parse_url(std::string_view s);
bool is_loopback_host(const std::string& host);