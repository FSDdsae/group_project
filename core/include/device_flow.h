#pragma once
#include <string>
#include <vector>
#include <optional>
#include <chrono>

enum class DeviceStatus {
    pending,
    approved,
    denied
};

struct DeviceSession {
    std::string client_id;
    std::string resource;
    std::vector<std::string> scope;
    std::string code_challenge;
    std::string code_challenge_method = "S256";
    DeviceStatus status = DeviceStatus::pending;
    std::optional<std::string> user_id;
    int poll_interval = 5;
    std::chrono::system_clock::time_point last_poll_at{};
};