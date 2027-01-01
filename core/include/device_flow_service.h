#pragma once
#include "device_flow.h"
#include <unordered_map>
#include <mutex>
#include <memory>
#include <optional>
#include <string>
#include <vector>
#include <chrono>

class DeviceFlowService {
    struct Entry {
        std::string value;
        std::chrono::system_clock::time_point expires_at;
    };

    std::unordered_map<std::string, Entry> map_;
    std::mutex mtx_;

    static constexpr int TTL_SECONDS = 300;

    bool is_expired(const Entry& e) const {
        return std::chrono::system_clock::now() >= e.expires_at;
    }

    bool set_raw(const std::string& key, const std::string& value);
    std::optional<std::string> get_raw(const std::string& key);
    bool del_raw(const std::string& key);

public:
    DeviceFlowService() = default;

    struct StartResult {
        std::string device_code;
        std::string user_code;
        int expires_in = 300;
        int interval = 5;
    };

    std::optional<StartResult> start(const std::string& client_id,
                                     const std::string& resource,
                                     const std::vector<std::string>& scope,
                                     const std::string& code_challenge);

    std::optional<DeviceSession> getSession(const std::string& device_code);
    bool touchPoll(const std::string& device_code);
    bool decide(const std::string& user_code,
                bool approve,
                const std::string& user_id);
    bool finish(const std::string& device_code,
                const std::string& user_code);
};