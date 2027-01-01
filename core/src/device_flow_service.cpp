#include "../include/device_flow_service.h"
#include "../include/key_utils.h"
#include <nlohmann/json.hpp>

static constexpr int DEVICE_FLOW_TTL_SECONDS = 300;

NLOHMANN_JSON_SERIALIZE_ENUM(DeviceStatus, {
    {DeviceStatus::pending,  "pending"},
    {DeviceStatus::approved, "approved"},
    {DeviceStatus::denied,   "denied"}
})

static nlohmann::json to_json_ds(const DeviceSession& s) {
    return nlohmann::json{
        {"client_id", s.client_id},
        {"resource", s.resource},
        {"scope", s.scope},
        {"code_challenge", s.code_challenge},
        {"code_challenge_method", s.code_challenge_method},
        {"status", s.status},
        {"user_id", s.user_id},
        {"poll_interval", s.poll_interval},
        {"last_poll_at", std::chrono::duration_cast<std::chrono::seconds>(
            s.last_poll_at.time_since_epoch()).count()}
    };
}

static DeviceSession from_json_ds(const nlohmann::json& j) {
    DeviceSession s;
    s.client_id = j.at("client_id").get<std::string>();
    s.resource  = j.at("resource").get<std::string>();
    s.scope     = j.at("scope").get<std::vector<std::string>>();
    s.code_challenge = j.at("code_challenge").get<std::string>();
    s.code_challenge_method = j.at("code_challenge_method").get<std::string>();
    s.status = j.at("status").get<DeviceStatus>();
    if (j.contains("user_id") && !j["user_id"].is_null()) {
        s.user_id = j["user_id"].get<std::string>();
    }
    s.poll_interval = j.at("poll_interval").get<int>();
    auto secs = j.at("last_poll_at").get<long long>();
    s.last_poll_at = std::chrono::system_clock::time_point{std::chrono::seconds{secs}};
    return s;
}

static std::string device_key(const std::string& device_code) {
    return "oauth2_device_code:" + sha256_hex(device_code);
}

static std::string user_code_key(const std::string& user_code) {
    return "oauth2_device_user_code:" + user_code;
}

static std::string generate_user_code() {
    std::string raw = generate_random_base64url(6);
    return raw.substr(0, 4) + "-" + raw.substr(4, 4);
}

bool DeviceFlowService::set_raw(const std::string& key, const std::string& value) {
    std::lock_guard<std::mutex> lk(mtx_);
    map_[key] = {value, std::chrono::system_clock::now() + std::chrono::seconds(TTL_SECONDS)};
    return true;
}

std::optional<std::string> DeviceFlowService::get_raw(const std::string& key) {
    std::lock_guard<std::mutex> lk(mtx_);
    auto it = map_.find(key);
    if (it == map_.end()) return std::nullopt;
    if (is_expired(it->second)) {
        map_.erase(it);
        return std::nullopt;
    }
    return it->second.value;
}

bool DeviceFlowService::del_raw(const std::string& key) {
    std::lock_guard<std::mutex> lk(mtx_);
    return map_.erase(key) > 0;
}

std::optional<DeviceFlowService::StartResult> DeviceFlowService::start(
    const std::string& client_id,
    const std::string& resource,
    const std::vector<std::string>& scope,
    const std::string& code_challenge)
{
    std::string device_code = generate_random_base64url(32);
    std::string user_code   = generate_user_code();

    DeviceSession s;
    s.client_id = client_id;
    s.resource = resource;
    s.scope = scope;
    s.code_challenge = code_challenge;
    s.code_challenge_method = "S256";
    s.status = DeviceStatus::pending;
    s.poll_interval = 5;
    s.last_poll_at = std::chrono::system_clock::now();

    if (!set_raw(device_key(device_code), to_json_ds(s).dump())) return std::nullopt;
    if (!set_raw(user_code_key(user_code), sha256_hex(device_code))) {
        del_raw(device_key(device_code));
        return std::nullopt;
    }

    return StartResult{device_code, user_code, 300, 5};
}

std::optional<DeviceSession> DeviceFlowService::getSession(const std::string& device_code) {
    auto raw = get_raw(device_key(device_code));
    if (!raw) return std::nullopt;
    try {
        return from_json_ds(nlohmann::json::parse(*raw));
    } catch (...) {
        return std::nullopt;
    }
}

bool DeviceFlowService::touchPoll(const std::string& device_code) {
    auto s = getSession(device_code);
    if (!s) return false;
    s->last_poll_at = std::chrono::system_clock::now();
    return set_raw(device_key(device_code), to_json_ds(*s).dump());
}

bool DeviceFlowService::decide(const std::string& user_code,
                               bool approve,
                               const std::string& user_id)
{
    auto hash = get_raw(user_code_key(user_code));
    if (!hash) return false;

    std::string dkey = "oauth2_device_code:" + *hash;
    auto raw = get_raw(dkey);
    if (!raw) return false;

    DeviceSession s;
    try {
        s = from_json_ds(nlohmann::json::parse(*raw));
    } catch (...) {
        return false;
    }

    if (approve) {
        s.status = DeviceStatus::approved;
        s.user_id = user_id;
    } else {
        s.status = DeviceStatus::denied;
    }
    return set_raw(dkey, to_json_ds(s).dump());
}

bool DeviceFlowService::finish(const std::string& device_code,
                               const std::string& user_code)
{
    bool a = del_raw(device_key(device_code));
    bool b = del_raw(user_code_key(user_code));
    return a || b;
}