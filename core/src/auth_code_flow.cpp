#include "../include/auth_code_flow.h"
#include "../include/key_utils.h"
#include <nlohmann/json.hpp>

static constexpr int FLOW_TTL_SECONDS = 300;

static nlohmann::json to_json_ar(const AuthRequest& a) {
    return nlohmann::json{
        {"client_id", a.client_id},
        {"redirect_uri", a.redirect_uri},
        {"response_type", to_string_response_type(a.response_type)},
        {"code_challenge", a.code_challenge},
        {"code_challenge_method", a.code_challenge_method},
        {"resource", a.resource},
        {"scope", a.scope},
        {"state", a.state}
    };
}

static AuthRequest from_json_ar(const nlohmann::json& j) {
    AuthRequest a;
    a.client_id = j.at("client_id").get<std::string>();
    a.redirect_uri = j.at("redirect_uri").get<std::string>();
    a.response_type = parse_response_type(j.at("response_type").get<std::string>());
    a.code_challenge = j.at("code_challenge").get<std::string>();
    a.code_challenge_method = j.at("code_challenge_method").get<std::string>();
    a.resource = j.at("resource").get<std::string>();
    a.scope = j.at("scope").get<std::vector<std::string>>();
    a.state = j.at("state").get<std::string>();
    return a;
}

static nlohmann::json to_json_ua(const UserAuth& u) {
    return nlohmann::json{
        {"client_id", u.client_id},
        {"redirect_uri", u.redirect_uri},
        {"response_type", to_string_response_type(u.response_type)},
        {"state", u.state},
        {"s", u.s}
    };
}

static UserAuth from_json_ua(const nlohmann::json& j) {
    UserAuth u;
    u.client_id = j.at("client_id").get<std::string>();
    u.redirect_uri = j.at("redirect_uri").get<std::string>();
    u.response_type = parse_response_type(j.at("response_type").get<std::string>());
    u.state = j.at("state").get<std::string>();
    u.s = j.at("s").get<std::string>();
    return u;
}

static nlohmann::json to_json_ac(const AuthCode& c) {
    return nlohmann::json{
        {"idp", to_string_idp(c.idp)},
        {"idp_user_id", c.idp_user_id},
        {"client_id", c.client_id},
        {"redirect_uri", c.redirect_uri},
        {"code_challenge", c.code_challenge},
        {"code_challenge_method", c.code_challenge_method},
        {"resource", c.resource},
        {"scope", c.scope}
    };
}

static AuthCode from_json_ac(const nlohmann::json& j) {
    AuthCode c;
    auto idp_opt = parse_idp(j.at("idp").get<std::string>());
    c.idp = idp_opt ? *idp_opt : Idp::github;
    c.idp_user_id = j.at("idp_user_id").get<std::string>();
    c.client_id = j.at("client_id").get<std::string>();
    c.redirect_uri = j.at("redirect_uri").get<std::string>();
    c.code_challenge = j.at("code_challenge").get<std::string>();
    c.code_challenge_method = j.at("code_challenge_method").get<std::string>();
    c.resource = j.at("resource").get<std::string>();
    c.scope = j.at("scope").get<std::vector<std::string>>();
    return c;
}

static std::string auth_req_key(const std::string& client_id, const std::string& state) {
    return "oauth2_auth_request:" + sha256_hex(client_id + state);
}

static std::string idp_key(const std::string& idp,
                           const std::string& idp_client_id,
                           const std::string& state) {
    std::string prefix = (idp == "yandex")
        ? "oauth2_yandex_id_request:"
        : "oauth2_github_id_request:";
    return prefix + sha256_hex(idp_client_id + state);
}

static std::string code_key(const std::string& client_id, const std::string& code) {
    return "oauth2_authorization_code:" + sha256_hex(client_id + code);
}

bool AuthCodeFlowService::set_raw(const std::string& key, const std::string& value) {
    std::lock_guard<std::mutex> lk(mtx_);
    map_[key] = {value, std::chrono::system_clock::now() + std::chrono::seconds(TTL_SECONDS)};
    return true;
}

std::optional<std::string> AuthCodeFlowService::get_raw(const std::string& key) {
    std::lock_guard<std::mutex> lk(mtx_);
    auto it = map_.find(key);
    if (it == map_.end()) return std::nullopt;
    if (is_expired(it->second)) {
        map_.erase(it);
        return std::nullopt;
    }
    return it->second.value;
}

bool AuthCodeFlowService::del_raw(const std::string& key) {
    std::lock_guard<std::mutex> lk(mtx_);
    return map_.erase(key) > 0;
}

bool AuthCodeFlowService::saveAuthRequest(const std::string& client_id,
                                          const std::string& state,
                                          const AuthRequest& ar) {
    return set_raw(auth_req_key(client_id, state), to_json_ar(ar).dump());
}

std::optional<AuthRequest> AuthCodeFlowService::getAuthRequest(
    const std::string& client_id, const std::string& state) {
    auto raw = get_raw(auth_req_key(client_id, state));
    if (!raw) return std::nullopt;
    try { return from_json_ar(nlohmann::json::parse(*raw)); }
    catch (...) { return std::nullopt; }
}

bool AuthCodeFlowService::deleteAuthRequest(const std::string& client_id,
                                            const std::string& state) {
    return del_raw(auth_req_key(client_id, state));
}

bool AuthCodeFlowService::saveUserAuth(const std::string& idp,
                                       const std::string& idp_client_id,
                                       const UserAuth& ua) {
    return set_raw(idp_key(idp, idp_client_id, ua.state), to_json_ua(ua).dump());
}

std::optional<UserAuth> AuthCodeFlowService::getUserAuth(
    const std::string& idp,
    const std::string& idp_client_id,
    const std::string& state) {
    auto raw = get_raw(idp_key(idp, idp_client_id, state));
    if (!raw) return std::nullopt;
    try { return from_json_ua(nlohmann::json::parse(*raw)); }
    catch (...) { return std::nullopt; }
}

bool AuthCodeFlowService::deleteUserAuth(const std::string& idp,
                                         const std::string& idp_client_id,
                                         const std::string& state) {
    return del_raw(idp_key(idp, idp_client_id, state));
}

std::optional<std::string> AuthCodeFlowService::finishAuthorize(
    const std::string& client_id,
    const std::string& state,
    const AuthCode& ac)
{
    auto req = getAuthRequest(client_id, state);
    if (!req) return std::nullopt;

    std::string code = generate_random_base64url(32);
    if (!set_raw(code_key(client_id, code), to_json_ac(ac).dump()))
        return std::nullopt;

    deleteAuthRequest(client_id, state);
    return code;
}

std::optional<AuthCode> AuthCodeFlowService::getAuthCode(
    const std::string& client_id, const std::string& code) {
    auto raw = get_raw(code_key(client_id, code));
    if (!raw) return std::nullopt;
    try { return from_json_ac(nlohmann::json::parse(*raw)); }
    catch (...) { return std::nullopt; }
}

bool AuthCodeFlowService::deleteAuthCode(const std::string& client_id,
                                         const std::string& code) {
    return del_raw(code_key(client_id, code));
}