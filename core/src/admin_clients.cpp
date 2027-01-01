#include "../include/admin_clients.h"
#include "../include/auth_utils.h"
#include "../include/mongodb_handler.h"
#include "../include/key_utils.h"
#include <ada.h>
#include <unordered_set>
#include <vector>
#include <chrono>


bool is_loopback_host(const std::string& host) {
    return host == "127.0.0.1" || host == "localhost";
}

void bad_request(httplib::Response& res, const std::string& msg) {
    res.status = 400;
    res.set_content(nlohmann::json{{"error_description", msg}}.dump(), "application/json");
}

bool validateCreateClientBody(const nlohmann::json& j, Client& out, std::string& err) {
    // 10. client_type
    if (!j.contains("client_type") || !j["client_type"].is_string()) {
        err = "client_type должен быть confidential или public"; return false;
    }
    std::string ct = j["client_type"].get<std::string>();
    if (ct != "confidential" && ct != "public") {
        err = "client_type должен быть confidential или public"; return false;
    }
    out.client_type = (ct == "confidential") ? ClientType::confidential : ClientType::Public;

    // 11. client_name
    if (!j.contains("client_name") || !j["client_name"].is_string()
        || j["client_name"].get<std::string>().empty()) {
        err = "client_name обязателен"; return false;
    }
    out.client_name = j["client_name"].get<std::string>();

    // 12. redirect_uris
    if (!j.contains("redirect_uris") || !j["redirect_uris"].is_array()) {
        err = "redirect_uris обязателен и должен быть массивом"; return false;
    }
    if (j["redirect_uris"].empty()) {
        err = "redirect_uris не может быть пустым"; return false;
    }
    std::unordered_set<std::string> seen_uris;
    for (const auto& item : j["redirect_uris"]) {
        if (!item.is_string()) {
            err = "redirect_uris: разрешены https-URI и http-URI только для loopback-адресов"; return false;
        }
        std::string uri = item.get<std::string>();
        if (!seen_uris.insert(uri).second) {
            err = "redirect_uris содержит дубликаты"; return false;
        }
        auto parsed = ada::parse<ada::url_aggregator>(uri);
        if (!parsed) {
            err = "redirect_uris: разрешены https-URI и http-URI только для loopback-адресов"; return false;
        }
        std::string proto = std::string(parsed->get_protocol());
        std::string host  = std::string(parsed->get_hostname());
        if (proto == "https:") { /* ok */ }
        else if (proto == "http:" && is_loopback_host(host)) { /* ok */ }
        else {
            err = "redirect_uris: разрешены https-URI и http-URI только для loopback-адресов"; return false;
        }
        out.redirect_uris.push_back(uri);
    }

    // 13. grant_types
    if (!j.contains("grant_types") || !j["grant_types"].is_array()) {
        err = "grant_types обязателен и должен быть массивом"; return false;
    }
    if (j["grant_types"].empty()) {
        err = "grant_types не может быть пустым"; return false;
    }
    static const std::unordered_set<std::string> allowed_grants = {
        "authorization_code",
        "refresh_token",
        "urn:ietf:params:oauth:grant-type:device_code",
        "urn:ietf:params:oauth:grant-type:token-exchange"
    };
    std::unordered_set<std::string> seen_grants;
    bool has_refresh = false, has_auth_code = false;
    for (const auto& item : j["grant_types"]) {
        if (!item.is_string()) {
            err = "grant_types содержит неподдерживаемый грант"; return false;
        }
        std::string g = item.get<std::string>();
        if (!allowed_grants.count(g)) {
            err = "grant_types содержит неподдерживаемый грант"; return false;
        }
        if (!seen_grants.insert(g).second) {
            err = "grant_types содержит дубликаты"; return false;
        }
        if (g == "refresh_token") has_refresh = true;
        if (g == "authorization_code") has_auth_code = true;
        out.grant_types.push_back(parse_grant_type(g));
    }
    if (has_refresh && !has_auth_code) {
        err = "refresh_token требует authorization_code"; return false;
    }

    // 14. allowed_scopes
    if (!j.contains("allowed_scopes") || !j["allowed_scopes"].is_array()) {
        err = "allowed_scopes обязателен и должен быть массивом"; return false;
    }
    if (j["allowed_scopes"].empty()) {
        err = "allowed_scopes не может быть пустым"; return false;
    }
    static const std::unordered_set<std::string> allowed_scopes = {
        "core:read:write", "mcp:read:write", "admin:read:write"
    };
    std::unordered_set<std::string> seen_scopes;
    for (const auto& item : j["allowed_scopes"]) {
        if (!item.is_string()) {
            err = "allowed_scopes содержит неизвестный scope"; return false;
        }
        std::string s = item.get<std::string>();
        if (!allowed_scopes.count(s)) {
            err = "allowed_scopes содержит неизвестный scope"; return false;
        }
        if (!seen_scopes.insert(s).second) {
            err = "allowed_scopes содержит дубликаты"; return false;
        }
        out.allowed_scopes.push_back(s);
    }

    // 15. description
    if (j.contains("description") && !j["description"].is_null()) {
        if (!j["description"].is_string()) {
            err = "description должен быть строкой"; return false;
        }
        out.description = j["description"].get<std::string>();
    }

    // 16. вычисляемые поля
    out.response_types = { ResponseTypes::code };
    out.token_endpoint_auth_method = (out.client_type == ClientType::confidential)
        ? TokenEndpointAuthMethod::client_secret_post
        : TokenEndpointAuthMethod::none;

    return true;
}