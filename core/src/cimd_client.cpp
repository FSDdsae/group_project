#include "../include/cimd_client.h"
#include "../include/http_handler.h"
#include <algorithm>
#include <chrono>
#include <unordered_set>
#include <nlohmann/json.hpp>
#include <ada.h>
#include <curl/curl.h>

static bool has_duplicates(const std::vector<std::string>& v) {
    std::unordered_set<std::string> seen;
    for (const auto& s : v) {
        if (!seen.insert(s).second) return true;
    }
    return false;
}

static bool is_loopback(const std::string& host) {
    return host == "127.0.0.1" || host == "localhost";
}

std::unique_ptr<Client> cimdClient(std::string& url) {

    auto parsedURL = ada::parse<ada::url_aggregator>(url);
    
    if (!parsedURL) return nullptr;

    // 1
    if (parsedURL->get_pathname().empty()) return nullptr;

    // 2
    if (!parsedURL->get_hash().empty()) return nullptr;

    // 3
    if (!parsedURL->get_username().empty() || !parsedURL->get_password().empty()) return nullptr;

    // 4
    if (!parsedURL->get_search().empty()) return nullptr;

    // 5
    auto resp = http_get(url);
    if (!resp) return nullptr;

    // 6
    if (resp->status_code != 200) return nullptr;

    // 7
    if (resp->content_type.find("application/json") == std::string::npos) return nullptr;
    
    // 8
    auto json = nlohmann::json::parse(resp->body, nullptr, false);
    if (json.is_discarded()) return nullptr;

    // 9
    if (!json.contains("client_id") || !json["client_id"].is_string()
        || json["client_id"].get<std::string>() != url) {
        return nullptr;
    }

    // 10
    if (!json.contains("client_name") || !json["client_name"].is_string() || json["client_name"].get<std::string>().empty()) {
        return nullptr;
    }

    // 11
    if (!json.contains("redirect_uris") || !json["redirect_uris"].is_array()) {
        return nullptr;
    }
    const auto& ruris_json = json["redirect_uris"];
    if (ruris_json.empty()) return nullptr;

    std::vector<std::string> redirect_uris;
    for (const auto& item : ruris_json) {
        if (!item.is_string()) return nullptr;
        redirect_uris.push_back(item.get<std::string>());
    }
    if (has_duplicates(redirect_uris)) return nullptr;

    for (const auto& uri : redirect_uris) {
        auto parsed = ada::parse<ada::url_aggregator>(uri);
        if (!parsed) return nullptr;

        const auto protocol = std::string(parsed->get_protocol());
        const auto host = std::string(parsed->get_hostname());

        if (protocol == "https:") {
            // ok
        } else if (protocol == "http:" && is_loopback(host)) {
            // ok для loopback
        } else {
            return nullptr;
        }
    }

    // 12
    std::vector<std::string> grant_types;
    if (!json.contains("grant_types")) {
        grant_types = {"authorization_code"};
    } else {
        if (!json["grant_types"].is_array()) return nullptr;
        const auto& arr = json["grant_types"];
        if (arr.empty()) return nullptr;

        for (const auto& item : arr) {
            if (!item.is_string()) return nullptr;
            grant_types.push_back(item.get<std::string>());
        }
        if (has_duplicates(grant_types)) return nullptr;

        static const std::unordered_set<std::string> allowed = {
            "authorization_code",
            "refresh_token",
            "urn:ietf:params:oauth:grant-type:device_code",
            "urn:ietf:params:oauth:grant-type:token-exchange"
        };
        for (const auto& g : grant_types) {
            if (!allowed.count(g)) return nullptr;
        }
    }

    // 13
    std::vector<std::string> response_types;
    if (!json.contains("response_types")) {
        response_types = {"code"};
    } else {
        if (!json["response_types"].is_array()) return nullptr;
        const auto& arr = json["response_types"];
        if (arr.empty()) return nullptr;

        for (const auto& item : arr) {
            if (!item.is_string()) return nullptr;
            response_types.push_back(item.get<std::string>());
        }
        if (has_duplicates(response_types)) return nullptr;

        if (std::find(response_types.begin(), response_types.end(), "code") == response_types.end()) {
            return nullptr;
        }
    }

    // 14
    std::vector<std::string> scopes;
    if (json.contains("scope")) {
        if (!json["scope"].is_array()) return nullptr;
        for (const auto& item : json["scope"]) {
            if (!item.is_string()) return nullptr;
            scopes.push_back(item.get<std::string>());
        }
        if (has_duplicates(scopes)) return nullptr;
    }

    // 15
    std::string token_auth = "none";
    if (json.contains("token_endpoint_auth_method")) {
        if (!json["token_endpoint_auth_method"].is_string()) return nullptr;
        token_auth = json["token_endpoint_auth_method"].get<std::string>();
        if (token_auth != "none") return nullptr;
    }


    // 17
    auto client = std::make_unique<Client>();
    client->client_id = url;
    client->client_name = json["client_name"].get<std::string>();
    client->client_type = ClientType::cimd;
    client->client_secret_hash = std::nullopt;

    client->redirect_uris = redirect_uris;
    for (const auto& g : grant_types) client->grant_types.push_back(parse_grant_type(g));
    for (const auto& r : response_types) client->response_types.push_back(parse_response_type(r));
    client->allowed_scopes = scopes;
    client->token_endpoint_auth_method = TokenEndpointAuthMethod::none;
    client->active = true;
    client->created_at = std::chrono::system_clock::now();
    client->updated_at = client->created_at;

    return client;
}