#include "../include/client.h"

std::string to_string_client_type(const ClientType& clientType) {
    switch (clientType)
    {
    case ClientType::confidential: return "confidential";
    case ClientType::Public: return "public";
    case ClientType::cimd: return "cimd";
    default: return "";
    }
}

std::string to_string_grant_type(const GrantTypes& grantType) {
    switch (grantType)
    {
    case GrantTypes::authorizationCode: return "authorization_code";
    case GrantTypes::deviceCode: return "device_code";
    case GrantTypes::refreshToken: return "refresh_token";
    case GrantTypes::tokenExchange: return "token_exchange";
    default: return "";
    }
}

std::string to_string_response_type(const ResponseTypes& responseType) {
    switch (responseType)
    {
    case ResponseTypes::code: return "сode";
    default: return "";
    }
}

std::string to_string_token_endpoint_auth_method(const TokenEndpointAuthMethod& token) {
    switch (token)
    {
    case TokenEndpointAuthMethod::client_secret_post: return "client_secret_post";
    case TokenEndpointAuthMethod::none: return "none";
    default: return "";
    }
}

bsoncxx::types::b_date to_bdate(std::chrono::system_clock::time_point tp) {
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                tp.time_since_epoch()).count();
    return bsoncxx::types::b_date{std::chrono::milliseconds{ms}};
}

ClientType parse_client_type(const std::string& s) {
    if (s == "confidential") return ClientType::confidential;
    if (s == "public") return ClientType::Public;
    // return ClientType::Public;
}

GrantTypes parse_grant_type(const std::string& s) {
    if (s == "authorization_code") return GrantTypes::authorizationCode;
    if (s == "refresh_token") return GrantTypes::refreshToken;
    if (s == "urn:ietf:params:oauth:grant-type:device_code") return GrantTypes::deviceCode;
    if (s == "urn:ietf:params:oauth:grant-type:token-exchange") return GrantTypes::tokenExchange;
    // return GrantTypes::authorizationCode;
}

ResponseTypes parse_response_type(const std::string& s) {
    if (s == "code" || s == "Code") return ResponseTypes::code;
    // return ResponseTypes::code;
}

TokenEndpointAuthMethod parse_auth_method(const std::string& s) {
    if (s == "client_secret_post") return TokenEndpointAuthMethod::client_secret_post;
    return TokenEndpointAuthMethod::none;
}

std::chrono::system_clock::time_point from_bdate(const bsoncxx::types::b_date& d) {
    return std::chrono::system_clock::time_point{
        std::chrono::milliseconds{d.to_int64()}
    };
}