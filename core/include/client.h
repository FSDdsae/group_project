#pragma once
#include <string>
#include <vector>
#include <optional>
#include <chrono>
#include <bsoncxx/types.hpp>


enum class ClientType {
    confidential,
    Public,
    cimd
};

enum class GrantTypes {
    authorizationCode,
    refreshToken,
    deviceCode, 
    tokenExchange
};

enum class ResponseTypes {
    code
};

enum class TokenEndpointAuthMethod {
    client_secret_post,
    none
};

std::string grantTypesToString(const GrantTypes grantType);

struct Client {
    std::string client_id;
    std::string client_name;
    ClientType client_type = ClientType::Public;
    std::optional<std::string> client_secret_hash;
    std::optional<std::string> description;
    std::vector<std::string> redirect_uris;
    std::vector<GrantTypes> grant_types;
    std::vector<ResponseTypes> response_types;
    std::vector<std::string> allowed_scopes;
    TokenEndpointAuthMethod token_endpoint_auth_method = TokenEndpointAuthMethod::none;
    bool active = true;
    std::chrono::system_clock::time_point created_at{};
    std::chrono::system_clock::time_point updated_at{};
};

std::string to_string_client_type(const ClientType& clientType);

std::string to_string_grant_type(const GrantTypes& grantType);

std::string to_string_response_type(const ResponseTypes& responseType);

std::string to_string_token_endpoint_auth_method(const TokenEndpointAuthMethod& token);

bsoncxx::types::b_date to_bdate(std::chrono::system_clock::time_point tp);

ClientType parse_client_type(const std::string& s);

GrantTypes parse_grant_type(const std::string& s);

ResponseTypes parse_response_type(const std::string& s);

TokenEndpointAuthMethod parse_auth_method(const std::string& s);

std::chrono::system_clock::time_point from_bdate(const bsoncxx::types::b_date& d);

