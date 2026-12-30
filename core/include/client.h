#pragma once
#ifndef _CLIENT_H_
#define _CLIENT_H_


#include <string>
#include <vector>
#include <optional>
#include <chrono>
// #include <nlohmann/json.hpp>


enum class ClientType {
    confidential,
    Public,
    cimd
};
// NLOHMANN_JSON_SERIALIZE_ENUM(ClientType, {
//     {ClientType::confidential, "confidential"},
//     {ClientType::Public, "Public"},
//     {ClientType::cimd, "cimd"}
// })

enum class GrantTypes {
    authorizationCode,
    refreshToken,
    deviceCode, 
    tokenExchange
};
// NLOHMANN_JSON_SERIALIZE_ENUM(GrantTypes, {
//     {GrantTypes::authorizationCode, "authorization_code"},
//     {GrantTypes::refreshToken, "refresh_token"},
//     {GrantTypes::deviceCode, "urn:ietf:params:oauth:grant-type:device_code"},
//     {GrantTypes::tokenExchange, "urn:ietf:params:oauth:grant-type:token-exchange"}
// })

enum class ResponseTypes {
    code
};
// NLOHMANN_JSON_SERIALIZE_ENUM(ResponseTypes, {
//     {ResponseTypes::code, "code"}
// })

enum class TokenEndpointAuthMethod {
    client_secret_post,
    none
};
// NLOHMANN_JSON_SERIALIZE_ENUM(TokenEndpointAuthMethod, {
//     {TokenEndpointAuthMethod::client_secret_post, "client_secret_post"},
//     {TokenEndpointAuthMethod::none, "none"}
// })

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

// Client* login_client(std::string client_id) {
    
   

//     std::vector<char> deny_symbols;
//     for (size_t i = 0; i < client_id.length(); i++)
//     {
//         for (size_t j = 0; j < deny_symbols.size(); j++)
//         {
//             if (client_id[i] == deny_symbols[j]) {
//                 return nullptr;
//             }
//         }
//     }

    
   
    
// }

#endif // !_CLIENT_H_