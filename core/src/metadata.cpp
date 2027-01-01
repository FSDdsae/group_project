#include "../include/metadata.h"
#include "../include/constants.h"

nlohmann::ordered_json buildAuthServerMetadata() {
    const std::string base = AUTH_ISSUER;

    nlohmann::ordered_json j;
    j["issuer"] = base;
    j["authorization_endpoint"] = base + "/oauth2/authorize";
    j["device_authorization_endpoint"] = base + "/oauth2/device/authorize";
    j["token_endpoint"] = base + "/oauth2/token";
    j["jwks_uri"] = base + "/oauth2/jwks";

    j["response_types_supported"] = nlohmann::json::array({"code"});
    j["response_modes_supported"] = nlohmann::json::array({"query"});

    j["grant_types_supported"] = nlohmann::json::array({
        "authorization_code",
        "refresh_token",
        "urn:ietf:params:oauth:grant-type:device_code",
        "urn:ietf:params:oauth:grant-type:token-exchange"
    });

    j["token_endpoint_auth_methods_supported"] = nlohmann::json::array({
        "none",
        "client_secret_post"
    });

    j["code_challenge_methods_supported"] = nlohmann::json::array({"S256"});
    j["client_id_metadata_document_supported"] = true;

    j["scopes_supported"] = nlohmann::json::array({
        "mcp:read:write",
        "core:read:write",
        "admin:read:write"
    });

    return j;
}