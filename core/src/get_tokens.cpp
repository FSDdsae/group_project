#include "../include/get_tokens.h"
#include "../include/client_session.h"
#include <jwt-cpp/jwt.h>
#include <jwt-cpp/traits/nlohmann-json/defaults.h>
#include <vector>
#include <string>
#include <chrono>
#include "../include/constants.h"

std::map<std::string, std::string> getTokens(std::string client_id, std::string user_id, std::string resource, std::vector<std::string> scope, MongoDBHandler& db) {
    std::string refresh_token = generate_random_base64url(32);

    ClientSession session;
    session.token_hash = sha256_hex(client_id + refresh_token);
    session.client_id = client_id;
    session.user_id = user_id;
    session.resource = resource;
    session.scope = scope;

    auto now = std::chrono::system_clock::now();
    session.created_at = now;

    // +30 days
    session.expires_at = now + std::chrono::hours(24 * 30);

    db.AddSession(session);

    Key key = db.GetActiveSigningKey();
    if (key.kid.empty()) return {};
    
    // 16 bytes
    std::string jti = generate_random_base64url(16);
    auto access_exp = now + std::chrono::minutes(5);

    auto token = jwt::create()
        .set_type("JWT")
        .set_key_id(key.kid)
        .set_issuer(AUTH_ISSUER)
        .set_subject(user_id)
        .set_audience(resource)
        .set_payload_claim("client_id", jwt::claim(client_id))
        .set_issued_at(now)
        .set_expires_at(access_exp)
        .set_id(jti)
        .set_payload_claim("scope", jwt::claim(scope))
        .sign(jwt::algorithm::rs256("", key.private_key, "", ""));

    std::map<std::string, std::string> result;
    result["access_token"] = token;
    result["refresh_token"] = refresh_token;
    result["expires_in"] = "300"; // 5 минут в секундах
    return result;
}