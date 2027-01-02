#include "../include/auth_utils.h"
#include <jwt-cpp/jwt.h>
#include <jwt-cpp/traits/nlohmann-json/defaults.h>
#include <nlohmann/json.hpp>
#include <optional>
#include "../include/key.h"
#include "../include/user.h"
#include "../include/constants.h"


void send_401(httplib::Response& res, const std::string& www_auth) {
    res.status = 401;
    res.set_header("WWW-Authenticate", www_auth);
    res.set_content(R"({"error_description":"Требуется аутентификация"})", "application/json");
}

bool verifyAdminToken(const std::string& token,
                             MongoDBHandler& db,
                             AuthContext& out,
                             httplib::Response& res)
{
    using traits = jwt::traits::nlohmann_json;

    try {
        auto decoded = jwt::decode<traits>(token);

        auto kid = decoded.get_key_id();
        if (kid.empty()) {
            send_401(res, R"(Bearer error="invalid_token")");
            return false;
        }

        auto keys = db.GetAllSigningKeys();
        std::optional<Key> found;
        for (const auto& k : keys) {
            if (k.kid == kid) { found = k; break; }
        }
        if (!found) {
            send_401(res, R"(Bearer error="invalid_token")");
            return false;
        }

        auto iss = decoded.get_issuer();
        if (iss != AUTH_ISSUER) {
            send_401(res, R"(Bearer error="invalid_token")");
            return false;
        }

        auto verifier = jwt::verify<traits>()
            .allow_algorithm(jwt::algorithm::rs256(found->public_key, "", "", ""))
            .with_issuer(AUTH_ISSUER);
        verifier.verify(decoded);

        // --- aud ---
        std::string aud;
        if (decoded.has_payload_claim("aud")) {
            auto aud_j = decoded.get_payload_claim("aud").to_json();
            if (aud_j.is_string()) {
                aud = aud_j.get<std::string>();
            }
        }
        if (aud != AUTH_ISSUER) {
            res.status = 403;
            res.set_header("WWW-Authenticate",
                        R"(Bearer error="insufficient_scope", scope="admin:read:write")");
            res.set_content(R"({"error_description":"Недостаточно прав"})", "application/json");
            return false;
        }

        out.user_id = decoded.get_subject();

        if (out.user_id.empty()) {
            send_401(res, R"(Bearer error="invalid_token")");
            return false;
        }

        if (decoded.has_payload_claim("scope")) {
            auto claim = decoded.get_payload_claim("scope");
            auto j = claim.to_json();
            if (j.is_array()) {
                for (const auto& s : j) {
                    out.scopes.push_back(s.get<std::string>());
                }
            }
        }

        bool has_admin_scope = false;
        for (const auto& s : out.scopes) {
            if (s == "admin:read:write") { has_admin_scope = true; break; }
        }
        if (!has_admin_scope) {
            res.status = 403;
            res.set_header("WWW-Authenticate", R"(Bearer error="insufficient_scope", scope="admin:read:write")");
            res.set_content(R"({"error_description":"Недостаточно прав"})", "application/json");
            return false;
        }

        auto user = db.FindUserById(out.user_id);
        if (!user) {
            // запись не найдена
            res.status = 401;
            res.set_header("WWW-Authenticate", R"(Bearer error="invalid_token")");
            res.set_content(R"({"error_description":"Пользователь не найден"})", "application/json");
            return false;
        }
        if (!user->active) {
            // пользователь заблокирован
            res.status = 403;
            res.set_content(R"({"error_description":"Пользователь заблокирован"})", "application/json");
            return false;
        }
        if (user->system_role != SystemRole::admin) {
            res.status = 403;
            res.set_header("WWW-Authenticate", R"(Bearer error="insufficient_scope", scope="admin:read:write")");
            res.set_content(R"({"error_description":"Недостаточно прав"})", "application/json");
            return false;
        }

        return true;
    } catch (const std::exception& e) {
        std::cerr << "verifyAdminToken error: " << e.what() << "\n";
        send_401(res, R"(Bearer error="invalid_token")");
        return false;
    } catch (...) {
        std::cerr << "verifyAdminToken error: unknown exception\n";
        send_401(res, R"(Bearer error="invalid_token")");
        return false;
    }
}

bool verifyUserToken(const std::string& token, MongoDBHandler& db, AuthContext& out, httplib::Response& res)
{
    using traits = jwt::traits::nlohmann_json;

    try {
        auto decoded = jwt::decode<traits>(token);

        auto kid = decoded.get_key_id();
        if (kid.empty()) {
            send_401(res, R"(Bearer error="invalid_token")");
            return false;
        }

        auto keys = db.GetAllSigningKeys();
        std::optional<Key> found;
        for (const auto& k : keys) {
            if (k.kid == kid) { found = k; break; }
        }
        if (!found) {
            send_401(res, R"(Bearer error="invalid_token")");
            return false;
        }

        auto iss = decoded.get_issuer();
        if (iss != AUTH_ISSUER) {
            send_401(res, R"(Bearer error="invalid_token")");
            return false;
        }

        auto verifier = jwt::verify<traits>()
            .allow_algorithm(jwt::algorithm::rs256(found->public_key, "", "", ""))
            .with_issuer(AUTH_ISSUER);
        verifier.verify(decoded);

        // --- aud ---
        std::string aud;
        if (decoded.has_payload_claim("aud")) {
            auto aud_j = decoded.get_payload_claim("aud").to_json();
            if (aud_j.is_string()) {
                aud = aud_j.get<std::string>();
            }
        }
        if (aud != AUTH_ISSUER) {
            res.status = 403;
            res.set_header("WWW-Authenticate",
                           R"(Bearer error="insufficient_scope", scope="core:read:write")");
            res.set_content(R"({"error_description":"Недостаточно прав"})", "application/json");
            return false;
        }

        out.user_id = decoded.get_subject();
        if (out.user_id.empty()) {
            send_401(res, R"(Bearer error="invalid_token")");
            return false;
        }

        // --- scope ---
        if (decoded.has_payload_claim("scope")) {
            auto j = decoded.get_payload_claim("scope").to_json();
            if (j.is_array()) {
                for (const auto& s : j) {
                    out.scopes.push_back(s.get<std::string>());
                }
            }
        }

        bool has_core_scope = false;
        for (const auto& s : out.scopes) {
            if (s == "core:read:write") { has_core_scope = true; break; }
        }
        if (!has_core_scope) {
            res.status = 403;
            res.set_header("WWW-Authenticate",
                           R"(Bearer error="insufficient_scope", scope="core:read:write")");
            res.set_content(R"({"error_description":"Недостаточно прав"})", "application/json");
            return false;
        }

        // --- пользователь ---
        auto user = db.FindUserById(out.user_id);
        if (!user) {
            res.status = 401;
            res.set_header("WWW-Authenticate", R"(Bearer error="invalid_token")");
            res.set_content(R"({"error_description":"Пользователь не найден"})", "application/json");
            return false;
        }
        if (!user->active) {
            res.status = 403;
            res.set_content(R"({"error_description":"Пользователь заблокирован"})", "application/json");
            return false;
        }

        return true;
    } catch (const std::exception& e) {
        std::cerr << "verifyUserToken error: " << e.what() << "\n";
        send_401(res, R"(Bearer error="invalid_token")");
        return false;
    } catch (...) {
        send_401(res, R"(Bearer error="invalid_token")");
        return false;
    }
}