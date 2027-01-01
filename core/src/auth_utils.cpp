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

        auto verifier = jwt::verify<traits>()
            .allow_algorithm(jwt::algorithm::rs256(found->public_key, "", "", ""))
            .with_issuer(AUTH_ISSUER);
        verifier.verify(decoded);

        out.user_id = decoded.get_subject();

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
            res.set_content(R"({"error_description":"Недостаточно прав"})", "application/json");
            return false;
        }

        auto user = db.FindUserById(out.user_id);
        if (!user || user->system_role != SystemRole::admin) {
            res.status = 403;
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