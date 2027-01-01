#include <iostream>
#include <httplib.h>
#include "include/mongodb_handler.h"
#include "include/resolve_client.h"
#include "include/http_handler.h"
#include "include/get_tokens.h"
#include "include/device_flow_service.h"
#include "include/auth_code_flow.h"
#include "include/metadata.h"
#include "include/admin_clients.h"
#include "include/auth_utils.h"
#include "include/constants.h"


int main() {
    curl_global_init(CURL_GLOBAL_DEFAULT);
    mongocxx::instance instance;
    // MongoDBHandler mongoDBClients("mongodb://localhost:27017", "main", "clients");
    MongoDBHandler mongoDB("mongodb://localhost:27017", "main");

    User user;

    user.active = true;
    user.created_at = std::chrono::system_clock::now();
    user.display_name = "asd";
    user.idp = Idp::github;
    user.idp_user_id = "dsa";
    user.system_role = SystemRole::admin;
    user.user_id = "ASFDS";

    mongoDB.AddUserToDB(user);

    auto a = getTokens("asd", "dsa", AUTH_ISSUER, std::vector<std::string>{"admin:read:write"}, mongoDB);

    std::cout << a["access_token"] << '\n';

    httplib::Server srv;

    srv.Get("/.well-known/oauth-authorization-server", [](const httplib::Request&, httplib::Response& res) {
        
        auto j = buildAuthServerMetadata();
        res.set_content(j.dump(2), "application/json");
    });

    // JWK

    srv.Get("/oauth2/jwks", [&](const httplib::Request&, httplib::Response& res) {
        auto keys = mongoDB.GetAllSigningKeys();
        if (keys.empty()) {
            res.status = 500;
            res.set_content(
                nlohmann::json{{"error_description", "Ключи подписи не инициализированы"}}.dump(),
                "application/json"
            );
            return;
        }

        nlohmann::ordered_json jwks;
        jwks["keys"] = nlohmann::json::array();

        for (const auto& key : keys) {
            std::string n_b64u, e_b64u;
            if (!public_pem_to_jwk_n_e(key.public_key, n_b64u, e_b64u)) {
                continue;
            }

            nlohmann::ordered_json jwk;
            jwk["kty"] = "RSA";
            jwk["use"] = "sig";
            jwk["alg"] = to_string_algorithm(key.algorithm);
            jwk["kid"] = key.kid;
            jwk["n"]   = n_b64u;
            jwk["e"]   = e_b64u;

            jwks["keys"].push_back(std::move(jwk));
        }

        if (jwks["keys"].empty()) {
            res.status = 500;
            res.set_content(
                nlohmann::json{{"error_description", "Ключи подписи не инициализированы"}}.dump(),
                "application/json"
            );
            return;
        }

        res.status = 200;
        res.set_content(jwks.dump(2), "application/json");
    });

    srv.Options("/oauth2/jwks", [](const httplib::Request&, httplib::Response& res) {
        res.status = 405;
        res.set_header("Allow", "GET");
    });

    // for POST/PUT/DELETE/PATCH:
    srv.Post("/oauth2/jwks", [](const httplib::Request&, httplib::Response& res) {
        res.status = 405;
        res.set_header("Allow", "GET");
    });
    srv.Put("/oauth2/jwks", [](const httplib::Request&, httplib::Response& res) {
        res.status = 405;
        res.set_header("Allow", "GET");
    });
    srv.Delete("/oauth2/jwks", [](const httplib::Request&, httplib::Response& res) {
        res.status = 405;
        res.set_header("Allow", "GET");
    });

    // !JWK

    // admin/clients

    srv.Post("/admin/clients", [&](const httplib::Request& req, httplib::Response& res) {
        // 1–7. Authorization + JWT + роль admin (всё внутри verifyAdminToken)
        auto auth = req.get_header_value("Authorization");
        if (auth.empty()) {
            res.status = 401;
            res.set_header("WWW-Authenticate", "Bearer");
            res.set_content(R"({"error_description":"Требуется аутентификация"})", "application/json");
            return;
        }
        if (auth.rfind("Bearer ", 0) != 0) {
            res.status = 401;
            res.set_header("WWW-Authenticate", "Bearer");
            res.set_content(R"({"error_description":"Требуется аутентификация"})", "application/json");
            return;
        }
        std::string token = auth.substr(7);

        AuthContext ctx;
        if (!verifyAdminToken(token, mongoDB, ctx, res)) {
            return; // verifyAdminToken уже выставил 401/403 и тело
        }

        // 8. Content-Type
        auto ct = req.get_header_value("Content-Type");
        if (ct.find("application/json") == std::string::npos) {
            res.status = 415;
            res.set_content(R"({"error_description":"Ожидается application/json"})", "application/json");
            return;
        }

        // 9. Парсинг JSON
        nlohmann::json body;
        try {
            body = nlohmann::json::parse(req.body);
        } catch (...) {
            bad_request(res, "Некорректный JSON");
            return;
        }
        if (!body.is_object()) {
            bad_request(res, "Некорректный JSON");
            return;
        }

        // 10–15. Валидация
        Client client;
        std::string err;
        if (!validateCreateClientBody(body, client, err)) {
            bad_request(res, err);
            return;
        }

        // 17. client_id — 32 байта Base64URL без padding
        // 19. при коллизии — повторяем
        std::string plain_secret;
        bool inserted = false;
        for (int attempt = 0; attempt < 5 && !inserted; ++attempt) {
            client.client_id = generate_random_base64url(32);

            // 18. client_secret
            if (client.client_type == ClientType::confidential) {
                plain_secret = generate_random_base64url(32);
                client.client_secret_hash = sha256_hex(plain_secret);
            } else {
                client.client_secret_hash = std::nullopt;
                plain_secret.clear();
            }

            // 19. active = true, created_at/updated_at = now
            client.active = true;
            client.created_at = std::chrono::system_clock::now();
            client.updated_at = client.created_at;

            // Пытаемся добавить; при дубликате client_id — повтор
            try {
                if (mongoDB.AddClientToDB(client)) {
                    inserted = true;
                }
            } catch (...) {
                // коллизия/ошибка БД — пробуем ещё раз с новым client_id
            }
        }

        if (!inserted) {
            res.status = 500;
            res.set_content(R"({"error_description":"Не удалось сохранить клиента"})", "application/json");
            return;
        }

        // 20. 201 Created
        nlohmann::ordered_json out;
        out["client_id"] = client.client_id;
        out["client_name"] = client.client_name;
        out["client_type"] = to_string_client_type(client.client_type);
        out["redirect_uris"] = client.redirect_uris;
        out["grant_types"] = nlohmann::json::array();
        for (const auto& g : client.grant_types)
            out["grant_types"].push_back(to_string_grant_type(g));
        out["allowed_scopes"] = client.allowed_scopes;
        out["response_types"] = nlohmann::json::array({"code"});
        out["token_endpoint_auth_method"] = to_string_token_endpoint_auth_method(client.token_endpoint_auth_method);
        out["active"] = client.active;
        if (client.description) out["description"] = *client.description;

        if (client.client_type == ClientType::confidential) {
            out["client_secret"] = plain_secret; // показывается один раз
        }

        res.status = 201;
        res.set_content(out.dump(2), "application/json");
    });

    auto method_not_allowed = [](const httplib::Request&, httplib::Response& res) {
        res.status = 405;
        res.set_header("Allow", "POST");
    };
    srv.Get("/admin/clients", method_not_allowed);
    srv.Put("/admin/clients", method_not_allowed);
    srv.Delete("/admin/clients", method_not_allowed);
    srv.Options("/admin/clients", method_not_allowed);

    // !admin/clients

    srv.listen("0.0.0.0", 8081);

    


   

    curl_global_cleanup();
    system("pause");
    return 0;
}