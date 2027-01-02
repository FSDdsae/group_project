#include "../include/endpoint_handlers.h"
#include "../include/auth_utils.h"
#include "../include/key_utils.h"
#include "../include/metadata.h"
#include <ada.h>
#include <unordered_set>
#include <vector>
#include <chrono>


namespace endpoint_handlers {

// /.well-known/oauth-authorization-server

void get_well_known(const httplib::Request&, httplib::Response& res) {    
    auto j = buildAuthServerMetadata();
    res.set_content(j.dump(2), "application/json");
}

// !/.well-known/oauth-authorization-server

// /oauth2/jwks

// GET /oauth2/jwks

void get_oauth2_jwks(const httplib::Request&, httplib::Response& res, MongoDBHandler& db) {
    auto keys = db.GetAllSigningKeys();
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
}

// ! GET /oauth2/jwks

void options_oauth2_jwks(const httplib::Request&, httplib::Response& res) {
    res.status = 405;
    res.set_header("Allow", "GET");
}

// for POST/PUT/DELETE/PATCH:
void post_oauth2_jwks(const httplib::Request&, httplib::Response& res) {
    res.status = 405;
    res.set_header("Allow", "GET");
}
void put_oauth2_jwks(const httplib::Request&, httplib::Response& res) {
    res.status = 405;
    res.set_header("Allow", "GET");
}
void delete_oauth2_jwks(const httplib::Request&, httplib::Response& res) {
    res.status = 405;
    res.set_header("Allow", "GET");
}

// ! /oauth2/jwks

// /admin/clients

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

void method_not_allowed(const httplib::Request&, httplib::Response& res) {
    res.status = 405;
    res.set_header("Allow", "POST, GET");
}

void method_not_allowed_get(const httplib::Request&, httplib::Response& res) {
    res.status = 405;
    res.set_header("Allow", "GET");
};

// POST /admin/clients

void post_admin_clients(const httplib::Request& req, httplib::Response& res, MongoDBHandler& db) {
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
    if (!verifyAdminToken(token, db, ctx, res)) {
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
            if (db.AddClientToDB(client)) {
                inserted = true;
            }
        } catch (...) {
            // коллизия/ошибка БД — пробуем ещё раз с новым client_id
            continue;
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
}

// POST /admin/clients

// GET /admin/clients

void get_admin_clients(const httplib::Request& req, httplib::Response& res, MongoDBHandler& db) {
    // 1–7. Authorization + JWT + iss/aud/scope/sub + роль admin (всё внутри verifyAdminToken)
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
    if (!verifyAdminToken(token, db, ctx, res)) {
        return; // verifyAdminToken уже выставил 401/403, тело и WWW-Authenticate
    }

    // 8. Получаем всех клиентов и формируем JSON-массив
    auto clients = db.GetAllClients();

    nlohmann::ordered_json out = nlohmann::json::array();

    for (const auto& c : clients) {
        nlohmann::ordered_json j;
        j["client_id"] = c.client_id;
        j["client_name"] = c.client_name;
        j["client_type"] = to_string_client_type(c.client_type);
        j["redirect_uris"] = c.redirect_uris;

        j["grant_types"] = nlohmann::json::array();
        for (const auto& g : c.grant_types)
            j["grant_types"].push_back(to_string_grant_type(g));

        j["response_types"] = nlohmann::json::array();
        for (const auto& r : c.response_types)
            j["response_types"].push_back(to_string_response_type(r));

        j["allowed_scopes"] = c.allowed_scopes;
        j["token_endpoint_auth_method"] = to_string_token_endpoint_auth_method(c.token_endpoint_auth_method);
        j["active"] = c.active;
        if (c.description) j["description"] = *c.description;

        // client_secret_hash НЕ включаем — по ТЗ
        // client_secret тоже не включаем (его в БД и нет)

        out.push_back(std::move(j));
    }

    res.status = 200;
    res.set_content(out.dump(2), "application/json");
}

// ! GET /admin/clients

// GET /admin/clients/{client_id}

void get_admin_clients_client_id(const httplib::Request& req, httplib::Response& res, MongoDBHandler& db) {
    // 1–7. Authorization + JWT + iss/aud/scope/sub + роль admin (всё внутри verifyAdminToken)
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
    if (!verifyAdminToken(token, db, ctx, res)) {
        return; // verifyAdminToken уже выставил 401/403, тело и WWW-Authenticate
    }

    // 8. client_id из пути
    std::string client_id = req.matches[1]; // если маршрут с regex/параметром
    if (client_id.empty()) {
        res.status = 404;
        res.set_content(R"({"error_description":"Клиент не найден"})", "application/json");
        return;
    }

    // 9. Поиск в БД
    auto client = db.FindClientById(client_id);
    if (!client) {
        res.status = 404;
        res.set_content(R"({"error_description":"Клиент не найден"})", "application/json");
        return;
    }

    // 10. 200 OK — JSON-объект клиента без client_secret_hash (и без client_secret)
    nlohmann::ordered_json j;
    j["client_id"] = client->client_id;
    j["client_name"] = client->client_name;
    j["client_type"] = to_string_client_type(client->client_type);
    j["redirect_uris"] = client->redirect_uris;

    j["grant_types"] = nlohmann::json::array();
    for (const auto& g : client->grant_types)
        j["grant_types"].push_back(to_string_grant_type(g));

    j["response_types"] = nlohmann::json::array();
    for (const auto& r : client->response_types)
        j["response_types"].push_back(to_string_response_type(r));

    j["allowed_scopes"] = client->allowed_scopes;
    j["token_endpoint_auth_method"] = to_string_token_endpoint_auth_method(client->token_endpoint_auth_method);
    j["active"] = client->active;
    if (client->description) j["description"] = *client->description;

    res.status = 200;
    res.set_content(j.dump(2), "application/json");
}

// ! GET /admin/clients/{client_id}

} // !endpoint_handler