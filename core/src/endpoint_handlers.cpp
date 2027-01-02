#include "../include/endpoint_handlers.h"
#include "../include/auth_utils.h"
#include "../include/key_utils.h"
#include "../include/metadata.h"
#include "../include/timezone.h"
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

void method_not_allowed_admin_clients(const httplib::Request&, httplib::Response& res) {
    res.status = 405;
    res.set_header("Allow", "POST, GET");
}

void method_not_allowed_admin_clients_client_id(const httplib::Request&, httplib::Response& res) {
    res.status = 405;
    res.set_header("Allow", "GET, PATCH");
}

void method_not_allowed_admin_clients_client_id_client_secret(const httplib::Request&, httplib::Response& res) {
    res.status = 405;
    res.set_header("Allow", "POST");
}

void method_not_allowed_users_me(const httplib::Request&, httplib::Response& res) {
    res.status = 405;
    res.set_header("Allow", "GET");
}

void method_not_allowed_users_user_id(const httplib::Request&, httplib::Response& res) {
    res.status = 405;
    res.set_header("Allow", "GET");
}

void method_not_allowed_users_me_logout(const httplib::Request&, httplib::Response& res) {
    res.status = 405;
    res.set_header("Allow", "POST");
}

void method_not_allowed_admin_users(const httplib::Request&, httplib::Response& res) {
    res.status = 405;
    res.set_header("Allow", "GET");
}

void method_not_allowed_admin_users_user_id(const httplib::Request&, httplib::Response& res) {
    res.status = 405;
    res.set_header("Allow", "GET, PATCH");
}

void method_not_allowed_oauth2_authorize(const httplib::Request&, httplib::Response& res) {
    res.status = 405;
    res.set_header("Allow", "GET");
    res.set_content("Метод не поддерживается", "text/html");
}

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

    out["created_at"] = to_iso8601(client.created_at);
    out["updated_at"] = to_iso8601(client.updated_at);

    if (client.client_type == ClientType::confidential) {
        out["client_secret"] = plain_secret; // показывается один раз
    }

    res.status = 201;
    res.set_content(out.dump(2), "application/json");
}

// ! POST /admin/clients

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

        j["created_at"] = to_iso8601(c.created_at);
        j["updated_at"] = to_iso8601(c.updated_at);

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

    j["created_at"] = to_iso8601(client->created_at);
    j["updated_at"] = to_iso8601(client->updated_at);

    res.status = 200;
    res.set_content(j.dump(2), "application/json");
}

// ! GET /admin/clients/{client_id}

// PATCH /admin/clients/{client_id}

static bool is_known_patch_field(const std::string& f) {
    return f == "client_name" || f == "description" || f == "redirect_uris"
        || f == "grant_types" || f == "allowed_scopes" || f == "active";
}

void patch_admin_clients_client_id(const httplib::Request& req, httplib::Response& res, MongoDBHandler& db)
{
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
        return;
    }

    // 8. Content-Type
    auto ct = req.get_header_value("Content-Type");
    if (ct.find("application/json") == std::string::npos) {
        res.status = 415;
        res.set_content(R"({"error_description":"Ожидается application/json"})", "application/json");
        return;
    }

    // 9. client_id из пути + поиск в БД
    std::string client_id = req.matches[1];
    if (client_id.empty()) {
        res.status = 404;
        res.set_content(R"({"error_description":"Клиент не найден"})", "application/json");
        return;
    }
    auto existing = db.FindClientById(client_id);
    if (!existing) {
        res.status = 404;
        res.set_content(R"({"error_description":"Клиент не найден"})", "application/json");
        return;
    }

    // 10. Парсинг JSON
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

    // 11. Неизвестные/неизменяемые поля
    for (auto it = body.begin(); it != body.end(); ++it) {
        const std::string& key = it.key();
        if (!is_known_patch_field(key)) {
            bad_request(res, "Поле " + key + " не поддерживается");
            return;
        }
    }
    if (body.empty()) {
        bad_request(res, "Тело запроса не содержит полей для изменения");
        return;
    }

    // 13. Валидация каждого присутствующего поля (правила как в POST /admin/clients)
    Client updated = *existing;

    if (body.contains("client_name")) {
        if (!body["client_name"].is_string() || body["client_name"].get<std::string>().empty()) {
            bad_request(res, "client_name должен быть непустой строкой");
            return;
        }
        updated.client_name = body["client_name"].get<std::string>();
    }

    if (body.contains("redirect_uris")) {
        if (!body["redirect_uris"].is_array() || body["redirect_uris"].empty()) {
            bad_request(res, "redirect_uris обязателен и должен быть массивом");
            return;
        }
        std::unordered_set<std::string> seen;
        std::vector<std::string> uris;
        for (const auto& item : body["redirect_uris"]) {
            if (!item.is_string()) {
                bad_request(res, "redirect_uris: разрешены https-URI и http-URI только для loopback-адресов");
                return;
            }
            std::string uri = item.get<std::string>();
            if (!seen.insert(uri).second) {
                bad_request(res, "redirect_uris содержит дубликаты");
                return;
            }
            auto parsed = ada::parse<ada::url_aggregator>(uri);
            if (!parsed) {
                bad_request(res, "redirect_uris: разрешены https-URI и http-URI только для loopback-адресов");
                return;
            }
            std::string proto = std::string(parsed->get_protocol());
            std::string host  = std::string(parsed->get_hostname());
            if (proto == "https:") { /* ok */ }
            else if (proto == "http:" && is_loopback_host(host)) { /* ok */ }
            else {
                bad_request(res, "redirect_uris: разрешены https-URI и http-URI только для loopback-адресов");
                return;
            }
            uris.push_back(uri);
        }
        updated.redirect_uris = std::move(uris);
    }

    if (body.contains("grant_types")) {
        if (!body["grant_types"].is_array() || body["grant_types"].empty()) {
            bad_request(res, "grant_types обязателен и должен быть массивом");
            return;
        }
        static const std::unordered_set<std::string> allowed_grants = {
            "authorization_code", "refresh_token",
            "urn:ietf:params:oauth:grant-type:device_code",
            "urn:ietf:params:oauth:grant-type:token-exchange"
        };
        std::unordered_set<std::string> seen;
        std::vector<GrantTypes> grants;
        bool has_refresh = false, has_auth_code = false;
        for (const auto& item : body["grant_types"]) {
            if (!item.is_string()) {
                bad_request(res, "grant_types содержит неподдерживаемый грант"); return;
            }
            std::string g = item.get<std::string>();
            if (!allowed_grants.count(g)) {
                bad_request(res, "grant_types содержит неподдерживаемый грант"); return;
            }
            if (!seen.insert(g).second) {
                bad_request(res, "grant_types содержит дубликаты"); return;
            }
            if (g == "refresh_token") has_refresh = true;
            if (g == "authorization_code") has_auth_code = true;
            grants.push_back(parse_grant_type(g));
        }
        if (has_refresh && !has_auth_code) {
            bad_request(res, "refresh_token требует authorization_code"); return;
        }
        updated.grant_types = std::move(grants);
    }

    if (body.contains("allowed_scopes")) {
        if (!body["allowed_scopes"].is_array() || body["allowed_scopes"].empty()) {
            bad_request(res, "allowed_scopes обязателен и должен быть массивом");
            return;
        }
        static const std::unordered_set<std::string> allowed_scopes = {
            "core:read:write", "mcp:read:write", "admin:read:write"
        };
        std::unordered_set<std::string> seen;
        std::vector<std::string> scopes;
        for (const auto& item : body["allowed_scopes"]) {
            if (!item.is_string()) {
                bad_request(res, "allowed_scopes содержит неизвестный scope"); return;
            }
            std::string s = item.get<std::string>();
            if (!allowed_scopes.count(s)) {
                bad_request(res, "allowed_scopes содержит неизвестный scope"); return;
            }
            if (!seen.insert(s).second) {
                bad_request(res, "allowed_scopes содержит дубликаты"); return;
            }
            scopes.push_back(s);
        }
        updated.allowed_scopes = std::move(scopes);
    }

    if (body.contains("active")) {
        if (!body["active"].is_boolean()) {
            bad_request(res, "active должен быть true или false");
            return;
        }
        updated.active = body["active"].get<bool>();
    }

    if (body.contains("description")) {
        if (body["description"].is_null()) {
            updated.description = std::nullopt;
        } else if (body["description"].is_string()) {
            updated.description = body["description"].get<std::string>();
        } else {
            bad_request(res, "description должен быть строкой");
            return;
        }
    }

    // 14. Сохраняем, updated_at = now
    updated.updated_at = std::chrono::system_clock::now();

    if (!db.UpdateClientInDB(client_id, body, updated.updated_at)) {
        res.status = 500;
        res.set_content(R"({"error_description":"Не удалось сохранить клиента"})", "application/json");
        return;
    }

    // 15. 200 OK — JSON клиента без client_secret_hash
    nlohmann::ordered_json out;
    out["client_id"] = updated.client_id;
    out["client_name"] = updated.client_name;
    out["client_type"] = to_string_client_type(updated.client_type);
    out["redirect_uris"] = updated.redirect_uris;

    out["grant_types"] = nlohmann::json::array();
    for (const auto& g : updated.grant_types)
        out["grant_types"].push_back(to_string_grant_type(g));

    out["response_types"] = nlohmann::json::array();
    for (const auto& r : updated.response_types)
        out["response_types"].push_back(to_string_response_type(r));

    out["allowed_scopes"] = updated.allowed_scopes;
    out["token_endpoint_auth_method"] = to_string_token_endpoint_auth_method(updated.token_endpoint_auth_method);
    out["active"] = updated.active;
    if (updated.description) out["description"] = *updated.description;

    out["created_at"] = to_iso8601(updated.created_at);
    out["updated_at"] = to_iso8601(updated.updated_at);

    res.status = 200;
    res.set_content(out.dump(2), "application/json");
}

// ! PATCH /admin/clients/{client_id}

// POST /admin/clients/{client_id}/client-secret

void post_admin_clients_client_id_client_secret(const httplib::Request& req, httplib::Response& res, MongoDBHandler& db)
{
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

    // 8. Тело запроса должно быть пустым
    if (!req.body.empty()) {
        res.status = 415;
        res.set_content(R"({"error_description":"Тело запроса не поддерживается"})", "application/json");
        return;
    }

    // 9. client_id из пути + поиск в БД
    std::string client_id = req.matches[1];
    if (client_id.empty()) {
        res.status = 404;
        res.set_content(R"({"error_description":"Клиент не найден"})", "application/json");
        return;
    }
    auto existing = db.FindClientById(client_id);
    if (!existing) {
        res.status = 404;
        res.set_content(R"({"error_description":"Клиент не найден"})", "application/json");
        return;
    }

    // 10. client_type: public — секрета нет, перегенерация не поддерживается
    if (existing->client_type == ClientType::Public) {
        res.status = 403;
        res.set_content(R"({"error_description":"У публичного клиента нет секрета - перегенерация не поддерживается"})", "application/json");
        return;
    }

    // 11. Новый client_secret — 32 байта Base64URL без padding
    std::string plain_secret = generate_random_base64url(32);

    // 12. Хэш + updated_at = now
    auto now = std::chrono::system_clock::now();
    std::string new_hash = sha256_hex(plain_secret);

    if (!db.UpdateClientSecret(client_id, new_hash, now)) {
        // запись не найдена — клиент удалили параллельно
        res.status = 404;
        res.set_content(R"({"error_description":"Клиент не найден"})", "application/json");
        return;
    }

    // 13. 200 OK — client_id, client_secret (один раз), client_secret_updated_at
    nlohmann::ordered_json out;
    out["client_id"] = client_id;
    out["client_secret"] = plain_secret;
    out["client_secret_updated_at"] = to_iso8601(now);

    res.status = 200;
    res.set_content(out.dump(2), "application/json");
}

// ! POST /admin/clients/{client_id}/client-secret

// ! /admin/clients

// /admin/users

// GET /admin/users

void get_admin_users(const httplib::Request& req, httplib::Response& res, MongoDBHandler& db) {
    // 1–2. Authorization / Bearer <token>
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

    // 3–7. iss, aud, scope (admin:read:write), sub, пользователь-админ (найден, active, system_role=admin)
    AuthContext ctx;
    if (!verifyAdminToken(token, db, ctx, res)) {
        return; // verifyAdminToken уже выставил 401/403, тело и WWW-Authenticate
    }

    // 8. Получаем всех пользователей и формируем JSON-массив
    auto users = db.GetAllUsers();

    nlohmann::ordered_json out = nlohmann::json::array();

    for (const auto& u : users) {
        nlohmann::ordered_json j;
        j["user_id"] = u.user_id;
        j["idp"] = to_string_idp(u.idp);
        j["idp_user_id"] = u.idp_user_id;
        j["display_name"] = u.display_name;
        j["system_role"] = to_string_system_role(u.system_role);
        j["active"] = u.active;
        j["created_at"] = to_iso8601(u.created_at);
        j["updated_at"] = to_iso8601(u.updated_at);

        out.push_back(std::move(j));
    }

    res.status = 200;
    res.set_content(out.dump(2), "application/json");
}

// ! GET /admin/users

// ! /admin/users

// /admin/users/

// /admin/users/{user_id}

void get_admin_users_user_id(const httplib::Request& req, httplib::Response& res, MongoDBHandler& db)
{
    // 1–2. Authorization / Bearer <token>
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

    // 3–7. iss, aud, scope (admin:read:write), sub, пользователь-админ (найден, active, system_role=admin)
    AuthContext ctx;
    if (!verifyAdminToken(token, db, ctx, res)) {
        return; // verifyAdminToken уже выставил 401/403, тело и WWW-Authenticate
    }

    // 8. user_id из пути
    std::string user_id = req.matches[1];
    if (user_id.empty()) {
        res.status = 404;
        res.set_content(R"({"error_description":"Пользователь не найден"})", "application/json");
        return;
    }

    // 9. Поиск в БД
    auto user = db.FindUserById(user_id);
    if (!user) {
        res.status = 404;
        res.set_content(R"({"error_description":"Пользователь не найден"})", "application/json");
        return;
    }

    // 10. 200 OK — полный набор полей модели пользователя
    nlohmann::ordered_json out;
    out["user_id"] = user->user_id;
    out["idp"] = to_string_idp(user->idp);
    out["idp_user_id"] = user->idp_user_id;
    out["display_name"] = user->display_name;
    out["system_role"] = to_string_system_role(user->system_role);
    out["active"] = user->active;
    out["created_at"] = to_iso8601(user->created_at);
    out["updated_at"] = to_iso8601(user->updated_at);

    res.status = 200;
    res.set_content(out.dump(2), "application/json");
}

// ! GET /admin/users/{user_id}

// PATCH /admin/users/{user_id}

static bool is_known_user_patch_field(const std::string& f) {
    return f == "active" || f == "system_role" || f == "display_name";
}

void patch_admin_users_user_id(const httplib::Request& req, httplib::Response& res, MongoDBHandler& db)
{
    // 1–2. Authorization / Bearer <token>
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

    // 3–7. iss, aud, scope (admin:read:write), sub, пользователь-админ (найден, active, system_role=admin)
    AuthContext ctx;
    if (!verifyAdminToken(token, db, ctx, res)) {
        return; // verifyAdminToken уже выставил 401/403, тело и WWW-Authenticate
    }

    // 8. Content-Type
    auto ct = req.get_header_value("Content-Type");
    if (ct.find("application/json") == std::string::npos) {
        res.status = 415;
        res.set_content(R"({"error_description":"Ожидается application/json"})", "application/json");
        return;
    }

    // 9. user_id из пути
    std::string user_id = req.matches[1];
    if (user_id.empty()) {
        res.status = 404;
        res.set_content(R"({"error_description":"Пользователь не найден"})", "application/json");
        return;
    }

    // 10. Поиск пользователя в БД
    auto existing = db.FindUserById(user_id);
    if (!existing) {
        res.status = 404;
        res.set_content(R"({"error_description":"Пользователь не найден"})", "application/json");
        return;
    }

    // 11. Запрет изменения собственной учётной записи
    if (user_id == ctx.user_id) {
        res.status = 403;
        res.set_content(R"({"error_description":"Нельзя изменять собственную учётную запись"})", "application/json");
        return;
    }

    // 12. Парсинг JSON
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

    // 13. Неизвестные/неизменяемые поля
    for (auto it = body.begin(); it != body.end(); ++it) {
        const std::string& key = it.key();
        if (!is_known_user_patch_field(key)) {
            bad_request(res, "Поле " + key + " не поддерживается");
            return;
        }
    }

    // 14. Тело не должно быть пустым
    if (body.empty()) {
        bad_request(res, "Тело запроса не содержит полей для изменения");
        return;
    }

    // 15. Валидация каждого присутствующего поля
    User updated = *existing;

    if (body.contains("active")) {
        if (!body["active"].is_boolean()) {
            bad_request(res, "active должен быть true или false");
            return;
        }
        updated.active = body["active"].get<bool>();
    }

    if (body.contains("system_role")) {
        if (!body["system_role"].is_string()) {
            bad_request(res, "system_role должен быть user или admin");
            return;
        }
        std::string role = body["system_role"].get<std::string>();
        if (role != "user" && role != "admin") {
            bad_request(res, "system_role должен быть user или admin");
            return;
        }
        updated.system_role = parse_system_role(role);
    }

    if (body.contains("display_name")) {
        if (!body["display_name"].is_string()) {
            bad_request(res, "display_name должен быть строкового типа");
            return;
        }
        updated.display_name = body["display_name"].get<std::string>();
    }

    // 16. Сохраняем, updated_at = now
    updated.updated_at = std::chrono::system_clock::now();

    if (!db.UpdateUserInDB(user_id, body, updated.updated_at)) {
        res.status = 500;
        res.set_content(R"({"error_description":"Не удалось сохранить пользователя"})", "application/json");
        return;
    }

    // 17. 200 OK — полный набор полей модели пользователя с учётом изменений
    nlohmann::ordered_json out;
    out["user_id"] = updated.user_id;
    out["idp"] = to_string_idp(updated.idp);
    out["idp_user_id"] = updated.idp_user_id;
    out["display_name"] = updated.display_name;
    out["system_role"] = to_string_system_role(updated.system_role);
    out["active"] = updated.active;
    out["created_at"] = to_iso8601(updated.created_at);
    out["updated_at"] = to_iso8601(updated.updated_at);

    res.status = 200;
    res.set_content(out.dump(2), "application/json");
}

// ! PATCH /admin/users/{user_id}

// ! /admin/users/{user_id}

// /users/me

// GET /user/me

void get_users_me(const httplib::Request& req, httplib::Response& res, MongoDBHandler& db) {
    // 1–2. Authorization + Bearer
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

    // 3–7. iss, aud, scope (core:read:write), sub, пользователь (найден, active)
    AuthContext ctx;
    if (!verifyUserToken(token, db, ctx, res)) {
        return; // verifyUserToken уже выставил 401/403, тело и WWW-Authenticate
    }

    // 7 (повторно) — пользователь уже проверен в verifyUserToken,
    // но для формирования ответа нужен объект User
    auto user = db.FindUserById(ctx.user_id);
    if (!user) {
        res.status = 401;
        res.set_header("WWW-Authenticate", R"(Bearer error="invalid_token")");
        res.set_content(R"({"error_description":"Пользователь не найден"})", "application/json");
        return;
    }

    if (!user->active) {
        res.status = 403;
        res.set_content(R"({"error_description":"Пользователь заблокирован"})", "application/json");
        return;
    }

    // 8. 200 OK — JSON с user_id, idp, display_name, system_role, created_at
    nlohmann::ordered_json out;
    out["user_id"] = user->user_id;
    out["idp"] = to_string_idp(user->idp);
    out["display_name"] = user->display_name;
    out["system_role"] = to_string_system_role(user->system_role);
    out["created_at"] = to_iso8601(user->created_at);

    res.status = 200;
    res.set_content(out.dump(2), "application/json");
}

// ! GET /user/me

// ! /users/me

// /users/{user_id}

// GET /users/{user_id}

void get_users_user_id(const httplib::Request& req, httplib::Response& res, MongoDBHandler& db) {
    // 1–2. Authorization / Bearer <token>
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

    // 3–7. iss, aud, scope (core:read:write), sub, пользователь по sub (найден, active)
    AuthContext ctx;
    if (!verifyUserToken(token, db, ctx, res)) {
        return; // verifyUserToken уже выставил 401/403, тело и WWW-Authenticate
    }

    // 8. user_id из пути
    std::string user_id = req.matches[1];
    if (user_id.empty()) {
        res.status = 404;
        res.set_content(R"({"error_description":"Пользователь не найден"})", "application/json");
        return;
    }

    // 9. Поиск пользователя по user_id (404, если нет)
    auto target = db.FindUserById(user_id);
    if (!target) {
        res.status = 404;
        res.set_content(R"({"error_description":"Пользователь не найден"})", "application/json");
        return;
    }

    // 10. Если запрошенный пользователь заблокирован — добавляем " (заблокирован)" к display_name
    std::string display_name = target->display_name;
    if (!target->active) {
        display_name += " (заблокирован)";
    }

    // 11. 200 OK — JSON с user_id и display_name
    nlohmann::ordered_json out;
    out["user_id"] = target->user_id;
    out["display_name"] = display_name;

    res.status = 200;
    res.set_content(out.dump(2), "application/json");
}

// ! GET /users/{user_id}

// ! /users/{user_id}

// /users/logout

// POST /users/logout

void post_users_me_logout(const httplib::Request& req, httplib::Response& res, MongoDBHandler& db)
{
    // 1–2. Authorization / Bearer <token>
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

    // 3–7. iss, aud, scope (core:read:write), sub, пользователь по sub (найден, active)
    AuthContext ctx;
    if (!verifyUserToken(token, db, ctx, res)) {
        return; // verifyUserToken уже выставил 401/403, тело и WWW-Authenticate
    }

    // 8. Удаляем все сессии пользователя sub
    long long deleted = db.DeleteSessionsByUserId(ctx.user_id);

    // 9. 200 OK — {"deleted_sessions": <count>}
    nlohmann::ordered_json out;
    out["deleted_sessions"] = deleted;

    res.status = 200;
    res.set_content(out.dump(2), "application/json");
}

// ! POST /users/logout

// ! /users/logout

// /oauth2/authorize

static std::string url_encode(const std::string& s) {
    static const char* hex = "0123456789ABCDEF";
    std::string out;
    out.reserve(s.size() * 3);
    for (unsigned char c : s) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(hex[(c >> 4) & 0xF]);
            out.push_back(hex[c & 0xF]);
        }
    }
    return out;
}

// редирект с ошибкой на redirect_uri
static void redirect_error(httplib::Response& res, const std::string& redirect_uri, const std::string& error, const std::string& state, const std::string& error_description = "")
{
    std::string url = redirect_uri;
    url += (url.find('?') == std::string::npos) ? "?" : "&";
    url += "error=" + url_encode(error);
    if (!state.empty()) url += "&state=" + url_encode(state);
    if (!error_description.empty()) url += "&error_description=" + url_encode(error_description);

    res.status = 302;
    res.set_header("Location", url);
}

// проверка дублирования query-параметра (cpp-httplib: req.get_param_value_count)
static bool has_duplicate_param(const httplib::Request& req, const std::string& name) {
    return req.get_param_value_count(name) > 1;
}

// проверка допустимого resource
static bool is_valid_resource(const std::string& resource) {
    if (resource == "urn:core:internal") return true;

    auto parsed = ada::parse<ada::url_aggregator>(resource);
    if (!parsed) return false;
    if (parsed->get_protocol() != "https:") return false;

    return true;
}


// GET /oauth2/authorize

void get_oauth2_authorize(const httplib::Request& req, httplib::Response& res, MongoDBHandler& db, AuthCodeFlowService& flow)
{
    // 1. client_id
    if (!req.has_param("client_id") || has_duplicate_param(req, "client_id")) {
        res.status = 400;
        res.set_content("Некорректный запрос", "text/plain");
        return;
    }
    std::string client_id = req.get_param_value("client_id");
    if (client_id.empty()) {
        res.status = 400;
        res.set_content("Некорректный запрос", "text/plain");
        return;
    }

    // 2. Определяем тип клиента по client_id (AUT-01.1)
    auto client = db.FindClientById(client_id);
    if (!client) {
        res.status = 400;
        res.set_content("Клиент не найден", "text/plain");
        return;
    }

    // 3. redirect_uri
    if (!req.has_param("redirect_uri") || has_duplicate_param(req, "redirect_uri")) {
        res.status = 400;
        res.set_content("Некорректный запрос", "text/plain");
        return;
    }
    std::string redirect_uri = req.get_param_value("redirect_uri");
    if (redirect_uri.empty()) {
        res.status = 400;
        res.set_content("Некорректный запрос", "text/plain");
        return;
    }
    bool redirect_ok = false;
    for (const auto& u : client->redirect_uris) {
        if (u == redirect_uri) { redirect_ok = true; break; }
    }
    if (!redirect_ok) {
        res.status = 400;
        res.set_content("Некорректный запрос", "text/plain");
        return;
    }

    // 4. state (опционально)
    if (has_duplicate_param(req, "state")) {
        res.status = 400;
        res.set_content("Некорректный запрос", "text/plain");
        return;
    }
   
    std::string state;
   
    if (req.has_param("state")) {
        state = req.get_param_value("state");
        if (state.empty()) {
            res.status = 400;
            res.set_content("Некорректный запрос", "text/plain");
            return;
        }
    }

    // --- дальше ошибки — редиректом на redirect_uri ---

    // 5. response_type
    if (!req.has_param("response_type") || has_duplicate_param(req, "response_type")) {
        redirect_error(res, redirect_uri, "invalid_request", state);
        return;
    }
    std::string response_type = req.get_param_value("response_type");
    if (response_type != "code") {
        redirect_error(res, redirect_uri, "unsupported_response_type", state);
        return;
    }
    // В response_types клиента должен быть "code"
    bool has_code = false;
    for (const auto& rt : client->response_types) {
        if (rt == ResponseTypes::code) { has_code = true; break; }
    }
    if (!has_code) {
        redirect_error(res, redirect_uri, "unsupported_response_type", state);
        return;
    }

    // 6. grant_types клиента: должен быть authorization_code
    bool has_auth_code = false;
    for (const auto& g : client->grant_types) {
        if (g == GrantTypes::authorizationCode) { has_auth_code = true; break; }
    }
    if (!has_auth_code) {
        redirect_error(res, redirect_uri, "unauthorized_client", state);
        return;
    }

    // 7. client_type == cimd → token_endpoint_auth_method должен быть none
    if (client->client_type == ClientType::cimd && client->token_endpoint_auth_method != TokenEndpointAuthMethod::none) {
        redirect_error(res, redirect_uri, "unauthorized_client", state, "Сервер авторизации поддерживает только публичных cimd-клиентов");
        return;
    }

    // 8. code_challenge_method — строго "S256"
    if (!req.has_param("code_challenge_method") || has_duplicate_param(req, "code_challenge_method")) {
        redirect_error(res, redirect_uri, "invalid_request", state);
        return;
    }
    std::string code_challenge_method = req.get_param_value("code_challenge_method");
    if (code_challenge_method != "S256") {
        redirect_error(res, redirect_uri, "invalid_request", state);
        return;
    }

    // 9. code_challenge — обязателен
    if (!req.has_param("code_challenge") || has_duplicate_param(req, "code_challenge")) {
        redirect_error(res, redirect_uri, "invalid_request", state);
        return;
    }
    std::string code_challenge = req.get_param_value("code_challenge");
    if (code_challenge.empty()) {
        redirect_error(res, redirect_uri, "invalid_request", state);
        return;
    }

    // 10. resource
    if (!req.has_param("resource") || has_duplicate_param(req, "resource")) {
        redirect_error(res, redirect_uri, "invalid_target", state);
        return;
    }
    std::string resource = req.get_param_value("resource");
    if (resource.empty() || !is_valid_resource(resource)) {
        redirect_error(res, redirect_uri, "invalid_target", state);
        return;
    }

    // 11. scope (опционально)
    std::vector<std::string> requested_scopes;
    if (!req.has_param("scope")) {
        requested_scopes = {"core:read:write"};
    } else {
        if (has_duplicate_param(req, "scope")) {
            redirect_error(res, redirect_uri, "invalid_request", state);
            return;
        }
        std::string scope_str = req.get_param_value("scope");
        if (scope_str.empty()) {
            redirect_error(res, redirect_uri, "invalid_scope", state);
            return;
        }
        // разбиение по пробелу
        std::istringstream iss(scope_str);
        std::string s;
        static const std::unordered_set<std::string> allowed_scopes = {
            "core:read:write", "mcp:read:write", "admin:read:write"
        };
        while (iss >> s) {
            if (!allowed_scopes.count(s)) {
                redirect_error(res, redirect_uri, "invalid_scope", state);
                return;
            }
            requested_scopes.push_back(s);
        }
        if (requested_scopes.empty()) {
            redirect_error(res, redirect_uri, "invalid_scope", state);
            return;
        }
    }

    // 12
    static const std::unordered_set<std::string> server_scopes = {
        "core:read:write", "mcp:read:write", "admin:read:write"
    };

    std::vector<std::string> final_scopes;
    for (const auto& s : requested_scopes) {
        if (!server_scopes.count(s)) continue;
        if (client->client_type != ClientType::cimd) {
            bool allowed = false;
            for (const auto& cs : client->allowed_scopes)
                if (cs == s) { allowed = true; break; }
            if (!allowed) continue;
        } else {
            if (!client->allowed_scopes.empty()) {
                bool allowed = false;
                for (const auto& cs : client->allowed_scopes)
                    if (cs == s) { allowed = true; break; }
                if (!allowed) continue;
            }
        }
        final_scopes.push_back(s);
    }

    if (final_scopes.empty()) {
        redirect_error(res, redirect_uri, "invalid_scope", state);
        return;
    }

    // 13. idp_hint
    std::string idp_hint;
    if (!req.has_param("idp_hint")) {
        idp_hint = "yandex";
    } else {
        if (has_duplicate_param(req, "idp_hint")) {
            redirect_error(res, redirect_uri, "invalid_request", state);
            return;
        }
        idp_hint = req.get_param_value("idp_hint");
        if (idp_hint != "yandex" && idp_hint != "github") {
            redirect_error(res, redirect_uri, "invalid_request", state);
            return;
        }
    }

    // 14. Серверная сессия в Хранилище состояний по ключу oauth2_auth_request:<sha256(client_id + state)>
    std::string s_hash = sha256_hex(client_id + state);

    AuthRequest ar;
    ar.client_id = client_id;
    ar.redirect_uri = redirect_uri;
    ar.response_type = ResponseTypes::code;
    ar.code_challenge = code_challenge;
    ar.code_challenge_method = code_challenge_method;
    ar.resource = resource;
    ar.scope = final_scopes; // итоговый выдаваемый scope
    ar.state = state;

    // если сессия уже есть — продлеваем TTL (перезаписываем с новым TTL 5 мин),
    // если нет — создаём. В обоих случаях saveAuthRequest перезапишет с TTL 300.
    flow.saveAuthRequest(client_id, state, ar);

    // 15. Редирект на /oauth2/login/<idp_hint>?s=<sha256(client_id + state)>
    res.status = 302;
    res.set_header("Location", "/oauth2/login/" + idp_hint + "?s=" + s_hash);
}

// ! GET /oauth2/authorize

// ! /oauth2/authorize

} // !endpoint_handler