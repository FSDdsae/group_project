#include <iostream>
#include <httplib.h>
#include "include/mongodb_handler.h"
#include "include/resolve_client.h"
#include "include/http_handler.h"
#include "include/get_tokens.h"
#include "include/device_flow_service.h"
#include "include/auth_code_flow.h"
#include "include/metadata.h"
#include "include/auth_utils.h"
#include "include/constants.h"
#include "include/endpoint_handlers.h"
#include "include/auth_code_flow.h"


int main() {
    curl_global_init(CURL_GLOBAL_DEFAULT);
    mongocxx::instance instance;
    // MongoDBHandler mongoDBClients("mongodb://localhost:27017", "main", "clients");
    MongoDBHandler mongoDB("mongodb://localhost:27017", "main");
    mongoDB.EnsureIndexes();

    // Client cl;

    // cl.response_types = std::vector<ResponseTypes>{ResponseTypes::code};
    // cl.client_id = "abc";
    // cl.redirect_uris = std::vector<std::string>{"https://app.com/login/callback"};
    // cl.allowed_scopes = std::vector<std::string>{"mcp:read:write"};
    // cl.client_name = "asd";
    // cl.
    

    // User user;

    // user.active = true;
    // user.created_at = std::chrono::system_clock::now();
    // user.updated_at = user.created_at;
    // user.display_name = "kutyhdf";
    // user.idp = Idp::yandex;
    // user.idp_user_id = "hfdghgf";
    // user.system_role = SystemRole::user;
    // user.user_id = "hgdfhfg";

    // mongoDB.AddUserToDB(user);

    auto a = getTokens("asd", "dsa", AUTH_ISSUER, std::vector<std::string>{"admin:read:write"}, mongoDB);

    std::cout << a["access_token"] << '\n';

    httplib::Server srv;
    AuthCodeFlowService authFlow;

    // server
    {
        using namespace endpoint_handlers;

        // /.well-known/oauth-authorization-server

        srv.Get("/.well-known/oauth-authorization-server", get_well_known);

        // !/.well-known/oauth-authorization-server

        // /oauth2/jwks

        srv.Get("/oauth2/jwks", [&](const httplib::Request& req, httplib::Response& res) {
            get_oauth2_jwks(req, res, mongoDB);
        });

        srv.Options("/oauth2/jwks", options_oauth2_jwks);

        // for POST/PUT/DELETE/PATCH:
        srv.Post("/oauth2/jwks", post_oauth2_jwks);
        srv.Put("/oauth2/jwks", put_oauth2_jwks);
        srv.Delete("/oauth2/jwks", delete_oauth2_jwks);

        // !/oauth2/jwks

        // /oauth2/authorize

        // GET /oauth2/authorize

        srv.Get("/oauth2/authorize", [&](const httplib::Request& req, httplib::Response& res) {
            get_oauth2_authorize(req, res, mongoDB, authFlow);
        });
        srv.Post("/oauth2/authorize", method_not_allowed_oauth2_authorize);
        srv.Put("/oauth2/authorize", method_not_allowed_oauth2_authorize);
        srv.Delete("/oauth2/authorize", method_not_allowed_oauth2_authorize);
        srv.Patch("/oauth2/authorize", method_not_allowed_oauth2_authorize);
        srv.Options("/oauth2/authorize", method_not_allowed_oauth2_authorize);

        // ! GET /oauth2/authorize

        // ! /oauth2/authorize

        // /admin/users/{user_id}

        // PATCH /admin/users/{user_id}

        srv.Patch(R"(/admin/users/([A-Za-z0-9_-]+))", [&](const httplib::Request& req, httplib::Response& res) {
            patch_admin_users_user_id(req, res, mongoDB);
        });

        // ! PATCH /admin/users/{user_id}

        // GET /admin/users/{user_id}

        srv.Get(R"(/admin/users/([A-Za-z0-9_-]+))", [&](const httplib::Request& req, httplib::Response& res) {
            get_admin_users_user_id(req, res, mongoDB);
        });
        srv.Post(R"(/admin/users/([A-Za-z0-9_-]+))", method_not_allowed_admin_users_user_id);
        srv.Put(R"(/admin/users/([A-Za-z0-9_-]+))", method_not_allowed_admin_users_user_id);
        srv.Delete(R"(/admin/users/([A-Za-z0-9_-]+))", method_not_allowed_admin_users_user_id);
        srv.Options(R"(/admin/users/([A-Za-z0-9_-]+))", method_not_allowed_admin_users_user_id);

        // ! GET /admin/users/{user_id}

        // ! /admin/users/{user_id}

        // /admin/users

        // GET /admin/users

        srv.Get("/admin/users", [&](const httplib::Request& req, httplib::Response& res) {
            get_admin_users(req, res, mongoDB);
        });
        srv.Post("/admin/users", method_not_allowed_admin_users);
        srv.Put("/admin/users", method_not_allowed_admin_users);
        srv.Delete("/admin/users", method_not_allowed_admin_users);
        srv.Patch("/admin/users", method_not_allowed_admin_users);
        srv.Options("/admin/users", method_not_allowed_admin_users);

        // ! GET /admin/users

        // ! /admin/users

        // /admin/clients

        // POST /admin/clients

        srv.Post("/admin/clients", [&](const httplib::Request& req, httplib::Response& res) {
            post_admin_clients(req, res, mongoDB);
        });

        // ! POST /admin/clients

        // GET /admin/clients

        srv.Get("/admin/clients", [&](const httplib::Request& req, httplib::Response& res) {
            get_admin_clients(req, res, mongoDB);
        });

        srv.Put("/admin/clients", method_not_allowed_admin_clients);
        srv.Delete("/admin/clients", method_not_allowed_admin_clients);
        srv.Options("/admin/clients", method_not_allowed_admin_clients);

        // ! GET /admin/clients 

        // !/admin/clients

        // /admin/clients/{client_id}

        // PATCH /admin/clients/{client_id}

        srv.Patch(R"(/admin/clients/([A-Za-z0-9_-]+))", [&](const httplib::Request& req, httplib::Response& res) {
            patch_admin_clients_client_id(req, res, mongoDB);
        });

        srv.Post(R"(/admin/clients/([A-Za-z0-9_-]+))", method_not_allowed_admin_clients_client_id);
        srv.Put(R"(/admin/clients/([A-Za-z0-9_-]+))", method_not_allowed_admin_clients_client_id);
        srv.Delete(R"(/admin/clients/([A-Za-z0-9_-]+))", method_not_allowed_admin_clients_client_id);
        srv.Options(R"(/admin/clients/([A-Za-z0-9_-]+))", method_not_allowed_admin_clients_client_id);

        // ! PATCH /admin/clients/{client_id}

        // GET /admin/clients/{client_id}

        srv.Get(R"(/admin/clients/([A-Za-z0-9_-]+))", [&](const httplib::Request& req, httplib::Response& res) {
            get_admin_clients_client_id(req, res, mongoDB);
        });

        // ! GET /admin/clients/{client_id}

        // ! /admin/clients/{client_id}

        // /admin/clients/{client_id}/client-secret

        // POST /admin/clients/{client_id}/client-secret

        srv.Post(R"(/admin/clients/([A-Za-z0-9_-]+)/client-secret)", [&](const httplib::Request& req, httplib::Response& res) {
            post_admin_clients_client_id_client_secret(req, res, mongoDB);
        });

        srv.Get(R"(/admin/clients/([A-Za-z0-9_-]+)/client-secret)", method_not_allowed_admin_clients_client_id_client_secret);
        srv.Put(R"(/admin/clients/([A-Za-z0-9_-]+)/client-secret)", method_not_allowed_admin_clients_client_id_client_secret);
        srv.Delete(R"(/admin/clients/([A-Za-z0-9_-]+)/client-secret)", method_not_allowed_admin_clients_client_id_client_secret);
        srv.Patch(R"(/admin/clients/([A-Za-z0-9_-]+)/client-secret)", method_not_allowed_admin_clients_client_id_client_secret);
        srv.Options(R"(/admin/clients/([A-Za-z0-9_-]+)/client-secret)", method_not_allowed_admin_clients_client_id_client_secret);

        // ! POST /admin/clients/{client_id}/client-secret

        // ! /admin/clients/{client_id}/client-secret

        // /users/me/logout

        // POST /users/me/logout

        srv.Post("/users/me/logout", [&](const httplib::Request& req, httplib::Response& res) {
            post_users_me_logout(req, res, mongoDB);
        });
        srv.Get("/users/me/logout", method_not_allowed_users_me_logout);
        srv.Put("/users/me/logout", method_not_allowed_users_me_logout);
        srv.Delete("/users/me/logout", method_not_allowed_users_me_logout);
        srv.Patch("/users/me/logout", method_not_allowed_users_me_logout);
        srv.Options("/users/me/logout", method_not_allowed_users_me_logout);

        // ! POST /users/me/logout

        // ! /users/me/logout

        // /users/me

        // GET /users/me

        srv.Get("/users/me", [&](const httplib::Request& req, httplib::Response& res) {
            get_users_me(req, res, mongoDB);
        });
        srv.Post("/users/me", method_not_allowed_users_me);
        srv.Put("/users/me", method_not_allowed_users_me);
        srv.Delete("/users/me", method_not_allowed_users_me);
        srv.Patch("/users/me", method_not_allowed_users_me);
        srv.Options("/users/me", method_not_allowed_users_me);

        // ! GET /users/me

        // ! /users/me

        // /users/{user_id}

        // GET /users/{user_id}

        srv.Get(R"(/users/([A-Za-z0-9_-]+))", [&](const httplib::Request& req, httplib::Response& res) {
            get_users_user_id(req, res, mongoDB);
        });
        srv.Post(R"(/users/([A-Za-z0-9_-]+))", method_not_allowed_users_user_id);
        srv.Put(R"(/users/([A-Za-z0-9_-]+))", method_not_allowed_users_user_id);
        srv.Delete(R"(/users/([A-Za-z0-9_-]+))", method_not_allowed_users_user_id);
        srv.Patch(R"(/users/([A-Za-z0-9_-]+))", method_not_allowed_users_user_id);
        srv.Options(R"(/users/([A-Za-z0-9_-]+))", method_not_allowed_users_user_id);

        // ! GET /users/{user_id}

        // ! /userd/{user_id}

        

        

    } // !server

    srv.listen("0.0.0.0", 8081);

    


   

    curl_global_cleanup();
    system("pause");
    return 0;
}