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


int main() {
    curl_global_init(CURL_GLOBAL_DEFAULT);
    mongocxx::instance instance;
    // MongoDBHandler mongoDBClients("mongodb://localhost:27017", "main", "clients");
    MongoDBHandler mongoDB("mongodb://localhost:27017", "main");

    // User user;

    // user.active = true;
    // user.created_at = std::chrono::system_clock::now();
    // user.display_name = "asd";
    // user.idp = Idp::github;
    // user.idp_user_id = "dsa";
    // user.system_role = SystemRole::admin;
    // user.user_id = "ASFDS";

    // mongoDB.AddUserToDB(user);

    auto a = getTokens("asd", "dsa", AUTH_ISSUER, std::vector<std::string>{"admin:read:write"}, mongoDB);

    std::cout << a["access_token"] << '\n';

    httplib::Server srv;

    // /.well-known/oauth-authorization-server

    srv.Get("/.well-known/oauth-authorization-server", endpoint_handlers::get_well_known);

    // !/.well-known/oauth-authorization-server

    // /oauth2/jwks

    srv.Get("/oauth2/jwks", [&](const httplib::Request& req, httplib::Response& res) {
        endpoint_handlers::get_oauth2_jwks(req, res, mongoDB);
    });

    srv.Options("/oauth2/jwks", endpoint_handlers::options_oauth2_jwks);

    // for POST/PUT/DELETE/PATCH:
    srv.Post("/oauth2/jwks", endpoint_handlers::post_oauth2_jwks);
    srv.Put("/oauth2/jwks", endpoint_handlers::put_oauth2_jwks);
    srv.Delete("/oauth2/jwks", endpoint_handlers::delete_oauth2_jwks);

    // !/oauth2/jwks

    // /admin/clients

    srv.Get(R"(/admin/clients/([A-Za-z0-9_-]+))", [&](const httplib::Request& req, httplib::Response& res) {
        endpoint_handlers::get_admin_clients_client_id(req, res, mongoDB);
    });

    srv.Post(R"(/admin/clients/([A-Za-z0-9_-]+))", endpoint_handlers::method_not_allowed_get);
    srv.Put(R"(/admin/clients/([A-Za-z0-9_-]+))", endpoint_handlers::method_not_allowed_get);
    srv.Delete(R"(/admin/clients/([A-Za-z0-9_-]+))", endpoint_handlers::method_not_allowed_get);
    srv.Options(R"(/admin/clients/([A-Za-z0-9_-]+))", endpoint_handlers::method_not_allowed_get);

    srv.Post("/admin/clients", [&](const httplib::Request& req, httplib::Response& res) {
        endpoint_handlers::post_admin_clients(req, res, mongoDB);
    });

    srv.Get("/admin/clients", [&](const httplib::Request& req, httplib::Response& res) {
        endpoint_handlers::get_admin_clients(req, res, mongoDB);
    });
    srv.Put("/admin/clients", endpoint_handlers::method_not_allowed);
    srv.Delete("/admin/clients", endpoint_handlers::method_not_allowed);
    srv.Options("/admin/clients", endpoint_handlers::method_not_allowed);

    // !/admin/clients

    srv.listen("0.0.0.0", 8081);

    


   

    curl_global_cleanup();
    system("pause");
    return 0;
}