#pragma once
#include "client.h"
#include "auth_code_flow.h"
#include "mongodb_handler.h"
#include <httplib.h>
#include <nlohmann/json.hpp>
#include <string>

namespace endpoint_handlers {

// /.well-known/oauth-authorization-server

void get_well_known(const httplib::Request&, httplib::Response& res);

// !/.well-known/oauth-authorization-server

// /oauth2/jwks

void get_oauth2_jwks(const httplib::Request&, httplib::Response& res, MongoDBHandler& db);

void options_oauth2_jwks(const httplib::Request&, httplib::Response& res);

// for POST/PUT/DELETE/PATCH:
void post_oauth2_jwks(const httplib::Request&, httplib::Response& res);
void put_oauth2_jwks(const httplib::Request&, httplib::Response& res);
void delete_oauth2_jwks(const httplib::Request&, httplib::Response& res);

// !/oauth2/jwks

// /admin/clients

bool is_loopback_host(const std::string& host);

void bad_request(httplib::Response& res, const std::string& msg);

bool validateCreateClientBody(const nlohmann::json& j, Client& out, std::string& err);

void method_not_allowed_admin_clients(const httplib::Request&, httplib::Response& res);

void method_not_allowed_admin_clients_client_id_client_secret(const httplib::Request&, httplib::Response& res);

void method_not_allowed_admin_clients_client_id(const httplib::Request&, httplib::Response& res);

void method_not_allowed_users_me(const httplib::Request&, httplib::Response& res);

void method_not_allowed_users_user_id(const httplib::Request&, httplib::Response& res);

void method_not_allowed_users_me_logout(const httplib::Request&, httplib::Response& res);

void method_not_allowed_admin_users(const httplib::Request&, httplib::Response& res);

void method_not_allowed_admin_users_user_id(const httplib::Request&, httplib::Response& res);

void method_not_allowed_oauth2_authorize(const httplib::Request&, httplib::Response& res);

void post_admin_clients(const httplib::Request& req, httplib::Response& res, MongoDBHandler& db);

void post_admin_clients_client_id_client_secret(const httplib::Request& req, httplib::Response& res, MongoDBHandler& db);

void post_users_me_logout(const httplib::Request& req, httplib::Response& res, MongoDBHandler& db);

void get_admin_clients(const httplib::Request& req, httplib::Response& res, MongoDBHandler& db);

void get_admin_clients_client_id(const httplib::Request& req, httplib::Response& res, MongoDBHandler& db);

void get_users_me(const httplib::Request& req,  httplib::Response& res, MongoDBHandler& db);

void get_users_user_id(const httplib::Request& req, httplib::Response& res, MongoDBHandler& db);

void get_admin_users(const httplib::Request& req, httplib::Response& res, MongoDBHandler& db);

void get_admin_users_user_id(const httplib::Request& req, httplib::Response& res, MongoDBHandler& db);

void patch_admin_clients_client_id(const httplib::Request& req, httplib::Response& res, MongoDBHandler& db);

void patch_admin_users_user_id(const httplib::Request& req, httplib::Response& res, MongoDBHandler& db);

// ! /admin/clients

// /oauth2/authorize

void get_oauth2_authorize(const httplib::Request& req, httplib::Response& res, MongoDBHandler& db, AuthCodeFlowService& flow);

// ! /oauth2/authorize


}