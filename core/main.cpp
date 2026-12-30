#include <iostream>
#include "include/mongodb_handler.h"


int main() {
    mongocxx::instance instance;
    MongoDBHandler mongoDBClients("mongodb://localhost:27017", "main", "clients");

    // Client client;
    // client.client_id = "1";
    // client.client_name = "asd";
    // client.client_type = ClientType::confidential;
    // client.client_secret_hash = "123";
    // client.description = "asdsaasdsaasdasdas";
    // client.redirect_uris = std::vector<std::string>{"https://127.0.0.1", "http://localhost"};
    // client.grant_types = std::vector<GrantTypes>{GrantTypes::authorizationCode, GrantTypes::deviceCode};
    // client.response_types = std::vector<ResponseTypes>{ResponseTypes::code};
    // client.allowed_scopes = std::vector<std::string>{"admin:read:write", "core:read:write"};
    // client.token_endpoint_auth_method = TokenEndpointAuthMethod::client_secret_post;
    // client.active = true;
    // client.created_at = std::chrono::system_clock::time_point{};
    // client.updated_at = std::chrono::system_clock::time_point{};

    // try {
    //     mongoDBClients.AddClientToDB(client);
    //     std::cout << "Added!\n";
    // } catch (const std::exception& e) {
        
    // }

    // mongoDBClients.AddClientToDB(client);

    // auto client = mongoDB.FindClientById("1");

    auto client2 = mongoDBClients.FindClientById("1");

    std::cout << client2->client_name << '\t' << client2->client_id;

    system("pause");
    return 0;
}