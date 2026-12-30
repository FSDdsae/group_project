#include "../include/login_client.h"
#include "../include/mongodb_handler.h"

std::string wrongSymbols = "$%^";

std::unique_ptr<Client> loginClient(std::string& client_id) {
    // empty check
    if (client_id.empty()) {
        return nullptr;
    }

    // wrong symbols check
    for (unsigned char c : client_id) {
        if (!(std::isalnum(c) || c == '-' || c == '_')) return nullptr;
    }

    // bd request
    MongoDBHandler mongoDBClients("mongodb://localhost:27017", "main", "clients");
    auto client = mongoDBClients.FindClientById(client_id); 

    // check is client exist
    if (!client) {
        return nullptr;
    }

    // check is client active
    if (!client->active) {
        return nullptr;
    }

    return client;
}