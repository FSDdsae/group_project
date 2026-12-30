#include "../include/login_client.h"
#include "../include/mongodb_handler.h"

std::string wrongSymbols = "$%^";

std::unique_ptr<Client> loginClient(std::string client_id) {
    if (client_id.empty()) { // empty check
        return nullptr;
    }

    if (!wrongSymbols.empty()) { // wrong symbols check
        for (size_t i = 0; i < client_id.length(); i++)
        {
            for (size_t j = 0; j < wrongSymbols.length(); j++)
            {
                if (client_id[i] == wrongSymbols[j]) {
                    return nullptr;
                }
            }
        }        
    }

    // future bd request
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