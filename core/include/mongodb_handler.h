#pragma once
#include <string>
#include <optional>
#include <vector>
#include "client.h"
#include "client_session.h"
#include "user.h"
#include "key.h"
#include <mongocxx/client.hpp>
#include <mongocxx/database.hpp>
#include <mongocxx/uri.hpp>
#include <mongocxx/instance.hpp>


class MongoDBHandler {
    mongocxx::uri uri;
    mongocxx::client client;
    mongocxx::database db;
    public:
    MongoDBHandler(std::string mongoDBUri, std::string databaseName);
    bool AddClientToDB(const Client &client);
    bool AddUserToDB (const User &user);
    std::unique_ptr<Client> FindClientById(std::string client_id);
    std::unique_ptr<User> FindUserById(std::string user_id);
    Key GetActiveSigningKey();
    std::vector<Key> GetAllSigningKeys();
    mongocxx::uri getMongoDBUri();
    mongocxx::database getDatabaseName();
    mongocxx::client getClient();
    bool AddSession(const ClientSession& session);
    std::vector<Client> GetAllClients();
    std::optional<ClientSession> FindSessionByTokenHash(const std::string& token_hash);
    bool UpdateSessionToken(const std::string& old_hash, const std::string& new_hash, std::chrono::system_clock::time_point new_expires_at);
    bool DeleteSession(const std::string& token_hash);
};
