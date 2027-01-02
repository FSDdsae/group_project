#pragma once
#include <string>
#include <optional>
#include <vector>
#include "client.h"
#include "client_session.h"
#include "user.h"
#include "key.h"
#include <nlohmann/json.hpp>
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
    void EnsureIndexes();

    // clients
    bool AddClientToDB(const Client &client);
    std::vector<Client> GetAllClients();
    std::unique_ptr<Client> FindClientById(std::string client_id);
    bool UpdateClientInDB(const std::string& client_id, const nlohmann::json& patch, std::chrono::system_clock::time_point updated_at);
    bool UpdateClientSecret(const std::string& client_id, const std::string& client_secret_hash, std::chrono::system_clock::time_point updated_at);
    // !clients

    // users
    bool AddUserToDB (const User &user);
    std::vector<User> GetAllUsers();
    std::unique_ptr<User> FindUserById(std::string user_id);
    std::optional<std::string> FindUserIdByIdpUserId(Idp idp, const std::string& idp_user_id);
    bool UpdateUserInDB(const std::string& user_id, const nlohmann::json& patch, std::chrono::system_clock::time_point updated_at);
    // !users

    // signing_keys
    Key GetActiveSigningKey();
    std::vector<Key> GetAllSigningKeys();
    // !signing_keys

    // sessions
    bool AddSession(const ClientSession& session);
    std::optional<ClientSession> FindSessionByTokenHash(const std::string& token_hash);
    bool UpdateSessionToken(const std::string& old_hash, const std::string& new_hash, std::chrono::system_clock::time_point new_expires_at);
    bool DeleteSession(const std::string& token_hash);
    long long DeleteSessionsByUserId(const std::string& user_id);
    // !sessions

    mongocxx::uri getMongoDBUri();
    mongocxx::database getDatabaseName();
    mongocxx::client getClient();
};
