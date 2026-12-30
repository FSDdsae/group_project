#pragma once
#include <string>
#include "client.h"
#include "key.h"
#include <mongocxx/client.hpp>
#include <mongocxx/database.hpp>
#include <mongocxx/uri.hpp>
#include <mongocxx/instance.hpp>


class MongoDBHandler {
        mongocxx::uri uri;
        mongocxx::client client;
        mongocxx::database db;
        mongocxx::collection coll;
        public:
        MongoDBHandler(std::string mongoDBUri, std::string databaseName, std::string collectionName);
        bool AddClientToDB(const Client &client);
        std::unique_ptr<Client> FindClientById(std::string client_id);
        Key GetActiveSigningKey();
        mongocxx::uri getMongoDBUri();
        mongocxx::database getDatabaseName();
        mongocxx::client getClient();
    };
