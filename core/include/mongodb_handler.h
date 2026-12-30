#pragma once
#include <string>
#include "client.h"
#include <mongocxx/client.hpp>
#include <mongocxx/database.hpp>
#include <mongocxx/uri.hpp>
#include <mongocxx/instance.hpp>


// namespace mongodb
// {
    
class MongoDBHandler {
        //std::string mongoDBUri = "mongodb://localhost:27017";
        //std::string databaseName = "main";
        std::string collectionName; // = "clients";
        mongocxx::uri uri;
        mongocxx::client client;
        mongocxx::database db;
        mongocxx::collection coll;
        public:
        MongoDBHandler(std::string mongoDBUri, std::string databaseName, std::string collectionName);
        bool AddClientToDB(const Client &client);
        std::unique_ptr<Client> FindClientById(std::string client_id);
        mongocxx::uri getMongoDBUri();
        mongocxx::database getDatabaseName();
        mongocxx::client getClient();
    };
//} // namespace mongodb
