#pragma once
#include "key_utils.h"
#include "mongodb_handler.h"
#include <map>

std::map<std::string, std::string> getTokens(std::string client_id, std::string user_id, std::string resource, std::vector<std::string> scope, MongoDBHandler& db);