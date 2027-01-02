#include "mongodb_handler.h"
#include <optional>
#include <string>

std::optional<std::string> create_or_get_user(const std::string& idp_str, const std::string& idp_user_id, MongoDBHandler& db);