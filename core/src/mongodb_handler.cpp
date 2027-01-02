#include "../include/mongodb_handler.h"
#include "../include/key_utils.h"
#include <bsoncxx/builder/basic/document.hpp>
#include <bsoncxx/builder/basic/array.hpp>
#include <bsoncxx/builder/basic/kvp.hpp>
#include <bsoncxx/types.hpp>
#include <bsoncxx/types/bson_value/value.hpp>
#include <bsoncxx/json.hpp>

using bsoncxx::builder::basic::make_document;
using bsoncxx::builder::basic::kvp;

MongoDBHandler::MongoDBHandler(std::string mongoDBUri, std::string databaseName) {
    uri = mongocxx::uri(mongoDBUri);
    client = mongocxx::client(uri);
    db = client[databaseName];
}

void MongoDBHandler::EnsureIndexes() {
    auto users = db["users"];
    mongocxx::options::index u_opts;
    u_opts.unique(true);
    users.create_index(bsoncxx::builder::basic::make_document(bsoncxx::builder::basic::kvp("idp", 1), bsoncxx::builder::basic::kvp("idp_user_id", 1)), u_opts);

    auto clients = db["clients"];
    mongocxx::options::index c_opts;
    c_opts.unique(true);
    clients.create_index(bsoncxx::builder::basic::make_document(bsoncxx::builder::basic::kvp("client_id", 1)), c_opts);

    auto sessions = db["sessions"];
    mongocxx::options::index s_opts;
    s_opts.unique(true);
    sessions.create_index(bsoncxx::builder::basic::make_document(bsoncxx::builder::basic::kvp("token_hash", 1)), s_opts);

    auto keys = db["signing_keys"];
    mongocxx::options::index k_opts;
    k_opts.unique(true);
    keys.create_index(bsoncxx::builder::basic::make_document(bsoncxx::builder::basic::kvp("kid", 1)), k_opts);
}

// clients

// add client to DB
bool MongoDBHandler::AddClientToDB (const Client &client) {
    //using bsoncxx::builder::basic::kvp;
    auto coll = db["clients"];

    auto builder = bsoncxx::builder::basic::document{};

    // client_id (string)
    builder.append(kvp("client_id", client.client_id));

    // client_name (string)
    builder.append(kvp("client_name", client.client_name));
    
    // client_type (enum)
    builder.append(kvp("client_type", to_string_client_type(client.client_type)));
    
    // client_secret_hash (string / null)
    if (client.client_secret_hash != std::nullopt) {
        builder.append(kvp("client_secret_hash", *client.client_secret_hash));
    } else {
        builder.append(kvp("client_secret_hash", bsoncxx::types::b_null{}));
    }

    // description (string / null)
    if (client.description != std::nullopt) {
        builder.append(kvp("description", *client.description));
    } else {
        builder.append(kvp("description", bsoncxx::types::b_null{}));
    }

    // redirect_uris (array of string)
    {
        bsoncxx::builder::basic::array arr;
        for (const auto& u : client.redirect_uris) {
            arr.append(u);
        }
        builder.append(kvp("redirect_uris", arr.extract()));
    }

    // grant_types (array of enum -> array of string)
    {
        bsoncxx::builder::basic::array arr;
        for (auto& g : client.grant_types) {
            arr.append(to_string_grant_type(g));
        }
        builder.append(kvp("grant_types", arr.extract()));
    }

    // response_types (array of enum -> array of string)
    {
        bsoncxx::builder::basic::array arr;
        for (const auto& r : client.response_types) {
            arr.append(to_string_response_type(r));
        }
        builder.append(kvp("response_types", arr.extract()));
    }

    // allowed_scopes (array of string)
    {
        bsoncxx::builder::basic::array arr;
        for (const auto& s : client.allowed_scopes) {
            arr.append(s);
        }
        builder.append(kvp("allowed_scopes", arr.extract()));
    }

    // token_endpoint_auth_method (enum -> string)
    builder.append(kvp("token_endpoint_auth_method", 
        to_string_token_endpoint_auth_method(client.token_endpoint_auth_method)));

    // active (bool)
    builder.append(kvp("active", client.active));

    // created_at (datetime)
    builder.append(kvp("created_at", to_bdate(client.created_at)));

    // updated_at (datetime)
    builder.append(kvp("updated_at", to_bdate(client.updated_at)));

    try {
        coll.insert_one(builder.extract().view());
    } catch (const std::exception& e) {
        return false;
    }

    return true;
}

// find client by id
std::unique_ptr<Client> MongoDBHandler::FindClientById(std::string client_id) {
    auto coll = db["clients"];
    auto result = coll.find_one(make_document(kvp("client_id", client_id)));
    if (!result) return nullptr;

    auto view = result->view();
    auto client = std::make_unique<Client>();

    client->client_id = std::string(view["client_id"].get_string().value);
    client->client_name = std::string(view["client_name"].get_string().value);
    client->client_type = parse_client_type(std::string(view["client_type"].get_string().value));

    if (view["client_secret_hash"] && view["client_secret_hash"].type() != bsoncxx::type::k_null) {
        client->client_secret_hash = std::string(view["client_secret_hash"].get_string().value);
    }
    if (view["description"] && view["description"].type() != bsoncxx::type::k_null) {
        client->description = std::string(view["description"].get_string().value);
    }

    for (const auto& x : view["redirect_uris"].get_array().value) {
        client->redirect_uris.emplace_back(x.get_string().value);
    }
    for (const auto& x : view["allowed_scopes"].get_array().value) {
        client->allowed_scopes.emplace_back(x.get_string().value);
    }

    for (const auto& x : view["grant_types"].get_array().value) {
        client->grant_types.push_back(parse_grant_type(std::string(x.get_string().value)));
    }
    for (const auto& x : view["response_types"].get_array().value) {
        client->response_types.push_back(parse_response_type(std::string(x.get_string().value)));
    }

    client->token_endpoint_auth_method = parse_auth_method(std::string(view["token_endpoint_auth_method"].get_string().value));

    client->active = view["active"].get_bool().value;

    client->created_at = from_bdate(view["created_at"].get_date());
    client->updated_at = from_bdate(view["updated_at"].get_date());

    return client;
}

// get all clients
std::vector<Client> MongoDBHandler::GetAllClients() {
    auto coll = db["clients"];
    std::vector<Client> clients;

    auto cursor = coll.find({});
    for (const auto& doc : cursor) {
        Client c;
        c.client_id = std::string(doc["client_id"].get_string().value);
        c.client_name = std::string(doc["client_name"].get_string().value);
        c.client_type = parse_client_type(std::string(doc["client_type"].get_string().value));

        if (doc["client_secret_hash"] && doc["client_secret_hash"].type() != bsoncxx::type::k_null)
            c.client_secret_hash = std::string(doc["client_secret_hash"].get_string().value);
        if (doc["description"] && doc["description"].type() != bsoncxx::type::k_null)
            c.description = std::string(doc["description"].get_string().value);

        for (const auto& x : doc["redirect_uris"].get_array().value)
            c.redirect_uris.emplace_back(x.get_string().value);
        for (const auto& x : doc["grant_types"].get_array().value)
            c.grant_types.push_back(parse_grant_type(std::string(x.get_string().value)));
        for (const auto& x : doc["response_types"].get_array().value)
            c.response_types.push_back(parse_response_type(std::string(x.get_string().value)));
        for (const auto& x : doc["allowed_scopes"].get_array().value)
            c.allowed_scopes.emplace_back(x.get_string().value);

        c.token_endpoint_auth_method = parse_auth_method(
            std::string(doc["token_endpoint_auth_method"].get_string().value));
        c.active = doc["active"].get_bool().value;
        c.created_at = from_bdate(doc["created_at"].get_date());
        c.updated_at = from_bdate(doc["updated_at"].get_date());

        clients.push_back(std::move(c));
    }
    return clients;
}

// update client

bool MongoDBHandler::UpdateClientInDB(const std::string& client_id, const nlohmann::json& patch, std::chrono::system_clock::time_point updated_at) {
    auto coll = db["clients"];
    auto set_doc = bsoncxx::builder::basic::document{};

    if (patch.contains("client_name"))
        set_doc.append(kvp("client_name", patch["client_name"].get<std::string>()));

    if (patch.contains("description")) {
        if (patch["description"].is_null())
            set_doc.append(kvp("description", bsoncxx::types::b_null{}));
        else
            set_doc.append(kvp("description", patch["description"].get<std::string>()));
    }

    if (patch.contains("redirect_uris")) {
        bsoncxx::builder::basic::array arr;
        for (const auto& u : patch["redirect_uris"]) arr.append(u.get<std::string>());
        set_doc.append(kvp("redirect_uris", arr.extract()));
    }

    if (patch.contains("grant_types")) {
        bsoncxx::builder::basic::array arr;
        for (const auto& g : patch["grant_types"]) arr.append(g.get<std::string>());
        set_doc.append(kvp("grant_types", arr.extract()));
    }

    if (patch.contains("allowed_scopes")) {
        bsoncxx::builder::basic::array arr;
        for (const auto& s : patch["allowed_scopes"]) arr.append(s.get<std::string>());
        set_doc.append(kvp("allowed_scopes", arr.extract()));
    }

    if (patch.contains("active"))
        set_doc.append(kvp("active", patch["active"].get<bool>()));

    set_doc.append(kvp("updated_at", to_bdate(updated_at)));

    auto res = coll.update_one(
        make_document(kvp("client_id", client_id)),
        make_document(kvp("$set", set_doc.extract().view()))
    );
    return res && res->matched_count() > 0;
}

// ! update_client

// update_client_secret

bool MongoDBHandler::UpdateClientSecret(const std::string& client_id, const std::string& client_secret_hash, std::chrono::system_clock::time_point updated_at) {
    auto coll = db["clients"];
    auto res = coll.update_one(
        make_document(kvp("client_id", client_id)),
        make_document(kvp("$set", make_document(
            kvp("client_secret_hash", client_secret_hash),
            kvp("updated_at", to_bdate(updated_at))
        )))
    );
    return res && res->matched_count() > 0;
}

// !update_client_secret

// ! clients

// users

// add user to DB

bool MongoDBHandler::AddUserToDB (const User &user) {
    //using bsoncxx::builder::basic::kvp;
    auto coll = db["users"];

    auto builder = bsoncxx::builder::basic::document{};

    // user_id (string)
    builder.append(kvp("user_id", user.user_id));

    // idp_user_id (string)
    builder.append(kvp("idp_user_id", user.idp_user_id));
    
    // idp (enum)
    builder.append(kvp("idp", to_string_idp(user.idp)));

    builder.append(kvp("display_name", user.display_name));
    
    // system_role (enum)
    builder.append(kvp("system_role", to_string_system_role(user.system_role)));

    // active (bool)
    builder.append(kvp("active", user.active));

    // created_at (datetime)
    builder.append(kvp("created_at", to_bdate(user.created_at)));

    // updated_at (datetime)
    builder.append(kvp("updated_at", to_bdate(user.updated_at)));

    try {
        coll.insert_one(builder.extract().view());
    } catch (const std::exception& e) {
        return false;
    }

    return true;
}

// ! add user to DB

// find user by id

std::unique_ptr<User> MongoDBHandler::FindUserById(std::string user_id) {
    auto coll = db["users"];
    auto result = coll.find_one(make_document(kvp("user_id", user_id)));
    if (!result) return nullptr;

    auto view = result->view();
    auto user = std::make_unique<User>();

    user->user_id = std::string(view["user_id"].get_string().value);
    user->display_name = std::string(view["display_name"].get_string().value);
    user->idp_user_id = std::string(view["idp_user_id"].get_string().value);
    user->idp = parse_idp(std::string(view["idp"].get_string().value));
    user->system_role = parse_system_role(std::string(view["system_role"].get_string().value));
    user->active = view["active"].get_bool().value;
    user->created_at = from_bdate(view["created_at"].get_date());
    user->updated_at = from_bdate(view["updated_at"].get_date());

    return user;
}

// ! find user by id

// get all users

std::vector<User> MongoDBHandler::GetAllUsers() {
    auto coll = db["users"];
    std::vector<User> users;

    auto cursor = coll.find({});
    for (const auto& doc : cursor) {
        User u;
        u.user_id = std::string(doc["user_id"].get_string().value);
        u.idp = parse_idp(std::string(doc["idp"].get_string().value));
        u.idp_user_id = std::string(doc["idp_user_id"].get_string().value);
        u.display_name = std::string(doc["display_name"].get_string().value);
        u.system_role = parse_system_role(std::string(doc["system_role"].get_string().value));
        u.active = doc["active"].get_bool().value;
        u.created_at = from_bdate(doc["created_at"].get_date());
        u.updated_at = from_bdate(doc["updated_at"].get_date());

        users.push_back(std::move(u));
    }
    return users;
}

// ! get all users

// find user by idp user id

std::optional<std::string> MongoDBHandler::FindUserIdByIdpUserId(Idp idp, const std::string& idp_user_id) {
    auto coll = db["users"];
    auto result = coll.find_one(make_document(
        kvp("idp", to_string_idp(idp)),
        kvp("idp_user_id", idp_user_id)
    ));
    if (!result) return std::nullopt;

    auto view = result->view();
    if (!view["user_id"] || view["user_id"].type() != bsoncxx::type::k_string)
        return std::nullopt;

    return std::string(view["user_id"].get_string().value);
}

// ! // find user by idp user id

// update user in db

bool MongoDBHandler::UpdateUserInDB(const std::string& user_id, const nlohmann::json& patch, std::chrono::system_clock::time_point updated_at) {
    auto coll = db["users"];
    auto set_doc = bsoncxx::builder::basic::document{};

    if (patch.contains("active"))
        set_doc.append(kvp("active", patch["active"].get<bool>()));

    if (patch.contains("system_role"))
        set_doc.append(kvp("system_role", patch["system_role"].get<std::string>()));

    if (patch.contains("display_name"))
        set_doc.append(kvp("display_name", patch["display_name"].get<std::string>()));

    set_doc.append(kvp("updated_at", to_bdate(updated_at)));

    auto res = coll.update_one(
        make_document(kvp("user_id", user_id)),
        make_document(kvp("$set", set_doc.extract().view()))
    );
    return res && res->matched_count() > 0;
}

// ! update user in db

// ! users

// signing_keys

// get key
Key MongoDBHandler::GetActiveSigningKey() {
    auto coll = db["signing_keys"];

    auto result = coll.find_one(make_document(kvp("is_active", true)));

    if (result) {
        auto view = result->view();
        Key key;
        key.kid = std::string(view["kid"].get_string().value);
        key.algorithm = parse_algorithm(std::string(view["algorithm"].get_string().value));
        key.private_key = std::string(view["private_key"].get_string().value);
        key.public_key = std::string(view["public_key"].get_string().value);
        key.is_active = view["is_active"].get_bool().value;
        key.created_at = from_bdate(view["created_at"].get_date());

        if (view["deactivated_at"] && view["deactivated_at"].type() != bsoncxx::type::k_null) {
            key.deactivated_at = from_bdate(view["deactivated_at"].get_date());
        }
        
        return key;
    } 

    auto kp = generate_rsa_keypair();
    Key key;
    key.kid = generate_kid();
    key.algorithm = Algorithm::RS256;
    key.private_key = kp.private_pem;
    key.public_key = kp.public_pem;
    key.is_active = true;
    key.created_at = std::chrono::system_clock::now();
    key.deactivated_at = std::nullopt;

    // save key to bd
    auto builder = bsoncxx::builder::basic::document{};
    builder.append(kvp("kid", key.kid));
    builder.append(kvp("algorithm", to_string_algorithm(key.algorithm)));
    builder.append(kvp("private_key", key.private_key));
    builder.append(kvp("public_key", key.public_key));
    builder.append(kvp("is_active", key.is_active));
    builder.append(kvp("created_at", to_bdate(key.created_at)));
    builder.append(kvp("deactivated_at", bsoncxx::types::b_null{}));

    coll.insert_one(builder.extract().view());
    return key;
}

// get all keys
std::vector<Key> MongoDBHandler::GetAllSigningKeys() {
    auto coll = db["signing_keys"];
    std::vector<Key> keys;

    auto cursor = coll.find({});
    for (const auto& doc : cursor) {
        Key key;
        key.kid = std::string(doc["kid"].get_string().value);
        key.algorithm = parse_algorithm(std::string(doc["algorithm"].get_string().value));
        key.public_key = std::string(doc["public_key"].get_string().value);
        key.is_active = doc["is_active"].get_bool().value;
        key.created_at = from_bdate(doc["created_at"].get_date());

        if (doc["deactivated_at"] && doc["deactivated_at"].type() != bsoncxx::type::k_null) {
            key.deactivated_at = from_bdate(doc["deactivated_at"].get_date());
        }
        keys.push_back(std::move(key));
    }
    return keys;
}

// ! signing_keys

// sessions

bool MongoDBHandler::AddSession(const ClientSession& s) {
    auto coll = db["sessions"];
    auto builder = bsoncxx::builder::basic::document{};
    builder.append(kvp("token_hash", s.token_hash));
    builder.append(kvp("client_id", s.client_id));
    builder.append(kvp("user_id", s.user_id));
    builder.append(kvp("resource", s.resource));

    bsoncxx::builder::basic::array scope_arr;
    for (const auto& sc : s.scope) scope_arr.append(sc);
    builder.append(kvp("scope", scope_arr.extract()));

    builder.append(kvp("created_at", to_bdate(s.created_at)));
    builder.append(kvp("expires_at", to_bdate(s.expires_at)));

    coll.insert_one(builder.extract().view());
    return true;
}

std::optional<ClientSession> MongoDBHandler::FindSessionByTokenHash(const std::string& token_hash) {
    auto coll = db["sessions"];
    auto doc = coll.find_one(make_document(kvp("token_hash", token_hash)));
    if (!doc) return std::nullopt;

    auto v = doc->view();
    ClientSession s;
    s.token_hash = std::string(v["token_hash"].get_string().value);
    s.client_id  = std::string(v["client_id"].get_string().value);
    s.user_id    = std::string(v["user_id"].get_string().value);
    s.resource   = std::string(v["resource"].get_string().value);

    for (const auto& x : v["scope"].get_array().value) {
        s.scope.emplace_back(x.get_string().value);
    }

    s.created_at = from_bdate(v["created_at"].get_date());
    s.expires_at = from_bdate(v["expires_at"].get_date());
    return s;
}

bool MongoDBHandler::UpdateSessionToken(const std::string& old_hash, const std::string& new_hash, std::chrono::system_clock::time_point new_expires_at) {
    auto coll = db["sessions"];
    auto res = coll.update_one(
        make_document(kvp("token_hash", old_hash)),
        make_document(kvp("$set", make_document(
            kvp("token_hash", new_hash),
            kvp("expires_at", to_bdate(new_expires_at))
        )))
    );
    return res && res->modified_count() > 0;
}

bool MongoDBHandler::DeleteSession(const std::string& token_hash) {
    auto coll = db["sessions"];
    auto res = coll.delete_one(make_document(kvp("token_hash", token_hash)));
    return res && res->deleted_count() > 0;
}

long long MongoDBHandler::DeleteSessionsByUserId(const std::string& user_id) {
    auto coll = db["sessions"];
    auto res = coll.delete_many(make_document(kvp("user_id", user_id)));
    return res ? res->deleted_count() : 0;
}

// ! sessions