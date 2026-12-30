#include "../include/mongodb_handler.h"
#include <bsoncxx/builder/basic/document.hpp>
#include <bsoncxx/builder/basic/array.hpp>
#include <bsoncxx/builder/basic/kvp.hpp>
#include <bsoncxx/types.hpp>
#include <bsoncxx/types/bson_value/value.hpp>
#include <bsoncxx/json.hpp>

using bsoncxx::builder::basic::make_document;
using bsoncxx::builder::basic::kvp;

// NLOHMANN_JSON_SERIALIZE_ENUM(GrantTypes, {
//     {GrantTypes::authorizationCode, "authorization_code"},
//     {GrantTypes::refreshToken, "refresh_token"},
//     {GrantTypes::deviceCode, "urn:ietf:params:oauth:grant-type:device_code"},
//     {GrantTypes::tokenExchange, "urn:ietf:params:oauth:grant-type:token-exchange"}
// })

// NLOHMANN_JSON_SERIALIZE_ENUM(ClientType, {
//     {ClientType::confidential, "confidential"},
//     {ClientType::Public, "Public"},
//     {ClientType::cimd, "cimd"}
// })

// NLOHMANN_JSON_SERIALIZE_ENUM(ResponseTypes, {
//     {ResponseTypes::code, "code"}
// })

// NLOHMANN_JSON_SERIALIZE_ENUM(TokenEndpointAuthMethod, {
//     {TokenEndpointAuthMethod::client_secret_post, "client_secret_post"},
//     {TokenEndpointAuthMethod::none, "none"}
// })


MongoDBHandler::MongoDBHandler(std::string mongoDBUri, std::string databaseName, std::string collectionName) {
    uri = mongocxx::uri(mongoDBUri);
    client = mongocxx::client(uri);
    db = client[databaseName];
    coll = db[collectionName];
}

namespace {
    std::string to_string_client_type(const ClientType& clientType) {
        switch (clientType)
        {
        case ClientType::confidential: return "confidential";
        case ClientType::Public: return "public";
        case ClientType::cimd: return "cimd";
        default: return "";
        }
    }

    std::string to_string_grant_type(const GrantTypes& grantType) {
        switch (grantType)
        {
        case GrantTypes::authorizationCode: return "authorization_code";
        case GrantTypes::deviceCode: return "device_code";
        case GrantTypes::refreshToken: return "refresh_token";
        case GrantTypes::tokenExchange: return "token_exchange";
        default: return "";
        }
    }

    std::string to_string_response_type(const ResponseTypes& responseType) {
        switch (responseType)
        {
        case ResponseTypes::code: return "сode";
        default: return "";
        }
    }

    std::string to_string_token_endpoint_auth_method(const TokenEndpointAuthMethod& token) {
        switch (token)
        {
        case TokenEndpointAuthMethod::client_secret_post: return "client_secret_post";
        case TokenEndpointAuthMethod::none: return "none";
        default: return "";
        }
    }

    // convert to datetime
    bsoncxx::types::b_date to_bdate(std::chrono::system_clock::time_point tp) {
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                    tp.time_since_epoch()).count();
        return bsoncxx::types::b_date{std::chrono::milliseconds{ms}};
    }

    ClientType parse_client_type(const std::string& s) {
        if (s == "confidential") return ClientType::confidential;
        if (s == "public")       return ClientType::Public;
        return ClientType::Public;
    }

    GrantTypes parse_grant_type(const std::string& s) {
        if (s == "authorization_code") return GrantTypes::authorizationCode;
        if (s == "refresh_token")      return GrantTypes::refreshToken;
        if (s == "urn:ietf:params:oauth:grant-type:device_code")
            return GrantTypes::deviceCode;
        if (s == "urn:ietf:params:oauth:grant-type:token-exchange")
            return GrantTypes::tokenExchange;
        return GrantTypes::authorizationCode;
    }

    ResponseTypes parse_response_type(const std::string& s) {
        if (s == "code" || s == "Code") return ResponseTypes::code;
        return ResponseTypes::code;
    }

    TokenEndpointAuthMethod parse_auth_method(const std::string& s) {
        if (s == "client_secret_post")
            return TokenEndpointAuthMethod::client_secret_post;
        return TokenEndpointAuthMethod::none;
    }

    std::chrono::system_clock::time_point from_bdate(const bsoncxx::types::b_date& d) {
        return std::chrono::system_clock::time_point{
            std::chrono::milliseconds{d.to_int64()}
        };
    }
}

// std::string MongoDBHandler::getMongoDBUri() {
//     return bsoncxx::to_string(uri);
// }
// mongocxx::database MongoDBHandler::getDatabaseName(std::string databaseName) {

// }
// mongocxx::client MongoDBHandler::getClient(std::string collectionName) {

// }

// add client to DB
bool MongoDBHandler::AddClientToDB (const Client &client) {
    //using bsoncxx::builder::basic::kvp;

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

    coll.insert_one(builder.extract().view());
    return true;
}

// find client by id AI
// std::unique_ptr<Client> MongoDBHandler::FindClientById(std::string client_id) {
//     using bsoncxx::builder::basic::kvp;
//     using bsoncxx::builder::basic::make_document;

//     mongocxx::collection collection = db[collectionName];

//     auto filter = make_document(kvp("client_id", client_id));
//     auto doc = collection.find_one(filter.view());
//     if (!doc) return nullptr;

//     auto c = std::make_unique<Client>();
//     auto v = doc->view();

//     c->client_id   = std::string(v["client_id"].get_string().value);
//     c->client_name = std::string(v["client_name"].get_string().value);
//     c->client_type = parse_client_type(std::string(v["client_type"].get_string().value));

//     if (v["client_secret_hash"] &&
//         v["client_secret_hash"].type() != bsoncxx::type::k_null) {
//         c->client_secret_hash = std::string(v["client_secret_hash"].get_string().value);
//     }

//     if (v["description"] &&
//         v["description"].type() != bsoncxx::type::k_null) {
//         c->description = std::string(v["description"].get_string().value);
//     }

//     for (const auto& x : v["redirect_uris"].get_array().value)
//         c->redirect_uris.emplace_back(x.get_string().value);

//     for (const auto& x : v["grant_types"].get_array().value)
//         c->grant_types.push_back(parse_grant_type(std::string(x.get_string().value)));

//     for (const auto& x : v["response_types"].get_array().value)
//         c->response_types.push_back(parse_response_type(std::string(x.get_string().value)));

//     for (const auto& x : v["allowed_scopes"].get_array().value)
//         c->allowed_scopes.emplace_back(x.get_string().value);

//     c->token_endpoint_auth_method = parse_auth_method(
//         std::string(v["token_endpoint_auth_method"].get_string().value));

//     c->active     = v["active"].get_bool().value;
//     c->created_at = from_bdate(v["created_at"].get_date());
//     c->updated_at = from_bdate(v["updated_at"].get_date());

//     return c;
// }

// find client by id
std::unique_ptr<Client> MongoDBHandler::FindClientById(std::string client_id) {
    // auto result = coll.find_one(make_document(kvp("_id", client_id)));
    // if (result) {
    //     nlohmann::json resultJSON = bsoncxx::to_json(*result);
    //     std::unique_ptr<Client> client = std::make_unique<Client>();
    //     client->client_id = resultJSON["_id"];
    //     client->client_name = resultJSON["client_name"];
    //     client->client_type = resultJSON["client_type"];

    //     if (resultJSON.contains("client_secret_hash") && !resultJSON["client_secret_hash"].is_null()) {
    //         client->client_secret_hash = resultJSON["client_secret_hash"].get<std::string>();
    //     }

    //     if (resultJSON.contains("description") && !resultJSON["description"].is_null()) {
    //         client->description = resultJSON["description"].get<std::string>();
    //     }

    //     client->redirect_uris = resultJSON["redirect_uris"].get<std::vector<std::string>>();
    //     client->grant_types = resultJSON["grant_types"].get<std::vector<GrantTypes>>();
    //     client->response_types = resultJSON["response_types"].get<std::vector<ResponseTypes>>();
    //     client->allowed_scopes = resultJSON["allowed_scopes"].get<std::vector<std::string>>();
    //     client->token_endpoint_auth_method = resultJSON["token_endpoint_auth_method"];
    //     client->active = resultJSON["active"];
    //     client->created_at = resultJSON["created_at"].get<std::chrono::system_clock::time_point>;
    //     client->updated_at = resultJSON["updated_at"].get<std::chrono::system_clock::time_point>;
    // }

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

