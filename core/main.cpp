#include <iostream>
#include "include/mongodb_handler.h"
#include "include/resolve_client.h"
#include "include/http_handler.h"


int main() {
    curl_global_init(CURL_GLOBAL_DEFAULT);
    mongocxx::instance instance;
    // MongoDBHandler mongoDBClients("mongodb://localhost:27017", "main", "clients");
    MongoDBHandler mongoDBKeys("mongodb://localhost:27017", "main", "signing_keys");

    


    std::string url = "https://";
    resolveClient(url);
    
    Key key;

    key = mongoDBKeys.GetActiveSigningKey();

    std::cout << key.kid << "\t" << key.created_at;

    curl_global_cleanup();
    system("pause");
    return 0;
}