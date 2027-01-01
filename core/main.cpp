#include <iostream>
#include <httplib.h>
#include "include/mongodb_handler.h"
#include "include/resolve_client.h"
#include "include/http_handler.h"
#include "include/get_tokens.h"
#include "include/device_flow_service.h"
#include "include/auth_code_flow.h"
#include "include/metadata.h"


int main() {
    curl_global_init(CURL_GLOBAL_DEFAULT);
    mongocxx::instance instance;
    // MongoDBHandler mongoDBClients("mongodb://localhost:27017", "main", "clients");
    MongoDBHandler mongoDB("mongodb://localhost:27017", "main");


    httplib::Server svr;

    svr.Get("/.well-known/oauth-authorization-server", [](const httplib::Request&, httplib::Response& res) {
        auto j = buildAuthServerMetadata();
        res.set_content(j.dump(2), "application/json");
    });

    svr.listen("0.0.0.0", 8080);

    


   

    curl_global_cleanup();
    system("pause");
    return 0;
}