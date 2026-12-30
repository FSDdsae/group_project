#include "../include/resolve_client.h"
#include "../include/login_client.h"
#include "../include/cimd_client.h"
#include <ada.h>

std::unique_ptr<Client> resolveClient(std::string& url) {
    auto parsedURL = ada::parse<ada::url_aggregator>(url);
    
    // is url valid and protocol https
    if (parsedURL && parsedURL->get_protocol() == "https:") {
        return cimdClient(url);
    }

    return loginClient(url);
}