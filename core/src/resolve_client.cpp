#include "../include/resolve_client.h"
#include "../include/login_client.h"
#include "../include/cimd_client.h"

std::unique_ptr<Client> resolveClient(std::string url) {
    if (url.compare("https://") < 0) {
        return loginClient(url);
    }
    return cimdClient(url);
}