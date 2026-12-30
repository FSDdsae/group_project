#include "../include/cimd_client.h"

std::unique_ptr<Client> cimdClient(std::string url) {
    // 1
    if (url.compare("https://") < 0) {
        return nullptr;
    } 

    // 2
    if (url.find("#") != -1) {
        return nullptr;
    }

    // 4
    if (url.find("?") != -1) {
        return nullptr;
    }


}