#pragma once

#include "client.h"
#include <memory>

std::unique_ptr<Client> cimdClient(std::string& url);