#pragma once

#include "client.h"
#include <memory>
#include <string>

std::unique_ptr<Client> loginClient(std::string& client_id);