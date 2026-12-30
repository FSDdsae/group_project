#pragma once

#include "client.h"
#include <string>
#include <memory>

std::unique_ptr<Client> resolveClient(std::string& url);