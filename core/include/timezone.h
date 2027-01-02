#pragma once
#include <chrono>
#include <string>

std::string to_iso8601(std::chrono::system_clock::time_point tp);