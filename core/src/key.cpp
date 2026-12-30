#include "../include/key.h"

std::string to_string_algorithm(const Algorithm& algorithm) {
    switch (algorithm)
    {
    case Algorithm::RS256: return "RS256";
    default: return "";
    }
}

Algorithm parse_algorithm(const std::string& s) {
    if (s == "RS256") return Algorithm::RS256;
}