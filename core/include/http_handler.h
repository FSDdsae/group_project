#pragma once
#include <curl/curl.h>
#include <string>
#include <optional>

static size_t write_callback(char* ptr, size_t size, size_t nmemb, void* userdata);

struct HttpResponse {
    long status_code = 0;
    std::string content_type;
    std::string body;
};

std::optional<HttpResponse> http_get(const std::string& url);