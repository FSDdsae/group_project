#pragma once
#include "auth_request.h"
#include "user_auth.h"
#include "auth_code.h"

#include <unordered_map>
#include <mutex>
#include <optional>
#include <string>
#include <chrono>

class AuthCodeFlowService {
    struct Entry {
        std::string value;
        std::chrono::system_clock::time_point expires_at;
    };

    std::unordered_map<std::string, Entry> map_;
    std::mutex mtx_;

    static constexpr int TTL_SECONDS = 300; // 5 минут

    bool is_expired(const Entry& e) const {
        return std::chrono::system_clock::now() >= e.expires_at;
    }

    bool set_raw(const std::string& key, const std::string& value);
    std::optional<std::string> get_raw(const std::string& key);
    bool del_raw(const std::string& key);

public:
    AuthCodeFlowService() = default;

    // AuthRequest
    bool saveAuthRequest(const std::string& client_id,
                         const std::string& state,
                         const AuthRequest& ar);
    std::optional<AuthRequest> getAuthRequest(const std::string& client_id,
                                              const std::string& state);
    bool deleteAuthRequest(const std::string& client_id,
                           const std::string& state);

    // UserAuth (IdP)
    bool saveUserAuth(const std::string& idp,
                      const std::string& idp_client_id,
                      const UserAuth& ua);
    std::optional<UserAuth> getUserAuth(const std::string& idp,
                                        const std::string& idp_client_id,
                                        const std::string& state);
    bool deleteUserAuth(const std::string& idp,
                        const std::string& idp_client_id,
                        const std::string& state);

    // Завершение authorize -> code
    std::optional<std::string> finishAuthorize(const std::string& client_id,
                                               const std::string& state,
                                               const AuthCode& ac);

    // AuthCode
    std::optional<AuthCode> getAuthCode(const std::string& client_id,
                                        const std::string& code);
    bool deleteAuthCode(const std::string& client_id,
                        const std::string& code);
};