#include "../include/user_service.h"
#include "../include/key_utils.h"
#include <chrono>

std::optional<std::string> create_or_get_user(const std::string& idp_str, const std::string& idp_user_id, MongoDBHandler& db)
{
    Idp idp = parse_idp(idp_str); // "yandex" / "github"

    // 1. Проверяем, есть ли уже пользователь с такой парой (idp, idp_user_id)
    auto existing = db.FindUserIdByIdpUserId(idp, idp_user_id);
    if (existing) {
        return existing; // пользователь уже существует — возвращаем его user_id
    }

    // 2. Генерируем user_id — 32 байта Base64URL без padding
    User user;
    user.user_id = generate_random_base64url(32);
    user.idp = idp;
    user.idp_user_id = idp_user_id;
    user.display_name = "user_" + generate_random_base64url(4); // пустое или случайное — по желанию
    user.system_role = SystemRole::user;
    user.active = true;
    user.created_at = std::chrono::system_clock::now();
    user.updated_at = user.created_at;

    // 3. Пытаемся вставить
    try {
        if (db.AddUserToDB(user)) {
            // 4. Возвращаем user_id
            return user.user_id;
        }
    } catch (const std::exception&) {
        // Вставка не прошла — возможно, пользователя успели создать параллельно
    }

    // 3. Вставка не прошла — ищем существующего и возвращаем его user_id
    auto again = db.FindUserIdByIdpUserId(idp, idp_user_id);
    if (again) {
        return again;
    }

    // Не удалось ни создать, ни найти — ошибка
    return std::nullopt;
}