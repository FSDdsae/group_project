#include "../include/key_utils.h"
#include <vector>
#include <sstream>
#include <iomanip>

KeyPairPem generate_rsa_keypair() {
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048);

    EVP_PKEY* pkey = nullptr;
    EVP_PKEY_keygen(ctx, &pkey);
    EVP_PKEY_CTX_free(ctx);

    BIO* priv = BIO_new(BIO_s_mem());
    PEM_write_bio_PrivateKey(priv, pkey, nullptr, nullptr, 0, nullptr, nullptr);

    BIO* pub = BIO_new(BIO_s_mem());
    PEM_write_bio_PUBKEY(pub, pkey);

    char* p = nullptr;
    long plen = BIO_get_mem_data(priv, &p);
    std::string private_pem(p, plen);

    char* q = nullptr;
    long qlen = BIO_get_mem_data(pub, &q);
    std::string public_pem(q, qlen);

    BIO_free(priv);
    BIO_free(pub);
    EVP_PKEY_free(pkey);

    return {private_pem, public_pem};
}

std::string base64url_encode(const unsigned char* data, size_t len) {
    static const char* tbl =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    out.reserve((len * 4 + 2) / 3);
    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = data[i] << 16;
        if (i + 1 < len) v |= data[i + 1] << 8;
        if (i + 2 < len) v |= data[i + 2];
        out.push_back(tbl[(v >> 18) & 63]);
        out.push_back(tbl[(v >> 12) & 63]);
        if (i + 1 < len) out.push_back(tbl[(v >> 6) & 63]);
        if (i + 2 < len) out.push_back(tbl[v & 63]);
    }
    return out;
}

std::string generate_random_base64url(size_t bytes) {
    std::vector<unsigned char> buf(bytes);
    RAND_bytes(buf.data(), static_cast<int>(bytes));
    return base64url_encode(buf.data(), bytes);
}

std::string sha256_hex(const std::string& input) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(input.data()), input.size(), hash);
    std::ostringstream oss;
    for (unsigned char c : hash) {
        oss << std::hex << std::setw(2) << std::setfill('0') << (int)c;
    }
    return oss.str();
}

std::string generate_kid() {
    unsigned char buf[16];
    RAND_bytes(buf, sizeof(buf));
    return base64url_encode(buf, sizeof(buf)); // 22 symbols
}

// JWK

static std::string bn_to_base64url(const BIGNUM* bn) {
    int len = BN_num_bytes(bn);
    std::vector<unsigned char> buf(len);
    BN_bn2bin(bn, buf.data());
    return base64url_encode(buf.data(), buf.size());
}

bool public_pem_to_jwk_n_e(const std::string& pem, std::string& n_b64u, std::string& e_b64u)
{
    BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
    if (!bio) return false;

    EVP_PKEY* pkey = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!pkey) return false;

    if (EVP_PKEY_base_id(pkey) != EVP_PKEY_RSA) {
        EVP_PKEY_free(pkey);
        return false;
    }

    const RSA* rsa = EVP_PKEY_get0_RSA(pkey);
    if (!rsa) {
        EVP_PKEY_free(pkey);
        return false;
    }

    const BIGNUM* n = nullptr;
    const BIGNUM* e = nullptr;
    RSA_get0_key(rsa, &n, &e, nullptr);
    if (!n || !e) {
        EVP_PKEY_free(pkey);
        return false;
    }

    n_b64u = bn_to_base64url(n);
    e_b64u = bn_to_base64url(e);

    EVP_PKEY_free(pkey);
    return true;
}