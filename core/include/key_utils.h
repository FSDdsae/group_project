#pragma once
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/bn.h>
#include <openssl/bio.h>
#include <string>

struct KeyPairPem {
    std::string private_pem;
    std::string public_pem;
};

KeyPairPem generate_rsa_keypair();

std::string base64url_encode(const unsigned char* data, size_t len);

// 32 bits for refresh, 16 for kid
std::string generate_random_base64url(size_t bytes);

// for token_hash
std::string sha256_hex(const std::string& input);

std::string generate_kid();

// JWK

static std::string bn_to_base64url(const BIGNUM* bn);

bool public_pem_to_jwk_n_e(const std::string& pem, std::string& n_b64u, std::string& e_b64u);
