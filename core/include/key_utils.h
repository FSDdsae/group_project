#pragma once
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/rand.h>
#include <string>

struct KeyPairPem {
    std::string private_pem;
    std::string public_pem;
};

KeyPairPem generate_rsa_keypair();

static std::string base64url_encode(const unsigned char* data, size_t len);

std::string generate_kid();