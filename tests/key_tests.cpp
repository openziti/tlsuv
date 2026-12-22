// Copyright (c) NetFoundry Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include <catch2/catch_all.hpp>
#include "fixtures.h"
#include "mock_keychain.h"
#include "p11.h"
#include "pem_der.h"
#include "util.h"

#include <cstring>
#include <iostream>
#include <tlsuv/tls_engine.h>

#define xstr(s) str__(s)
#define str__(s) #s

// the CSR of `key` is signed with `want`, not with `unwanted`, and (where a crypto
// library is available) its signature verifies against its own public key
static void check_csr_signature(tls_context *ctx, tlsuv_private_key_t key, Oid want, Oid unwanted) {
    if (ctx->generate_csr_to_pem == nullptr) {
        return; // this TLS backend does not generate CSRs
    }

    char *pem = nullptr;
    size_t pemlen = 0;
    REQUIRE(ctx->generate_csr_to_pem(key, &pem, &pemlen, "CN", "csr-test", NULL) == 0);
    std::string csr(pem, pemlen);
    free(pem);

    auto der = pem_der(csr);
    CHECK(der_has(der, want));
    CHECK_FALSE(der_has(der, unwanted));
#ifdef TEST_HAVE_OPENSSL_API
    CHECK(!verify_csr(csr).empty());
#endif
}

// The Windows key storage provider may not offer P-384 (some TPMs only do P-256):
// its keychain then generates a P-256 key and logs a warning. Every other keychain
// must generate P-384.
#ifdef _WIN32
static constexpr bool keychain_may_fall_back = true;
#else
static constexpr bool keychain_may_fall_back = false;
#endif

// the public key of `key` is on P-384
static bool is_p384(tlsuv_private_key_t key) {
    auto pub = key->pubkey(key);
    REQUIRE(pub != nullptr);

    char *pem = nullptr;
    size_t pemlen = 0;
    REQUIRE(pub->to_pem(pub, &pem, &pemlen) == 0);
    bool p384 = der_has(pem_der(std::string(pem, pemlen)), Oid::Secp384r1);
    free(pem);
    pub->free(pub);
    return p384;
}

TEST_CASE("generated key is P-384", "[key]") {
    tls_context *ctx = default_tls_context();

    tlsuv_private_key_t key = nullptr;
    REQUIRE(ctx->generate_key(&key) == 0);

    auto pub = key->pubkey(key);
    REQUIRE(pub != nullptr);
    char *pem = nullptr;
    size_t pemlen = 0;
    REQUIRE(pub->to_pem(pub, &pem, &pemlen) == 0);
    CHECK(der_has(pem_der(std::string(pem, pemlen)), Oid::Secp384r1));

    free(pem);
    pub->free(pub);
    key->free(key);
    ctx->free_ctx(ctx);
}

TEST_CASE("CSR of a generated key is signed with SHA-384", "[engine]") {
    tls_context *ctx = default_tls_context();
    if (ctx->generate_csr_to_pem == nullptr) {
        ctx->free_ctx(ctx);
        SKIP("TLS does not implement CSR generation");
    }

    tlsuv_private_key_t key = nullptr;
    REQUIRE(ctx->generate_key(&key) == 0);
    check_csr_signature(ctx, key, Oid::EcdsaSha384, Oid::EcdsaSha256);

    key->free(key);
    ctx->free_ctx(ctx);
}


#if defined(TEST_openssl) || defined(TEST_boringssl)
static constexpr bool can_generate_ed25519 = true;
#else
static constexpr bool can_generate_ed25519 = false;
#endif

static std::string pubkey_der(tlsuv_private_key_t key) {
    auto pub = key->pubkey(key);
    REQUIRE(pub != nullptr);
    char *pem = nullptr;
    size_t pemlen = 0;
    REQUIRE(pub->to_pem(pub, &pem, &pemlen) == 0);
    std::string der = pem_der(std::string(pem, pemlen));
    free(pem);
    pub->free(pub);
    return der;
}

struct ec_case {
    enum tlsuv_key_type type;
    Oid curve;
    enum hash_algo md;
    Oid csr_sig;
    Oid csr_unwanted;
};

// every backend generates the NIST curves; the CSR digest grows with the curve
static const ec_case ec_cases[] = {
    {TLSUV_KEY_EC_P256, Oid::Prime256v1, hash_SHA256, Oid::EcdsaSha256, Oid::EcdsaSha384},
    {TLSUV_KEY_EC_P384, Oid::Secp384r1, hash_SHA384, Oid::EcdsaSha384, Oid::EcdsaSha256},
    {TLSUV_KEY_EC_P521, Oid::Secp521r1, hash_SHA512, Oid::EcdsaSha512, Oid::EcdsaSha256},
};

TEST_CASE("generate_key_ex makes EC keys on every backend", "[key]") {
    auto c = GENERATE(from_range(ec_cases));
    INFO("key type " << c.type);

    tls_context *ctx = default_tls_context();
    REQUIRE(ctx->generate_key_ex != nullptr);

    tlsuv_private_key_t key = nullptr;
    REQUIRE(ctx->generate_key_ex(&key, c.type) == 0);
    REQUIRE(key != nullptr);
    CHECK(der_has(pubkey_der(key), c.curve));
    REQUIRE(key->key_type != nullptr);
    CHECK(key->key_type(key) == c.type);

    const char *data = "this is an important message";
    size_t datalen = strlen(data);
    char sig[512] = {};
    size_t siglen = sizeof(sig);
    REQUIRE(key->sign(key, c.md, data, datalen, sig, &siglen) == 0);
    auto pub = key->pubkey(key);
    REQUIRE(pub != nullptr);
    CHECK(pub->verify(pub, c.md, data, datalen, sig, siglen) == 0);
    pub->free(pub);

    check_csr_signature(ctx, key, c.csr_sig, c.csr_unwanted);

    key->free(key);
    ctx->free_ctx(ctx);
}

TEST_CASE("generate_key_ex makes Ed25519 keys", "[key]") {
    tls_context *ctx = default_tls_context();

    tlsuv_private_key_t key = nullptr;
    int rc = ctx->generate_key_ex(&key, TLSUV_KEY_ED25519);
    if (!can_generate_ed25519) {
        CHECK(rc != 0);
        CHECK(key == nullptr);
        ctx->free_ctx(ctx);
        return;
    }
    REQUIRE(rc == 0);
    REQUIRE(key != nullptr);
    CHECK(der_has(pubkey_der(key), Oid::Ed25519));
    REQUIRE(key->key_type != nullptr);
    CHECK(key->key_type(key) == TLSUV_KEY_ED25519);

    // Ed25519 signs the message itself
    const char *data = "this is an important message";
    size_t datalen = strlen(data);
    char sig[128] = {};
    size_t siglen = sizeof(sig);
    REQUIRE(key->sign(key, hash_NONE, data, datalen, sig, &siglen) == 0);
    CHECK(siglen == 64);

    // the PEM loads back as the same key
    char *pem = nullptr;
    size_t pemlen = 0;
    REQUIRE(key->to_pem(key, &pem, &pemlen) == 0);
    tlsuv_private_key_t loaded = nullptr;
    REQUIRE(ctx->load_key(&loaded, pem, pemlen) == 0);
    free(pem);
    CHECK(loaded->key_type(loaded) == TLSUV_KEY_ED25519);
    auto pub = loaded->pubkey(loaded);
    REQUIRE(pub != nullptr);
    CHECK(pub->verify(pub, hash_NONE, data, datalen, sig, siglen) == 0);
    pub->free(pub);
    loaded->free(loaded);

    // the CSR is signed with Ed25519, without a digest
    check_csr_signature(ctx, key, Oid::Ed25519, Oid::EcdsaSha256);

    key->free(key);
    ctx->free_ctx(ctx);
}

TEST_CASE("generate_key_ex refuses other key types", "[key]") {
    auto type = GENERATE(TLSUV_KEY_UNKNOWN, TLSUV_KEY_RSA, (enum tlsuv_key_type) 1000);
    INFO("key type " << type);

    tls_context *ctx = default_tls_context();
    tlsuv_private_key_t key = nullptr;
    CHECK(ctx->generate_key_ex(&key, type) != 0);
    CHECK(key == nullptr);
    ctx->free_ctx(ctx);
}

TEST_CASE("key gen", "[key]") {
    tls_context *ctx = default_tls_context();

    tlsuv_private_key_t key;
    REQUIRE(ctx->generate_key(&key) == 0);

    char *pem;
    size_t pemlen;
    REQUIRE(key->to_pem(key, &pem, &pemlen) == 0);
    printf("priv key:\n%.*s\n", (int) pemlen, pem);

    tlsuv_private_key_t k1;
    char *pem2;
    REQUIRE(ctx->load_key(&k1, pem, pemlen) == 0);
    REQUIRE(k1 != nullptr);
    REQUIRE(k1->to_pem(k1, &pem2, &pemlen) == 0);

    REQUIRE_THAT(pem2, Catch::Matchers::Equals(pem));
    free(pem);
    free(pem2);
    key->free(key);
    k1->free(k1);
    ctx->free_ctx(ctx);
}

static void check_key(tlsuv_private_key_t key) {
    auto pub = key->pubkey(key);
    REQUIRE(pub != nullptr);

    char *pem = nullptr;
    size_t pemlen;
    CHECK(key->to_pem(key, &pem, &pemlen) == 0);
    CHECK(pem != nullptr);
    CHECK(pemlen > 0);
    free(pem);

    pem = nullptr;
    CHECK(pub->to_pem(pub, &pem, &pemlen) == 0);
    CHECK(pem != nullptr);
    CHECK(pemlen > 0);
    free(pem);

    const char *data = "this is an important message";
    size_t datalen = strlen(data);

    char sig[256] = {};
    size_t siglen = sizeof(sig);

    CHECK(-1 == pub->verify(pub, hash_SHA256, data, datalen, sig, siglen));
    CHECK(0 == key->sign(key, hash_SHA256, data, datalen, sig, &siglen));
    CHECK(0 == pub->verify(pub, hash_SHA256, data, datalen, sig, siglen));
    sig[0] = (char) (sig[0] ^ 0xff);
    CHECK(-1 == pub->verify(pub, hash_SHA256, data, datalen, sig, siglen));

    pub->free(pub);
}


TEST_CASE("key-tests", "[key]") {
    tls_context *ctx = default_tls_context();

    tlsuv_private_key_t key = nullptr;
    WHEN("generated key") {
        REQUIRE(ctx->generate_key(&key) == 0);
        check_key(key);
    }

    WHEN("load RSA key") {
        const char *pem = R"(-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCcmbdVp2gH+YHC
VIcl+pLwXNTKMZZGZRcmhLu+JtTdc4wwV3xiL57REHGr6rY4Vfo8Yr5eXbzHEmjA
4Cp7qJs5/1CN2Zqg0TZ8ayCoz223M+FghwQmz5cuHke98YLcQSV6DrLiqPlZ2vMx
Z5hXWzDpZAPrgLA3GrivCuPSbkW9Tr7wzUZgy2gZounU+Hm237fXz0SDyyMIsDKs
NHKoIEjhYuCnxhuWhgipteogVu+LOX45LsBK9TslN5AxOQEvGD8zj9PcN0DBfMTR
qL6vWBlkSohhmPPhYOJAegOqgTMHMm83o9DjN3/3sG+RLU6dzMp7s7REJlp2zVbN
kF/XqU6FAgMBAAECggEACGAMNw+B99M3Rl5g7/4Lt8EvPDUUtWUYrN2ycMQA5GsW
l0tGgrXLR6EagzhFUJQAkxQw3DklLHxmj9ItU3m7+4kVFNELfQhTYqoUEBMv6flj
V1dBOJYnnrbN3XG6Lu9pArMgjBC/bTfRg9XnhtyArCrGLuUuB3RtZict8gYlwq8K
/IE7T2c9nLW+WZmZh0/2ouZJw1nFPSeuynasPpKSFHzvlKTBLMnGZWjiKifmNciy
JtU0296BxPcj5fTtoAa5YPkp7qGe5blWRYPqjCAi0TE3edxcVaAYtaLwhXXzmpQt
yDcHcY9lpfSkkGM4Hz27YUegIcpjPGHrD1lBJieYwQKBgQDXDTzBvbFtyReiDLW3
v5+oRtgriqDqed/sZR/sdaFb5tiUffENFXA3kFyIVzP/Aem3yRtprHgX9viIDzIE
bOSAOgYZv1Ie++Dyk2GnCUIbpV03Y8lMxX9/RUFpLefgyvq2T6OXyjeWe9OgnnIf
MGg1acmfmAXdlatBhoaa8E/gcQKBgQC6a0EQ0x7eyF/Rb020PbJL+qhQSjLelHF5
d4s7rhcp0MLTBfIjpVDkOLw78ujrl8e1hvvE+YqHpau5GSEXtpBBlvgrC54ZkQD6
3Qy64wXtScVQxETK02UM9iJQsEaQWi3opQnQ5tV2IVi3gCZLqNte3+Hxgq0VxA10
NURPSCTZVQKBgQCAbTVVdlVZfPgSHIkA/Pz536UFC7rhjHr/j7yq1+zPF2NL+pJT
//OOGzZHbdxtc9UBnqYyS39EwIbXqktyfR1QvlYaVjlSq5VBCGcO++Zw4CZ1B7CV
mnRzqwZPK80IX++tpI3L/kWIJtbRWw5INf5lt5FjL8SA+frWHOKR8OWi4QKBgDrA
uOYDk/Qk9MX+LWBEHaCCpG+Boxyxbj4ZJiGuEZDVQcHeWt1PKfpzwyelvDEcSg31
N/5xo25zEXcp61sc58Q0P4zZgX+PSt7FslBoYqLRoEV/RisiivOV02TY2bR/J37u
HPTg+5/ajKpw0iEAW/s/1mcWh1SX0KGydBAErdBtAoGBAIdjLkZBr4vybsUh8lof
8SsycNXmqcoQEgRcQNp8HYJlv46K6bvtiNNtuo0/ZTYkDSFZi6Wn/ridpIWO8Zpj
/kqmvc7l6e9XlPvhj2/VAM+mGAf3vf7VGZD6sOCbnNtIRCP1PGv64IhdpHJBTp7n
iemZJfIkLzyuwra/o7WkK+hK
-----END PRIVATE KEY-----
)";
        REQUIRE(0 == ctx->load_key(&key, pem, strlen(pem)));
        check_key(key);
        // an RSA key signs its CSR with RSA, not ECDSA
        check_csr_signature(ctx, key, Oid::RsaSha256, Oid::EcdsaSha256);
    }

    WHEN("RSA traditional")
    {
        const char *rsa = R"(-----BEGIN RSA PRIVATE KEY-----
MIIEpQIBAAKCAQEAr8ChivhwrUoqHK6ggyjug2RBKsIBu7y66spGNq5i6w0TeiC5
YP5THsWRdq+ji2Ypsamn8BjYwUnfY9Ni6ippVEQC8E6AzKp0ctY6vJS5xgGvLnXp
yf8badNBWtLg+QKWXvAWOF0JnzwKYWOec3moklEmz+TfYoCk9KBrrbTs13104VMM
zGGHr+TxOmTt+gRPV2wJ/fzD71ZSjaOeUfom8uMjvBnj36ZA2IP+4B4z6HR3gHGS
xmPwur0ooPH8t7bHaM1hjrsYGD8zwfRmFdXMscbNLMQvrixBAr2aGGxsc8/pnFbX
wTvALivogGP+8SsDL9QsCIkafRMO1f3/9nGhzQIDAQABAoIBAAflgAYwlbSkTFv7
DAFKNymZbGS8w3US38dGUAOYPLk7+ATPKeN95P0RALFKmjuPmy523xgf/N2PkXul
YJoBG1GBRJK7xQVmrP8IeV2fntdfnBmA8nOt5Fmrt5GnP85R8f2K5hJH7dnlCcAo
u9Kk4/CYOFLAmtMABC+6JUEwZWOXvDOky2YJeeNwFeHdFaBGt3gc0t3FUmiB8ltS
sSu8wQcKk2FeEFFNir7NdCAOpg0mWyUOCT2yriSozbtGAuoSltfx8u4qgvLAcmzc
dbwQjtAIDIvd3XLF8F2mwHc2zUAWATETPyPOyuPUl8Ep932n6ijv+nFeA5zKftgA
ErZt14kCgYEA3KXDhVFzLD1N+1ZfjrbaOp9inSoDhfISxerpk/yqk+29NWmlpNy8
vEsxjSyT48ikKS+kOQ7457XmBMORrzbrLOMF2fV5qbIP0YL7JTz/I0uuQ/Zmlnyz
73wwNAPZXgQVRTlRB2GI1qkTb0Xt1Z2Hvx+Bi7fQJSni2cBmm42J2RkCgYEAy+lr
eK4jAqicv71yzyCi/Tq8GRDeGwYSC1hU/7g5mDGGzESnH/jlVO5Uga4VLFpS6Hfv
hc9DlAHDUqY4zW/nC35/somC7A+9pE1xGdFA7khTlD1H3ctj4lRvH+nxFvmckA/a
MLvToMVH3+vwicSAzkOLbi1gVmXOTiQR32DAANUCgYEA17VejklwdUGBqUNprBXr
BwCm4csfIqXj4IWl0L1k7bWwEjW0cJY0FUjVqpR4CGowwusGe5m9kJltxB6FoGvq
Qjm3kLvBMzsW59ZLPL6DF7h3J44OAPTs3CXm4hMZQCZxvPkp1DNwGZu1mkUdHIcj
HJ/qf/M1k/98/TBxn4UhzJECgYEAmvgv3EyDgQ7B6hrBuVa1aDyOHYKrOeB4MDUW
jC3nX5osNuvqE6tmJxDmGpRBtS6EGfaki45EbqSUXCjFvKPR9PNTe010uZEQ8GCG
lzdn4HAJTPzxtEdSBv1iYt+5gVt8uCPEEAt/P40PHcfDTACSX7AHtFk6AQ9oJgzV
pG10Hm0CgYEAraf8UVhqcXRcFydoa3uWVesXWQtFv6SwxHOmdUZzvT4dsIqa/t4b
FzO5cyy4Kkl44BaMVOzq34wmoWmdFRkH+QTmBjZQTrOHOcF1Bg+1kZCoC6k7v+9k
xXZg4bmeG+pKDj27FtV550iez1viN5pqTWYvpyp06zdi2KiaxM7mUVo=
-----END RSA PRIVATE KEY-----)";
        REQUIRE(0 == ctx->load_key(&key, rsa, strlen(rsa)));
        check_key(key);
        check_csr_signature(ctx, key, Oid::RsaSha256, Oid::EcdsaSha256);
    }
    WHEN("load EC key") {
        const char *pem = R"(-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIMWGag/hK7RXuDol/9YckdFTlJlDDHCxUgBzNYx2QX7BoAoGCCqGSM49
AwEHoUQDQgAEM3anktl6pp67K2hi0h0eLsYSjJ32ySZUxQqPfj0Ww6g3hlYbfPfJ
wUCYxPvYv6zrPXOi81bMLKDK555IaxEjBQ==
-----END EC PRIVATE KEY-----
)";
        REQUIRE(0 == ctx->load_key(&key, pem, strlen(pem)));
        check_key(key);
        // an existing P-256 key keeps its SHA-256 CSR
        check_csr_signature(ctx, key, Oid::EcdsaSha256, Oid::EcdsaSha384);
    }

    WHEN("load EC[PKCS8] key") {
        const char *pem = R"(-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgxYZqD+ErtFe4OiX/
1hyR0VOUmUMMcLFSAHM1jHZBfsGhRANCAAQzdqeS2XqmnrsraGLSHR4uxhKMnfbJ
JlTFCo9+PRbDqDeGVht898nBQJjE+9i/rOs9c6LzVswsoMrnnkhrESMF
-----END PRIVATE KEY-----
)";
        REQUIRE(0 == ctx->load_key(&key, pem, strlen(pem)));
        check_key(key);
        check_csr_signature(ctx, key, Oid::EcdsaSha256, Oid::EcdsaSha384);
    }
    key->free(key);
    ctx->free_ctx(ctx);
}


TEST_CASE("gen csr", "[engine]") {
    tls_context *ctx = default_tls_context();
    if (ctx->generate_csr_to_pem == nullptr) {
        ctx->free_ctx(ctx);
        SKIP("TLS does not implement CSR generation");
    }

    tlsuv_private_key_t key;
    REQUIRE(ctx->generate_key(&key) == 0);

    char *pem;
    size_t pemlen = 0;
    CHECK(ctx->generate_csr_to_pem(key, &pem, &pemlen,
                                   "C", "US",
                                   "O", "OpenZiti",
                                   "OU", "Developers",
                                   "CN", "CSR test",
                                   NULL) == 0);
    CHECK(pemlen == strlen(pem));
    printf("CSR:\n%.*s\n", (int) pemlen, pem);
    free(pem);
    pem = nullptr;

    CHECK(ctx->generate_csr_to_pem(key, &pem, nullptr,
                                   "C", "US",
                                   "O", "OpenZiti",
                                   "OU", "Developers",
                                   "CN", "CSR test",
                                   NULL) == 0);
    printf("CSR:\n%s\n", pem);

    key->free(key);
    ctx->free_ctx(ctx);
    free(pem);
}

#if defined(HSM_CONFIG)
#define HSM_DRIVER xstr(HSM_LIB)

TEST_CASE("pkcs11 valid pkcs#11 key", "[key]") {
    tls_context *ctx = default_tls_context();
    REQUIRE(ctx->load_pkcs11_key != nullptr);

    std::string keyType = GENERATE("ec", "rsa");
    std::string keyLabel = "test-" + keyType;
    tlsuv_private_key_t key = nullptr;

    int rc = 0;
    rc = ctx->load_pkcs11_key(&key, HSM_DRIVER, nullptr, "2222", nullptr, keyLabel.c_str());
    CHECK(rc == 0);
    REQUIRE(key != nullptr);

    WHEN(keyType << ": private key PEM") {
        char *pem;
        size_t pemlen;
        rc = key->to_pem(key, &pem, &pemlen);
        THEN("should fail") {
            CHECK(rc == -1);
            CHECK(pem == nullptr);
            CHECK(pemlen == 0);
        }
    }

    WHEN(keyType << ": public key PEM") {
        char *pem = nullptr;
        size_t pemlen;
        auto pub = key->pubkey(key);
        REQUIRE(pub != nullptr);
        THEN("should work") {
            CHECK(pub->to_pem(pub, &pem, &pemlen) == 0);
            CHECK(pem != nullptr);
            CHECK(pemlen > 0);
            Catch::cout() << std::string(pem, pemlen);
        }
        pub->free(pub);
        free(pem);
    }

    WHEN(keyType << ": get key cert") {
        tlsuv_certificate_t cert;
        char *pem = nullptr;
        size_t pemlen;
        CHECK(key->get_certificate(key, &cert) == 0);

        THEN("should be able to write cert to PEM") {
            CHECK(cert->to_pem(cert, 1, &pem, &pemlen) == 0);
            CHECK(pemlen > 0);
            CHECK(pem != nullptr);
            Catch::cout() << std::string(pem, pemlen) << std::endl;
            free(pem);
        }
        AND_THEN("should be able to store cert back to key") {
            CHECK(key->store_certificate(key, cert) == 0);
        }
        AND_THEN("verify using cert") {
            char sig[512];
            const char *data = "I want to sign and verify this";
            size_t datalen = strlen(data);

            memset(sig, 0, sizeof(sig));
            size_t siglen = sizeof(sig);

            CHECK(0 == key->sign(key, hash_SHA256, data, datalen, sig, &siglen));
            CHECK(0 == cert->verify(cert, hash_SHA256, data, datalen, sig, siglen));
        }
        cert->free(cert);
    }

    WHEN(keyType << ": sign and verify") {
        auto pub = key->pubkey(key);
        REQUIRE(pub != nullptr);
        THEN("should work") {

            const char *data = "this is an important message";
            size_t datalen = strlen(data);

            char sig[512];
            memset(sig, 0, sizeof(sig));
            size_t siglen = sizeof(sig);

            CHECK(-1 == pub->verify(pub, hash_SHA256, data, datalen, sig, siglen));
            CHECK(0 == key->sign(key, hash_SHA256, data, datalen, sig, &siglen));
            CHECK(0 == pub->verify(pub, hash_SHA256, data, datalen, sig, siglen));
        }
        pub->free(pub);
    }

    if (key) {
        key->free(key);
    }
    ctx->free_ctx(ctx);
}

TEST_CASE("gen-pkcs11-key-internals", "[key]") {
    p11_context p11;
    p11_key_ctx key;
    REQUIRE(p11_init(&p11, HSM_DRIVER, nullptr, "2222") == 0);
    REQUIRE(p11_gen_key(&p11, &key, "test-key") == 0);
}

TEST_CASE("gen-pkcs11-key", "[key]") {
    auto tls = default_tls_context();
    tlsuv_private_key_t key = nullptr;
    REQUIRE(tls->generate_pkcs11_key(&key, HSM_DRIVER, nullptr, "2222", "gen-key-test") == 0);

    WHEN("public key PEM") {
        char *pem = nullptr;
        size_t pemlen;
        auto pub = key->pubkey(key);
        REQUIRE(pub != nullptr);
        THEN("should work") {
            CHECK(pub->to_pem(pub, &pem, &pemlen) == 0);
            CHECK(pem != nullptr);
            CHECK(pemlen > 0);
            Catch::cout() << std::string(pem, pemlen);
            // the token may offer more (SoftHSM: P-521), generation stops at P-384
            CHECK(der_has(pem_der(std::string(pem, pemlen)), Oid::Secp384r1));
        }
        pub->free(pub);
        free(pem);
    }
    key->free(key);
    tls->free_ctx(tls);
}
#endif

namespace {
// A PKCS#11 token that is only a table of functions: p11_gen_key reaches the token
// through nothing else, so these tests need no PKCS#11 library and run on every backend.
struct StubMechanism {
    bool present = false;
    CK_ULONG min = 0, max = 0; // the key sizes the token reports
};

struct StubToken {
    StubMechanism ec, rsa;
    int generated = 0;               // C_GenerateKeyPair calls
    CK_MECHANISM_TYPE mechanism = 0; // what it was asked to generate with
    CK_ULONG modulus_bits = 0;       // CKA_MODULUS_BITS of the public key template
    std::string ec_params;           // CKA_EC_PARAMS of the public key template, in hex
};

StubToken *current_token = nullptr; // the C callbacks carry no context

CK_RV stub_get_mechanism_info(CK_SLOT_ID, CK_MECHANISM_TYPE type, CK_MECHANISM_INFO_PTR info) {
    const StubMechanism *m = nullptr;
    if (type == CKM_EC_KEY_PAIR_GEN) m = &current_token->ec;
    if (type == CKM_RSA_PKCS_KEY_PAIR_GEN) m = &current_token->rsa;
    if (m == nullptr || !m->present) return CKR_MECHANISM_INVALID;

    info->ulMinKeySize = m->min;
    info->ulMaxKeySize = m->max;
    info->flags = CKF_GENERATE_KEY_PAIR;
    return CKR_OK;
}

CK_RV stub_generate_random(CK_SESSION_HANDLE, CK_BYTE_PTR data, CK_ULONG len) {
    memset(data, 0x5a, len);
    return CKR_OK;
}

CK_RV stub_generate_key_pair(CK_SESSION_HANDLE, CK_MECHANISM_PTR mech,
                             CK_ATTRIBUTE_PTR pub, CK_ULONG npub, CK_ATTRIBUTE_PTR, CK_ULONG,
                             CK_OBJECT_HANDLE_PTR pubh, CK_OBJECT_HANDLE_PTR privh) {
    current_token->generated++;
    current_token->mechanism = mech->mechanism;
    for (CK_ULONG i = 0; i < npub; i++) {
        if (pub[i].type == CKA_MODULUS_BITS) {
            current_token->modulus_bits = *static_cast<CK_ULONG *>(pub[i].pValue);
        }
        if (pub[i].type == CKA_EC_PARAMS) {
            auto bytes = static_cast<const unsigned char *>(pub[i].pValue);
            for (CK_ULONG b = 0; b < pub[i].ulValueLen; b++) {
                char hex[3];
                snprintf(hex, sizeof(hex), "%02x", bytes[b]);
                current_token->ec_params += hex;
            }
        }
    }
    *pubh = 1;
    *privh = 2;
    return CKR_OK;
}

// p11_gen_key against `token`; returns its result
int gen_key_on(StubToken &token) {
    CK_FUNCTION_LIST funcs = {};
    funcs.C_GetMechanismInfo = stub_get_mechanism_info;
    funcs.C_GenerateRandom = stub_generate_random;
    funcs.C_GenerateKeyPair = stub_generate_key_pair;

    p11_context p11 = {};
    p11.funcs = &funcs;
    p11_key_ctx key = {};

    current_token = &token;
    int rc = p11_gen_key(&p11, &key, "stub-key");
    current_token = nullptr;
    return rc;
}

// DER of the curve OIDs: secp384r1 (1.3.132.0.34), prime256v1 (1.2.840.10045.3.1.7)
const std::string kP384Params = "06052b81040022";
const std::string kP256Params = "06082a8648ce3d030107";
} // namespace

TEST_CASE("pkcs11 key generation uses EC P-384 on a token that offers more", "[key]") {
    StubToken token;
    token.ec = {true, 112, 521}; // SoftHSM
    token.rsa = {true, 512, 16384};

    REQUIRE(gen_key_on(token) == 0);
    CHECK(token.mechanism == CKM_EC_KEY_PAIR_GEN);
    CHECK(token.ec_params == kP384Params);
}

TEST_CASE("pkcs11 key generation keeps the curve of a token that tops out below P-384", "[key]") {
    StubToken token;
    token.ec = {true, 112, 256};

    REQUIRE(gen_key_on(token) == 0);
    CHECK(token.mechanism == CKM_EC_KEY_PAIR_GEN);
    CHECK(token.ec_params == kP256Params);
}

TEST_CASE("pkcs11 key generation falls back to RSA on a token without EC", "[key]") {
    StubToken token;
    token.rsa = {true, 512, 16384}; // SoftHSM reports up to 16384 bits

    REQUIRE(gen_key_on(token) == 0);
    CHECK(token.mechanism == CKM_RSA_PKCS_KEY_PAIR_GEN);
    // 3072 bits (CNSA 1.0), not the token's largest
    CHECK(token.modulus_bits == 3072);
}

TEST_CASE("pkcs11 RSA key size stays within what the token supports", "[key]") {
    auto [min, max, want] = GENERATE(table<CK_ULONG, CK_ULONG, CK_ULONG>({
        {512, 2048, 2048},   // a token that tops out below 3072 keeps its maximum
        {4096, 8192, 4096},  // one that starts above it keeps its minimum
        {0, 0, 3072},        // one that reports no range gets the default
    }));
    CAPTURE(min, max);

    StubToken token;
    token.rsa = {true, min, max};

    REQUIRE(gen_key_on(token) == 0);
    CHECK(token.mechanism == CKM_RSA_PKCS_KEY_PAIR_GEN);
    CHECK(token.modulus_bits == want);
}

TEST_CASE("pkcs11 key generation fails on a token that generates no key pairs", "[key]") {
    StubToken token;

    CHECK(gen_key_on(token) != 0);
    CHECK(token.generated == 0);
}

TEST_CASE("keychain", "[key]") {
#ifdef TEST_HAVE_OPENSSL_API
    mock_keychain_register(); // platforms without a keychain use the software one
#endif
    auto tls = default_tls_context();
    if (tls->load_keychain_key == nullptr) {
        tls->free_ctx(tls);
        SKIP("keychain not supported");
    }
    DEFER {
        tls->free_ctx(tls);
    };

    uv_timeval64_t now;
    uv_gettimeofday(&now);
    auto name = "testkey-" + std::to_string(now.tv_usec);

    GIVEN("generated private key") {
        fprintf(stderr, "using name: %s\n", name.c_str());
        tlsuv_private_key_t pk{};
        REQUIRE(tls->load_keychain_key(&pk, name.c_str()) != 0);

        REQUIRE(tls->generate_keychain_key(&pk, name.c_str()) == 0);
        // a failed check must not leave the key behind in the (user's) keychain
        bool removed = false;
        DEFER {
            if (pk) pk->free(pk);
            if (!removed) tls->remove_keychain_key(name.c_str());
        };

        bool p384 = is_p384(pk);
        if (keychain_may_fall_back && !p384) {
            WARN("the keychain generated a P-256 key: its key storage provider does not offer P-384");
        } else {
            CHECK(p384);
        }

        char data[1024];
        uv_random(nullptr, nullptr, data, sizeof(data), 0, nullptr);
        size_t datalen = sizeof(data);

        char sig[512] = {};
        size_t siglen = sizeof(sig);

        WHEN("it can sign data") {
            REQUIRE(0 == pk->sign(pk, hash_SHA256, data, datalen, sig, &siglen));

            THEN("verify with its public key") {
                auto pub = pk->pubkey(pk);
                REQUIRE(pub != nullptr);

                char *pem = nullptr;
                size_t pem_len = 0;
                CHECK(pub->to_pem(pub, &pem, &pem_len) == 0);
                CHECK(pem != nullptr);
                if (pem) {
                    CHECK_THAT(pem, Catch::Matchers::StartsWith("-----BEGIN PUBLIC KEY-----"));
                    std::cout << std::string(pem, pem_len) << std::endl;
                    free(pem);
                }
                CHECK(0 == pub->verify(pub, hash_SHA256, data, datalen, sig, siglen));
                pub->free(pub);
            }
        }

        WHEN("it signs a CSR") {
            // the digest follows the curve of the generated key
            check_csr_signature(tls, pk, p384 ? Oid::EcdsaSha384 : Oid::EcdsaSha256,
                                p384 ? Oid::EcdsaSha256 : Oid::EcdsaSha384);
        }

        WHEN("it can be loaded by name") {
            tlsuv_private_key_t pk2{};
            int rc2 = tls->load_keychain_key(&pk2, name.c_str());
            THEN("loaded successfully") {
                REQUIRE(rc2 == 0);
                pk2->free(pk2);
            }
        }

        pk->free(pk);
        pk = nullptr;
        removed = true;
        REQUIRE(0 == tls->remove_keychain_key(name.c_str()));
    }
}

TEST_CASE("keychain-manual", "[.]") {
    auto test_name = getenv("TEST_KEYCHAIN_KEY");
    if (!test_name) {
        SKIP("keychain key not specified");
        return;
    }
    auto tls = default_tls_context();
    if (tls->load_keychain_key == nullptr) {
        tls->free_ctx(tls);
        SKIP("keychain not supported");
        return;
    }

    uv_timeval64_t now;
    uv_gettimeofday(&now);
    auto name = std::string(test_name);

    GIVEN("existing private key") {
        fprintf(stderr, "using name: %s\n", name.c_str());
        tlsuv_private_key_t pk{};
        REQUIRE(tls->load_keychain_key(&pk, name.c_str()) == 0);

        char data[1024];
        uv_random(nullptr, nullptr, data, sizeof(data), 0, nullptr);
        size_t datalen = sizeof(data);

        char sig[512];
        memset(sig, 0, sizeof(sig));
        size_t siglen = sizeof(sig);

        THEN("it can sign data") {
            REQUIRE(0 == pk->sign(pk, hash_SHA256, data, datalen, sig, &siglen));

            AND_THEN("verify with its public key") {
                auto pub = pk->pubkey(pk);
                REQUIRE(pub != nullptr);

                char *pem = nullptr;
                size_t pem_len = 0;
                CHECK(pub->to_pem(pub, &pem, &pem_len) == 0);
                CHECK(pem != nullptr);
                if (pem) {
                    CHECK_THAT(pem, Catch::Matchers::StartsWith("-----BEGIN PUBLIC KEY-----"));
                    std::cout << std::string(pem, pem_len) << std::endl;
                    free(pem);
                }
                CHECK(0 == pub->verify(pub, hash_SHA256, data, datalen, sig, siglen));
                pub->free(pub);
            }
            pk->free(pk);
        }
    }

    tls->free_ctx(tls);
}

TEST_CASE("wraparound buffer test", "[util]") {
    WRAPAROUND_BUFFER(,16) buf{};
    WAB_INIT(buf);

    char *p;
    size_t len;
    WAB_PUT_SPACE(buf, p, len);
    CHECK(p == buf.putp);
    CHECK(len == sizeof(buf.buf));

    WAB_GET_SPACE(buf, p, len);
    CHECK(p == buf.getp);
    CHECK(len == 0);

    WAB_UPDATE_PUT(buf, 10);
    CHECK(buf.putp == buf.buf + 10);
    WAB_PUT_SPACE(buf, p, len);
    CHECK(p == buf.putp);
    CHECK(len == sizeof(buf.buf) - 10);
    WAB_GET_SPACE(buf, p, len);
    CHECK(p == buf.getp);
    CHECK(len == 10);

    WAB_UPDATE_GET(buf, 6);
    CHECK(buf.getp == p + 6);
    WAB_GET_SPACE(buf, p, len);
    CHECK(p == buf.getp);
    CHECK(len == 4);

    // wrap around
    WAB_UPDATE_PUT(buf, 6);
    CHECK(buf.putp - buf.buf == 0);
    WAB_PUT_SPACE(buf, p, len);
    CHECK(p == buf.putp);
    CHECK(len == buf.getp - buf.putp - 1);

    WAB_GET_SPACE(buf, p, len);
    CHECK(p == buf.getp);
    CHECK(len == 10);

    WAB_UPDATE_GET(buf, len);
    CHECK(buf.getp == buf.buf);
}

// an EC client certificate followed by the RSA CA that issued it
static const char *const CERT_CHAIN_PEM = R"("
-----BEGIN CERTIFICATE-----
MIIDojCCAYqgAwIBAgIDBLfgMA0GCSqGSIb3DQEBCwUAMIGTMQswCQYDVQQGEwJVUzELMAkGA1UE
CBMCTkMxEjAQBgNVBAcTCUNoYXJsb3R0ZTETMBEGA1UEChMKTmV0Rm91bmRyeTEoMCYGA1UEAxMf
Wml0aSBDb250cm9sbGVyIEludGVybWVkaWF0ZSBDQTEkMCIGCSqGSIb3DQEJARYVc3VwcG9ydEBu
ZXRmb3VuZHJ5LmlvMB4XDTI0MDczMTE3MjUzNVoXDTI1MDczMTE3MjYzNVowFDESMBAGA1UEAxMJ
Q2FmU3ZwSHAwMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE92VlMrJv9Ydw33aTCefJtwMHgDKv
mDqJJkH4STzM/+5UJDLtSF5z7TftVFZ2rZvLaDPD1rs4JpWdiscASYdk96NIMEYwDgYDVR0PAQH/
BAQDAgSwMBMGA1UdJQQMMAoGCCsGAQUFBwMCMB8GA1UdIwQYMBaAFGt95MgE1uEQNJoDlUebyTJ/
7/UJMA0GCSqGSIb3DQEBCwUAA4ICAQByEisNy20/2GMaN1q7ILIMiuq1SeDHi9qsmzgOnb3mYGWU
uLuMc0Rs/N5W4+8TXq3ex+GHKWGAx+AB6oNTYtqLsGAEo9c7kCPWOrsFa3TPDG/u7jNBCvC5idIw
RanAfNMQGXWuqbTt9mi5hf115vC6QIRSUo6gPF5+IEMG1RcNMjTYChCFctBzPMqU4Ku9S2jFyYhM
7s1q6MGAQ7LEkXOVWn66dsnpaqkVjFOsjg66xkENFyF0PIwMvbCqUrlzxKij3INfc8Q0QtCLY0Wl
+9p1n27MRQBamiJHVdANJ62X2f3LH2izkV4Ria2sZjqYvs3Oh/1tWc171QKekZDwn+Nz01eXRTVM
ynVPu5CNlcGD4vMUkiXWr282MH51l02aZ0/PUXPdU7NZxJdt+AGsWNgTBjKA0uEhc51rXKmj1iN9
s1/1K4PDrgwt0ikHq5n6NpEk3OXfAVuLWJqPQ/+leouP5S8OCG6n2DrrypC2bT4EMej5VMo8OUbn
XNS8uqbsqU70gKlJdnOh9exoClo9yppNzRdmpyZTBPCrQ637wnhw4VjwsYzZccg8iT6mNn/tRHeR
qfvj87DcOjrqPPRUC9MLvO+1uyPG069mZAu2DJzYtFM7OOmqHEK58syMf4sAR09o7drfliKkz8Mx
9nGcqsXUMNZRl1aiDtplNxnRrEPaqw==
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIF6TCCA9GgAwIBAgIGAYekZkqtMA0GCSqGSIb3DQEBCwUAMHIxLTArBgNVBAMMJDUwYTQ5YTkw
LTQ4MDQtNGU0Ni1iMGM0LWU5M2ZjNmJjNTc4ZjETMBEGA1UECgwKTmV0Rm91bmRyeTESMBAGA1UE
BwwJQ2hhcmxvdHRlMQswCQYDVQQIDAJOQzELMAkGA1UEBhMCVVMwHhcNMjMwNDIxMTUxOTM5WhcN
MzMwNDE4MTUxOTM5WjCBkzELMAkGA1UEBhMCVVMxCzAJBgNVBAgTAk5DMRIwEAYDVQQHEwlDaGFy
bG90dGUxEzARBgNVBAoTCk5ldEZvdW5kcnkxKDAmBgNVBAMTH1ppdGkgQ29udHJvbGxlciBJbnRl
cm1lZGlhdGUgQ0ExJDAiBgkqhkiG9w0BCQEWFXN1cHBvcnRAbmV0Zm91bmRyeS5pbzCCAiIwDQYJ
KoZIhvcNAQEBBQADggIPADCCAgoCggIBAJQvbAD2H5aI1fe1z2GbaSopVNx5izA0+QAWTXAKyXZm
aUxJpw10fC1fFPOx0OSi0a/cdDgXMl8TdEs9Qb2w/6qTTduQUGes4SsO02BUHvUDPK4HG6eHpxL6
VSudDDcH8mkGcv1RhsTTvB2400Gxdgp1i9zpfZkt4JYDeEJDhE//+GXZ2pMzX0ShUPzRoRyuzW+O
ha1TgcX8upA/8nDwREEp24/A3Hwk+uJ4Ym+1XOPICT2idgJcjs++3tb++UJitfFELTKUVlzs0kx+
2sEddhjYuEkv21x53eW727sG0cNIVr9SHqS3NgK5w4GE92f73D6IDHWchZHpSSs0atF6Ty7nIElx
CgtlhMbge3yLeLHJHX/jHibb38e7w+jpyyBNk/ty85r+DN5j24it8TOpKgARvywb5vRTIUUGv6wq
jRBSN76yUQxaKUUoSII13b0yJwZncMkNK4hex1W6sS+o4PB2pVQpOAb5dbrtsUtLr+mEfERdQH+y
SQaKjYTvyl9XbA9lw3551pyfJPLuc4otKx+uBVTMWmYIkuiRvUM/Xql29LqM0lrSrw64xqw1sdn7
piKqIBXetnF4KUhvs0mXzwSf+XuRNHTrFAKaQY373hDnVqgesjo87ilP7zhTftX5CBzeywx84e79
chQJ00uV/7V/tDoYYX1Auohf800XZ1UlAgMBAAGjYzBhMB0GA1UdDgQWBBRrfeTIBNbhEDSaA5VH
m8kyf+/1CTAfBgNVHSMEGDAWgBRrfeTIBNbhEDSaA5VHm8kyf+/1CTAPBgNVHRMBAf8EBTADAQH/
MA4GA1UdDwEB/wQEAwIBhjANBgkqhkiG9w0BAQsFAAOCAgEAi8Nr09339b5Hu7S46ce8k4dNO+iT
VLW37Kxwy6ZCwgOHgjoMMR0JTzn1y+dJGv2+SWC8AOQwGsaAh8JBbK5F3I/dGyXLUmth3KsUr1Ex
2cLJM9usF+MRQrKarybW84yWyPXRUNh9z8n/gNsZVLhggLG0C73zfCijhFcOdMf/1s732tUlG3/X
mZb2Rftf94oquLp31499OJXsl554QRDDzST88hyUmBd6q/gfWPjhdESvM/60IIgnPNlXv7q/X1EF
4qqSts8doaMx2XGX5sZA6o7h2fCdgGUtxe1Pm1vohCzKeFZeC9wS18QxGxIWkBJY6RndcfC2CXNC
H9Ck1wlfpUH6snzKw+iyw6+1QaMNLjQU3ZsU5tJBjdFSKDF+auBVX1V3rY2arKfrYBtzq6v98WXW
BYPbtx6Hy30DmwBAQsWSh087O6Atj0ZupgFm58zYrIj4lL5sdeOeJ+yu4rKqI5IYj1ssEkL7ey8c
ddyoEdE1txGHUICkwIlzHbtBNp0vCoI6V5K4IYAEFwpDJxmIrMDxi7z6WBt7i0YZuLfwWV/5Gu26
ClE70UxGSsMjY8Evg0qSemyX/S63aziH1I9+m+3BUF+bg75zTmirgzIPt3B0mbD4Rx99DC6bE9n8
Z8AgrJehwuXYVyJrG5Tc1vnlSUhUrK2812JyXA7tkWj/qzc=
-----END CERTIFICATE-----
)";

TEST_CASE("cert-chain", "[key]") {
    auto pem = CERT_CHAIN_PEM;
    auto tls = default_tls_context();
    tlsuv_certificate_t cert = nullptr;
    CHECK(tls->load_cert(&cert, pem, strlen(pem)) == 0);

#if defined(TEST_applesec) || defined(TEST_win32crypto)
    REQUIRE(cert->get_text != nullptr);
#endif
    if (cert->get_text) {
        const char *text = cert->get_text(cert);
        CHECK(text != nullptr);
        CHECK_THAT(text, Catch::Matchers::ContainsSubstring("Subject: CN=CafSvpHp0"));
#if !defined(TEST_boringssl)
        // BoringSSL's X509_print_ex omits the "ASN1 OID: <curve>" line under
        // the EC public key info that OpenSSL/mbedTLS include.
        CHECK_THAT(text, Catch::Matchers::ContainsSubstring("ASN1 OID: prime256v1"));
#endif
        printf("Cert text:\n%s\n", text);
    }

    cert->free(cert);
    tls->free_ctx(tls);
}

#if defined(TEST_applesec) || defined(TEST_win32crypto)
// applesec and win32crypto render the text themselves (src/cert_text.h), so check the
// whole layout: it follows OpenSSL's X509_print_ex (no signature) so that consumers see
// the same text on every backend
TEST_CASE("cert text of an EC leaf", "[key]") {
    using Catch::Matchers::ContainsSubstring;
    auto tls = default_tls_context();
    tlsuv_certificate_t cert = nullptr;
    REQUIRE(tls->load_cert(&cert, CERT_CHAIN_PEM, strlen(CERT_CHAIN_PEM)) == 0);
    REQUIRE(cert->get_text != nullptr);

    const char *text = cert->get_text(cert);
    REQUIRE(text != nullptr);
    CHECK(cert->get_text(cert) == text); // cached until the certificate is freed

    CHECK_THAT(text, ContainsSubstring("Version: 3 (0x2)"));
    CHECK_THAT(text, ContainsSubstring("Serial Number: 309216 (0x4b7e0)"));
    // "/" before emailAddress: OpenSSL's X509_NAME_print only uses ", " ahead of CN, O, ...
    CHECK_THAT(text, ContainsSubstring("Issuer: C=US, ST=NC, L=Charlotte, O=NetFoundry, "
                                       "CN=Ziti Controller Intermediate CA/emailAddress=support@netfoundry.io"));
    CHECK_THAT(text, ContainsSubstring("Not Before: Jul 31 17:25:35 2024 GMT"));
    CHECK_THAT(text, ContainsSubstring("Not After : Jul 31 17:26:35 2025 GMT"));
    CHECK_THAT(text, ContainsSubstring("Subject: CN=CafSvpHp0"));
    CHECK_THAT(text, ContainsSubstring("Public Key Algorithm: id-ecPublicKey"));
    CHECK_THAT(text, ContainsSubstring("Public-Key: (256 bit"));
    CHECK_THAT(text, ContainsSubstring("ASN1 OID: prime256v1"));
    CHECK_THAT(text, ContainsSubstring("NIST CURVE: P-256"));
    CHECK_THAT(text, ContainsSubstring("X509v3 Key Usage: critical"));
    CHECK_THAT(text, ContainsSubstring("Digital Signature, Key Encipherment, Data Encipherment"));
    CHECK_THAT(text, ContainsSubstring("X509v3 Extended Key Usage:"));
    CHECK_THAT(text, ContainsSubstring("TLS Web Client Authentication"));
    CHECK_THAT(text, ContainsSubstring("X509v3 Authority Key Identifier:"));
    CHECK_THAT(text, ContainsSubstring("6B:7D:E4:C8:04:D6:E1:10:34:9A:03:95:47:9B:C9:32:7F:EF:F5:09"));
    // describes the leaf only, not the rest of the chain
    CHECK_THAT(text, !ContainsSubstring("rsaEncryption"));

    cert->free(cert);
    tls->free_ctx(tls);
}

TEST_CASE("cert text of a server certificate", "[key]") {
    using Catch::Matchers::ContainsSubstring;
    // RSA, a 160 bit serial, SAN and an authority key identifier with issuer and serial
    auto tls = default_tls_context();
    tlsuv_certificate_t cert = nullptr;
    const char *path = xstr(TEST_SERVER_CERT);
    REQUIRE(tls->load_cert(&cert, path, strlen(path)) == 0);
    REQUIRE(cert->get_text != nullptr);

    const char *text = cert->get_text(cert);
    REQUIRE(text != nullptr);

    CHECK_THAT(text, ContainsSubstring("Serial Number:\n"
                                       "            6f:50:32:b3:59:7f:bb:29:70:7a:e5:27:66:37:82:d0:1e:b1:65:5f\n"));
    CHECK_THAT(text, ContainsSubstring("Issuer: C=US, ST=New York, O=openziti.org, CN=test CA"));
    CHECK_THAT(text, ContainsSubstring("Subject: CN=localhost"));
    CHECK_THAT(text, ContainsSubstring("Public-Key: (2048 bit)"));
    CHECK_THAT(text, ContainsSubstring("keyid:77:B8:00:E8:87:59:A8:03:F5:18:5D:78:22:9D:9E:C5:F8:25:F2:10\n"));
    CHECK_THAT(text, ContainsSubstring("DirName:/C=US/ST=New York/O=openziti.org/CN=test CA\n"));
    CHECK_THAT(text, ContainsSubstring("serial:2F:CD:64:FB:57:97:F6:9E:57:88:7C:2E:C1:5B:2C:37:1B:9D:4E:56\n"));
    CHECK_THAT(text, ContainsSubstring("CA:FALSE"));
    CHECK_THAT(text, ContainsSubstring("TLS Web Server Authentication, TLS Web Client Authentication"));
    CHECK_THAT(text, ContainsSubstring("X509v3 Subject Alternative Name: \n"
                                       "                IP Address:127.0.0.1, DNS:localhost\n"));

    cert->free(cert);
    tls->free_ctx(tls);
}

TEST_CASE("cert text of an RSA CA", "[key]") {
    using Catch::Matchers::ContainsSubstring;
    // the second certificate of the chain
    const char *ca = strstr(strstr(CERT_CHAIN_PEM, "-----BEGIN CERTIFICATE-----") + 1,
                            "-----BEGIN CERTIFICATE-----");
    REQUIRE(ca != nullptr);

    auto tls = default_tls_context();
    tlsuv_certificate_t cert = nullptr;
    REQUIRE(tls->load_cert(&cert, ca, strlen(ca)) == 0);
    REQUIRE(cert->get_text != nullptr);

    const char *text = cert->get_text(cert);
    REQUIRE(text != nullptr);

    CHECK_THAT(text, ContainsSubstring("Serial Number: 1682090379949 (0x187a4664aad)"));
    CHECK_THAT(text, ContainsSubstring("Issuer: CN=50a49a90-4804-4e46-b0c4-e93fc6bc578f, "
                                       "O=NetFoundry, L=Charlotte, ST=NC, C=US"));
    CHECK_THAT(text, ContainsSubstring("Not After : Apr 18 15:19:39 2033 GMT"));
    CHECK_THAT(text, ContainsSubstring("Public Key Algorithm: rsaEncryption"));
    CHECK_THAT(text, ContainsSubstring("Public-Key: (4096 bit)"));
    CHECK_THAT(text, ContainsSubstring("Exponent: 65537 (0x10001)"));
    CHECK_THAT(text, ContainsSubstring("X509v3 Subject Key Identifier:"));
    CHECK_THAT(text, ContainsSubstring("X509v3 Basic Constraints: critical"));
    CHECK_THAT(text, ContainsSubstring("CA:TRUE"));
    CHECK_THAT(text, ContainsSubstring("Digital Signature, Certificate Sign, CRL Sign"));

    cert->free(cert);
    tls->free_ctx(tls);
}
#endif

TEST_CASE("set-own-cert-leak", "[key]") {

    auto key = R"(-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgG7SzSKahcWLs89fv
aNizJUSiYsauVwa9FwxYXgEBoVehRANCAAQKQVwUR8o8rTd9jyUdhnF6YwoLliJj
Rq5+BgFEc0nNrjgYH4P/EiFMxA/Y4sBWD+U3psD7XA6Xk7e0fH1V2Iop
-----END PRIVATE KEY-----
)";
    auto cert = R"(-----BEGIN CERTIFICATE-----
MIIDtjCCAZ6gAwIBAgIDAIkPMA0GCSqGSIb3DQEBCwUAMIGTMQswCQYDVQQGEwJV
UzELMAkGA1UECBMCTkMxEjAQBgNVBAcTCUNoYXJsb3R0ZTETMBEGA1UEChMKTmV0
Rm91bmRyeTEoMCYGA1UEAxMfWml0aSBDb250cm9sbGVyIEludGVybWVkaWF0ZSBD
QTEkMCIGCSqGSIb3DQEJARYVc3VwcG9ydEBuZXRmb3VuZHJ5LmlvMB4XDTI0MTEy
NjE5MTcwNFoXDTI1MTEyNjE5MTgwNFowKDERMA8GA1UEChMIT3BlblppdGkxEzAR
BgNVBAMTCnNwLkVQeFdMeFUwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQKQVwU
R8o8rTd9jyUdhnF6YwoLliJjRq5+BgFEc0nNrjgYH4P/EiFMxA/Y4sBWD+U3psD7
XA6Xk7e0fH1V2Iopo0gwRjAOBgNVHQ8BAf8EBAMCBLAwEwYDVR0lBAwwCgYIKwYB
BQUHAwIwHwYDVR0jBBgwFoAUa33kyATW4RA0mgOVR5vJMn/v9QkwDQYJKoZIhvcN
AQELBQADggIBAHF8wPRdC/85zPRqCKp0MOPTUU7198LOMhjhZVWkG2sPnNoc1CdD
NpshtjkARcMfRsY5M8jiS7v+5a5kpHGtLwLBv+cRgg+2JENKv5rhQLnrukLn9ekX
Df3tzNhyUFr9RBMT51sK5Rw9oBlkXggw9+cpldfCKYeMo/hzgOCoIboSyrA9zrEf
LTMN25eQ3YJ82ZSS66UPnPh7xMI1ikEA2n869chTx4XMbxOo2aMla1RFpZ5INB1A
wxtOMq1lle7D0GlwKFNPW6JoeNV3q2WxY8axPeDzKq15gGRkAhWMwjQ/IFSJQoJ3
tzf0MtGwE8LCtAaZMAc+zagcMNs4gcl7+LYV1AzpvuxsAc7h43545kRYkpSmfiT6
wKoTM5uLbxzAUVJQDELjR7QJQmVygH7L+NDK3RAACnZEGwvk6jSMM4N0zsMqhgO3
cKnsPn93ZEMIywmYHzClbj873xjWZYbxAXoF43QpBf3AHSyVH+s36Z4Ms/rMBBGK
438HlVWET6PyXIKWJwTnLuXrRk/BKqk/2+AAwtmofSyL92T2IWLBw29/ZBJk2deb
J8qzl2qqtGhE9wZQ4Bi9d+bUYmyCXT5mPS1xpdOuhG6sg4UcLCErppzBw6L1pz2l
MAnfMG/XPmdqXs7FFhQsXUAH7qnFePuMUUZnVuZ0WJ4ju9JFcp5UQoi8
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIF6TCCA9GgAwIBAgIGAYekZkqtMA0GCSqGSIb3DQEBCwUAMHIxLTArBgNVBAMM
JDUwYTQ5YTkwLTQ4MDQtNGU0Ni1iMGM0LWU5M2ZjNmJjNTc4ZjETMBEGA1UECgwK
TmV0Rm91bmRyeTESMBAGA1UEBwwJQ2hhcmxvdHRlMQswCQYDVQQIDAJOQzELMAkG
A1UEBhMCVVMwHhcNMjMwNDIxMTUxOTM5WhcNMzMwNDE4MTUxOTM5WjCBkzELMAkG
A1UEBhMCVVMxCzAJBgNVBAgTAk5DMRIwEAYDVQQHEwlDaGFybG90dGUxEzARBgNV
BAoTCk5ldEZvdW5kcnkxKDAmBgNVBAMTH1ppdGkgQ29udHJvbGxlciBJbnRlcm1l
ZGlhdGUgQ0ExJDAiBgkqhkiG9w0BCQEWFXN1cHBvcnRAbmV0Zm91bmRyeS5pbzCC
AiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBAJQvbAD2H5aI1fe1z2GbaSop
VNx5izA0+QAWTXAKyXZmaUxJpw10fC1fFPOx0OSi0a/cdDgXMl8TdEs9Qb2w/6qT
TduQUGes4SsO02BUHvUDPK4HG6eHpxL6VSudDDcH8mkGcv1RhsTTvB2400Gxdgp1
i9zpfZkt4JYDeEJDhE//+GXZ2pMzX0ShUPzRoRyuzW+Oha1TgcX8upA/8nDwREEp
24/A3Hwk+uJ4Ym+1XOPICT2idgJcjs++3tb++UJitfFELTKUVlzs0kx+2sEddhjY
uEkv21x53eW727sG0cNIVr9SHqS3NgK5w4GE92f73D6IDHWchZHpSSs0atF6Ty7n
IElxCgtlhMbge3yLeLHJHX/jHibb38e7w+jpyyBNk/ty85r+DN5j24it8TOpKgAR
vywb5vRTIUUGv6wqjRBSN76yUQxaKUUoSII13b0yJwZncMkNK4hex1W6sS+o4PB2
pVQpOAb5dbrtsUtLr+mEfERdQH+ySQaKjYTvyl9XbA9lw3551pyfJPLuc4otKx+u
BVTMWmYIkuiRvUM/Xql29LqM0lrSrw64xqw1sdn7piKqIBXetnF4KUhvs0mXzwSf
+XuRNHTrFAKaQY373hDnVqgesjo87ilP7zhTftX5CBzeywx84e79chQJ00uV/7V/
tDoYYX1Auohf800XZ1UlAgMBAAGjYzBhMB0GA1UdDgQWBBRrfeTIBNbhEDSaA5VH
m8kyf+/1CTAfBgNVHSMEGDAWgBRrfeTIBNbhEDSaA5VHm8kyf+/1CTAPBgNVHRMB
Af8EBTADAQH/MA4GA1UdDwEB/wQEAwIBhjANBgkqhkiG9w0BAQsFAAOCAgEAi8Nr
09339b5Hu7S46ce8k4dNO+iTVLW37Kxwy6ZCwgOHgjoMMR0JTzn1y+dJGv2+SWC8
AOQwGsaAh8JBbK5F3I/dGyXLUmth3KsUr1Ex2cLJM9usF+MRQrKarybW84yWyPXR
UNh9z8n/gNsZVLhggLG0C73zfCijhFcOdMf/1s732tUlG3/XmZb2Rftf94oquLp3
1499OJXsl554QRDDzST88hyUmBd6q/gfWPjhdESvM/60IIgnPNlXv7q/X1EF4qqS
ts8doaMx2XGX5sZA6o7h2fCdgGUtxe1Pm1vohCzKeFZeC9wS18QxGxIWkBJY6Rnd
cfC2CXNCH9Ck1wlfpUH6snzKw+iyw6+1QaMNLjQU3ZsU5tJBjdFSKDF+auBVX1V3
rY2arKfrYBtzq6v98WXWBYPbtx6Hy30DmwBAQsWSh087O6Atj0ZupgFm58zYrIj4
lL5sdeOeJ+yu4rKqI5IYj1ssEkL7ey8cddyoEdE1txGHUICkwIlzHbtBNp0vCoI6
V5K4IYAEFwpDJxmIrMDxi7z6WBt7i0YZuLfwWV/5Gu26ClE70UxGSsMjY8Evg0qS
emyX/S63aziH1I9+m+3BUF+bg75zTmirgzIPt3B0mbD4Rx99DC6bE9n8Z8AgrJeh
wuXYVyJrG5Tc1vnlSUhUrK2812JyXA7tkWj/qzc=
-----END CERTIFICATE-----)";

    auto tls = default_tls_context();
    tlsuv_certificate_t c = nullptr;
    tlsuv_private_key_t k = nullptr;
    CHECK(tls->load_key(&k, key, strlen(key)) == 0);
    CHECK(tls->load_cert(&c, cert, strlen(cert)) == 0);

    CHECK(tls->set_own_cert(tls, k, c) == 0);

    k->free(k);
    c->free(c);
    tls->free_ctx(tls);
}

// Reproduces bug where tls_set_cert_internal() blindly takes
// sk_X509_OBJECT_value(certs, 0) as the leaf certificate, but
// X509_STORE does not guarantee insertion order is preserved.
// On OpenSSL 1.1.x, X509_STORE_add_cert() triggers a sort by
// subject name hash during its duplicate check, reordering the
// objects. On OpenSSL 3.x the sort is deferred until a lookup,
// but the fundamental bug remains: the code assumes index 0 is
// the leaf without verifying.
//
// This test provides the cert chain with the intermediate CA first
// in the PEM bundle, which directly triggers the bug: the
// intermediate lands at index 0, X509_check_private_key() fails
// because the intermediate's RSA key doesn't match the EC leaf key.
//
// Subject hashes (for reference if sort is triggered):
//   leaf=bc43a3c2  intermediate=4a0b0016  root=c46bcae1
TEST_CASE("set-own-cert-sort-order", "[key]") {

    // EC P-256 leaf key in PKCS#8 format
    auto key = R"(-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg9UgiSVugg3rTyIWc
Ta2bllmSnBoS432fhhTs/WUO3T2hRANCAAS+L7mQjMaHYqt73gNntyP0hG/jNR02
Z8af0aIgxuzHRacArWDM9gqrBY2/5+8pbTbL9PacCId+xM4MzbNG1NAX
-----END PRIVATE KEY-----
)";

    // Chain: intermediate CA + root CA + leaf (non-leaf-first order)
    // tls_set_cert_internal() will take index 0 (the intermediate) as
    // the leaf, then X509_check_private_key() fails because the
    // intermediate's RSA public key doesn't match the EC private key.
    auto cert = R"(-----BEGIN CERTIFICATE-----
MIIDfjCCAmagAwIBAgIUDw2MFV6WBNaZi06k5ubTdVHMyjEwDQYJKoZIhvcNAQEL
BQAwRDELMAkGA1UEBhMCVVMxDTALBgNVBAgMBFRlc3QxEDAOBgNVBAoMB1Rlc3RQ
S0kxFDASBgNVBAMMC1Jvb3QgQ0EgWlpaMB4XDTI2MDMxMTAyNTUzNVoXDTM2MDMw
ODAyNTUzNVowSTELMAkGA1UEBhMCVVMxDTALBgNVBAgMBFRlc3QxEDAOBgNVBAoM
B1Rlc3RQS0kxGTAXBgNVBAMMEEFBQSBJbnRlcm1lZGlhdGUwggEiMA0GCSqGSIb3
DQEBAQUAA4IBDwAwggEKAoIBAQC2Z4C6ADv5VjvrCvEDEq4+G+uguCGnxMcwd+IA
fmMn9mFau8s/gtkob9VSK9WnnHNUd6wOGTWZefE8cCZWjFdrXK3YPRDtNMhl/kTU
CWfI7U8Vq9iT8YwhBhSjZrB16/dxbivWHwq4VnSDHo0jLeJwlrNRljpWgZDRRT/x
KnafwAu2jn2roc2B0nxtSH0dt1UrFmuJdH6P07Wx5A0zjiGy0izL66P6TEH9IRdH
Dz3TN1y7pe2ePhtjcp76WJ9/RbHE9Tpxg1QQYoGl9urAd+LKBIp6p6Hzowq1Vz98
Gh2O/z4t8j1mhEDidnI1DFyUL4iX8ISQ8BkKe3+cz66aiJ7XAgMBAAGjYzBhMA8G
A1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMB0GA1UdDgQWBBR1bfs3ucp/
eeApRI3drowDCF/G0TAfBgNVHSMEGDAWgBSEYziWI5XBhYmrnqbn06XdZA0UsjAN
BgkqhkiG9w0BAQsFAAOCAQEASnLfu9yjvAUcvjajGYFe6zWOn9WIivEaCNn7MSgC
54mmVH+6rUPY0uMkcBWJotf2tUnymT55DHJZFqF6pkSwMEvwuhh8IIK3HLTClCQU
gaXCJt7nEpURg2XRgHf+jfhQ1nfdQ6hAiiZUL9wktVcVcHFgm8hNFB573s5VLgzt
bMByDtfCBsBd5qc8jPG4wi931DnldAeyPecIRmvYlnr4SB9Vbk2N1e9YeI/6OJJH
Us4cVcui4yIaig5DTIxG0aer1PsDiiGMbgv5PGgINiFE5A9Uv8KOXOQVyQWHNk9u
eaKF/6P7c9GbVJP8mRyx/h3QaGB6TSy6gEfVDFi9dTWfPg==
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIDaTCCAlGgAwIBAgIUKjCrjZuM5EP953d8Qq84gPMz0qswDQYJKoZIhvcNAQEL
BQAwRDELMAkGA1UEBhMCVVMxDTALBgNVBAgMBFRlc3QxEDAOBgNVBAoMB1Rlc3RQ
S0kxFDASBgNVBAMMC1Jvb3QgQ0EgWlpaMB4XDTI2MDMxMTAyNTUzNVoXDTM2MDMw
ODAyNTUzNVowRDELMAkGA1UEBhMCVVMxDTALBgNVBAgMBFRlc3QxEDAOBgNVBAoM
B1Rlc3RQS0kxFDASBgNVBAMMC1Jvb3QgQ0EgWlpaMIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAmXE6g2NjY70H6yyqwKRv95ndFzXwFxuE9/n7dGqGeMWW
J3WbVRhSyxPqaeOl4VJ6F/fDVt/JuQ4zoVe2LgHrra/vlHNCvj5ixYLTxxvHgOJJ
deoi1H9l6rJl5g+Zwl2WRamGpiKJVxCE3WAbbgmTlVEa/jSmJuVI2QYxSHPFN4L6
GsLD/MZ+5sWTEQhUqGV4lw5PvQJIbpXqoJq55SgiNGQhYtkRhw7bOQCJtC9ZL9nL
48nbcdpv5aTBAcTwMgkZ4y/zIce2/QFE4l9echozyicLDq+pySGvz1f1YRv8P/4C
TCwpfJRdlfG1fg0VdmzczWd/r/UAzcHnxpFJl/CQwwIDAQABo1MwUTAdBgNVHQ4E
FgQUhGM4liOVwYWJq56m59Ol3WQNFLIwHwYDVR0jBBgwFoAUhGM4liOVwYWJq56m
59Ol3WQNFLIwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAUEuS
344ERiPxiLPfse9DXQTUqofEEJLfcwTvidijCETgZ3usur4kQKeF3Bwson3ACVtJ
MdG4lKS2qq72i9ifGZqgxHja5QNIOHj3CkMbjGk5yx6dYif5/R8Ly2JX+xFmp2qy
45uF1tbkxLLkM9zQlLI40BMilp43pApO37bkL7iAmc1IBvlXeaFkWvtp5to58Nap
4Q3pLwkElP52P/RTmIvhJUAcT63AElqC2/gDhipqsYhOUrWyb9suMnR/X5+LzBbo
gTfRSZPb6LrSuHZCX0XFvaXmLa2xJ8Y1M0tXX6CodDsCHISa9EP4NoEV/pJGT05+
6NcyoB0QBZolpSmS3g==
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIICyTCCAbGgAwIBAgIUX9zcEIls+RSCD7fyGwpY7wQs/M8wDQYJKoZIhvcNAQEL
BQAwSTELMAkGA1UEBhMCVVMxDTALBgNVBAgMBFRlc3QxEDAOBgNVBAoMB1Rlc3RQ
S0kxGTAXBgNVBAMMEEFBQSBJbnRlcm1lZGlhdGUwHhcNMjYwMzExMDI1NTM1WhcN
MzYwMzA4MDI1NTM1WjBIMQswCQYDVQQGEwJVUzENMAsGA1UECAwEVGVzdDEQMA4G
A1UECgwHVGVzdFBLSTEYMBYGA1UEAwwPWlpaIExlYWYgRW50aXR5MFkwEwYHKoZI
zj0CAQYIKoZIzj0DAQcDQgAEvi+5kIzGh2Kre94DZ7cj9IRv4zUdNmfGn9GiIMbs
x0WnAK1gzPYKqwWNv+fvKW02y/T2nAiHfsTODM2zRtTQF6N1MHMwDAYDVR0TAQH/
BAIwADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwIwHQYDVR0O
BBYEFPfLxIDmm65FnaidKjC0UcOUsmCdMB8GA1UdIwQYMBaAFHVt+ze5yn954ClE
jd2ujAMIX8bRMA0GCSqGSIb3DQEBCwUAA4IBAQCUx/fiiO/E04c9hl7JdAuObqD/
PHmEgDbsEuWRNY28Ckx4dQZAakr1D9j5CPzx3va1WTKakbAfpTaGhZWMAa1VNCYu
iEQLAYmPkjkElawaFfKCLLTI/Vdx30FZKDkWNLfdf044QhFZfAprwPVcY7cSJD0Q
HVAFRHJNidXc35YXvrTl3Ljhh4yR5Rqk5ugfLDzH1vgpVy1p2KJIQIa9V8Llr7x1
gVR4vMEhZP3bGvqSofXMxTlVj56IQFruBV3B+cKmOavMgEFw/4gzPCCHmMbFkorf
2evSy4/8PDwOgExJHND3bjVv6AELeOU9pJvnkWAxbP8V5BwG+VBaFY1RHWEr
-----END CERTIFICATE-----
)";

    auto tls = default_tls_context();
    tlsuv_certificate_t c = nullptr;
    tlsuv_private_key_t k = nullptr;
    CHECK(tls->load_key(&k, key, strlen(key)) == 0);
    CHECK(tls->load_cert(&c, cert, strlen(cert)) == 0);

    // This should succeed but fails because tls_set_cert_internal()
    // blindly takes sk_X509_OBJECT_value(certs, 0) as the leaf.
    // When the store objects are not in leaf-first order (either due
    // to X509_STORE sorting by subject name hash on OpenSSL 1.1.x,
    // or simply because the PEM bundle has a different cert order),
    // X509_check_private_key() fails because the cert at index 0
    // (the intermediate's RSA key) doesn't match the EC private key.
    CHECK(tls->set_own_cert(tls, k, c) == 0);

    k->free(k);
    c->free(c);
    tls->free_ctx(tls);
}

#ifdef TEST_HAVE_OPENSSL_API
TEST_CASE("keychain_csr", "[key]") {
    mock_keychain_register(); // platforms without a keychain use the software one
    auto tls = default_tls_context();
    if (tls->generate_keychain_key == nullptr || tls->generate_csr_to_pem == nullptr) {
        tls->free_ctx(tls);
        SKIP("keychain or CSR generation not supported");
    }
    DEFER {
        tls->free_ctx(tls);
    };

    uv_timeval64_t now;
    uv_gettimeofday(&now);
    auto name = "testcsr-" + std::to_string(now.tv_usec);

    tlsuv_private_key_t pk{};
    REQUIRE(tls->generate_keychain_key(&pk, name.c_str()) == 0);
    DEFER {
        if (pk) pk->free(pk);
        tls->remove_keychain_key(name.c_str());
    };

    char *pem = nullptr;
    size_t pemlen = 0;
    REQUIRE(tls->generate_csr_to_pem(pk, &pem, &pemlen, "CN", "keychain-test", NULL) == 0);
    std::string csr(pem, pemlen);
    free(pem);

    // the CSR must be signed by the keychain key: verify against the public key it carries
    CHECK(verify_csr(csr) == "/CN=keychain-test");
}

// Keys in a software keychain, in the shapes real keychains report them
// (see mock_keychain.h). Replaces the platform keychain, if any, for the test.
TEST_CASE("keychain_mock_keys", "[key]") {
    MockKeychainScope mock_scope;

    auto format = GENERATE(MockFormat::SPKI, MockFormat::Raw, MockFormat::RawNoBits);
    auto type = GENERATE(keychain_key_ec, keychain_key_rsa);
    auto &mock = mock_keychain();
    mock.set_format(format);
    DEFER {
        mock.set_format(MockFormat::SPKI);
    };

    // EC point needs key_bits() to pick the curve: without it the key cannot be loaded
    bool loadable = !(format == MockFormat::RawNoBits && type == keychain_key_ec);

    auto tls = default_tls_context();
    REQUIRE(tls->load_keychain_key != nullptr);
    DEFER {
        tls->free_ctx(tls);
    };

    std::string name = "mock-key";
    REQUIRE(mock.add(name, type));
    DEFER {
        mock.remove(name);
    };

    tlsuv_private_key_t pk{};
    if (!loadable) {
        CHECK(tls->load_keychain_key(&pk, name.c_str()) != 0);
        return;
    }
    REQUIRE(tls->load_keychain_key(&pk, name.c_str()) == 0);
    DEFER {
        pk->free(pk);
    };

    char data[1024];
    uv_random(nullptr, nullptr, data, sizeof(data), 0, nullptr);

    auto pub = pk->pubkey(pk);
    REQUIRE(pub != nullptr);
    DEFER {
        pub->free(pub);
    };

    for (auto md: {hash_SHA256, hash_SHA384, hash_SHA512}) {
        char sig[512] = {};
        size_t siglen = sizeof(sig);
        REQUIRE(pk->sign(pk, md, data, sizeof(data), sig, &siglen) == 0);
        CHECK(pub->verify(pub, md, data, sizeof(data), sig, siglen) == 0);

        // signature is not valid for other data
        data[0]++;
        CHECK(pub->verify(pub, md, data, sizeof(data), sig, siglen) != 0);
        data[0]--;
    }

    // buffer smaller than the largest signature is refused instead of overflowed
    // (`small` is a macro in the Windows headers, hence the name)
    char tiny[8];
    size_t tinylen = sizeof(tiny);
    CHECK(pk->sign(pk, hash_SHA256, data, sizeof(data), tiny, &tinylen) != 0);

    // the private key cannot be exported
    char *pem = nullptr;
    size_t pemlen = 0;
    CHECK(pk->to_pem(pk, &pem, &pemlen) != 0);
    CHECK(pem == nullptr);

    if (tls->generate_csr_to_pem) {
        REQUIRE(tls->generate_csr_to_pem(pk, &pem, &pemlen, "CN", "mock-keychain", NULL) == 0);
        std::string csr(pem, pemlen);
        free(pem);
        CHECK(verify_csr(csr) == "/CN=mock-keychain");
    }
}

TEST_CASE("keychain_reset", "[key]") {
    // the platform keychain, or none (or the mock, if another test installed it for good)
    auto initial = const_cast<keychain_t *>(tlsuv_keychain());
    DEFER {
        tlsuv_set_keychain(initial);
    };

    tlsuv_set_keychain(&mock_keychain().api);
    CHECK(tlsuv_keychain() == &mock_keychain().api);

    // NULL resets to the platform keychain, if there is one
    tlsuv_set_keychain(nullptr);
#if defined(__APPLE__) || defined(_WIN32)
    CHECK(tlsuv_keychain() == initial);
    CHECK(tlsuv_keychain() != nullptr);
#else
    CHECK(tlsuv_keychain() == nullptr);
#endif
}
#endif
