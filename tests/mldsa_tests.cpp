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

// ML-DSA (FIPS 204) signs the message itself, with no pre-hash: hash_NONE.
// The OpenSSL backend (3.5+) and BoringSSL (2026-08+) verify and sign; win32crypto
// verifies where the OS's CNG has ML-DSA. Every other backend must refuse it cleanly.

#include <catch2/catch_all.hpp>

#include <cstring>
#include <string>
#include <tlsuv/tls_engine.h>
#include <tlsuv/tlsuv.h>

#include "openssl_fixtures.h"
#include "pem_der.h"

#define str__(x) #x
#define str_(x) str__(x)

#if defined(TEST_boringssl)
#include <openssl/evp.h>
#endif

#if defined(TEST_win32crypto)
#include <windows.h>
#include <bcrypt.h>
#endif

#if defined(TEST_openssl) || (defined(TEST_boringssl) && defined(EVP_PKEY_ML_DSA_44))
static constexpr bool can_sign_mldsa = true;
#else
static constexpr bool can_sign_mldsa = false;
#endif

static bool can_verify_mldsa() {
#if defined(TEST_win32crypto)
    // Windows 11 24H2 / Windows Server 2025 with the November 2025 update
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, L"ML-DSA", nullptr, 0))) {
        return false;
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return true;
#else
    return can_sign_mldsa;
#endif
}

// ML-DSA-44 self-signed certificate, its seed-form private key, and a pure
// (empty context) signature of a JWS signing input, made with OpenSSL 3.5:
//   openssl genpkey -algorithm ML-DSA-44 -provparam ml-dsa.output_formats=seed-only
//   openssl req -new -x509 -key key.pem -days 36500 (a server leaf: CA:FALSE,
//       keyUsage digitalSignature, extendedKeyUsage serverAuth; cert_verify uses a leaf)
//   openssl pkeyutl -sign -rawin -inkey key.pem -in msg.txt
static const char *mldsa44_cert =
    "-----BEGIN CERTIFICATE-----\n"
    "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\n"
    "4O4AAAAAAAAAAAAAAAAAAAAAAAALGCo+\n"
    "-----END CERTIFICATE-----\n"
;

static const char *mldsa44_key =
    "-----BEGIN PRIVATE KEY-----\n"
    "MDQCAQAwCwYJYIZIAWUDBAMRBCKAIHxQ0ONmTFYGziU0w/un+yVbTBew3hHz+WAe\n"
    "sJPtNxhZ\n"
    "-----END PRIVATE KEY-----\n"
;

static const char *mldsa44_msg = "eyJhbGciOiJNTC1EU0EtNDQiLCJ0eXAiOiJKV1QifQ.eyJzdWIiOiJtbGRzYS10ZXN0In0";

// base64url, 2420 bytes
static const char *mldsa44_sig =
    "sWO8ikEjC3K5Q_9GgThfyrqWd0KN9oFUL_ZU6yG-v6Hjvlv0N6s32RzQoGdR4mHN8mQsEU3uCEkl"
    "82Neri-UxQZuwCTJaI99BesBe2i2WBAvXKNjcS9AaX5Fqd1mk3AmPHm9uKLk6Jo5fkDwNXdos0tV"
    "JkSrp_WuWLJ2Bhu5fam2z7kEjr8B_55ZV6tc0T_4obipIrzLP4MBRSQcrzOjuA4RAzOU80lT3HKT"
    "eY3Wk-6Cz6UeeH2lRT3dClE3tRIZWtxwhP6YeEPV31Rdapy0Dy1IPGgEQ9OScKfHSCt4iPsVspYk"
    "U-KSrpTzAxhD61M5aJkkmhn9zyRIBD10JmOIxwgX7QrhFP3Y1AIW-47plJMV0OaBxYDkLLbnU6b5"
    "dkx75eDSurdh-6UGtT9qEh8u43rjVjSL_G5hAE1osTuU7NiByOFOhTWR4F85X-fajx3olnjuFBva"
    "rkf3hKFW0cpuW425BhOMLfxCJ-k8azVscxb-NvQEuTNBYNmydhvVVzpjle01w0q7unw-6jrq9wxU"
    "01VVX--khetqYVa-J5H8NHRdyMQstqTo-RXS5pZHlCEkOqh194FfwQs_an5cqT0UoEQLgVng5Zeg"
    "IGfzwGmDcZAcc8g6Ca8ndnzieHLtYJZ6k1ktHdTm67h9gb85TOwgLBlz-sJpLXWN-9KOFUJUvdhy"
    "Z5nle256Yn5KbvH6U1fj2fBFr_vJXnzrh5sLqD5eifIZOQJsuJP1L3-PjyZk1j0Fe2csxQ3da-iu"
    "iaJdDQlDswMcVgWtecb-KufdAVo_HGz8YNxR9_vp0x76aWjW0l0O1vTZLbs2eljj9r71pLS3O8ER"
    "js3qd0720h5vpV4K5BGQdbVBelU1t8alU5St7pAXA6iuxtoTBxNjYGlHiV8dfljAwwsFpi_Hc6l4"
    "OZj0VvJwE3MyJWJHQM9e-1P3SDBmmz-VS5Is9nO8ShvVWs4ehQfd5Tvj7oMqDmoY8uJci3KgmQku"
    "m0oZBSsYwcX1o8VEtfCQ8kt8X2MwVQxpQY34l_1fVA1-Le3Ob35dmd2uQ-5YgHV2e8_DRMyVvqoA"
    "IjoVVl7ZlbCqngip4IUt3Re3Khq8ow6rtrWqOBxu9weuqsDd8xxArIIACaODroSqnx6bZRkdo4Kp"
    "c72Q5U3G37oxer5wARy_C2TDXAp_2CdZFBojUGgfw1CnPAA28RhJsZcvu0jEAMw1CHV09ehk5Exi"
    "tmVtcKrq9IHxeP3Vu0mUvFRjQmSo8-BIH0Dd_OUs17BxRY452u3QvfFU1Ia_k0XlcNlwzFCn8c9Y"
    "rCf2oU80qOEO0_YWc8plyNPvWX6mWSY9XXA6o57hDHcuRK1XOUlkNAkgDGzeVHWpbWkC_y2M3wPf"
    "UNGDG8seLVCIU72-RyZB9m6RTrVaNQUCg_rl4z3GzC4KJdWnkaPm8gP5p1pQjVsHfDTVdIF8BoWt"
    "9NAwC6M58e9omv0xmSr3PCcmozi9FQzPZybg92VUDBkx8QeuB-pjXFUpuy8XyTYw4rlY7FPLpgy6"
    "GOHj45838X7_etGXRqWL2FB8aTuDbgriVhUMO77GGiYEMLD0SerSzUbCCJBRBDJndgmA-MBXqexP"
    "aV-6r_aCmEmqpYt-RX0Uslcgo0tJt_7jv0xPC4Ygnka9KpRYo7ws6iNzzm6k7YS9-GcqrcS103ej"
    "yOSrk0Ei01Q1tpMSwbnpQ7ubPNS0m1WprbLcztspQE59qd6AfsZfrQ6vNMIQOAJgRVtXgVVysvPW"
    "E-AnCJ3gNqooj4Y9EZax-Sr9mGQnX5P3ncfCMkRNvUTEAYCgsII6JnQ5yjyUrQD-nkGn99mJDZ0I"
    "wwFL5KkGyuJjviiOZvGx_siUm_188dmpL1N6G_651QacXn8z3fP8Ri323wJRHgr3Djxpbja5dIUZ"
    "7BYo__RgXyZCHLVhWapZ5h4Jsv7a_vl1W8fNCU-SY-KQuguYaz8DhFootNq2OP_35NJNTj9Z77qO"
    "kASY6EGAaqmFdfcchMB81KfqZhWmmekO2DitxQsQQXyk65AJes8ec-_jDXxtDj4t47vyJAWXaxpo"
    "Bt-A2CeXIuhjcR6CESYxh5X3Uhv4DBgasqzB0ah3CQkydhtONG9WDJ1xL_hGqipViUjzzKWhOuBy"
    "uZUUriPYWcQmV0nRQbAjkPn3qq5tyAEf5ya30rTpfdnS4j3JqRVR7UpdRDrHIP_0V3dAf3gEEDD7"
    "J63qa8UiSougE7G5rQpmcA22ixewWnakZ-JFEs-P9G-n7c1mSx9Wdjphae3Gm92F2aqBNejFvckE"
    "_56t8TgkKELSw-Y_kvfAVTxXiBE4buIaCjiVbcE10CViElpIvdDCylmOptPSEuXTCbSLd5tFZzDZ"
    "pA9YeyT-670uoJdJPSJW_s9MeN9e7UhqQkL5YPnejtUO-573uAZsfKnsTBks7T8B9k65FrKwYlfT"
    "kAcdp-wj91QXPA4D-uFFj6PBoQrvgmOz9VpbbJUEH_I3U6DUGRlZ7iqyMOFU-ds46q-ciBrR1DE3"
    "APSKIWc0g_MCvKKKUl4sdvYkDmbb0vpWFjJDqR26X8mq9TiE-ftsiCuW3mvqPot70zMXWrLa6mdu"
    "5HKMR77-qYKUyzotgI6fBxtMJA3rA7w5XzsAoZYD7c26thaYJLcnwFERTrM57j89E0rePCRBUle0"
    "wsGM_eZN31HABqfGdQpdru8wVGpSSke6FVDc3xBz_35tku6NVsJ2MN406jcfKcLrfXd3IuztBZgH"
    "tYqZA-r9errOhHu5IYrBYfoC0NgTbazojX55P8oDpFd0qnyDoZoYTIYHkOJr7WGA1JbUFpR_Yc5Q"
    "6FHMAc8aWeBCO2v08Dctne3AMWZ61Ommkw4yD15aolPldQoTRzYM8AXk-fJO0c9cjLQ8niBxiFbY"
    "SB0ov48Cb4NiBngReY8a9K0f898vNX0rqkaHc6Cx_yWApJep1w_Ct_uNcNCC5RsK3sTjve4vVhol"
    "MpQTSNeO8gEapciOM345oZh04_DV69KnQwJ6wBGrpkV9gOFbwUSvxGRsmDhnFSihV7wvfR77xqV9"
    "E2CJdTZlIzP8lHNbSyf7HK-uuIl2sofwCfzT0IuI5lRMSdf27kbRsd58-nKmKezshekaqmZP0FER"
    "HyFFR19gjJiorc7V3-sCGCliepuqxvP7_wwOIzVok5-ur7W4xd7v9fkNGTAyOkpOUWVscoSlrrTL"
    "zc7V29_zAAAAAAAAAAAAAAAAAAAAAA8aKkA"
;

static std::string decode(const char *b64url) {
    char *out = nullptr;
    size_t len = 0;
    tlsuv_base64url_decode(b64url, &out, &len);
    std::string s(out, len);
    free(out);
    return s;
}

TEST_CASE("ML-DSA certificate verifies a pure signature", "[key]") {
    tls_context *tls = default_tls_context();
    std::string msg = mldsa44_msg;
    std::string sig = decode(mldsa44_sig);
    REQUIRE(sig.size() == 2420);

    tlsuv_certificate_t c = nullptr;
    int rc = tls->load_cert(&c, mldsa44_cert, strlen(mldsa44_cert));
    bool have_mldsa = can_verify_mldsa();
    if (have_mldsa) {
        REQUIRE(rc == 0);
    }

    if (rc == 0) {
        auto verify = [&](enum hash_algo md, const std::string &m, const std::string &s) {
            return c->verify(c, md, m.data(), m.size(), s.data(), s.size());
        };

        CHECK(verify(hash_NONE, msg, sig) == (have_mldsa ? 0 : -1));

        std::string bad_sig = sig;
        bad_sig[100] ^= 0x01;
        CHECK(verify(hash_NONE, msg, bad_sig) == -1);

        std::string bad_msg = msg;
        bad_msg[0] ^= 0x01;
        CHECK(verify(hash_NONE, bad_msg, sig) == -1);

        // ML-DSA has no pre-hash variant here
        CHECK(verify(hash_SHA256, msg, sig) == -1);
        c->free(c);
    }
    tls->free_ctx(tls);
}

TEST_CASE("ML-DSA key signs without a pre-hash", "[key]") {
    tls_context *tls = default_tls_context();

    tlsuv_private_key_t key = nullptr;
    int rc = tls->load_key(&key, mldsa44_key, strlen(mldsa44_key));
    if (can_sign_mldsa) {
        REQUIRE(rc == 0);
    }

    if (key != nullptr) {
        const char *data = "this is an important message";
        size_t datalen = strlen(data);
        char sig[4096] = {};
        size_t siglen = sizeof(sig);

        if (can_sign_mldsa) {
            REQUIRE(key->sign(key, hash_NONE, data, datalen, sig, &siglen) == 0);
            CHECK(siglen == 2420);

            auto pub = key->pubkey(key);
            REQUIRE(pub != nullptr);
            CHECK(pub->verify(pub, hash_NONE, data, datalen, sig, siglen) == 0);
            sig[0] ^= 0x01;
            CHECK(pub->verify(pub, hash_NONE, data, datalen, sig, siglen) == -1);
            pub->free(pub);

            // the certificate carries the same public key
            sig[0] ^= 0x01;
            tlsuv_certificate_t c = nullptr;
            REQUIRE(tls->load_cert(&c, mldsa44_cert, strlen(mldsa44_cert)) == 0);
            CHECK(c->verify(c, hash_NONE, data, datalen, sig, siglen) == 0);
            c->free(c);
        } else {
            CHECK(key->sign(key, hash_NONE, data, datalen, sig, &siglen) == -1);
        }

        siglen = sizeof(sig);
        CHECK(key->sign(key, hash_SHA256, data, datalen, sig, &siglen) == -1);
        key->free(key);
    }
    tls->free_ctx(tls);
}

// hash_NONE must not silently pick a default digest for keys that sign one
TEST_CASE("hash_NONE is refused for a key that signs a digest", "[key]") {
    tls_context *tls = default_tls_context();

    tlsuv_private_key_t key = nullptr;
    REQUIRE(tls->generate_key(&key) == 0);
    auto pub = key->pubkey(key);
    REQUIRE(pub != nullptr);

    const char *data = "this is an important message";
    size_t datalen = strlen(data);
    char sig[512] = {};
    size_t siglen = sizeof(sig);

    CHECK(key->sign(key, hash_NONE, data, datalen, sig, &siglen) == -1);

    siglen = sizeof(sig);
    REQUIRE(key->sign(key, hash_SHA256, data, datalen, sig, &siglen) == 0);
    CHECK(pub->verify(pub, hash_SHA256, data, datalen, sig, siglen) == 0);
    CHECK(pub->verify(pub, hash_NONE, data, datalen, sig, siglen) == -1);

    pub->free(pub);
    key->free(key);
    tls->free_ctx(tls);
}

struct mldsa_level {
    enum tlsuv_key_type type;
    Oid oid;
    size_t sig_len;
};

static const mldsa_level mldsa_levels[] = {
    {TLSUV_KEY_ML_DSA_44, Oid::MlDsa44, 2420},
    {TLSUV_KEY_ML_DSA_65, Oid::MlDsa65, 3309},
    {TLSUV_KEY_ML_DSA_87, Oid::MlDsa87, 4627},
};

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

TEST_CASE("generate_key_ex makes ML-DSA keys", "[key]") {
    auto level = GENERATE(from_range(mldsa_levels));
    INFO("key type " << level.type);

    tls_context *tls = default_tls_context();
    REQUIRE(tls->generate_key_ex != nullptr);

    tlsuv_private_key_t key = nullptr;
    int rc = tls->generate_key_ex(&key, level.type);
    if (!can_sign_mldsa) {
        CHECK(rc != 0);
        CHECK(key == nullptr);
        tls->free_ctx(tls);
        return;
    }
    REQUIRE(rc == 0);
    REQUIRE(key != nullptr);

    REQUIRE(key->key_type != nullptr);
    CHECK(key->key_type(key) == level.type);
    CHECK(der_has(pubkey_der(key), level.oid));

    const char *data = "this is an important message";
    size_t datalen = strlen(data);
    char sig[8192] = {};
    size_t siglen = sizeof(sig);
    REQUIRE(key->sign(key, hash_NONE, data, datalen, sig, &siglen) == 0);
    CHECK(siglen == level.sig_len);

    // the PEM loads back as the same key
    char *pem = nullptr;
    size_t pemlen = 0;
    REQUIRE(key->to_pem(key, &pem, &pemlen) == 0);
    tlsuv_private_key_t loaded = nullptr;
    REQUIRE(tls->load_key(&loaded, pem, pemlen) == 0);
    free(pem);
    CHECK(loaded->key_type(loaded) == level.type);
    auto pub = loaded->pubkey(loaded);
    REQUIRE(pub != nullptr);
    CHECK(pub->verify(pub, hash_NONE, data, datalen, sig, siglen) == 0);
    pub->free(pub);

    loaded->free(loaded);
    key->free(key);
    tls->free_ctx(tls);
}

TEST_CASE("CSR of an ML-DSA key is signed with ML-DSA", "[engine]") {
    if (!can_sign_mldsa) {
        SKIP("TLS backend has no ML-DSA keys");
    }
    auto level = GENERATE(from_range(mldsa_levels));
    INFO("key type " << level.type);

    tls_context *tls = default_tls_context();
    tlsuv_private_key_t key = nullptr;
    REQUIRE(tls->generate_key_ex(&key, level.type) == 0);

    char *pem = nullptr;
    size_t pemlen = 0;
    REQUIRE(tls->generate_csr_to_pem(key, &pem, &pemlen, "CN", "mldsa-csr", NULL) == 0);
    std::string csr(pem, pemlen);
    free(pem);

    CHECK(der_has(pem_der(csr), level.oid));
#ifdef TEST_HAVE_OPENSSL_API
    CHECK(verify_csr(csr) == "/CN=mldsa-csr");
#endif

    key->free(key);
    tls->free_ctx(tls);
}

TEST_CASE("key_type of loaded keys", "[key]") {
    tls_context *tls = default_tls_context();

    tlsuv_private_key_t key = nullptr;
    REQUIRE(tls->generate_key(&key) == 0);
    REQUIRE(key->key_type != nullptr);
    CHECK(key->key_type(key) == TLSUV_KEY_EC_P384);
    key->free(key);

    // tests/certs/server.key is RSA
    const char *rsa_key = str_(TEST_SERVER_KEY);
    REQUIRE(tls->load_key(&key, rsa_key, strlen(rsa_key)) == 0);
    CHECK(key->key_type(key) == TLSUV_KEY_RSA);
    key->free(key);

    if (can_sign_mldsa) {
        REQUIRE(tls->load_key(&key, mldsa44_key, strlen(mldsa44_key)) == 0);
        CHECK(key->key_type(key) == TLSUV_KEY_ML_DSA_44);
        key->free(key);
    }

    tls->free_ctx(tls);
}
