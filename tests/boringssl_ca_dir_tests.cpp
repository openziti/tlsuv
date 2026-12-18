// Copyright (c) 2026. NetFoundry Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
//
// You may obtain a copy of the License at
// https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// tlsuv__add_ca_dir(): the hashed CA directory lookup the BoringSSL backend uses for
// Android's CA directories (files named with the legacy MD5 subject hash), and
// tlsuv__readable_dir_or(), which picks the Conscrypt APEX directory over the system one.
// Built only for the BoringSSL backend.

#include <catch2/catch_all.hpp>

#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include "engine_fixtures.h"

extern "C" {
#include "boringssl/ca_dir.h"
}

namespace {

using x509_ptr = std::unique_ptr<X509, decltype(&X509_free)>;
using store_ptr = std::unique_ptr<X509_STORE, decltype(&X509_STORE_free)>;
using ctx_ptr = std::unique_ptr<X509_STORE_CTX, decltype(&X509_STORE_CTX_free)>;
using hash_fn = uint32_t (*)(const X509_NAME *);

std::string slurp(const char *path) {
    std::ifstream f(path, std::ios::binary);
    REQUIRE(f.good());
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

x509_ptr load_cert(const std::string &pem) {
    std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new_mem_buf(pem.data(), (int)pem.size()), BIO_free);
    x509_ptr cert(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr), X509_free);
    REQUIRE(cert != nullptr);
    return cert;
}

// "<hash>.<suffix>", the file name a directory lookup expects for the CA's subject
std::string hashed_name(const std::string &ca_pem, hash_fn hash, int suffix) {
    auto ca = load_cert(ca_pem);
    char name[32];
    snprintf(name, sizeof(name), "%08x.%d", hash(X509_get_subject_name(ca.get())), suffix);
    return name;
}

// Android has no /tmp, tests run with TMPDIR set to a writable directory there
struct tmp_dir {
    std::string path;
    std::vector<std::string> files;

    tmp_dir() {
        const char *base = getenv("TMPDIR");
        std::string tmpl = std::string(base && *base ? base : "/tmp") + "/tlsuv-ca-dir-XXXXXX";
        std::vector<char> buf(tmpl.begin(), tmpl.end());
        buf.push_back('\0');
        REQUIRE(mkdtemp(buf.data()) != nullptr);
        path = buf.data();
    }

    void put(const std::string &name, const std::string &contents) {
        std::ofstream(path + "/" + name, std::ios::binary) << contents;
        files.push_back(name);
    }

    ~tmp_dir() {
        for (auto &f: files) {
            unlink((path + "/" + f).c_str());
        }
        rmdir(path.c_str());
    }
};

store_ptr new_store() {
    store_ptr store(X509_STORE_new(), X509_STORE_free);
    REQUIRE(store != nullptr);
    return store;
}

// verifies the test server certificate (signed by the test CA) against `store`;
// returns X509_verify_cert()'s result and the verification error
int verify_leaf(X509_STORE *store, int *error = nullptr) {
    auto leaf = load_cert(slurp(test_cert));
    ctx_ptr ctx(X509_STORE_CTX_new(), X509_STORE_CTX_free);
    REQUIRE(ctx != nullptr);
    REQUIRE(X509_STORE_CTX_init(ctx.get(), store, leaf.get(), nullptr) == 1);
    int rc = X509_verify_cert(ctx.get());
    if (error) {
        *error = X509_STORE_CTX_get_error(ctx.get());
    }
    return rc;
}

} // namespace

TEST_CASE("add_ca_dir trusts a CA named by its old or new hash", "[engine][ca_dir]") {
    auto [label, hash] = GENERATE(table<const char *, hash_fn>({
        {"old hash", X509_NAME_hash_old},
        {"new hash", X509_NAME_hash},
    }));
    INFO("file named by the " << label);

    auto ca = slurp(test_ca);
    tmp_dir dir;
    dir.put(hashed_name(ca, hash, 0), ca);

    auto store = new_store();
    CHECK(tlsuv__add_ca_dir(store.get(), dir.path.c_str()) == 0);
    CHECK(verify_leaf(store.get()) == 1);
}

TEST_CASE("add_ca_dir does not trust a CA the directory lacks", "[engine][ca_dir]") {
    // a valid CA, but not the one that signed the test certificate
    auto other = slurp(other_ca);
    tmp_dir dir;
    dir.put(hashed_name(other, X509_NAME_hash_old, 0), other);

    auto store = new_store();
    CHECK(tlsuv__add_ca_dir(store.get(), dir.path.c_str()) == 0);
    int err = 0;
    CHECK(verify_leaf(store.get(), &err) != 1);
    CHECK(err == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
}

TEST_CASE("add_ca_dir finds a CA behind a hash collision", "[engine][ca_dir]") {
    // two CAs share one hash: the unrelated one is <hash>.0, the test CA is <hash>.1
    auto ca = slurp(test_ca);
    auto other = slurp(other_ca);
    auto name = hashed_name(ca, X509_NAME_hash_old, 0);
    auto next = hashed_name(ca, X509_NAME_hash_old, 1);

    tmp_dir dir;
    dir.put(name, other);
    dir.put(next, ca);

    auto store = new_store();
    CHECK(tlsuv__add_ca_dir(store.get(), dir.path.c_str()) == 0);
    CHECK(verify_leaf(store.get()) == 1);
}

TEST_CASE("add_ca_dir loads files with text around the PEM block", "[engine][ca_dir]") {
    // Android's cacerts files are not bare PEM
    const std::string text = "Certificate:\n    Data:\n        Version: 3 (0x2)\n"
                             "        Subject: C=US, O=openziti.org, CN=test CA\n";
    auto ca = slurp(test_ca);

    auto [label, contents] = GENERATE_COPY(table<const char *, std::string>({
        {"text before", text + ca},
        {"text after", ca + text},
        {"text on both sides", text + ca + text},
    }));
    INFO(label);

    tmp_dir dir;
    dir.put(hashed_name(ca, X509_NAME_hash_old, 0), contents);

    auto store = new_store();
    CHECK(tlsuv__add_ca_dir(store.get(), dir.path.c_str()) == 0);
    CHECK(verify_leaf(store.get()) == 1);
}

TEST_CASE("add_ca_dir ignores a file that is not a certificate", "[engine][ca_dir]") {
    auto ca = slurp(test_ca);
    tmp_dir dir;
    dir.put(hashed_name(ca, X509_NAME_hash_old, 0), "this is not a certificate\n");

    auto store = new_store();
    CHECK(tlsuv__add_ca_dir(store.get(), dir.path.c_str()) == 0);
    int err = 0;
    CHECK(verify_leaf(store.get(), &err) != 1);
    CHECK(err == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
}

TEST_CASE("add_ca_dir with a directory that does not exist", "[engine][ca_dir]") {
    tmp_dir dir;
    auto missing = dir.path + "/does-not-exist";

    auto store = new_store();
    CHECK(tlsuv__add_ca_dir(store.get(), missing.c_str()) == 0);
    int err = 0;
    CHECK(verify_leaf(store.get(), &err) != 1);
    CHECK(err == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
}

TEST_CASE("add_ca_dir can be repeated on the same store and directory", "[engine][ca_dir]") {
    // what a repeated set_ca_bundle(NULL) does on Android
    auto ca = slurp(test_ca);
    tmp_dir dir;
    dir.put(hashed_name(ca, X509_NAME_hash_old, 0), ca);

    auto store = new_store();
    CHECK(tlsuv__add_ca_dir(store.get(), dir.path.c_str()) == 0);
    CHECK(tlsuv__add_ca_dir(store.get(), dir.path.c_str()) == 0);
    CHECK(verify_leaf(store.get()) == 1);
}

TEST_CASE("add_ca_dir rejects NULL arguments", "[engine][ca_dir]") {
    auto store = new_store();
    CHECK(tlsuv__add_ca_dir(nullptr, "/etc/security/cacerts") == -1);
    CHECK(tlsuv__add_ca_dir(store.get(), nullptr) == -1);
}

TEST_CASE("readable_dir_or prefers the directory when it exists", "[engine][ca_dir]") {
    tmp_dir preferred;
    tmp_dir fallback;
    CHECK(std::string(tlsuv__readable_dir_or(preferred.path.c_str(), fallback.path.c_str())) == preferred.path);
}

TEST_CASE("readable_dir_or falls back when the preferred directory does not exist", "[engine][ca_dir]") {
    // Android before 14 has no CA directory in the Conscrypt APEX
    tmp_dir base;
    tmp_dir fallback;
    auto missing = base.path + "/does-not-exist";
    CHECK(std::string(tlsuv__readable_dir_or(missing.c_str(), fallback.path.c_str())) == fallback.path);
}

TEST_CASE("readable_dir_or falls back when the preferred path is not a directory", "[engine][ca_dir]") {
    tmp_dir base;
    base.put("cacerts", "a file, not a directory\n");
    tmp_dir fallback;
    auto file = base.path + "/cacerts";
    // readable and executable, so only the directory check can reject it
    REQUIRE(chmod(file.c_str(), 0755) == 0);
    CHECK(std::string(tlsuv__readable_dir_or(file.c_str(), fallback.path.c_str())) == fallback.path);
}

TEST_CASE("readable_dir_or falls back when the preferred directory cannot be read", "[engine][ca_dir]") {
    // root reads any directory
    if (geteuid() == 0) {
        SKIP("running as root");
    }
    tmp_dir preferred;
    tmp_dir fallback;
    REQUIRE(chmod(preferred.path.c_str(), 0) == 0);
    auto picked = std::string(tlsuv__readable_dir_or(preferred.path.c_str(), fallback.path.c_str()));
    // tmp_dir removes the directory when it goes out of scope
    REQUIRE(chmod(preferred.path.c_str(), 0700) == 0);
    CHECK(picked == fallback.path);
}

TEST_CASE("readable_dir_or falls back when there is no preferred directory", "[engine][ca_dir]") {
    CHECK(std::string(tlsuv__readable_dir_or(nullptr, "/etc/security/cacerts")) == "/etc/security/cacerts");
}

#ifdef __ANDROID__
TEST_CASE("the Android CA directory holds certificates", "[engine][ca_dir]") {
    // whichever of the APEX and system directories the device has, the one picked must be a real
    // CA store: a directory of hashed certificate files
    const char *dir = tlsuv__android_ca_dir();
    INFO("directory " << dir);
    REQUIRE(dir != nullptr);

    std::unique_ptr<DIR, decltype(&closedir)> d(opendir(dir), closedir);
    REQUIRE(d != nullptr);
    int certs = 0;
    while (auto *e = readdir(d.get())) {
        std::string name = e->d_name;
        if (name.size() > 2 && name.compare(name.size() - 2, 2, ".0") == 0) {
            certs++;
        }
    }
    CHECK(certs > 0);
}
#endif
