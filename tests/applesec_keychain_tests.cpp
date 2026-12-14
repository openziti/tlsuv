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

// The applesec backend keeps a context's client identity in a temporary file keychain that
// lives as long as the context and the engines that use the identity. Network.framework
// releases the identity (and with it the keychain items) on its own queue, seconds after the
// engine is gone, and a Security.framework keychain item released that late reopens its
// database by *path*: the path must never name a newer keychain. Built only for the applesec
// backend.

#include <catch2/catch_all.hpp>

#include "applesec/context.h"

#if APPLESEC_FILE_KEYCHAIN

#include <dirent.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cstdlib>
#include <iterator>
#include <set>
#include <string>
#include <vector>

#include "engine_fixtures.h"

// the temporary keychains of this process, as the backend names them
// (<TMPDIR>/tlsuv-<pid>-<unique>.keychain)
static std::set<std::string> keychain_files() {
    const char *tmp = getenv("TMPDIR");
    std::string dir = tmp ? tmp : "/tmp/";
    std::string prefix = "tlsuv-" + std::to_string(getpid()) + "-";
    std::string suffix = ".keychain";

    std::set<std::string> found;
    DIR *d = opendir(dir.c_str());
    if (d == nullptr) {
        return found;
    }
    while (dirent *ent = readdir(d)) {
        std::string name = ent->d_name;
        if (name.size() > prefix.size() + suffix.size() &&
            name.compare(0, prefix.size(), prefix) == 0 &&
            name.compare(name.size() - suffix.size(), suffix.size(), suffix) == 0) {
            found.insert(name);
        }
    }
    closedir(d);
    return found;
}

static std::vector<std::string> added_since(const std::set<std::string> &before) {
    auto after = keychain_files();
    std::vector<std::string> added;
    std::set_difference(after.begin(), after.end(), before.begin(), before.end(),
                        std::back_inserter(added));
    return added;
}

TEST_CASE("applesec: a temporary keychain path is never reused", "[engine][applesec][keychain]") {
    // A context that is freed and one allocated right after it commonly share an address, so a
    // path derived from the address names a *different* keychain with the same path as the
    // previous one. The previous keychain's items, released late by Network.framework, would
    // then reopen the new keychain's database while it is being modified.
    std::set<std::string> used;
    for (int i = 0; i < 20; i++) {
        auto before = keychain_files();
        {
            tls_ctx_holder ctx(nullptr);
            ctx.set_identity();

            auto added = added_since(before);
            if (added.empty()) {
                SKIP("no file keychain: built with TLSUV_APPLESEC_APP_KEYCHAIN");
            }
            REQUIRE(added.size() == 1);
            INFO("iteration " << i << ": " << added[0]);
            CHECK(used.insert(added[0]).second);
        }
    }
}

TEST_CASE("applesec: the keychain outlives the context while an engine uses its identity",
          "[engine][applesec][keychain]") {
    // An engine can outlive its context and still needs the key in the context's keychain to
    // sign: the keychain must not be deleted until the engine is gone.
    auto before = keychain_files();
    auto srv = std::make_unique<tls_ctx_holder>(nullptr);
    srv->set_identity();
    auto added = added_since(before);
    if (added.empty()) {
        SKIP("no file keychain: built with TLSUV_APPLESEC_APP_KEYCHAIN");
    }
    REQUIRE(added.size() == 1);
    std::string keychain = added[0];

    tls_ctx_holder clt(test_ca);
    {
        engine_holder srv_eng(srv->tls->new_server_engine(srv->tls));
        engine_holder clt_eng(clt.tls->new_engine(clt.tls, test_host));
        REQUIRE(srv_eng.e != nullptr);
        REQUIRE(clt_eng.e != nullptr);

        auto t = make_mem();
        t->attach(clt_eng, srv_eng);
        REQUIRE(do_handshake(clt_eng, srv_eng));

        srv.reset(); // free_ctx(): the server engine still holds the identity
        CHECK(keychain_files().count(keychain) == 1);

        check_transfer(clt_eng, srv_eng, "hello server");
    } // the engines are freed here

    // ... and once they are, the keychain goes (an engine is deallocated after Network.framework's
    // last callback, a moment after engine_free())
    for (int i = 0; i < 100 && keychain_files().count(keychain) != 0; i++) {
        usleep(50 * 1000);
    }
    CHECK(keychain_files().count(keychain) == 0);
}

static bool path_exists(const std::string &path) {
    return access(path.c_str(), F_OK) == 0;
}

static void touch(const std::string &path) {
    FILE *f = fopen(path.c_str(), "w");
    REQUIRE(f != nullptr);
    fclose(f);
}

TEST_CASE("applesec: keychains left behind by dead processes are removed", "[engine][applesec][keychain]") {
    // A process that exits before its last engine is deallocated never deletes the keychain
    // (the engine's reference is the last one), nor does one that crashed. The next
    // keychain created sweeps those of processes that are gone, and only those.
    const char *tmp = getenv("TMPDIR");
    std::string dir = tmp ? tmp : "/tmp/";

    pid_t dead = fork();
    if (dead == 0) {
        _exit(0);
    }
    REQUIRE(dead > 0);
    int status = 0;
    REQUIRE(waitpid(dead, &status, 0) == dead);

    auto name = [&](pid_t pid, const char *tail) {
        return dir + "tlsuv-" + std::to_string(pid) + "-" + tail + ".keychain";
    };
    std::string stale = name(dead, "7");
    std::string stale_old = name(dead, "0x7a134ec000"); // named after the context's address
    std::string running = name(getppid(), "7");          // the parent is still running
    for (auto &p: {stale, stale_old, running}) {
        touch(p);
    }

    auto before = keychain_files();
    bool made_keychain, stale_gone, stale_old_gone, running_kept;
    {
        tls_ctx_holder ctx(nullptr);
        ctx.set_identity(); // creates a keychain
        made_keychain = !added_since(before).empty();
        stale_gone = !path_exists(stale);
        stale_old_gone = !path_exists(stale_old);
        running_kept = path_exists(running);
    }

    unlink(stale.c_str());
    unlink(stale_old.c_str());
    unlink(running.c_str());

    if (!made_keychain) {
        SKIP("no file keychain: built with TLSUV_APPLESEC_APP_KEYCHAIN");
    }
    CHECK(stale_gone);
    CHECK(stale_old_gone);
    CHECK(running_kept);
}

// Hidden: run it as `all_tests "[stress]"`; TLSUV_STRESS_ITERATIONS sets the count.
// What the CI crashes looked like: the next context's key import on the main thread, while
// Network.framework's queue is still releasing the previous context's keychain items.
TEST_CASE("applesec: contexts and engines freed back to back", "[applesec][keychain][.stress]") {
    const char *env = getenv("TLSUV_STRESS_ITERATIONS");
    int iterations = env ? atoi(env) : 100;

    for (int i = 0; i < iterations; i++) {
        INFO("iteration " << i);
        tls_ctx_holder srv(nullptr);
        srv.set_identity();
        tls_ctx_holder clt(test_ca);
        {
            // engines first, then the contexts (and with them the keychain)
            engine_holder srv_eng(srv.tls->new_server_engine(srv.tls));
            engine_holder clt_eng(clt.tls->new_engine(clt.tls, test_host));
            REQUIRE(srv_eng.e != nullptr);
            REQUIRE(clt_eng.e != nullptr);

            auto t = make_mem();
            t->attach(clt_eng, srv_eng);
            REQUIRE(do_handshake(clt_eng, srv_eng));
            check_transfer(clt_eng, srv_eng, "hello server");
        }
    }
}

// Hidden, like the one above. The other order: the contexts go first, so the server engine
// drops the last keychain reference, and the keychain must outlive everything the engine
// frees that still holds the identity (its protocol parameters do).
TEST_CASE("applesec: contexts freed before engines, back to back", "[applesec][keychain][.stress]") {
    const char *env = getenv("TLSUV_STRESS_ITERATIONS");
    int iterations = env ? atoi(env) : 100;

    for (int i = 0; i < iterations; i++) {
        INFO("iteration " << i);
        auto srv = std::make_unique<tls_ctx_holder>(nullptr);
        srv->set_identity();
        auto clt = std::make_unique<tls_ctx_holder>(test_ca);
        {
            engine_holder srv_eng(srv->tls->new_server_engine(srv->tls));
            engine_holder clt_eng(clt->tls->new_engine(clt->tls, test_host));
            REQUIRE(srv_eng.e != nullptr);
            REQUIRE(clt_eng.e != nullptr);

            auto t = make_mem();
            t->attach(clt_eng, srv_eng);
            REQUIRE(do_handshake(clt_eng, srv_eng));
            check_transfer(clt_eng, srv_eng, "hello server");
            srv.reset(); // the engines now hold the last keychain references
            clt.reset();
        }
    }
}

#endif // APPLESEC_FILE_KEYCHAIN
