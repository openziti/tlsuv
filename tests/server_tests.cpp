/*
Copyright 2025 NetFoundry, Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// End-to-end tests for server-side TLS engines (tls_context->new_server_engine).
// Both peers live in this process, so no external test server is needed. Every
// end-to-end case runs over each transport in turn: an in-memory transport
// (engine set_io), a uv_socketpair(), and a loopback TCP socket pair (both
// engine set_io_fd).

#include <catch2/catch_all.hpp>

#include <tlsuv/tls_engine.h>
#include "fixtures.h"
#include "mock_keychain.h"
#include "openssl_fixtures.h"
#include <uv.h>

#include <algorithm>
#include <cstring>
#include <deque>
#include <memory>
#include <string>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#define SOCKET int
#define INVALID_SOCKET (-1)
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <unistd.h>
#endif

#include "engine_fixtures.h"

// ---------------------------------------------------------------- transports

// loopback socket pair, both ends non-blocking so a single thread can drive both
// handshakes: BIO_s_socket turns EAGAIN into retry flags, so handshake() returns
// TLS_HS_CONTINUE instead of blocking.
static void set_nonblocking(SOCKET s) {
#if defined(_WIN32)
    u_long mode = 1;
    REQUIRE(ioctlsocket(s, FIONBIO, &mode) == 0);
#else
    int fl = fcntl(s, F_GETFL, 0);
    REQUIRE(fcntl(s, F_SETFL, fl | O_NONBLOCK) == 0);
#endif
}

static void sock_close(SOCKET s) {
    if (s == INVALID_SOCKET) return;
#if defined(_WIN32)
    closesocket(s);
#else
    close(s);
#endif
}

struct socket_transport : transport {
    SOCKET listener = INVALID_SOCKET;
    SOCKET clt_sock = INVALID_SOCKET;
    SOCKET srv_sock = INVALID_SOCKET;

    const char* name() override {
        return "socket_transport";
    }

    socket_transport() {
#if defined(_WIN32)
        WSADATA d;
        WSAStartup(MAKEWORD(2, 2), &d);
#endif
        listener = socket(AF_INET, SOCK_STREAM, 0);
        REQUIRE(listener != INVALID_SOCKET);

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = 0; // ephemeral
        addr.sin_addr.s_addr = inet_addr("127.0.0.1");
        REQUIRE(bind(listener, (sockaddr *) &addr, sizeof(addr)) == 0);
        REQUIRE(listen(listener, 1) == 0);

        socklen_t len = sizeof(addr);
        REQUIRE(getsockname(listener, (sockaddr *) &addr, &len) == 0);

        clt_sock = socket(AF_INET, SOCK_STREAM, 0);
        REQUIRE(clt_sock != INVALID_SOCKET);
        // blocking connect: completes immediately on loopback with a pending listen
        REQUIRE(connect(clt_sock, (sockaddr *) &addr, sizeof(addr)) == 0);

        srv_sock = accept(listener, nullptr, nullptr);
        REQUIRE(srv_sock != INVALID_SOCKET);

        set_nonblocking(clt_sock);
        set_nonblocking(srv_sock);
    }

    ~socket_transport() override {
        sock_close(clt_sock);
        sock_close(srv_sock);
        sock_close(listener);
#if defined(_WIN32)
        WSACleanup();
#endif
    }

    void attach(tlsuv_engine_t clt, tlsuv_engine_t srv) override {
        clt->set_io_fd(clt, (tlsuv_sock_t) clt_sock);
        srv->set_io_fd(srv, (tlsuv_sock_t) srv_sock);
    }
};

// uv_socketpair(): a pre-connected pair with no listener, bind or accept. Cheaper
// and less racy than the TCP transport, and on POSIX it is an AF_UNIX pair rather
// than loopback TCP, so it also covers a non-INET socket under the engine.
struct uv_socketpair_transport : transport {
    uv_os_sock_t fds[2] = {(uv_os_sock_t) INVALID_SOCKET, (uv_os_sock_t) INVALID_SOCKET};

    uv_socketpair_transport() {
        REQUIRE(uv_socketpair(SOCK_STREAM, 0, fds, UV_NONBLOCK_PIPE, UV_NONBLOCK_PIPE) == 0);
        set_nonblocking(fds[0]);
        set_nonblocking(fds[1]);
    }

    ~uv_socketpair_transport() override {
        sock_close((SOCKET) fds[0]);
        sock_close((SOCKET) fds[1]);
    }

    void attach(tlsuv_engine_t clt, tlsuv_engine_t srv) override {
        clt->set_io_fd(clt, (tlsuv_sock_t) fds[0]);
        srv->set_io_fd(srv, (tlsuv_sock_t) fds[1]);
    }

    const char* name() override {
        return "socketpair";
    }
};

using transport_factory = std::unique_ptr<transport> (*)();

static std::unique_ptr<transport> make_socketpair() { return std::make_unique<uv_socketpair_transport>(); }
static std::unique_ptr<transport> make_socket() { return std::make_unique<socket_transport>(); }

// ------------------------------------------------------------------- drivers

static int read_some(tlsuv_engine_t e, char *buf, size_t cap, size_t *out) {
    *out = 0;
    for (int i = 0; i < MAX_ITERATIONS; i++) {
        int rc = e->read(e, buf, out, cap);
        if (rc != TLS_AGAIN) return rc;
        uv_sleep(1);
    }
    return TLS_AGAIN;
}

// ------------------------------------------------------------------ contexts

// frees the certificate even when a REQUIRE throws
struct cert_holder {
    tlsuv_certificate_t c = nullptr;
    cert_holder() = default;
    cert_holder(const cert_holder &) = delete;
    cert_holder &operator=(const cert_holder &) = delete;
    ~cert_holder() { if (c) c->free(c); }
};

// --------------------------------------------------------------------- tests

TEST_CASE("server engine requires own cert", "[engine][server]") {
    tls_ctx_holder srv(test_ca);
    SKIP_UNLESS_SERVER_SUPPORTED(srv);

    // no set_own_cert(): there is no identity to serve
    CHECK(srv.tls->new_server_engine(srv.tls) == nullptr);
}

TEST_CASE("server engine handshake and data", "[engine][server]") {
    auto make = GENERATE(as<transport_factory>{}, make_mem, make_socketpair, make_socket);

    // no CA bundle: a server with one requires client certificates
    tls_ctx_holder srv(nullptr);
    SKIP_UNLESS_SERVER_SUPPORTED(srv);
    srv.set_identity();

    tls_ctx_holder clt(test_ca);

    engine_holder srv_eng(srv.tls->new_server_engine(srv.tls));
    engine_holder clt_eng(clt.tls->new_engine(clt.tls, test_host));
    REQUIRE(srv_eng.e != nullptr);
    REQUIRE(clt_eng.e != nullptr);

    auto t = make();
    t->attach(clt_eng, srv_eng);

    REQUIRE(do_handshake(clt_eng, srv_eng));

    WHEN("small payload both ways: " << t->name()) {
        check_transfer(clt_eng, srv_eng, "hello server");
        check_transfer(srv_eng, clt_eng, "hello client");
    }

    WHEN("payload spanning multiple TLS records: " << t->name()) {
        std::string big;
        for (int i = 0; i < 4096; i++) big += "0123456789"; // 40KB
        check_transfer(clt_eng, srv_eng, big);
        check_transfer(srv_eng, clt_eng, big);
    }

    WHEN("close notify: " << t->name()) {
#if defined(TEST_applesec)
        // applesec close() does not block: close_notify is produced asynchronously and
        // flushed from the engine's queue, which it can do for socket IO only (set_io
        // callbacks belong to the owner and are not thread safe)
        if (std::string(t->name()) == "mem_transport") {
            SKIP("applesec does not send close_notify over set_io");
        }
#endif
        CHECK(clt_eng->close(clt_eng) == 0);

        char buf[128];
        size_t n = 0;
        CHECK(read_some(srv_eng, buf, sizeof(buf), &n) == TLS_EOF);
    }
}

// a CA that did not sign tests/certs/server.crt
static const char *unrelated_ca = R"(-----BEGIN CERTIFICATE-----
MIIBqjCCAVCgAwIBAgIUSKubiTHEMl29Fr5v20tGMtgmQWowCgYIKoZIzj0EAwIw
MjEUMBIGA1UECgwLdGxzdXYgdGVzdHMxGjAYBgNVBAMMEVVucmVsYXRlZCBUZXN0
IENBMCAXDTI2MTAwMjEzMzc1MVoYDzIxMjYwOTA4MTMzNzUxWjAyMRQwEgYDVQQK
DAt0bHN1diB0ZXN0czEaMBgGA1UEAwwRVW5yZWxhdGVkIFRlc3QgQ0EwWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAATwn4ApSZjC3I3HwYTFij9gaWQ64dYwJszBrMEJ
XoaQcPtBT/7b5af6KkhyWNtGfMAk9NqcgrDOd7gOgy4ZQruao0IwQDAdBgNVHQ4E
FgQUPpS2JZYaENmsdFXZ5CDTdIBgdRcwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8B
Af8EBAMCAQYwCgYIKoZIzj0EAwIDSAAwRQIgJioIfrIHeHaTZBfWnedVSqQ8u0S3
+gcaVIyaqRPNOEwCIQDkZ5OV7VsdPxGD398+1rk7Zflly97Mgo7d0Daet7iSzA==
-----END CERTIFICATE-----
)";

// handshake a new client engine of `clt` against a new server engine of `srv`
static bool handshake_succeeds(tls_context *clt, tls_context *srv) {
    engine_holder srv_eng(srv->new_server_engine(srv));
    engine_holder clt_eng(clt->new_engine(clt, test_host));
    REQUIRE(srv_eng.e != nullptr);
    REQUIRE(clt_eng.e != nullptr);

    auto t = make_mem();
    t->attach(clt_eng, srv_eng);
    return do_handshake(clt_eng, srv_eng);
}

TEST_CASE("client CA bundle decides which server is trusted", "[engine][server]") {
    tls_ctx_holder srv(nullptr);
    SKIP_UNLESS_SERVER_SUPPORTED(srv);
    srv.set_identity();

    // the test CA is not in the system CA store
    tls_ctx_holder clt(nullptr);
    CHECK_FALSE(handshake_succeeds(clt.tls, srv.tls));

    SECTION("a custom bundle with the signing CA") {
        REQUIRE(clt.tls->set_ca_bundle(clt.tls, test_ca, strlen(test_ca)) == 0);
        CHECK(handshake_succeeds(clt.tls, srv.tls));
    }

    SECTION("a custom bundle without the signing CA") {
        REQUIRE(clt.tls->set_ca_bundle(clt.tls, unrelated_ca, strlen(unrelated_ca)) == 0);
        CHECK_FALSE(handshake_succeeds(clt.tls, srv.tls));
    }

    SECTION("a new bundle replaces the previous one") {
        REQUIRE(clt.tls->set_ca_bundle(clt.tls, test_ca, strlen(test_ca)) == 0);
        CHECK(handshake_succeeds(clt.tls, srv.tls));

        REQUIRE(clt.tls->set_ca_bundle(clt.tls, unrelated_ca, strlen(unrelated_ca)) == 0);
        CHECK_FALSE(handshake_succeeds(clt.tls, srv.tls));

        REQUIRE(clt.tls->set_ca_bundle(clt.tls, test_ca, strlen(test_ca)) == 0);
        CHECK(handshake_succeeds(clt.tls, srv.tls));
    }

    SECTION("NULL goes back to the system CA store") {
        REQUIRE(clt.tls->set_ca_bundle(clt.tls, test_ca, strlen(test_ca)) == 0);
        CHECK(handshake_succeeds(clt.tls, srv.tls));

        REQUIRE(clt.tls->set_ca_bundle(clt.tls, nullptr, 0) == 0);
        CHECK_FALSE(handshake_succeeds(clt.tls, srv.tls));

        // and a custom bundle can be set again afterwards
        REQUIRE(clt.tls->set_ca_bundle(clt.tls, test_ca, strlen(test_ca)) == 0);
        CHECK(handshake_succeeds(clt.tls, srv.tls));
    }

    SECTION("a rejected bundle leaves the current one in place") {
        REQUIRE(clt.tls->set_ca_bundle(clt.tls, test_ca, strlen(test_ca)) == 0);

        const char *bad = "this is not a certificate";
        CHECK(clt.tls->set_ca_bundle(clt.tls, bad, strlen(bad)) != 0);
        CHECK(handshake_succeeds(clt.tls, srv.tls));
    }
}

TEST_CASE("server engine ALPN", "[engine][server]") {
    auto make = GENERATE(as<transport_factory>{}, make_mem, make_socketpair, make_socket);

    tls_ctx_holder srv(nullptr);
    SKIP_UNLESS_SERVER_SUPPORTED(srv);
    srv.set_identity();

    tls_ctx_holder clt(test_ca);

    engine_holder srv_eng(srv.tls->new_server_engine(srv.tls));
    engine_holder clt_eng(clt.tls->new_engine(clt.tls, test_host));

    auto t = make();

    WHEN("server list order wins: " << t->name()) {
        // the client offers baz before bar, so a "bar" result can only come from
        // the server's own preference order
        const char *srv_protos[] = {"bar", "baz"};
        const char *clt_protos[] = {"foo", "baz", "bar"};
        srv_eng->set_protocols(srv_eng, srv_protos, 2);
        clt_eng->set_protocols(clt_eng, clt_protos, 3);

        t->attach(clt_eng, srv_eng);
        REQUIRE(do_handshake(clt_eng, srv_eng));

        CHECK_THAT(srv_eng->get_alpn(srv_eng), Catch::Matchers::Equals("bar"));
        CHECK_THAT(clt_eng->get_alpn(clt_eng), Catch::Matchers::Equals("bar"));
    }

    WHEN("no overlap: " << t->name()) {
        const char *srv_protos[] = {"bar"};
        const char *clt_protos[] = {"foo"};
        srv_eng->set_protocols(srv_eng, srv_protos, 1);
        clt_eng->set_protocols(clt_eng, clt_protos, 1);

        t->attach(clt_eng, srv_eng);
#if defined(TEST_win32crypto) || defined(TEST_applesec)
        // Schannel and Network.framework treat a fully disjoint ALPN offer as a fatal
        // handshake error (SEC_E_APPLICATION_PROTOCOL_MISMATCH / no_application_protocol)
        // rather than completing without a negotiated protocol like the other backends do.
        REQUIRE_FALSE(do_handshake(clt_eng, srv_eng));
#else
        REQUIRE(do_handshake(clt_eng, srv_eng));

        CHECK_THAT(srv_eng->get_alpn(srv_eng), Catch::Matchers::Equals(""));
        CHECK_THAT(clt_eng->get_alpn(clt_eng), Catch::Matchers::Equals(""));
#endif
    }

    WHEN("server offers none: " << t->name()) {
        const char *clt_protos[] = {"foo"};
        clt_eng->set_protocols(clt_eng, clt_protos, 1);

        t->attach(clt_eng, srv_eng);
        REQUIRE(do_handshake(clt_eng, srv_eng));

        CHECK_THAT(srv_eng->get_alpn(srv_eng), Catch::Matchers::Equals(""));
        CHECK_THAT(clt_eng->get_alpn(clt_eng), Catch::Matchers::Equals(""));
    }
}

// the server sees a client certificate whose subject has the given CN
static void check_peer_cn(tlsuv_engine_t srv_eng, const char *cn) {
    REQUIRE(srv_eng->get_peer_cert != nullptr);
    cert_holder peer;
    REQUIRE(srv_eng->get_peer_cert(srv_eng, &peer.c) == 0);
    REQUIRE(peer.c != nullptr);

    const char *text = peer.c->get_text(peer.c);
    REQUIRE(text != nullptr);
    CHECK_THAT(text, Catch::Matchers::ContainsSubstring(cn));

    char *pem = nullptr;
    size_t pemlen = 0;
    REQUIRE(peer.c->to_pem(peer.c, 0, &pem, &pemlen) == 0);
    std::unique_ptr<char, decltype(&free)> pem_guard(pem, free);
    CHECK(pemlen > 0);
}

TEST_CASE("server engine with CA bundle requires client cert", "[engine][server]") {
    auto make = GENERATE(as<transport_factory>{}, make_mem, make_socketpair, make_socket);

    // the bundle is what makes the server ask for (and require) a client cert
    tls_ctx_holder srv(test_ca);
    SKIP_UNLESS_SERVER_SUPPORTED(srv);
    srv.set_identity();

    tls_ctx_holder clt(test_ca);

    engine_holder srv_eng(srv.tls->new_server_engine(srv.tls));
    REQUIRE(srv_eng.e != nullptr);

    SECTION("client presents a certificate from the bundle's CA") {
        clt.set_identity();

        engine_holder clt_eng(clt.tls->new_engine(clt.tls, test_host));
        auto t = make();
        t->attach(clt_eng, srv_eng);
        REQUIRE(do_handshake(clt_eng, srv_eng));

        check_peer_cn(srv_eng, "CN=localhost");
        check_transfer(clt_eng, srv_eng, "mutual");
    }

    SECTION("client presents a certificate from another CA") {
        clt.set_other_identity();

        engine_holder clt_eng(clt.tls->new_engine(clt.tls, test_host));
        auto t = make();
        t->attach(clt_eng, srv_eng);
        CHECK_FALSE(do_handshake(clt_eng, srv_eng));
    }

    SECTION("client presents no certificate") {
        engine_holder clt_eng(clt.tls->new_engine(clt.tls, test_host));
        auto t = make();
        t->attach(clt_eng, srv_eng);
        CHECK_FALSE(do_handshake(clt_eng, srv_eng));
    }
}

TEST_CASE("server engine trusts only its CA bundle for client certs", "[engine][server]") {
    // the bundle replaces the default CAs: with a bundle holding only the other
    // CA, a cert signed by the test CA is not accepted, and vice versa
    tls_ctx_holder srv(other_ca);
    SKIP_UNLESS_SERVER_SUPPORTED(srv);
    srv.set_identity();

    tls_ctx_holder clt(test_ca);

    SECTION("cert signed by the bundle's CA") {
        clt.set_other_identity();
        CHECK(handshake_succeeds(clt.tls, srv.tls));
    }

    SECTION("cert signed by a CA outside the bundle") {
        clt.set_identity();
        CHECK_FALSE(handshake_succeeds(clt.tls, srv.tls));
    }

    SECTION("a new bundle replaces the previous one") {
        clt.set_identity();
        CHECK_FALSE(handshake_succeeds(clt.tls, srv.tls));

        REQUIRE(srv.tls->set_ca_bundle(srv.tls, test_ca, strlen(test_ca)) == 0);
        CHECK(handshake_succeeds(clt.tls, srv.tls));
    }
}

TEST_CASE("client engine peer certificate", "[engine][server]") {
    auto make = GENERATE(as<transport_factory>{}, make_mem, make_socketpair, make_socket);

    tls_ctx_holder srv(nullptr);
    SKIP_UNLESS_SERVER_SUPPORTED(srv);
    srv.set_identity();

    tls_ctx_holder clt(test_ca);

    engine_holder srv_eng(srv.tls->new_server_engine(srv.tls));
    engine_holder clt_eng(clt.tls->new_engine(clt.tls, test_host));
    if (clt_eng->get_peer_cert == nullptr) {
        SKIP("get_peer_cert is not implemented");
    }

    // no handshake yet, no peer certificate
    cert_holder peer;
    CHECK(clt_eng->get_peer_cert(clt_eng, &peer.c) == TLS_ERR);
    CHECK(peer.c == nullptr);

    auto t = make();
    t->attach(clt_eng, srv_eng);
    REQUIRE(do_handshake(clt_eng, srv_eng));

    // the client gets the server's certificate
    REQUIRE(clt_eng->get_peer_cert(clt_eng, &peer.c) == 0);
    REQUIRE(peer.c != nullptr);

    // get_text is optional
    if (peer.c->get_text != nullptr) {
        const char *text = peer.c->get_text(peer.c);
        REQUIRE(text != nullptr);
        CHECK_THAT(text, Catch::Matchers::ContainsSubstring("CN=localhost"));
    }

    char *pem = nullptr;
    size_t pemlen = 0;
    REQUIRE(peer.c->to_pem(peer.c, 0, &pem, &pemlen) == 0);
    std::unique_ptr<char, decltype(&free)> pem_guard(pem, free);
    CHECK(pemlen > 0);
}

TEST_CASE("server engine without CA requests no client cert", "[engine][server]") {
    auto make = GENERATE(as<transport_factory>{}, make_mem, make_socketpair, make_socket);

    // no CA bundle and no verify callback: there is nothing to verify a client
    // cert against, so the server must not ask for one
    tls_ctx_holder srv(nullptr);
    SKIP_UNLESS_SERVER_SUPPORTED(srv);
    srv.set_identity();

    // the client still needs the CA to verify the server
    tls_ctx_holder clt(test_ca);
    clt.set_identity();

    engine_holder srv_eng(srv.tls->new_server_engine(srv.tls));
    engine_holder clt_eng(clt.tls->new_engine(clt.tls, test_host));
    auto t = make();
    t->attach(clt_eng, srv_eng);

    REQUIRE(do_handshake(clt_eng, srv_eng));

    // the client has an identity, so an absent peer cert proves the server never
    // sent a CertificateRequest
    if (srv_eng->get_peer_cert != nullptr) {
        cert_holder peer;
        CHECK(srv_eng->get_peer_cert(srv_eng, &peer.c) == TLS_ERR);
        CHECK(peer.c == nullptr);
    }

    INFO("transport: " << t->name());
    check_transfer(clt_eng, srv_eng, "no client auth");
}

static int verify_calls = 0;
static int verify_result = 0;

static int counting_verify(const struct tlsuv_certificate_s *cert, void *ctx) {
    verify_calls++;
    return verify_result;
}

TEST_CASE("server engine client cert verify callback", "[engine][server]") {
    auto make = GENERATE(as<transport_factory>{}, make_mem, make_socketpair, make_socket);

    verify_calls = 0;

    // callback only, no CA bundle: the callback alone decides, the system trust
    // store is never consulted
    tls_ctx_holder srv(nullptr);
    SKIP_UNLESS_SERVER_SUPPORTED(srv);
    srv.set_identity();
    srv.tls->set_cert_verify(srv.tls, counting_verify, nullptr);

    tls_ctx_holder clt(test_ca);
    engine_holder srv_eng(srv.tls->new_server_engine(srv.tls));
    REQUIRE(srv_eng.e != nullptr);

    SECTION("callback accepts a client cert no trusted CA signed") {
        // nothing trusts other-ca (not the system store either): it only gets
        // through if the callback is the sole judge
        verify_result = 0;
        clt.set_other_identity();

        engine_holder clt_eng(clt.tls->new_engine(clt.tls, test_host));
        auto t = make();
        t->attach(clt_eng, srv_eng);

        CHECK(do_handshake(clt_eng, srv_eng));
        CHECK(verify_calls == 1);
        check_peer_cn(srv_eng, "CN=other-client");
    }

    SECTION("callback accepts the client cert") {
        verify_result = 0;
        clt.set_identity();

        engine_holder clt_eng(clt.tls->new_engine(clt.tls, test_host));
        auto t = make();
        t->attach(clt_eng, srv_eng);

        CHECK(do_handshake(clt_eng, srv_eng));
        CHECK(verify_calls == 1);
    }

    SECTION("callback rejects the client cert") {
        verify_result = -1;
        clt.set_identity();

        engine_holder clt_eng(clt.tls->new_engine(clt.tls, test_host));
        auto t = make();
        t->attach(clt_eng, srv_eng);

        CHECK_FALSE(do_handshake(clt_eng, srv_eng));
        CHECK(verify_calls == 1);
    }

    SECTION("a client without a cert is rejected, callback not invoked") {
        verify_result = 0; // would accept, but never gets asked

        engine_holder clt_eng(clt.tls->new_engine(clt.tls, test_host));
        auto t = make();
        t->attach(clt_eng, srv_eng);

        CHECK_FALSE(do_handshake(clt_eng, srv_eng));
        CHECK(verify_calls == 0);
    }
}

TEST_CASE("server engine callback takes precedence over CA bundle", "[engine][server]") {
    auto make = GENERATE(as<transport_factory>{}, make_mem, make_socketpair, make_socket);

    verify_calls = 0;

    tls_ctx_holder srv(test_ca);
    SKIP_UNLESS_SERVER_SUPPORTED(srv);
    srv.set_identity();
    srv.tls->set_cert_verify(srv.tls, counting_verify, nullptr);

    tls_ctx_holder clt(test_ca);
    engine_holder srv_eng(srv.tls->new_server_engine(srv.tls));
    REQUIRE(srv_eng.e != nullptr);

    SECTION("callback accepts a cert outside the bundle") {
        verify_result = 0;
        clt.set_other_identity();

        engine_holder clt_eng(clt.tls->new_engine(clt.tls, test_host));
        auto t = make();
        t->attach(clt_eng, srv_eng);

        CHECK(do_handshake(clt_eng, srv_eng));
        CHECK(verify_calls == 1);
    }

    SECTION("callback rejects a cert from the bundle's CA") {
        verify_result = -1;
        clt.set_identity();

        engine_holder clt_eng(clt.tls->new_engine(clt.tls, test_host));
        auto t = make();
        t->attach(clt_eng, srv_eng);

        CHECK_FALSE(do_handshake(clt_eng, srv_eng));
        CHECK(verify_calls == 1);
    }
}

// every TLS_ERR / TLS_HS_ERROR comes with a reason in strerror()
TEST_CASE("engine reports an error on failure", "[engine][server]") {
    auto make = GENERATE(as<transport_factory>{}, make_mem, make_socketpair, make_socket);

    tls_ctx_holder srv(nullptr);
    SKIP_UNLESS_SERVER_SUPPORTED(srv);
    srv.set_identity();

    // the client does not trust the test CA (system trust store only)
    tls_ctx_holder clt(nullptr);

    engine_holder srv_eng(srv.tls->new_server_engine(srv.tls));
    engine_holder clt_eng(clt.tls->new_engine(clt.tls, test_host));

#if defined(TEST_applesec)
    SECTION("write before handshake") {
        CHECK(clt_eng->write(clt_eng, "x", 1) == TLS_ERR);
        const char *err = clt_eng->strerror(clt_eng);
        REQUIRE(err != nullptr);
        CHECK(strlen(err) > 0);
    }
#endif

    SECTION("untrusted server certificate") {
        auto t = make();
        INFO("transport: " << t->name());
        t->attach(clt_eng, srv_eng);

        // pump like do_handshake(), but keep what handshake() returned: which side
        // fails first depends on the backend, and whichever returns TLS_HS_ERROR
        // must say why
        tls_handshake_state cs = TLS_HS_BEFORE, ss = TLS_HS_BEFORE;
        for (int i = 0; i < MAX_ITERATIONS && cs != TLS_HS_ERROR && ss != TLS_HS_ERROR; i++) {
            cs = clt_eng->handshake(clt_eng);
            ss = srv_eng->handshake(srv_eng);
            uv_sleep(1);
        }
        REQUIRE((cs == TLS_HS_ERROR || ss == TLS_HS_ERROR));

        for (auto [eng, st] : {std::pair{(tlsuv_engine_t) clt_eng, cs}, std::pair{(tlsuv_engine_t) srv_eng, ss}}) {
            if (st != TLS_HS_ERROR) continue;
            const char *err = eng->strerror(eng);
            REQUIRE(err != nullptr);
            CHECK(strlen(err) > 0);
        }
    }
}

TEST_CASE("server engine reset", "[engine][server]") {
    auto make = GENERATE(as<transport_factory>{}, make_socketpair, make_socket);

    tls_ctx_holder srv(nullptr);
    SKIP_UNLESS_SERVER_SUPPORTED(srv);
    srv.set_identity();

    tls_ctx_holder clt(test_ca);

    const char *protos[] = {"bar"};
    engine_holder srv_eng(srv.tls->new_server_engine(srv.tls));
    if (srv_eng->reset == nullptr) {
        SKIP("reset is not implemented");
    }
    srv_eng->set_protocols(srv_eng, protos, 1);

    for (int round = 0; round < 2; round++) {
        engine_holder clt_eng(clt.tls->new_engine(clt.tls, test_host));
        clt_eng->set_protocols(clt_eng, protos, 1);

        auto t = make();
        t->attach(clt_eng, srv_eng);

        INFO("transport: " << t->name());

        REQUIRE(do_handshake(clt_eng, srv_eng));
        // accept state and the supported protocol list survive reset()
        CHECK_THAT(srv_eng->get_alpn(srv_eng), Catch::Matchers::Equals("bar"));
        check_transfer(clt_eng, srv_eng, "round " + std::to_string(round));

        REQUIRE(srv_eng->reset(srv_eng) == 0);
    }
}


#ifdef TEST_HAVE_OPENSSL_API
// TLS 1.3 only allows RSA-PSS for RSA keys, and keychains do not sign RSA-PSS themselves:
// they sign the padded block that tlsuv builds (RSA_NO_PADDING). With TLS 1.3 required
// there is no TLS 1.2 fallback to PKCS#1 v1.5, so the handshake only works with RSA-PSS.
TEST_CASE("server engine with RSA keychain key signs RSA-PSS", "[engine][server]") {
    auto min_version = GENERATE(as<enum tls_version>{}, TLSUV_TLS12, TLSUV_TLS13);
    INFO("minimum TLS version " << min_version);

    MockKeychainScope mock_scope;
    auto &mock = mock_keychain();
    mock.set_format(MockFormat::SPKI);

    tls_ctx_holder srv(nullptr);
    SKIP_UNLESS_SERVER_SUPPORTED(srv);
    REQUIRE(srv.tls->load_keychain_key != nullptr);

    std::string name = "rsa-pss-test-key";
    REQUIRE(mock.add(name, keychain_key_rsa));
    DEFER { mock.remove(name); };

    REQUIRE(srv.tls->load_keychain_key(&srv.key, name.c_str()) == 0);

    char *pem = nullptr;
    size_t pemlen = 0;
    REQUIRE(srv.tls->generate_csr_to_pem(srv.key, &pem, &pemlen, "CN", "localhost", NULL) == 0);
    std::string cert_pem = cert_from_csr(std::string(pem, pemlen));
    free(pem);
    REQUIRE(!cert_pem.empty());
    REQUIRE(srv.tls->load_cert(&srv.cert, cert_pem.data(), cert_pem.size()) == 0);
    REQUIRE(srv.tls->set_own_cert(srv.tls, srv.key, srv.cert) == 0);

    // the certificate is not issued by a CA the client knows
    tls_ctx_holder clt(nullptr);
    clt.tls->set_cert_verify(clt.tls, [](const tlsuv_certificate_s *, void *) { return 0; }, nullptr);

    REQUIRE(srv.tls->set_min_version != nullptr);
    REQUIRE(srv.tls->set_min_version(srv.tls, min_version) == 0);
    REQUIRE(clt.tls->set_min_version(clt.tls, min_version) == 0);

    mock.last_sign_padding = 0;
    CHECK(handshake_succeeds(clt.tls, srv.tls));
    CHECK(mock.last_sign_padding == RSA_NO_PADDING);
}
#endif

#ifdef TEST_HAVE_OPENSSL_API
// a generated key of `type` with a certificate for it (issued by a throwaway EC key)
static void set_generated_identity(tls_ctx_holder &h, enum tlsuv_key_type type, const char *cn) {
    REQUIRE(h.tls->generate_key_ex(&h.key, type) == 0);
    char *pem = nullptr;
    size_t pemlen = 0;
    REQUIRE(h.tls->generate_csr_to_pem(h.key, &pem, &pemlen, "CN", cn, NULL) == 0);
    std::string cert_pem = cert_from_csr(std::string(pem, pemlen));
    free(pem);
    REQUIRE(!cert_pem.empty());
    REQUIRE(h.tls->load_cert(&h.cert, cert_pem.data(), cert_pem.size()) == 0);
    REQUIRE(h.tls->set_own_cert(h.tls, h.key, h.cert) == 0);
}

// no #if inside GENERATE(): MSVC rejects directives in macro arguments
static const enum tlsuv_key_type identity_key_types[] = {
    TLSUV_KEY_EC_P256, TLSUV_KEY_EC_P384, TLSUV_KEY_EC_P521, TLSUV_KEY_ED25519,
#if defined(TEST_openssl) || defined(EVP_PKEY_ML_DSA_44)
    TLSUV_KEY_ML_DSA_44, TLSUV_KEY_ML_DSA_65, TLSUV_KEY_ML_DSA_87,
#endif
};

// every type generate_key_ex() makes works as either peer's identity; the certificates
// chain to nothing, so both sides accept any peer certificate
TEST_CASE("generated keys as client and server identity", "[engine][server]") {
    auto type = GENERATE(from_range(identity_key_types));
    INFO("key type " << type);
    auto accept_any = [](const tlsuv_certificate_s *, void *) { return 0; };

    tls_ctx_holder srv(nullptr);
    SKIP_UNLESS_SERVER_SUPPORTED(srv);
    tls_ctx_holder clt(nullptr);
    clt.tls->set_cert_verify(clt.tls, accept_any, nullptr);

    SECTION("client certificate") {
        srv.set_identity();
        srv.tls->set_cert_verify(srv.tls, accept_any, nullptr);
        set_generated_identity(clt, type, "generated-client");

        engine_holder srv_eng(srv.tls->new_server_engine(srv.tls));
        engine_holder clt_eng(clt.tls->new_engine(clt.tls, test_host));
        auto t = make_mem();
        t->attach(clt_eng, srv_eng);
        REQUIRE(do_handshake(clt_eng, srv_eng));
        check_peer_cn(srv_eng, "CN=generated-client");
        check_transfer(clt_eng, srv_eng, "generated");
    }

    SECTION("server certificate") {
        set_generated_identity(srv, type, "localhost");
        CHECK(handshake_succeeds(clt.tls, srv.tls));
    }
}
#endif

TEST_CASE("minimum TLS version", "[engine][server]") {
    // no CA bundle: a server with one requires client certificates
    tls_ctx_holder srv(nullptr);
    SKIP_UNLESS_SERVER_SUPPORTED(srv);
    srv.set_identity();
    tls_ctx_holder clt(test_ca);
    if (srv.tls->set_min_version == nullptr || clt.tls->set_min_version == nullptr) {
        SKIP("set_min_version is not supported by this backend");
    }

    // both peers speak TLS 1.3, so raising the minimum on either side, or both, still connects
    auto [clt_min, srv_min] = GENERATE(table<enum tls_version, enum tls_version>({
        {TLSUV_TLS12, TLSUV_TLS12},
        {TLSUV_TLS13, TLSUV_TLS12},
        {TLSUV_TLS12, TLSUV_TLS13},
        {TLSUV_TLS13, TLSUV_TLS13},
    }));
    INFO("client min " << clt_min << ", server min " << srv_min);

    REQUIRE(clt.tls->set_min_version(clt.tls, clt_min) == 0);
    REQUIRE(srv.tls->set_min_version(srv.tls, srv_min) == 0);

    CHECK(handshake_succeeds(clt.tls, srv.tls));
}

#if defined(TEST_applesec)
// A client io that holds back what the server sent and, once released, fails when nothing is left to read
struct gated_client_io {
    mem_endpoint ep; // first: the context of the in-memory transport functions
    bool hold = true;
    bool fail_when_empty = false;
};

static ssize_t gated_read(io_ctx c, char *out, size_t len) {
    auto *io = static_cast<gated_client_io *>(c);
    if (io->hold) return TLS_AGAIN;
    ssize_t n = mem_read(&io->ep, out, len);
    return (n == TLS_AGAIN && io->fail_when_empty) ? TLS_ERR : n;
}

static ssize_t gated_write(io_ctx c, const char *in, size_t len) {
    return mem_write(&static_cast<gated_client_io *>(c)->ep, in, len);
}

// The transport fails right after the server's whole flight was read: Network.framework has everything it needs
// to complete the handshake, and does (the engine cannot tell it about the failure). The owner has been told
// the handshake failed by then, so it must stay failed.
TEST_CASE("client engine: a failed handshake stays failed when NW completes it", "[engine][server]") {
    tls_ctx_holder srv(nullptr);
    SKIP_UNLESS_SERVER_SUPPORTED(srv);
    srv.set_identity();
    tls_ctx_holder clt(test_ca);

    engine_holder srv_eng(srv.tls->new_server_engine(srv.tls));
    engine_holder clt_eng(clt.tls->new_engine(clt.tls, test_host));
    REQUIRE(srv_eng.e != nullptr);
    REQUIRE(clt_eng.e != nullptr);

    mem_transport t;
    gated_client_io io{t.clt_ep};
    srv_eng->set_io(srv_eng, &t.srv_ep, mem_read, mem_write);
    clt_eng->set_io(clt_eng, &io, gated_read, gated_write);

    // the server answers the ClientHello; the client does not read the answer yet
    size_t flight = 0;
    int stable = 0;
    for (int i = 0; i < 5000 && stable < 100; i++) {
        clt_eng->handshake(clt_eng);
        srv_eng->handshake(srv_eng);
        size_t n = t.s2c.buf.size();
        stable = (n > 0 && n == flight) ? stable + 1 : 0;
        flight = n;
        uv_sleep(1);
    }
    REQUIRE(stable >= 100);

    io.hold = false;
    io.fail_when_empty = true;
    REQUIRE(clt_eng->handshake(clt_eng) == TLS_HS_ERROR);

    // NW completes the handshake within milliseconds if it is let
    bool changed = false;
    for (int i = 0; i < 500 && !changed; i++) {
        changed = clt_eng->handshake_state(clt_eng) != TLS_HS_ERROR;
        uv_sleep(1);
    }
    CHECK_FALSE(changed);
}
#endif
