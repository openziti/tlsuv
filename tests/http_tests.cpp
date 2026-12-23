// Copyright (c) 2024. NetFoundry Inc.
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

#include <catch2/catch_all.hpp>
#include "canned_server.h"
#include "fixtures.h"
#include "http_capture.h"
#include "mock_keychain.h"

#include <compression.h>
#include <cstring>
#include <iostream>
#include <map>
#include <memory>
#include <string>
#include <thread>
#include <vector>
#include <tlsuv/http.h>
#include <tlsuv/tls_engine.h>
#include <tlsuv/tlsuv.h>

extern "C" {
#include "http_req.h"
#include "util.h"
}

#include <parson.h>

extern tlsuv_log_func test_log;
using namespace std;
using namespace Catch::Matchers;

#define to_str_(x) #x
#define to_str(x) to_str_(x)
static const char *test_server_CA = to_str(TEST_SERVER_CA);

std::string testServerURL(const string& type) {
    if (type == "http") {
        return "http://localhost:8080";
    } else if (type == "https") {
        return "https://localhost:8443";
    } else if (type == "auth") {
        return "https://localhost:9443";
    }
    FAIL("unsupported scheme");
    return "";
}



static const tlsuv_connector_t *proxy = tlsuv_new_proxy_connector(tlsuv_PROXY_HTTP, "127.0.0.1", "13128");



void req_body_cb(tlsuv_http_req_t *req, char *chunk, ssize_t status) {
    auto rc = static_cast<resp_capture *>(req->data);
    rc->req_body.append(chunk);
    rc->req_body_cb_called = true;
}

void resp_body_cb(tlsuv_http_req_t *req, char *chunk, ssize_t len) {
    auto rc = static_cast<resp_capture *>(req->data);

    if (len > 0) {
        rc->body.append(chunk, len);
    }
    else if (len == UV_EOF) {
        rc->resp_body_end_called += 1;
    }
}

void resp_capture_cb(tlsuv_http_resp_t *resp, void *data) {
    auto rc = static_cast<resp_capture *>(data);
    rc->code = resp->code;
    rc->status = resp->status ? resp->status : "no status";
    rc->http_version = resp->http_version;
    std::cerr << "resp_capture_cb: code=" << rc->code << " status=" << rc->status << "\n";

    tlsuv_http_hdr *h;
    LIST_FOREACH(h, &resp->headers, _next) {
        rc->headers[h->name] = h->value;
    }

    resp->body_cb = rc->body_cb;
}

void test_timeout(uv_timer_t *t) {
    printf("timeout stopping loop\n");
    uv_print_all_handles(t->loop, stderr);
    uv_stop(t->loop);
}

static const char* part2 = "this is part 2";
void send_part2(uv_timer_t *t) {
    auto req = static_cast<tlsuv_http_req_t *>(t->data);
    tlsuv_http_req_data(req, part2, strlen(part2), req_body_cb);
    tlsuv_http_req_end(req);

    uv_close((uv_handle_t *) (t), nullptr);
}

// request body callbacks in the order they ran, an empty chunk shows as "<empty>"
static std::vector<std::string> body_cb_order;
static void ordered_req_body_cb(tlsuv_http_req_t *req, char *chunk, ssize_t status) {
    body_cb_order.push_back(status != 0 ? "<error>" : (chunk && *chunk ? chunk : "<empty>"));
}

// ends the request again while it is in flight, long after its body was ended
static void end_again_body_cb(tlsuv_http_req_t *req, char *chunk, ssize_t len) {
    resp_body_cb(req, chunk, len);
    if (len > 0) {
        tlsuv_http_req_end(req);
    }
}

TEST_CASE("failed init", "[http]") {
    UvLoopTest test;

    tlsuv_http_t clt;
    struct test_ctx_t {
        bool called{false};
    } test_ctx;
    clt.data = &test_ctx;

    string url = "not a valid URL";
    INFO(url);
    CHECK(tlsuv_http_init(test.loop, &clt, url.c_str()) == UV_EINVAL);

    test.run();

    CHECK(tlsuv_http_close(&clt, [](tlsuv_http_t *c){
        auto ctx = (test_ctx_t*)c->data;
        ctx->called = true;
    }) == UV_EINVAL);
    test.run();
    CHECK(!test_ctx.called);
}

TEST_CASE("conn failures", "[http]") {
    auto scheme = GENERATE(as < std::string > {}, "http", "https");
    UvLoopTest test;

    tlsuv_http_t clt{};
    resp_capture resp(resp_body_cb);
    DEFER {
        tlsuv_http_close(&clt, nullptr);
        test.drain();
    };

    string url = scheme + "://localhost:1222";
    INFO(url);
    tlsuv_http_init(test.loop, &clt, url.c_str());
    tlsuv_http_req_t *req = tlsuv_http_req(&clt, "POST", "/", resp_capture_cb, &resp);
    const char *msg = "this is a message";
    tlsuv_http_req_data(req, msg, strlen(msg), nullptr);

    test.run();

    REQUIRE(resp.code == UV_ECONNREFUSED);
}


TEST_CASE("resolve failures", "[http]") {
    auto scheme = GENERATE(as < std::string > {}, "http", "https");

    UvLoopTest test;

    auto clt = t_alloc<tlsuv_http_t>();
    resp_capture resp(resp_body_cb);

    tlsuv_http_init(test.loop, clt, (scheme + "://not.a.real.host").c_str());
    tlsuv_http_req_t *req = tlsuv_http_req(clt, "GET", "/", resp_capture_cb, &resp);

    test.run();

    tlsuv_http_close(clt, (tlsuv_http_close_cb) free);
    INFO("resp.code = " << resp.code << "/" << uv_strerror(resp.code));
    CHECK((resp.code == UV_EAI_NONAME || resp.code == UV_EAI_AGAIN));
}

TEST_CASE("http_tests", "[http]") {

    auto connector = GENERATE((const tlsuv_connector_t *)nullptr, proxy);

    auto scheme = GENERATE(as < std::string > {}, "http", "https");

    UvLoopTest test;
    tlsuv_http_t clt{};

    std::string testType = scheme + '(' + (connector ? "proxy" : "direct") + ")";
    tlsuv_set_global_connector(connector);

    // requests' callbacks point at these: declared before DEFER, so they outlive it
    resp_capture resp(resp_body_cb);
    resp_capture resp2(resp_body_cb);
    DEFER {
        tlsuv_http_close(&clt, nullptr);
        test.drain();
        tlsuv_set_global_connector(nullptr);
    };

    WHEN(testType << " redirect") {
        tlsuv_http_init(test.loop, &clt, testServerURL(scheme).c_str());
        tlsuv_http_set_ssl(&clt, testServerTLS());
        tlsuv_http_req_t *req = tlsuv_http_req(&clt, "GET", "/redirect/2", resp_capture_cb, &resp);

        test.run();

        REQUIRE(resp.code == HTTP_STATUS_FOUND);
        REQUIRE(resp.headers["Location"] == "/relative-redirect/1");
    }

    WHEN(testType << " body GET") {
        tlsuv_http_init(test.loop, &clt, testServerURL(scheme).c_str());
        tlsuv_http_set_ssl(&clt, testServerTLS());
        tlsuv_http_req_t *req = tlsuv_http_req(&clt, "GET", "/get", resp_capture_cb, &resp);

        test.run();

        REQUIRE(resp.code == HTTP_STATUS_OK);
        REQUIRE(resp.resp_body_end_called);
        REQUIRE_THAT(resp.headers["Content-Type"], Catch::Matchers::StartsWith("application/json"));
        REQUIRE(resp.headers.find("Content-Length") != resp.headers.end());
        size_t body_len = resp.body.size();
        size_t content_len = strtol(resp.headers["Content-Length"].c_str(), nullptr, 10);
        REQUIRE(body_len == content_len);
    }

    WHEN(testType << " send headers") {
        tlsuv_http_init(test.loop, &clt, testServerURL(scheme).c_str());
        tlsuv_http_set_ssl(&clt, testServerTLS());
        tlsuv_http_header(&clt, "Client-Header", "This is client header");

        tlsuv_http_req_t *req = tlsuv_http_req(&clt, "GET", "/get", resp_capture_cb, &resp);
        tlsuv_http_req_header(req, "Request-Header", "this is request header");

        tlsuv_http_req_t *req2 = tlsuv_http_req(&clt, "GET", "/get", resp_capture_cb, &resp2);

        test.run();

        REQUIRE(resp.code == HTTP_STATUS_OK);
        REQUIRE(resp2.code == HTTP_STATUS_OK);

        std::string expected_ua = std::string("tlsuv/") + tlsuv_version();

        auto j1 = json_parse_string(resp.body.c_str());
        auto *o1 = json_value_get_object(j1);
        REQUIRE_THAT(json_array_get_string(json_object_dotget_array(o1, "headers.Client-Header"), 0),
                     Catch::Matchers::Equals("This is client header"));
        REQUIRE_THAT(json_array_get_string(json_object_dotget_array(o1, "headers.Request-Header"), 0),
                     Catch::Matchers::Equals("this is request header"));
        REQUIRE_THAT(json_array_get_string(json_object_dotget_array(o1, "headers.User-Agent"), 0),
                     Catch::Matchers::Equals(expected_ua));
        json_value_free(j1);

        auto j2 = json_parse_string(resp2.body.c_str());
        auto *o2 = json_value_get_object(j2);
        REQUIRE_THAT(json_array_get_string(json_object_dotget_array(o2, "headers.Client-Header"), 0),
                     Catch::Matchers::Equals("This is client header"));
        REQUIRE(json_object_dotget_array(o2, "headers.Request-Header") == nullptr);
        REQUIRE_THAT(json_array_get_string(json_object_dotget_array(o2, "headers.User-Agent"), 0),
                     Catch::Matchers::Equals(expected_ua));
        json_value_free(j2);
    }

    WHEN(testType << " POST body") {
        tlsuv_http_init(test.loop, &clt, testServerURL(scheme).c_str());
        tlsuv_http_set_ssl(&clt, testServerTLS());
        tlsuv_http_req_t *req = tlsuv_http_req(&clt, "POST", "/post", resp_capture_cb, &resp);
        string req_body("this is a test message");
        tlsuv_http_req_data(req, req_body.c_str(), req_body.length(), req_body_cb);

        test.run();

        REQUIRE(resp.code == HTTP_STATUS_OK);
        REQUIRE(resp.resp_body_end_called);
        REQUIRE_THAT(resp.headers["Content-Type"], Catch::Matchers::StartsWith("application/json"));
        size_t body_len = resp.body.size();
        size_t content_len = strtol(resp.headers["Content-Length"].c_str(), nullptr, 10);
        REQUIRE(body_len == content_len);

        auto resp_json = json_parse_string(resp.body.c_str());
        auto resp_data = json_object_dotget_string(json_value_get_object(resp_json), "data");

        char *req64 = nullptr;
        size_t req64_len;
        size_t req_len = tlsuv_base64_encode((uint8_t *)req_body.c_str(), req_body.length(), &req64, &req64_len);
        REQUIRE_THAT(resp_data, Catch::Matchers::ContainsSubstring(req64));
        REQUIRE(resp.req_body_cb_called);
        json_value_free(resp_json);
        free(req64);
    }

    WHEN(testType << " POST empty body") {
        tlsuv_http_init(test.loop, &clt, testServerURL(scheme).c_str());
        tlsuv_http_set_ssl(&clt, testServerTLS());
        tlsuv_http_req_t *req = tlsuv_http_req(&clt, "POST", "/post", resp_capture_cb, &resp);
        // there is nothing to write for an empty chunk, but its callback has to run
        tlsuv_http_req_data(req, "", 0, req_body_cb);

        test.run();

        REQUIRE(resp.code == HTTP_STATUS_OK);
        REQUIRE(resp.resp_body_end_called);
        REQUIRE(resp.req_body_cb_called);
    }


    WHEN(testType << " chunked with an empty chunk") {
        tlsuv_http_init(test.loop, &clt, testServerURL(scheme).c_str());
        tlsuv_http_set_ssl(&clt, testServerTLS());
        tlsuv_http_req_t *req = tlsuv_http_req(&clt, "POST", "/post", resp_capture_cb, &resp);
        tlsuv_http_req_header(req, "Transfer-Encoding", "chunked");

        body_cb_order.clear();
        tlsuv_http_req_data(req, "abc", 3, ordered_req_body_cb);
        // a chunk like any other: not the end of the body, nothing to put on the wire, its callback keeps its place
        tlsuv_http_req_data(req, "", 0, ordered_req_body_cb);
        tlsuv_http_req_data(req, "def", 3, ordered_req_body_cb);
        tlsuv_http_req_end(req);

        test.run();

        REQUIRE(resp.code == HTTP_STATUS_OK);
        REQUIRE(resp.resp_body_end_called);
        // what the server received: httpbin reports a binary body as base64, "abcdef" here
        CHECK_THAT(resp.body, ContainsSubstring("base64,YWJjZGVm\""));
        CHECK(body_cb_order == std::vector<std::string>{"abc", "<empty>", "def"});
    }

    WHEN(testType << " ending a chunked request twice") {
        tlsuv_http_init(test.loop, &clt, testServerURL(scheme).c_str());
        tlsuv_http_set_ssl(&clt, testServerTLS());
        tlsuv_http_req_t *req = tlsuv_http_req(&clt, "POST", "/post", resp_capture_cb, &resp);
        tlsuv_http_req_header(req, "Transfer-Encoding", "chunked");

        tlsuv_http_req_data(req, "abc", 3, req_body_cb);
        tlsuv_http_req_end(req);
        tlsuv_http_req_end(req); // the body ends once, a second terminator would be read as the next request

        test.run();

        REQUIRE(resp.code == HTTP_STATUS_OK);
        REQUIRE(resp.resp_body_end_called);
        CHECK_THAT(resp.body, ContainsSubstring("base64,YWJj\"")); // "abc"
    }

    WHEN(testType << " ending a chunked request while it is in flight") {
        tlsuv_http_init(test.loop, &clt, testServerURL(scheme).c_str());
        tlsuv_http_set_ssl(&clt, testServerTLS());
        resp.body_cb = end_again_body_cb;
        tlsuv_http_req_t *req = tlsuv_http_req(&clt, "POST", "/post", resp_capture_cb, &resp);
        tlsuv_http_req_header(req, "Transfer-Encoding", "chunked");

        tlsuv_http_req_data(req, "abc", 3, req_body_cb);
        tlsuv_http_req_end(req);

        test.run();

        // the late end has to be dropped: a chunk queued behind the sent body is never freed (LeakSanitizer)
        REQUIRE(resp.code == HTTP_STATUS_OK);
        REQUIRE(resp.resp_body_end_called);
    }

    WHEN(testType << " body data after the end of a chunked request") {
        tlsuv_http_init(test.loop, &clt, testServerURL(scheme).c_str());
        tlsuv_http_set_ssl(&clt, testServerTLS());
        tlsuv_http_req_t *req = tlsuv_http_req(&clt, "POST", "/post", resp_capture_cb, &resp);
        tlsuv_http_req_header(req, "Transfer-Encoding", "chunked");

        body_cb_order.clear();
        tlsuv_http_req_data(req, "abc", 3, ordered_req_body_cb);
        tlsuv_http_req_end(req);
        CHECK(tlsuv_http_req_data(req, "def", 3, ordered_req_body_cb) == UV_EINVAL);

        test.run();

        REQUIRE(resp.code == HTTP_STATUS_OK);
        REQUIRE(resp.resp_body_end_called);
        CHECK_THAT(resp.body, ContainsSubstring("base64,YWJj\"")); // "abc"
        CHECK(body_cb_order == std::vector<std::string>{"abc"});
    }

    WHEN(testType << " posting chunked") {
        tlsuv_http_init(test.loop, &clt, testServerURL(scheme).c_str());
        tlsuv_http_set_ssl(&clt, testServerTLS());
        tlsuv_http_req_t *req = tlsuv_http_req(&clt, "POST", "/post", resp_capture_cb, &resp);
        tlsuv_http_req_header(req, "Transfer-Encoding", "chunked");

        string part1("this is part1");
        tlsuv_http_req_data(req, part1.c_str(), part1.length(), req_body_cb);

        uv_timer_t p2_timer;
        uv_timer_init(test.loop, &p2_timer);
        p2_timer.data = req;
        uv_timer_start(&p2_timer, send_part2, 1000, 0);

        test.run();

        THEN("request should complete") {
            REQUIRE(resp.code == HTTP_STATUS_OK);
            REQUIRE_THAT(resp.headers["Content-Type"], Catch::Matchers::StartsWith("application/json"));
            REQUIRE(resp.resp_body_end_called);
            REQUIRE(resp.headers.find("Content-Length") != resp.headers.end());
        }
        size_t body_len = resp.body.size();
        size_t content_len = strtol(resp.headers["Content-Length"].c_str(), nullptr, 10);

        THEN("response body size Catch::Matchers::ContainsSubstring") {
            REQUIRE(body_len == content_len);
        }

        THEN("request sent completely") {
            REQUIRE_THAT(resp.req_body, Equals(part1 + part2));
            REQUIRE(resp.req_body_cb_called);
        }
    }
}

#if defined(HSM_LIB)

TEST_CASE("pkcs11_client_cert_test","[http]") {
    std::string keyType = GENERATE("rsa","ec");

    UvLoopTest test;
    tls_context *tls = tlsWithCA(test_server_CA, strlen(test_server_CA));

    tlsuv_http_t clt;
    resp_capture resp(resp_body_cb);

    WHEN(keyType << ": client cert set") {
        tlsuv_http_init(test.loop, &clt, testServerURL("auth").c_str());
        tlsuv_http_set_ssl(&clt, tls);
        tlsuv_http_req_t *req = tlsuv_http_req(&clt, "GET", "/", resp_capture_cb, &resp);

        std::string keyName = "test-" + keyType;
        tlsuv_private_key_t pk;
        int rc = tls->load_pkcs11_key(&pk, HSM_LIB, nullptr, "2222", nullptr, keyName.c_str());
        REQUIRE(rc == 0);
        CHECK(tls->set_own_cert(tls, pk, nullptr) == 0);
        pk->free(pk);

        test.run();

        CHECK(resp.code == HTTP_STATUS_OK);
        CHECK(resp.resp_body_end_called);
        CHECK(resp.body == "you are 'CN=test-" + keyType + "' by CN=test-" + keyType);
    }

    tlsuv_http_close(&clt, nullptr);
    if (tls)
        tls->free_ctx(tls);
    test.run();
}
#endif

TEST_CASE("client_cert_test","[http]") {
    UvLoopTest test;
    tls_context *tls = nullptr;

    tlsuv_http_t clt{};
    resp_capture resp(resp_body_cb);
    DEFER {
        tlsuv_http_close(&clt, nullptr);
        test.drain();
        if (tls)
            tls->free_ctx(tls);
    };

    WHEN("client cert NOT set") {
        tlsuv_http_init(test.loop, &clt, testServerURL("auth").c_str());
        tlsuv_http_set_ssl(&clt, testServerTLS());
        tlsuv_http_req_t *req = tlsuv_http_req(&clt, "GET", "/secure/", resp_capture_cb, &resp);

        test.run();

        THEN("request should be bad") {
            CHECK(resp.code == HTTP_STATUS_UNAUTHORIZED);
            CHECK_THAT(resp.body, Catch::Matchers::ContainsSubstring("I don't know you"));
        }

        AND_THEN("response body size Catch::Matchers::ContainsSubstring") {
            size_t body_len = resp.body.size();
            size_t content_len = strtol(resp.headers["Content-Length"].c_str(), nullptr, 10);
            REQUIRE(body_len == content_len);
        }
    }

    WHEN("client cert set") {
        tlsuv_http_init(test.loop, &clt, testServerURL("auth").c_str());
        tls = tlsWithCA(test_server_CA, strlen(test_server_CA));
        tlsuv_http_set_ssl(&clt, tls);
        tlsuv_http_req_t *req = tlsuv_http_req(&clt, "GET", "/", resp_capture_cb, &resp);

        // client cert downloaded from https://badssl.com/download/
        const char *cert = "-----BEGIN CERTIFICATE-----\n"
                           "MIIEnTCCAoWgAwIBAgIJAPYAapdmy98xMA0GCSqGSIb3DQEBCwUAMH4xCzAJBgNV\n"
                           "BAYTAlVTMRMwEQYDVQQIDApDYWxpZm9ybmlhMRYwFAYDVQQHDA1TYW4gRnJhbmNp\n"
                           "c2NvMQ8wDQYDVQQKDAZCYWRTU0wxMTAvBgNVBAMMKEJhZFNTTCBDbGllbnQgUm9v\n"
                           "dCBDZXJ0aWZpY2F0ZSBBdXRob3JpdHkwHhcNMjExMjA0MDAwODE5WhcNMjMxMjA0\n"
                           "MDAwODE5WjBvMQswCQYDVQQGEwJVUzETMBEGA1UECAwKQ2FsaWZvcm5pYTEWMBQG\n"
                           "A1UEBwwNU2FuIEZyYW5jaXNjbzEPMA0GA1UECgwGQmFkU1NMMSIwIAYDVQQDDBlC\n"
                           "YWRTU0wgQ2xpZW50IENlcnRpZmljYXRlMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n"
                           "MIIBCgKCAQEAxzdfEeseTs/rukjly6MSLHM+Rh0enA3Ai4Mj2sdl31x3SbPoen08\n"
                           "utVhjPmlxIUdkiMG4+ffe7N+JtDLG75CaxZp9CxytX7kywooRBJsRnQhmQPca8MR\n"
                           "WAJBIz+w/L+3AFkTIqWBfyT+1VO8TVKPkEpGdLDovZOmzZAASi9/sj+j6gM7AaCi\n"
                           "DeZTf2ES66abA5pOp60Q6OEdwg/vCUJfarhKDpi9tj3P6qToy9Y4DiBUhOct4MG8\n"
                           "w5XwmKAC+Vfm8tb7tMiUoU0yvKKOcL6YXBXxB2kPcOYxYNobXavfVBEdwSrjQ7i/\n"
                           "s3o6hkGQlm9F7JPEuVgbl/Jdwa64OYIqjQIDAQABoy0wKzAJBgNVHRMEAjAAMBEG\n"
                           "CWCGSAGG+EIBAQQEAwIHgDALBgNVHQ8EBAMCBeAwDQYJKoZIhvcNAQELBQADggIB\n"
                           "ABlLNovFvSrULgLvJmKX/boSWQOhWE0HDX6bVKyTs48gf7y3DXSOD+bHkBNHL0he\n"
                           "m4HRFSarj+x389oiPEti5i12Ng9OLLHwSHK+7AfnrkhLHA8ML3NWw0GBr5DgdsIv\n"
                           "7MJdGIrXPQwTN5j++ICyY588TfGHH8vU5qb5PrSqClLZSSHU05FTr/Dc1B8hKjjl\n"
                           "d/FKOidLo1YDLFUjaB9x1mZPUic/C489lyPfWqPqoMRd5i/XShST5FPvfGuKRd5q\n"
                           "XKDkrn+GaQ/4iDDdCgekDCCPhOwuulavNxBDjShwZt1TeUrZNSM3U4GeZfyrVBIu\n"
                           "Tr+gBK4IkD9d/vP7sa2NQszF0wRQt3m1wvSWxPz91eH+MQU1dNPzg1hnQgKKIrUC\n"
                           "NTab/CAmSQfKC1thR15sPg5bE0kwJd1AJ1AqTrYxI0VITUV8Gka3tSAp3aKZ2LBg\n"
                           "gYHLI2Rv9jXe5Yx5Dckf3l+YSFp/3dSDkFOgEuZm2FfZl4vNBR+coohpB9+2jRWL\n"
                           "K+4fIkCJba+Y2cEd5usJE18MTH9FU/JKDwzC+eO9SNLFUw3zGUsSwgZsBHP6kiQN\n"
                           "suia9q4M5f+68kzM4+0NU8HwwyzZEtmTBhktKHijExixdvjlMAZ8hAOsFifsevI0\n"
                           "02dUYvtxoHaeXh4jpYHVNnsIf/74uLagiPHtVf7+9UZV\n"
                       "-----END CERTIFICATE-----";
        const char *key = "-----BEGIN PRIVATE KEY-----\n"
                      "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDHN18R6x5Oz+u6\n"
                      "SOXLoxIscz5GHR6cDcCLgyPax2XfXHdJs+h6fTy61WGM+aXEhR2SIwbj5997s34m\n"
                      "0MsbvkJrFmn0LHK1fuTLCihEEmxGdCGZA9xrwxFYAkEjP7D8v7cAWRMipYF/JP7V\n"
                      "U7xNUo+QSkZ0sOi9k6bNkABKL3+yP6PqAzsBoKIN5lN/YRLrppsDmk6nrRDo4R3C\n"
                      "D+8JQl9quEoOmL22Pc/qpOjL1jgOIFSE5y3gwbzDlfCYoAL5V+by1vu0yJShTTK8\n"
                      "oo5wvphcFfEHaQ9w5jFg2htdq99UER3BKuNDuL+zejqGQZCWb0Xsk8S5WBuX8l3B\n"
                      "rrg5giqNAgMBAAECggEAVRB/t9b9igmeTlzyQpHPIMvUu3uTpm742JmWpcSe61FA\n"
                      "XmhDzInNdLnIfbnb3p44kj4Coy5PbzKlm01sbNxA4BkiBPE1yen1J/2eU/LJ6QuN\n"
                      "jRjo9drFfR75UWPQ3xu9uJhQY2rocLILXmvy69FlG+ebThh8SPbTMtNaTFMb47An\n"
                      "pk2FrW9+rzPswbklOxls/SDt78usRvfAjslm73IdBTOrbceF+GmYs3/SXz1gu05p\n"
                      "LxY2rhC8piBlqnD/QbXBahZbhjb9SkDFn2typMFZKkJIIKDJaOI2E9tIlZ97/0nZ\n"
                      "txqchMty8IuU9YYAfLXCmj2IEfnvLtL7thLfKLuWAQKBgQDyXBpEgKFzfy2a1AI0\n"
                      "+1qL/u5UN14l7S6/wmyDTgVMXwoxhwPRXWD5PutQ8D6tMfC/y4AYt3OXg1blCvLD\n"
                      "XysNj5SK+dpmQR0SyeWjd9zwxJAXvx0McJefCYd86YGcGhJsuX5bkHIeQlEc6df7\n"
                      "yoqr1480VQx/+Fk1i6Zr0EIUFQKBgQDSbalUOfXZh2EVRQEgf3VoPlxAiwGGQcVT\n"
                      "i+pbjMG3pOwmkVyJZusGtN5HN4Oi7n1oiyfMYGsszKQ5j4TDBGS70pNUzhTv3Vn8\n"
                      "0Vsfz0arJRqJxviiv4FfDmsYXwObNKwOjR+LEn1NUPkOYOLdz1lDuWOu11LE90Dy\n"
                      "Q6hg8WwCmQKBgQDTy5lI9AAjpqh7/XpQQrhGT2qHPjuQeU25Vnbt6GjI7OVDkvHL\n"
                      "LQdpyYprGQgs4s+5TGWNNARYC/cMAh1Ujv5Yw3jUWrR5V73IhZeg20bBQYWKuwDv\n"
                      "thVKblFw377cZAxl51R9QCX6O4oW8mRFLiMxORd0bD6YNrf/CyNMZJraYQKBgAE7\n"
                      "o0JbFJWxtV/qh5cpKAb0VpYKOngO6pkSuMzQhlINJVUUhPZJJBdl9+dy69KIkzOJ\n"
                      "nTIVXotkp5GuxZhe7jgrg7F7g6PkKCLTFzWYgVF/ZihoggxyEs/7xaTe6aZ/KILt\n"
                      "UMH/2bwaPVtYNfwWuu8qpurfWBzPVhIVU2c+AuQBAoGAXMbw10vyiznlhyMFw5kx\n"
                      "SzlBMqJBLJkzQBtpvXuT0lqqxTSNC3N4WxgVOLCHa6HqXiB0790YL8/RWunsXTk2\n"
                      "c7ugThP6iMPNVAycWkIF4vvHTwZ9RCSmEQabRaqGGLz/bhLL3fi3lPGCR+iW2Dxq\n"
                      "GTH3fhaM/pZZGdIC75x/69Y=\n"
                      "-----END PRIVATE KEY-----";
        tlsuv_private_key_t pk = nullptr;
        int rc = tls->load_key(&pk, key, strlen(key));
        REQUIRE(rc == 0);
        REQUIRE(pk != nullptr);

        tlsuv_certificate_t c = nullptr;
        CHECK(tls->load_cert(&c, cert, strlen(cert)) == 0);
        CHECK(tls->set_own_cert(tls, pk, c) == 0);

        test.run();


        CHECK(resp.code == HTTP_STATUS_OK);
        CHECK(resp.resp_body_end_called);
        CHECK(resp.body == "you are 'CN=BadSSL Client Certificate,O=BadSSL,L=San Francisco,ST=California,C=US' by CN=BadSSL Client Root Certificate Authority,O=BadSSL,L=San Francisco,ST=California,C=US");
        c->free(c);
        pk->free(pk);
        test.run();
    }

    test.run();
}

const int ONE_SECOND = 1000000;
const int ONE_MILLI = 1000;

static long duration(uv_timeval64_t &start, uv_timeval64_t &stop) {
    return stop.tv_sec * ONE_SECOND + stop.tv_usec - start.tv_sec * ONE_SECOND - start.tv_usec;
}

TEST_CASE("client_idle_test","[http]") {
    UvLoopTest test;

    tlsuv_http_t clt{};

    tlsuv_http_body_cb bodyCb = [](tlsuv_http_req_t *req, char *b, ssize_t len) {
        auto r = static_cast<resp_capture *>(req->data);

        if (len == UV_EOF) {
            uv_gettimeofday(&r->resp_endtime);
        }
    };
    resp_capture resp(bodyCb);
    DEFER {
        tlsuv_http_close(&clt, nullptr);
        test.drain();
    };
    tlsuv_http_init(test.loop, &clt, testServerURL("https").c_str());
    tlsuv_http_set_ssl(&clt, testServerTLS());
    tlsuv_http_idle_keepalive(&clt, 5000);
    tlsuv_http_req_t *req = tlsuv_http_req(&clt, "GET", "/get", resp_capture_cb, &resp);

    WHEN("client idle timeout is set to 5 seconds") {
        uv_timeval64_t start;
        uv_gettimeofday(&start);
        test.run();
        uv_timeval64_t stop;
        uv_gettimeofday(&stop);

        THEN("request should be fast and then idle for 5 seconds") {
            CHECK(resp.code == HTTP_STATUS_OK);
            CHECK(duration(start, resp.resp_endtime) < 2 * ONE_SECOND);
            CHECK(duration(resp.resp_endtime, stop) >= (5 * ONE_SECOND - ONE_MILLI));
        }
    }
    test.run();
}

// hidden test
// can't rely on server closing connection in time
TEST_CASE("server_idle_close","[.]") {
    SKIP("comment this out to run the test");
    UvLoopTest test;

    tlsuv_http_t clt;

    tlsuv_http_body_cb body_cb = [](tlsuv_http_req_t *req, char *b, ssize_t len) {
        auto r = static_cast<resp_capture *>(req->data);

        if (len == UV_EOF) {
            uv_gettimeofday(&r->resp_endtime);
        }
    };
    resp_capture resp(body_cb);

    tlsuv_http_init(test.loop, &clt, "http://www.aptivate.org");
    tlsuv_http_idle_keepalive(&clt, -1);
    tlsuv_http_req_t *req = tlsuv_http_req(&clt, "GET", "/", resp_capture_cb, &resp);

    WHEN("client timeout is set to -1") {
        uv_timeval64_t start;
        uv_gettimeofday(&start);

        test.run();

        uv_timeval64_t stop;
        uv_gettimeofday(&stop);

        THEN("request should be fast and then idle until server disconnects") {
            REQUIRE(resp.code == HTTP_STATUS_OK);
            REQUIRE(duration(start, resp.resp_endtime) < ONE_SECOND);
            auto test_duration = duration(start, stop);
            REQUIRE(test_duration >= 5 * ONE_SECOND);
            REQUIRE(test_duration < 30 * ONE_SECOND);
        }

        tlsuv_http_close(&clt, nullptr);
    }
    test.run();
}

TEST_CASE("basic_test", "[http]") {
    auto connector = GENERATE((const tlsuv_connector_t *)nullptr, proxy);

    tlsuv_set_global_connector(connector);
    UvLoopTest test;

    tlsuv_http_t clt;
    resp_capture resp(resp_body_cb);
    tlsuv_http_init(test.loop, &clt, testServerURL("https").c_str());
    tlsuv_http_set_ssl(&clt, testServerTLS());
    tlsuv_http_req_t *req = tlsuv_http_req(&clt, "GET", "/json", resp_capture_cb, &resp);

    test.run();

    THEN("request should be fast and then idle for 5 seconds " << (connector ? "via proxy" : "direct")) {
        CHECK(resp.code == HTTP_STATUS_OK);
        CHECK_THAT(resp.http_version, Equals("1.1"));
        CHECK_THAT(resp.status, Equals("OK"));

        CHECK_THAT(resp.headers["Content-Type"], Catch::Matchers::StartsWith("application/json"));
    }

    tlsuv_http_close(&clt, nullptr);

    tlsuv_set_global_connector(nullptr);
    test.run();
}

TEST_CASE("invalid CA", "[http]") {
    UvLoopTest test;

    tlsuv_http_t clt;
    resp_capture resp(resp_body_cb);
    tlsuv_http_init(test.loop, &clt, testServerURL("https").c_str());
    tlsuv_http_req_t *req = tlsuv_http_req(&clt, "GET", "/json", resp_capture_cb, &resp);

    test.run();

    THEN("default CA should not work") {
        CHECK(resp.code == UV_ECONNABORTED);
    }

    tlsuv_http_close(&clt, nullptr);
    test.run();
}


TEST_CASE("http_prefix", "[http]") {
    UvLoopTest test;

    tlsuv_http_t clt{};
    resp_capture resp(resp_body_cb);
    DEFER {
        tlsuv_http_close(&clt, nullptr);
        test.drain();
    };
    tlsuv_http_init(test.loop, &clt, (testServerURL("http") + "/bytes").c_str());
    tlsuv_http_set_ssl(&clt, testServerTLS());
    tlsuv_http_req_t *req = tlsuv_http_req(&clt, "GET", "/256", resp_capture_cb, &resp);

    test.run();

    REQUIRE(resp.code == HTTP_STATUS_OK);
    CHECK_THAT(resp.headers["Content-Length"], Equals("256"));
}

TEST_CASE("http_prefix_after", "[http]") {
    UvLoopTest test;

    tlsuv_http_t clt{};
    resp_capture resp(resp_body_cb);
    DEFER {
        tlsuv_http_close(&clt, nullptr);
        test.drain();
    };
    tlsuv_http_init(test.loop, &clt, testServerURL("http").c_str());
    tlsuv_http_set_ssl(&clt, testServerTLS());

    tlsuv_http_req_t *req = tlsuv_http_req(&clt, "GET", "/256", resp_capture_cb, &resp);
    tlsuv_http_set_path_prefix(&clt, "/bytes");

    test.run();

    REQUIRE(resp.code == HTTP_STATUS_OK);
    CHECK_THAT(resp.headers["Content-Length"], Equals("256"));
}

TEST_CASE("content_length_test", "[http]") {
    UvLoopTest test;
    std::string scheme = GENERATE("http", "https");

    tlsuv_http_t clt;
    resp_capture resp(resp_body_cb);
    tlsuv_http_init(test.loop, &clt, testServerURL(scheme).c_str());
    tlsuv_http_set_ssl(&clt, testServerTLS());

    tlsuv_http_req_t *req = tlsuv_http_req(&clt, "POST", "/json", resp_capture_cb, &resp);

    WHEN(scheme << ": set Content-Length first") {
        int rc = tlsuv_http_req_header(req, "Content-Length", "20");
        CHECK(rc == 0);
        CHECK(req->req_body_size == 20);
        CHECK(!req->req_chunked);

        rc = tlsuv_http_req_header(req, "Transfer-Encoding", "chunked");
        CHECK(rc == UV_EINVAL);
        CHECK(req->req_body_size == 20);
        CHECK(!req->req_chunked);
    }

    WHEN(scheme << ": set Chunked first") {
        int rc = tlsuv_http_req_header(req, "Transfer-Encoding", "chunked");
        CHECK(rc == 0);
        CHECK(req->req_body_size == -1);
        CHECK(req->req_chunked);

        rc = tlsuv_http_req_header(req, "Content-Length", "20");
        CHECK(rc == UV_EINVAL);
        CHECK(req->req_body_size == -1);
        CHECK(req->req_chunked);
    }

    tlsuv_http_close(&clt, nullptr);
    test.run();
}

TEST_CASE("multiple requests", "[http]") {
    UvLoopTest test;

    tlsuv_http_t clt;
    tlsuv_http_init(test.loop, &clt, testServerURL("https").c_str());
    tlsuv_http_set_ssl(&clt, testServerTLS());

    resp_capture resp1(resp_body_cb);
    tlsuv_http_req_t *req1 = tlsuv_http_req(&clt, "GET", "/json", resp_capture_cb, &resp1);

    resp_capture resp2(resp_body_cb);
    tlsuv_http_req_t *req2 = tlsuv_http_req(&clt, "GET", "/json", resp_capture_cb, &resp2);

    WHEN("two non-keepalive requests") {
        tlsuv_http_req_header(req1, "Connection", "close");
        tlsuv_http_req_header(req2, "Connection", "close");
        test.run();

        THEN("both requests should succeed") {
            CHECK(resp1.code == HTTP_STATUS_OK);
            CHECK_THAT(resp1.http_version, Equals("1.1"));
            CHECK_THAT(resp1.status, Equals("OK"));
            CHECK_THAT(resp1.headers["Content-Type"], StartsWith("application/json"));
            CHECK_THAT(resp1.headers["Connection"], Equals("close"));

            CHECK(resp2.code == HTTP_STATUS_OK);
            CHECK_THAT(resp2.http_version, Equals("1.1"));
            CHECK_THAT(resp2.status, Equals("OK"));
            CHECK_THAT(resp2.headers["Content-Type"], StartsWith("application/json"));
            CHECK_THAT(resp2.headers["Connection"], Equals("close"));
        }
    }

    WHEN("two keep-alive requests") {
        tlsuv_http_req_header(req1, "Connection", "keep-alive");
        tlsuv_http_req_header(req2, "Connection", "keep-alive");
        test.run();

        THEN("both requests should succeed") {
            CHECK(resp1.code == HTTP_STATUS_OK);
            CHECK_THAT(resp1.http_version, Equals("1.1"));
            CHECK_THAT(resp1.status, Equals("OK"));
            CHECK_THAT(resp1.headers["Content-Type"], StartsWith("application/json"));
            CHECK_THAT(resp1.headers["Connection"], !StartsWith("close"));

            CHECK(resp2.code == HTTP_STATUS_OK);
            CHECK_THAT(resp2.http_version, Equals("1.1"));
            CHECK_THAT(resp2.status, Equals("OK"));
            CHECK_THAT(resp2.headers["Connection"], !Equals("close"));
        }
    }

    tlsuv_http_close(&clt, nullptr);
    test.run();
}

// test proper client->engine cleanup between requests
// run in valgrind to see any leaks
TEST_CASE("TLS reconnect", "[http]") {
    UvLoopTest test;
    tlsuv_http_t clt;
    resp_capture resp(resp_body_cb);
    resp_capture resp2(resp_body_cb);

    tlsuv_http_init(test.loop, &clt, testServerURL("https").c_str());
    tlsuv_http_set_ssl(&clt, testServerTLS());
    tlsuv_http_header(&clt, "Connection", "close");

    tlsuv_http_req_t *req = tlsuv_http_req(&clt, "GET", "/json", resp_capture_cb, &resp);
    tlsuv_http_req_t *req2 = tlsuv_http_req(&clt, "GET", "/anything", resp_capture_cb, &resp2);

    test.run();

    CHECK(resp.code == 200);
    CHECK(resp2.code == 200);

    tlsuv_http_close(&clt, nullptr);
    test.run();
}

typedef struct verify_ctx_s {
    tls_context *tls;
    const char *data;
    size_t datalen;
    char *sig;
    size_t siglen;
} verify_ctx;

int cert_verify(const tlsuv_certificate_s * crt, void *ctx) {
    auto vtx = (verify_ctx *)ctx;

    int rc = crt->verify(crt, hash_SHA256, vtx->data, vtx->datalen, vtx->sig, vtx->siglen);
    return rc;
}

TEST_CASE("large POST(GH-87)", "[http][gh-87]") {
    UvLoopTest test;

    tlsuv_http_t clt;
    resp_capture resp(resp_body_cb);

    tlsuv_http_init(test.loop, &clt, testServerURL("https").c_str());
    tlsuv_http_set_ssl(&clt, testServerTLS());

    tlsuv_http_req_t *req = tlsuv_http_req(&clt, "POST", "/anything", resp_capture_cb, &resp);
    int buf_size = 64 * 1024;
    char *buf = (char*)calloc(1,buf_size);
    memset(buf, 'Z', buf_size - 1);
    char length[16];
    snprintf(length, sizeof(length), "%d", buf_size);
    tlsuv_http_req_header(req, "Content-Type", "application/octet-stream");
    tlsuv_http_req_header(req, "Content-Length", length);
    tlsuv_http_req_header(req, "Connection", "Close");
    tlsuv_http_req_data(req, buf, 64 * 1024, req_body_cb);

    test.run();

    CHECK(resp.code == 200);

    tlsuv_http_close(&clt, nullptr);
    free(buf);
    test.run();
}

TEST_CASE("TLS verify with JWT", "[http]") {
    INFO("skipping JWT test");
    return;

    UvLoopTest test;

    tlsuv_http_t clt;
    resp_capture resp(resp_body_cb);
    const char *jwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9."
                      "eyJlbSI6Im90dCIsImV4cCI6MTU5MTE4NzM1MSwiaXNzIjoiaHR0cHM6Ly9kZW1vNC56aXRpLm"
                      "5ldGZvdW5kcnkuaW86NDQzIiwianRpIjoiNDU5ZTM4NDktNmUwMi00Mzc1LTg2MzAtOGZmYjJk"
                      "NTFiYjU0Iiwic3ViIjoiZDMxYzAwNDQtMTI3OC00OTdhLWJmNTktMTdjOWI5ZGI0MGEwIn0."
                      "tDzEmiggOdDti9srOIc41RaoBZqFTYeI2P3BnA9mmhFocYPSqdbG3F23x8pAPJZfEs1D9WLRPI"
                      "YsOAdA1ZAd7_CV77pzgxTNampbe8zl3zzMy19k63vMRbZz2B1mw8javEgHM54R5R765obu4je3"
                      "LTFBo6wmTXrjTulmcCpYv_XekDAEKBhr9RcgvPr9liBHU4k6navtkSF7NLOwSNLg6Kq1U0aTkc"
                      "pqeqnWamg95-LnIKdgHQ9TIIzWrES3ASDEDZn_rCi1oiGUTXvD4ZbOxYj5bzUCxw0C3-dlAdlA"
                      "Eo2uY9YP1HWCpcise0a3SdB9GXaCQ5AX9k_6TbYDb6r-gxo7dfAvY352QVK0Rg0lXw98XSftn3"
                      "qwjM5hc7M07gDiD3YIY7W1OFbefcH1JnAs-8K9jIWynI8-jAG3x-tqJiI856arUCzNRwcqB8PN"
                      "VM6nOp8acTrrO_gDunYz4X_GFv70exsT_ShjGAIgng8uZtksByHqKejTZDcXkvggYhnAGPal07"
                      "Xl5K_P2VDE75DPalu5RlHSDCmRVpkXTe0YfyT09-DzRxDDghYRVhgs6qwmfzvHiJTYTtoGnAC6"
                      "TLi_JR5k2zu4FDEu01W6MuYt4Oxn1BREtkm58rr1WtEPjuByUWV95FvCE9ux1p61TzOuG_vBD2"
                      "zbclP5GIA-ry9cbnU";
    const char *dot = strchr(jwt, '.');
    dot = strchr(dot + 1, '.');

    // no default CAs
    std::unique_ptr<tls_context, TlsDeleter> tls(tlsWithCA("", 0));
    verify_ctx vtx;
    vtx.tls = tls.get();
    vtx.data = jwt;
    vtx.datalen = dot - jwt;
    tlsuv_base64url_decode(dot + 1, &vtx.sig, &vtx.siglen);

    tls->set_cert_verify(tls.get(), cert_verify, &vtx);
    tlsuv_http_init(test.loop, &clt, "https://demo4.ziti.netfoundry.io");
    tlsuv_http_set_ssl(&clt, tls.get());

    tlsuv_http_header(&clt, "Connection", "close");

    tlsuv_http_req_t *req = tlsuv_http_req(&clt, "GET", "/version", resp_capture_cb, &resp);

    test.run();

    CHECK(resp.code == 200);

    tlsuv_http_close(&clt, nullptr);

    free(vtx.sig);
    test.run();
}

TEST_CASE("TLS to IP address", "[http]") {
    UvLoopTest test;

    tlsuv_http_t clt;
    resp_capture resp(resp_body_cb);

    tlsuv_http_init(test.loop, &clt, "https://1.1.1.1");
    tlsuv_http_header(&clt, "Connection", "close");

    tlsuv_http_req_t *req = tlsuv_http_req(&clt, "GET", "/dns-query?name=google.com&type=AAAA", resp_capture_cb, &resp);
    tlsuv_http_req_header(req, "Accept", "application/dns-json");

    test.run();

    CHECK(resp.code == 200);
    CHECK(resp.headers["Content-Type"] == "application/dns-json");
    CHECK_THAT(resp.body, Catch::Matchers::ContainsSubstring("\"Answer\":[{\"name\":\"google.com\""));
    tlsuv_http_close(&clt, nullptr);
    test.run();
}

TEST_CASE("request timeout", "[http]") {
    UvLoopTest test;

    tlsuv_http_t clt;
    resp_capture resp(resp_body_cb);

    tlsuv_http_init(test.loop, &clt, testServerURL("http").c_str());
    tlsuv_http_request_timeout(&clt, 1000);
    tlsuv_http_req(&clt, "GET", "/delay/5", resp_capture_cb, &resp);

    uv_timeval64_t start;
    uv_gettimeofday(&start);
    test.run();
    uv_timeval64_t stop;
    uv_gettimeofday(&stop);

    THEN("request should time out well before the server responds") {
        CHECK(resp.code == UV_ETIMEDOUT);
        CHECK(duration(start, stop) < 3 * ONE_SECOND);
    }

    tlsuv_http_close(&clt, nullptr);
    test.run();
}

TEST_CASE("per request timeout", "[http]") {
    UvLoopTest test;

    tlsuv_http_t clt;
    resp_capture resp(resp_body_cb);
    resp_capture resp2(resp_body_cb);

    tlsuv_http_init(test.loop, &clt, testServerURL("http").c_str());
    // no client-wide timeout
    tlsuv_http_req_t* req = tlsuv_http_req(&clt, "GET", "/delay/5", resp_capture_cb, &resp);
    tlsuv_http_req_timeout(req, 1000);

    tlsuv_http_req(&clt, "GET", "/json", resp_capture_cb, &resp2);

    test.run();

    THEN("only the request with the timeout should fail") {
        CHECK(resp.code == UV_ETIMEDOUT);
        CHECK(resp2.code == HTTP_STATUS_OK);
    }

    tlsuv_http_close(&clt, nullptr);
    test.run();
}

// timing-sensitive (1s server delay vs 1.5s timeout): flaky on loaded CI runners
TEST_CASE("request timeout applies only to active request", "[http][!mayfail]") {
    UvLoopTest test;

    tlsuv_http_t clt;
    resp_capture resp[3] = {
        resp_capture(resp_body_cb), resp_capture(resp_body_cb), resp_capture(resp_body_cb)
    };

    tlsuv_http_init(test.loop, &clt, testServerURL("http").c_str());
    tlsuv_http_request_timeout(&clt, 1500);

    // each request takes ~1 second, the last one does not become active until ~2 seconds in
    for (auto& r : resp) {
        tlsuv_http_req(&clt, "GET", "/delay/1", resp_capture_cb, &r);
    }

    uv_timeval64_t start;
    uv_gettimeofday(&start);
    test.run();
    uv_timeval64_t stop;
    uv_gettimeofday(&stop);

    THEN("queued requests are not charged for time spent waiting") {
        for (auto& r : resp) {
            CHECK(r.code == HTTP_STATUS_OK);
        }
        CHECK(duration(start, stop) > 2 * ONE_SECOND);
    }

    tlsuv_http_close(&clt, nullptr);
    test.run();
}

TEST_CASE("request timeout during response body", "[http]") {
    UvLoopTest test;

    tlsuv_http_t clt;
    tlsuv_http_body_cb bodyCb = [](tlsuv_http_req_t* req, char* b, ssize_t len) {
        auto r = static_cast<resp_capture*>(req->data);
        if (len > 0) {
            r->body.append(b, len);
        } else {
            r->resp_body_end_called += 1;
            r->code = len; // terminal code: UV_EOF or an error
        }
    };
    resp_capture resp(bodyCb);

    tlsuv_http_init(test.loop, &clt, testServerURL("http").c_str());
    tlsuv_http_request_timeout(&clt, 1000);
    // headers come back immediately, body is dribbled out over 5 seconds
    tlsuv_http_req(&clt, "GET", "/drip?duration=5&delay=0&numbytes=100", resp_capture_cb, &resp);

    test.run();

    THEN("timeout is reported via body callback") {
        CHECK(resp.headers["Content-Length"] == "100"); // headers were received
        CHECK(resp.resp_body_end_called == 1);
        CHECK(resp.code == UV_ETIMEDOUT);
        CHECK(resp.body.size() < 100);
    }

    tlsuv_http_close(&clt, nullptr);
    test.run();
}

TEST_CASE("request timeout does not disturb idle timeout", "[http]") {
    UvLoopTest test;

    tlsuv_http_t clt;
    tlsuv_http_body_cb bodyCb = [](tlsuv_http_req_t* req, char* b, ssize_t len) {
        auto r = static_cast<resp_capture*>(req->data);
        if (len == UV_EOF) {
            uv_gettimeofday(&r->resp_endtime);
        }
    };
    resp_capture resp(bodyCb);

    tlsuv_http_init(test.loop, &clt, testServerURL("http").c_str());
    tlsuv_http_request_timeout(&clt, 5000);
    tlsuv_http_idle_keepalive(&clt, 3000);
    tlsuv_http_req(&clt, "GET", "/get", resp_capture_cb, &resp);

    uv_timeval64_t start;
    uv_gettimeofday(&start);
    test.run();
    uv_timeval64_t stop;
    uv_gettimeofday(&stop);

    THEN("request completes and connection is kept idle for the full idle time") {
        CHECK(resp.code == HTTP_STATUS_OK);
        CHECK(duration(start, resp.resp_endtime) < 2 * ONE_SECOND);
        CHECK(duration(resp.resp_endtime, stop) >= (3 * ONE_SECOND - 10 * ONE_MILLI));
    }

    tlsuv_http_close(&clt, nullptr);
    test.run();
}

TEST_CASE("connect timeout", "[http]") {
    UvLoopTest test;

    tlsuv_http_t clt;
    resp_capture resp(resp_body_cb);
    resp_capture resp2(resp_body_cb);

    uv_gettimeofday(&resp.resp_start);

    tlsuv_http_init(test.loop, &clt, "https://10.1.1.1"); // not reachable
    tlsuv_http_connect_timeout(&clt, 10); // should be short enough
    tlsuv_http_header(&clt, "Connection", "close");

    tlsuv_http_req_t *req = tlsuv_http_req(&clt, "GET", "/json", resp_capture_cb, &resp);
    tlsuv_http_req_t *req2 = tlsuv_http_req(&clt, "GET", "/json", resp_capture_cb, &resp2);

    tlsuv_http_req_header(req, "Accept", "application/json");
    tlsuv_http_req_header(req2, "Accept", "application/json");

    test.run();

    CHECK(resp.code == UV_ETIMEDOUT);
    CHECK(resp2.code == UV_ETIMEDOUT);
    tlsuv_http_close(&clt, nullptr);
    test.run();
}



TEST_CASE("HTTP gzip", "[http]") {
    UvLoopTest test;

    auto clt = new tlsuv_http_t;
    resp_capture resp(resp_body_cb);
    tlsuv_http_init(test.loop, clt, testServerURL("https").c_str());
    tlsuv_http_set_ssl(clt, testServerTLS());
    tlsuv_http_req_t *req = tlsuv_http_req(clt, "GET", "/gzip", resp_capture_cb, &resp);

    test.run();

    CHECK(resp.code == HTTP_STATUS_OK);
    CHECK_THAT(resp.http_version, Equals("1.1"));
    CHECK_THAT(resp.status, Equals("OK"));
    CHECK_THAT(resp.headers["Content-Type"], StartsWith("application/json"));
    CHECK(resp.headers["Content-Encoding"] == "gzip");
    CHECK_THAT(resp.body, Catch::Matchers::ContainsSubstring(R"("Accept-Encoding")") && Catch::Matchers::ContainsSubstring("gzip, deflate"));
    CHECK(resp.resp_body_end_called == 1);

    std::cout << resp.req_body << std::endl;

    tlsuv_http_close(clt, [](tlsuv_http_t *c) {
        delete c;
    });
    test.run();
}

TEST_CASE("HTTP deflate", "[http]") {
    UvLoopTest test;

    tlsuv_http_t clt;
    resp_capture resp(resp_body_cb);
    tlsuv_http_init(test.loop, &clt, testServerURL("https").c_str());
    tlsuv_http_set_ssl(&clt, testServerTLS());
    tlsuv_http_req_t *req = tlsuv_http_req(&clt, "GET", "/deflate", resp_capture_cb, &resp);

    test.run();

    CHECK(resp.code == HTTP_STATUS_OK);
    CHECK_THAT(resp.http_version, Equals("1.1"));
    CHECK_THAT(resp.status, Equals("OK"));
    CHECK_THAT(resp.headers["Content-Type"], StartsWith("application/json"));
    CHECK(resp.headers["Content-Encoding"] == "deflate");
    CHECK_THAT(resp.body, Catch::Matchers::ContainsSubstring(R"("Accept-Encoding")") &&
                          Catch::Matchers::ContainsSubstring("gzip, deflate"));
    CHECK(resp.resp_body_end_called == 1);


    std::cout << resp.req_body << std::endl;

    tlsuv_http_close(&clt, nullptr);
    test.run();
}

TEST_CASE("URL encode", "[http]") {
    UvLoopTest test;

    tlsuv_http_t clt;
    resp_capture resp(resp_body_cb);

    std::string url1("https://localhost:8443/anything");
    tlsuv_http_init(test.loop, &clt, url1.c_str());
    tlsuv_http_set_ssl(&clt, testServerTLS());
    tlsuv_http_req_t *req = tlsuv_http_req(&clt, "GET", "", resp_capture_cb, &resp);
    tlsuv_http_pair q = {
            .name = "query",
            .value = "this is a <test>!"
    };
    tlsuv_http_req_query(req, 1, &q);

    test.run();

    CHECK(resp.code == HTTP_STATUS_OK);
    CHECK_THAT(resp.http_version, Equals("1.1"));
    CHECK_THAT(resp.status, Equals("OK"));
    CHECK(resp.resp_body_end_called == 1);
    auto j = json_parse_string(resp.body.c_str());
    auto json = json_value_get_object(j);
    auto query = json_array_get_string(json_object_dotget_array(json, "args.query"), 0);
    auto url = json_object_dotget_string(json, "url");

    CHECK_THAT(query, Equals("this is a <test>!"));

    CHECK_THAT(url, Catch::Matchers::EndsWith("?query=this%20is%20a%20%3Ctest%3E%21"));

    std::cout << resp.req_body << std::endl;

    tlsuv_http_close(&clt, nullptr);
    json_value_free(j);
    test.run();
}

class testdata {
public:
    testdata(): resp1(nullptr), resp2(nullptr), r1(nullptr), r2(nullptr)
    {}

    tlsuv_http_t clt;
    tlsuv_http_req_t *r1;
    tlsuv_http_req_t *r2;

    resp_capture resp1;
    resp_capture resp2;

};

TEST_CASE("form test", "[http]") {
    std::string scheme = GENERATE("http", "https");
    UvLoopTest test;

    tlsuv_http_t clt;
    resp_capture resp(resp_body_cb);

    tlsuv_http_init(test.loop, &clt, testServerURL(scheme).c_str());
    tlsuv_http_set_ssl(&clt, testServerTLS());
    tlsuv_http_req_t *req = tlsuv_http_req(&clt, "POST", "/post", resp_capture_cb, &resp);

    tlsuv_http_pair req_form[] = {
            {"ziti", "is awesome!"},
            {"message", "Check out https://openziti.io"},
    };
    tlsuv_http_req_form(req, 2, req_form);

    test.run();

    CHECK(resp.code == HTTP_STATUS_OK);
    CHECK_THAT(resp.http_version, Equals("1.1"));
    CHECK_THAT(resp.status, Equals("OK"));
    CHECK(resp.resp_body_end_called == 1);
    auto jval = json_parse_string(resp.body.c_str());
    auto json = json_value_get_object(jval);
    auto form = json_object_dotget_object(json, "form");
    CHECK_THAT(json_array_get_string(json_object_dotget_array(form, "ziti"), 0), Equals("is awesome!"));
    CHECK_THAT(json_array_get_string(json_object_dotget_array(form, "message"), 0), Equals("Check out https://openziti.io"));

    std::cout << resp.req_body << std::endl;

    tlsuv_http_close(&clt, nullptr);

    json_value_free(jval);
    test.run();
}

namespace {

using pair_list = std::vector<std::pair<std::string, std::string>>;

// What the encoder has to produce: every byte except the unreserved characters of RFC 3986
// (A-Z a-z 0-9 - . _ ~) as %XX. Written out here, not shared with the library.
std::string percent_encode(const std::string &s) {
    static const char hex[] = "0123456789ABCDEF";
    std::string out;
    for (unsigned char c: s) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '.' || c == '_' || c == '~') {
            out += (char) c;
        } else {
            out += '%';
            out += hex[c >> 4];
            out += hex[c & 0xf];
        }
    }
    return out;
}

std::string encoded_pairs(const pair_list &pairs) {
    std::string out;
    for (auto &[name, value]: pairs) {
        if (!out.empty()) out += '&';
        out += percent_encode(name) + "=" + percent_encode(value);
    }
    return out;
}

// Sends the pairs as the query of a GET /anything, or as the form of a POST /post, to the test
// server and returns its JSON echo of the request.
std::string echo_pairs(bool as_form, const pair_list &pairs) {
    UvLoopTest test;
    tlsuv_http_t clt{};
    resp_capture resp(resp_body_cb);
    DEFER {
        tlsuv_http_close(&clt, nullptr);
        test.drain();
    };

    tlsuv_http_init(test.loop, &clt, testServerURL("http").c_str());
    tlsuv_http_req_t *req = tlsuv_http_req(&clt, as_form ? "POST" : "GET", as_form ? "/post" : "/anything",
                                           resp_capture_cb, &resp);
    std::vector<tlsuv_http_pair> list;
    for (auto &[name, value]: pairs) {
        list.push_back({name.c_str(), value.c_str()});
    }
    int rc = as_form ? tlsuv_http_req_form(req, list.size(), list.data())
                     : tlsuv_http_req_query(req, list.size(), list.data());
    REQUIRE(rc == 0);

    test.run();

    REQUIRE(resp.code == HTTP_STATUS_OK);
    return resp.body;
}

std::string json_string_or_empty(JSON_Object *obj, const char *name) {
    const char *s = json_object_get_string(obj, name);
    return s ? s : "";
}

// characters a form or query parser reads as syntax, ones that are not unreserved but have no
// special meaning, a byte above 0x7f, the unreserved set, and a name that needs encoding too
const pair_list reserved_pairs = {
        {"plus", "a+b"},
        {"amp", "a&b=c"},
        {"semi", "a;b"},
        {"delims", "a#b?c@d[e]f"},
        {"sub-delims", "!$'()*,"},
        {"percent", "100%"},
        {"pem", "MIIBIjAN+/Zz09==\n"},
        {"utf8", "caf\xc3\xa9"},
        {"unreserved", "AZaz09-._~"},
        {"a+b&c=d;e", "the name is encoded too"},
};

} // namespace

TEST_CASE("form values with reserved characters", "[http]") {
    auto echo = echo_pairs(true, reserved_pairs);

    auto jval = json_parse_string(echo.c_str());
    REQUIRE(jval != nullptr);
    DEFER { json_value_free(jval); };
    auto json = json_value_get_object(jval);

    // a form the server could not parse comes back without any fields
    auto form = json_object_get_object(json, "form");
    REQUIRE(form != nullptr);
    for (auto &[name, value]: reserved_pairs) {
        INFO("form field [" << name << "]");
        auto values = json_object_get_array(form, name.c_str());
        REQUIRE(values != nullptr);
        CHECK_THAT(json_array_get_string(values, 0), Equals(value));
    }
    CHECK_THAT(json_string_or_empty(json, "data"), Equals(encoded_pairs(reserved_pairs)));
}

TEST_CASE("query values with reserved characters", "[http]") {
    auto echo = echo_pairs(false, reserved_pairs);

    auto jval = json_parse_string(echo.c_str());
    REQUIRE(jval != nullptr);
    DEFER { json_value_free(jval); };
    auto json = json_value_get_object(jval);

    auto args = json_object_get_object(json, "args");
    REQUIRE(args != nullptr);
    for (auto &[name, value]: reserved_pairs) {
        INFO("query parameter [" << name << "]");
        auto values = json_object_get_array(args, name.c_str());
        REQUIRE(values != nullptr);
        CHECK_THAT(json_array_get_string(values, 0), Equals(value));
    }
    CHECK_THAT(json_string_or_empty(json, "url"), EndsWith("?" + encoded_pairs(reserved_pairs)));
}

TEST_CASE("every byte but the unreserved ones is percent-encoded", "[http]") {
    // as it is sent, so that a byte above 0x7f does not depend on what the server makes of it
    bool as_form = GENERATE(false, true);
    INFO("sent as a " << (as_form ? "form" : "query"));

    std::string all;
    for (int c = 1; c < 256; c++) {
        all += (char) c;
    }

    auto echo = echo_pairs(as_form, {{"all", all}});

    auto jval = json_parse_string(echo.c_str());
    REQUIRE(jval != nullptr);
    DEFER { json_value_free(jval); };
    auto json = json_value_get_object(jval);

    auto expected = "all=" + percent_encode(all);
    if (as_form) {
        CHECK_THAT(json_string_or_empty(json, "data"), Equals(expected));
    } else {
        CHECK_THAT(json_string_or_empty(json, "url"), EndsWith("?" + expected));
    }
}

TEST_CASE("non-ASCII bytes are percent-encoded", "[http]") {
    // char is unsigned on some platforms (ARM Linux, Android): a byte above 0x7f has to be
    // encoded there too. Nothing else is special in this value, so that a failure here is about
    // those bytes only. It cannot fail where char is signed.
    bool as_form = GENERATE(false, true);
    INFO("sent as a " << (as_form ? "form" : "query"));

    const std::string value = "caf\xc3\xa9 \xe2\x82\xac"; // "café €" in UTF-8
    auto echo = echo_pairs(as_form, {{"word", value}});

    auto jval = json_parse_string(echo.c_str());
    REQUIRE(jval != nullptr);
    DEFER { json_value_free(jval); };
    auto json = json_value_get_object(jval);

    const std::string expected = "word=caf%C3%A9%20%E2%82%AC";
    auto fields = json_object_get_object(json, as_form ? "form" : "args");
    REQUIRE(fields != nullptr);
    CHECK_THAT(json_array_get_string(json_object_get_array(fields, "word"), 0), Equals(value));
    if (as_form) {
        CHECK_THAT(json_string_or_empty(json, "data"), Equals(expected));
    } else {
        CHECK_THAT(json_string_or_empty(json, "url"), EndsWith("?" + expected));
    }
}

TEST_CASE("form test too big", "[http]") {
    std::string scheme = GENERATE("http", "https");
    UvLoopTest test;

    tlsuv_http_t clt{};
    resp_capture resp(resp_body_cb);
    DEFER {
        tlsuv_http_close(&clt, nullptr);
        test.drain();
    };

    tlsuv_http_init(test.loop, &clt, testServerURL(scheme).c_str());
    tlsuv_http_set_ssl(&clt, testServerTLS());
    tlsuv_http_req_t *req = tlsuv_http_req(&clt, "POST", "/post", resp_capture_cb, &resp);

    auto g = Catch::Generators::random(5,255);
    std::string blob;
    for (int i = 0; i < (16 * 1024) && g.next(); i++) {
        char c = (char)g.get();
        blob.append(&c, 1);
    }
    tlsuv_http_pair req_form[] = {
            {"ziti", "is awesome!"},
            {"message", "Check out https://openziti.io"},
            {"blob", blob.c_str()},
    };
    REQUIRE(tlsuv_http_req_form(req, 3, req_form) == UV_ENOMEM);

    test.run();

    REQUIRE(resp.code == UV_ENOMEM);
    REQUIRE(resp.status == "form data too big");
}

// The form is limited to 16K encoded bytes. The terminator that ends the encoded body has to fit
// in the buffer too, and a write past it is not an assertion: a memory checker (ASan, valgrind)
// is what fails this test before the fix.
TEST_CASE("form that fills the size limit exactly", "[http]") {
    constexpr size_t limit = 16 * 1024;
    // "a=" and the value fill the limit exactly: with plain bytes, and with an escape at the end
    const std::string value = GENERATE(std::string(limit - 2, 'x'), std::string(limit - 2 - 3, 'x') + "+");
    INFO("value of " << value.size() << " bytes, ending in " << value.back());

    auto echo = echo_pairs(true, {{"a", value}});

    auto jval = json_parse_string(echo.c_str());
    REQUIRE(jval != nullptr);
    DEFER { json_value_free(jval); };
    auto json = json_value_get_object(jval);

    auto body = json_string_or_empty(json, "data");
    CHECK(body.size() == limit);
    CHECK_THAT(body, Equals("a=" + percent_encode(value)));

    auto form = json_object_get_object(json, "form");
    REQUIRE(form != nullptr);
    CHECK_THAT(json_array_get_string(json_object_get_array(form, "a"), 0), Equals(value));
}

TEST_CASE("form one byte over the size limit", "[http]") {
    constexpr size_t limit = 16 * 1024;
    UvLoopTest test;

    tlsuv_http_t clt{};
    resp_capture resp(resp_body_cb);
    DEFER {
        tlsuv_http_close(&clt, nullptr);
        test.drain();
    };

    tlsuv_http_init(test.loop, &clt, testServerURL("http").c_str());
    tlsuv_http_req_t *req = tlsuv_http_req(&clt, "POST", "/post", resp_capture_cb, &resp);

    // "a=" and the value are one byte more than the limit
    const std::string value(limit - 1, 'x');
    tlsuv_http_pair pair = {"a", value.c_str()};
    REQUIRE(tlsuv_http_req_form(req, 1, &pair) == UV_ENOMEM);

    test.run();

    CHECK(resp.code == UV_ENOMEM);
    CHECK(resp.status == "form data too big");
}

TEST_CASE("test req header too big", "[http]") {
    std::string scheme = GENERATE("http", "https");

    WHEN("test " + scheme) {
        UvLoopTest test;

        tlsuv_http_t clt;
        resp_capture resp(resp_body_cb);


        tlsuv_http_init(test.loop, &clt, testServerURL(scheme).c_str());
        tlsuv_http_set_ssl(&clt, testServerTLS());
        tlsuv_http_req_t *req = tlsuv_http_req(&clt, "POST", "/post", resp_capture_cb, &resp);

        auto g = Catch::Generators::random((int) 'A', (int) 'z');
        std::string blob;
        for (int i = 0; i < (8 * 1024) && g.next(); i++) {
            char c = (char) g.get();
            blob.append(&c, 1);
        }
        tlsuv_http_req_header(req, "X-LargeHeader", blob.c_str());

        test.run();

        CHECK(resp.code == UV_ENOMEM);
        CHECK(resp.status == "request header too big");

        tlsuv_http_close(&clt, nullptr);
        test.run();
    }
}

TEST_CASE("test request cancel", "[http]") {
    UvLoopTest test;

    testdata td;

    tlsuv_http_init(test.loop, &td.clt, testServerURL("https").c_str());
    tlsuv_http_set_ssl(&td.clt, testServerTLS());

    auto r1_cb = [](tlsuv_http_resp_t *resp, void *p) {
        auto t = (testdata*)p;
        tlsuv_http_req_cancel(&t->clt, t->r2);
        resp_capture_cb(resp, &t->resp1);
    };

    auto r2_cb = [](tlsuv_http_resp_t *resp, void *t) {
        auto _td = (testdata*)t;
        resp_capture_cb(resp, &_td->resp2);
    };

    td.r1 = tlsuv_http_req(&td.clt, "GET", "/json", r1_cb, &td);

    td.r2 = tlsuv_http_req(&td.clt, "GET", "/anything", r2_cb, &td);

    test.run();

    CHECK(td.resp1.code == HTTP_STATUS_OK);
    CHECK(td.resp2.code == UV_ECANCELED);

    tlsuv_http_close(&td.clt, nullptr);
    test.run();
}

#define TEST_FIELD(f, VAL)                              \
    if ((VAL) == nullptr) {                             \
        CHECK(url.f == nullptr);                        \
        CHECK(url.f##_len == 0);                        \
    } else {                                            \
        CHECK(url.f##_len == strlen(VAL));              \
        CHECK(strncmp(url.f, (VAL), url.f##_len) == 0); \
    }

static void URL_TEST(const char *s, int RES, const char *SCHEME, const char *HOST, int PORT, const char *PATH, const char *QUERY) {
    tlsuv_url_s url = {0};
    CHECK(tlsuv_parse_url(&url, s) == RES);
    if ((RES) == 0) {
        TEST_FIELD(scheme, SCHEME);
        TEST_FIELD(hostname, HOST);
        TEST_FIELD(path, PATH);
        TEST_FIELD(query, QUERY);
        CHECK(url.port == (PORT));
    }
}
#ifdef _WIN32
#define LEADING_SLASH ""
#else
#define LEADING_SLASH "/"
#endif
TEST_CASE("url parse", "[http]") {
    URL_TEST("wss://websocket.org/echo?foo=bar", 0, "wss", "websocket.org", 0, "/echo", "foo=bar");
    URL_TEST("wss://websocket.org:443/echo?foo=bar", 0, "wss", "websocket.org", 443, "/echo", "foo=bar");
    URL_TEST("wss://websocket.org/echo", 0, "wss", "websocket.org", 0, "/echo", nullptr);
    URL_TEST("websocket.org:443/echo", 0, nullptr, "websocket.org", 443, "/echo", nullptr);

    URL_TEST("file:///echo.txt", 0, "file", nullptr, 0, "/echo.txt", nullptr);
    URL_TEST("file:/echo.txt", 0, "file", nullptr, 0, "/echo.txt", nullptr);
    URL_TEST("file://host/echo.txt", 0, "file", "host", 0, "/echo.txt", nullptr);
    URL_TEST("file:///some/path/to/echo.txt", 0, "file", nullptr, 0, "/some/path/to/echo.txt", nullptr);
    URL_TEST("file:///c:/echo.txt", 0, "file", nullptr, 0, LEADING_SLASH "c:/echo.txt", nullptr);
    URL_TEST("file:///c:/some/other/path/to/echo.txt", 0, "file", nullptr, 0, LEADING_SLASH "c:/some/other/path/to/echo.txt", nullptr);

    URL_TEST("file://", -1, "file", nullptr, 0, "/echo.txt", nullptr);
    URL_TEST("file://hostnameonly", -1, "file", "hostnameonly", 0, nullptr, nullptr);
    URL_TEST("file://hostnameonly/", 0, "file", "hostnameonly", 0, "/", nullptr);

    URL_TEST("/path/only/echo.txt", 0, nullptr, nullptr, 0, "/path/only/echo.txt", nullptr);
    URL_TEST(":443/echo", -1, nullptr, "websocket.org", 443, "/echo", nullptr);
    URL_TEST("websocket.org:443echo", -1, nullptr, "websocket.org", 443, "/echo", nullptr);
    URL_TEST("websocket.org:443443/echo", -1, nullptr, "websocket.org", 443, "/echo", nullptr);
}

// IPv6 literals are bracketed in a URL; the parsed hostname excludes the brackets
TEST_CASE("url parse ipv6", "[http]") {
    URL_TEST("http://[::1]", 0, "http", "::1", 0, nullptr, nullptr);
    URL_TEST("http://[::1]:8080", 0, "http", "::1", 8080, nullptr, nullptr);
    URL_TEST("http://[::1]/echo", 0, "http", "::1", 0, "/echo", nullptr);
    URL_TEST("https://[::1]:8443/echo?foo=bar", 0, "https", "::1", 8443, "/echo", "foo=bar");
    URL_TEST("wss://[2001:db8::1]:443/ws", 0, "wss", "2001:db8::1", 443, "/ws", nullptr);
    URL_TEST("wss://[2001:db8:85a3:0:0:8a2e:370:7334]/ws", 0, "wss", "2001:db8:85a3:0:0:8a2e:370:7334", 0, "/ws", nullptr);
    URL_TEST("http://[::ffff:192.0.2.1]:80/", 0, "http", "::ffff:192.0.2.1", 80, "/", nullptr);
    URL_TEST("[::1]:80/echo", 0, nullptr, "::1", 80, "/echo", nullptr);

    // a zone id is ignored: the hostname is the address alone
    URL_TEST("http://[fe80::1%25eth0]:80/", 0, "http", "fe80::1", 80, "/", nullptr);
    URL_TEST("http://[fe80::1%25eth0]", 0, "http", "fe80::1", 0, nullptr, nullptr);
    URL_TEST("http://[fe80::1%eth0]/echo", 0, "http", "fe80::1", 0, "/echo", nullptr);
    URL_TEST("http://[fe80::1%251]/", 0, "http", "fe80::1", 0, "/", nullptr);
    URL_TEST("[fe80::1%25eth0]:8080/echo?foo=bar", 0, nullptr, "fe80::1", 8080, "/echo", "foo=bar");
    // but it is for an address, and it is not empty
    URL_TEST("http://[fe80::1%]/", -1, nullptr, nullptr, 0, nullptr, nullptr);
    URL_TEST("http://[%25eth0]/", -1, nullptr, nullptr, 0, nullptr, nullptr);
    URL_TEST("http://[example.com%25eth0]/", -1, nullptr, nullptr, 0, nullptr, nullptr);

    // only an IPv6 address goes in brackets
    URL_TEST("http://[example.com]/", -1, nullptr, nullptr, 0, nullptr, nullptr);
    URL_TEST("http://[example.com]:80/", -1, nullptr, nullptr, 0, nullptr, nullptr);
    URL_TEST("http://[127.0.0.1]/", -1, nullptr, nullptr, 0, nullptr, nullptr);
    URL_TEST("http://[localhost]", -1, nullptr, nullptr, 0, nullptr, nullptr);
    URL_TEST("http://[abc]/", -1, nullptr, nullptr, 0, nullptr, nullptr);
    URL_TEST("http://[1:2:3:4:5:6:7:8:9]/", -1, nullptr, nullptr, 0, nullptr, nullptr);
    URL_TEST("http://[:::1]/", -1, nullptr, nullptr, 0, nullptr, nullptr);
    URL_TEST("http://[::g]/", -1, nullptr, nullptr, 0, nullptr, nullptr);
    URL_TEST("http://[v1.fe80::1]/", -1, nullptr, nullptr, 0, nullptr, nullptr);
    // longer than any IPv6 address
    URL_TEST("http://[0000:0000:0000:0000:0000:0000:0000:0000:0000:0000]/", -1, nullptr, nullptr, 0, nullptr, nullptr);

    // malformed
    URL_TEST("http://[::1/", -1, nullptr, nullptr, 0, nullptr, nullptr);
    URL_TEST("http://[::1", -1, nullptr, nullptr, 0, nullptr, nullptr);
    URL_TEST("http://[]/", -1, nullptr, nullptr, 0, nullptr, nullptr);
    URL_TEST("http://[::1]x/", -1, nullptr, nullptr, 0, nullptr, nullptr);
    URL_TEST("http://[::1]:/", -1, nullptr, nullptr, 0, nullptr, nullptr);
    URL_TEST("http://[::1]:99999/", -1, nullptr, nullptr, 0, nullptr, nullptr);
    URL_TEST("http://::1/", -1, nullptr, nullptr, 0, nullptr, nullptr);

    // plain hosts are unaffected
    URL_TEST("http://127.0.0.1:8080/echo", 0, "http", "127.0.0.1", 8080, "/echo", nullptr);
}

TEST_CASE("url parse ipv6 auth", "[http]") {
    tlsuv_url_s url{};

    CHECK(tlsuv_parse_url(&url, "https://foo:passwd@[::1]:3128/path") == 0);
    CHECK(url.username_len == strlen("foo"));
    CHECK(strncmp("foo", url.username, url.username_len) == 0);
    CHECK(url.password_len == strlen("passwd"));
    CHECK(strncmp("passwd", url.password, url.password_len) == 0);
    CHECK(url.hostname_len == strlen("::1"));
    CHECK(strncmp("::1", url.hostname, url.hostname_len) == 0);
    CHECK(url.port == 3128);
    CHECK(url.path_len == strlen("/path"));

    CHECK(tlsuv_parse_url(&url, "https://bar@[2001:db8::1]") == 0);
    CHECK(url.username_len == strlen("bar"));
    CHECK(url.password == nullptr);
    CHECK(url.hostname_len == strlen("2001:db8::1"));
    CHECK(strncmp("2001:db8::1", url.hostname, url.hostname_len) == 0);
    CHECK(url.port == 0);
}

// the client resolves the unbracketed address, and sends the host the way a URL writes it
TEST_CASE("http host header with an IPv6 literal", "[http]") {
    struct {
        const char *url;
        const char *host;
        const char *port;
        const char *host_header;
    } cases[] = {
            {"http://[::1]",                "::1",         "80",   "[::1]"},
            {"http://[::1]/path",           "::1",         "80",   "[::1]"},
            {"http://[::1]:8080/path",      "::1",         "8080", "[::1]:8080"},
            {"https://[2001:db8::1]",       "2001:db8::1", "443",  "[2001:db8::1]"},
            {"https://[2001:db8::1]:8443",  "2001:db8::1", "8443", "[2001:db8::1]:8443"},
            // the zone id is not in the host the client resolves, nor in the header
            {"http://[fe80::1%25eth0]:8080", "fe80::1",    "8080", "[fe80::1]:8080"},
            {"http://[fe80::1%25eth0]",     "fe80::1",     "80",   "[fe80::1]"},
            // plain hosts are unchanged
            {"http://localhost",            "localhost",   "80",   "localhost"},
            {"http://127.0.0.1:8080",       "127.0.0.1",   "8080", "127.0.0.1:8080"},
    };

    UvLoopTest test;
    for (auto &c: cases) {
        INFO("url: " << c.url);
        tlsuv_http_t clt{};
        REQUIRE(tlsuv_http_init(test.loop, &clt, c.url) == 0);
        CHECK(std::string(clt.host) == c.host);
        CHECK(std::string(clt.port) == c.port);
        CHECK(header_value(&clt.headers, "Host") == c.host_header);
        tlsuv_http_close(&clt, nullptr);
        test.drain();
    }
}

TEST_CASE("url parse auth", "[http]") {
    tlsuv_url_s url{};

    CHECK(tlsuv_parse_url(&url, "https://foo:passwd@host:3128") == 0);
    CHECK(url.username != nullptr);
    CHECK(url.username_len == strlen("foo"));
    CHECK(strncmp("foo", url.username, url.username_len) == 0);

    CHECK(url.password != nullptr);
    CHECK(url.password_len == strlen("passwd"));
    CHECK(strncmp("passwd", url.password, url.password_len) == 0);

    CHECK(url.hostname != nullptr);
    CHECK(url.hostname_len == strlen("host"));
    CHECK(strncmp("host", url.hostname, url.hostname_len) == 0);


    CHECK(tlsuv_parse_url(&url, "https://bar@host:3128") == 0);
    CHECK(url.username != nullptr);
    CHECK(url.username_len == strlen("bar"));
    CHECK(strncmp("bar", url.username, url.username_len) == 0);

    CHECK(url.password == nullptr);
    CHECK(url.password_len == 0);

    CHECK(url.hostname != nullptr);
    CHECK(url.hostname_len == strlen("host"));
    CHECK(strncmp("host", url.hostname, url.hostname_len) == 0);
}

// userinfo is only in the authority: an '@' after it belongs to the path or the query
TEST_CASE("url parse with @ in the path or the query", "[http]") {
    struct {
        const char *str;
        const char *user;
        const char *pass;
        const char *host;
        int port;
        const char *path;
        const char *query;
    } cases[] = {
            {"http://host/p@th",                   nullptr, nullptr, "host", 0,    "/p@th",        nullptr},
            {"http://host:8080/a/b@c",             nullptr, nullptr, "host", 8080, "/a/b@c",       nullptr},
            {"http://host/?mail=me@example.com",   nullptr, nullptr, "host", 0,    "/",            "mail=me@example.com"},
            {"host/p@th",                          nullptr, nullptr, "host", 0,    "/p@th",        nullptr},
            {"/path/only@x",                       nullptr, nullptr, nullptr, 0,   "/path/only@x", nullptr},
            // userinfo in front of the host is still found
            {"https://user:pw@host/p@th",          "user",  "pw",    "host", 0,    "/p@th",        nullptr},
            {"https://user@host:3128/?q=a@b",      "user",  nullptr, "host", 3128, "/",            "q=a@b"},
    };

    for (auto &c: cases) {
        INFO("url: " << c.str);
        tlsuv_url_s url{};
        REQUIRE(tlsuv_parse_url(&url, c.str) == 0);
        TEST_FIELD(username, c.user);
        TEST_FIELD(password, c.pass);
        TEST_FIELD(hostname, c.host);
        TEST_FIELD(path, c.path);
        TEST_FIELD(query, c.query);
        CHECK(url.port == c.port);
    }
}

// an empty username or password is still just the text up to the next delimiter
TEST_CASE("url parse with an empty username or password", "[http]") {
    struct {
        const char *str;
        const char *user;
        const char *pass;
        const char *host;
        const char *path;
    } cases[] = {
            {"http://@host/",     "",     nullptr, "host", "/"},
            {"http://:pw@host/",  "",     "pw",    "host", "/"},
            {"http://user:@host/", "user", "",      "host", "/"},
            // nothing after the host: the parser must not look past the end of the string
            {"http://@h",         "",     nullptr, "h",    nullptr},
    };

    for (auto &c: cases) {
        INFO("url: " << c.str);
        tlsuv_url_s url{};
        REQUIRE(tlsuv_parse_url(&url, c.str) == 0);
        TEST_FIELD(username, c.user);
        TEST_FIELD(password, c.pass);
        TEST_FIELD(hostname, c.host);
        TEST_FIELD(path, c.path);
    }
}

// the username and password of a URL are percent-encoded: a '#', '/' or '?' in them has to be written %23, %2F, %3F
TEST_CASE("url userinfo percent-decode", "[http]") {
    struct {
        const char *in;
        const char *out;
    } cases[] = {
            {"",              ""},
            {"plain",         "plain"},
            {"p%23ss",        "p#ss"},
            {"a%2Fb%3Fc%40d", "a/b?c@d"},
            {"%41%62%63",     "Abc"},      // either case of a hex digit
            {"%2f%3a%7E",     "/:~"},
            {"100%",          "100%"},     // a '%' that does not start an escape stays
            {"50%off",        "50%off"},
            {"%4",            "%4"},
            {"%zz",           "%zz"},
            {"%%41",          "%A"},
            {"a%00b",         "a%00b"},    // a NUL would cut the credential short: not decoded
    };

    for (auto &c: cases) {
        INFO("in: " << c.in);
        // the decoded text is in the buffer, with room to spare after the encoded one
        std::string buf = std::string(c.in) + "@rest";
        size_t len = strlen(c.in);
        size_t out = tlsuv__url_decode(buf.data(), len);
        CHECK(out == strlen(c.out));
        CHECK(std::string(buf.c_str()) == c.out);   // and it is terminated
        // only the encoded part is touched
        CHECK(buf.substr(len + 1) == "rest");
    }
}

// the way the HTTP_PROXY credentials go from the URL to the proxy
TEST_CASE("url userinfo from a proxy url", "[http]") {
    std::string url = "http://us%40er:p%23ss%2Fw%3Frd@proxy:3128/";
    tlsuv_url_s u{};
    REQUIRE(tlsuv_parse_url(&u, url.c_str()) == 0);
    REQUIRE(u.username != nullptr);
    REQUIRE(u.password != nullptr);
    CHECK(std::string(u.hostname, u.hostname_len) == "proxy");
    CHECK(u.port == 3128);

    tlsuv__url_decode((char *) u.username, u.username_len);
    tlsuv__url_decode((char *) u.password, u.password_len);
    CHECK(std::string(u.username) == "us@er");
    CHECK(std::string(u.password) == "p#ss/w?rd");
}

// intermediate certs are changed frequently, so this test is not stable
TEST_CASE("partial bundle", "[.]") {

    auto url = "https://one.one.one.one";
    auto req = "/dns-query?name=google.com&type=AAAA";
    // cloudflare intermediate cert
    auto ca = R"(-----BEGIN CERTIFICATE-----
MIIDejCCAv+gAwIBAgIQHNcSEt4VENkSgtozEEoQLzAKBggqhkjOPQQDAzB8MQsw
CQYDVQQGEwJVUzEOMAwGA1UECAwFVGV4YXMxEDAOBgNVBAcMB0hvdXN0b24xGDAW
BgNVBAoMD1NTTCBDb3Jwb3JhdGlvbjExMC8GA1UEAwwoU1NMLmNvbSBSb290IENl
cnRpZmljYXRpb24gQXV0aG9yaXR5IEVDQzAeFw0xOTAzMDcxOTQyNDJaFw0zNDAz
MDMxOTQyNDJaMG8xCzAJBgNVBAYTAlVTMQ4wDAYDVQQIDAVUZXhhczEQMA4GA1UE
BwwHSG91c3RvbjERMA8GA1UECgwIU1NMIENvcnAxKzApBgNVBAMMIlNTTC5jb20g
U1NMIEludGVybWVkaWF0ZSBDQSBFQ0MgUjIwdjAQBgcqhkjOPQIBBgUrgQQAIgNi
AASEOWn30uEYKDLFu4sCjFQ1VupFaeMtQjqVWyWSA7+KFljnsVaFQ2hgs4cQk1f/
RQ2INSwdVCYU0i5qsbom20rigUhDh9dM/r6bEZ75eFE899kSCI14xqThYVLPdLEl
+dyjggFRMIIBTTASBgNVHRMBAf8ECDAGAQH/AgEAMB8GA1UdIwQYMBaAFILRhXMw
5zUE044CkvvlpNHEIejNMHgGCCsGAQUFBwEBBGwwajBGBggrBgEFBQcwAoY6aHR0
cDovL3d3dy5zc2wuY29tL3JlcG9zaXRvcnkvU1NMY29tLVJvb3RDQS1FQ0MtMzg0
LVIxLmNydDAgBggrBgEFBQcwAYYUaHR0cDovL29jc3BzLnNzbC5jb20wEQYDVR0g
BAowCDAGBgRVHSAAMB0GA1UdJQQWMBQGCCsGAQUFBwMCBggrBgEFBQcDATA7BgNV
HR8ENDAyMDCgLqAshipodHRwOi8vY3Jscy5zc2wuY29tL3NzbC5jb20tZWNjLVJv
b3RDQS5jcmwwHQYDVR0OBBYEFA10Zgpen+Is7NXCXSUEf3Uyuv99MA4GA1UdDwEB
/wQEAwIBhjAKBggqhkjOPQQDAwNpADBmAjEAxYt6Ylk/N8Fch/3fgKYKwI5A011Q
MKW0h3F9JW/NX/F7oYtWrxljheH8n2BrkDybAjEAlCxkLE0vQTYcFzrR24oogyw6
VkgTm92+jiqJTO5SSA9QUa092S5cTKiHkH2cOM6m
-----END CERTIFICATE-----
)";

    std::unique_ptr<tls_context, TlsDeleter> tls(tlsWithCA(ca, strlen(ca)));
    if (tls->allow_partial_chain == nullptr) {
        SKIP("engine always allows partial chains");
        return;
    }

    UvLoopTest t;

    tlsuv_http_t clt{};
    tlsuv_http_init(t.loop, &clt, url);
    tlsuv_http_header(&clt, "accept", "application/dns-json");
    tlsuv_http_set_ssl(&clt, tls.get());


    struct result_t {
        int code{0};
        std::string msg;
    } result;
    tlsuv_http_req(&clt, "GET", req,
                   [](tlsuv_http_resp_t *resp, void *res){
                       auto r = (result_t*)res;
                       r->code = resp->code;
                       r->msg = resp->status;
                   },
                   &result);
    t.run();

    INFO(result.msg);
    CHECK(result.code == UV_ECONNABORTED);

    if (tls->allow_partial_chain) {
        tls->allow_partial_chain(tls.get(), true);
    }

    tlsuv_http_req(&clt, "GET", req,
                   [](tlsuv_http_resp_t *resp, void *res){
                       auto r = (result_t*)res;
                       r->code = resp->code;
                       r->msg = resp->status;
                   },
                   &result);
    t.run();

    // should get HTTP response here
    INFO(result.code << " " << result.msg);
    CHECK(result.code == 200);

    tlsuv_http_close(&clt, nullptr);
    t.run();
}

// test for exercising CA store that's
// hashing certs with X509_NAME_hash_old()/MD5
// e.g. on Android
TEST_CASE("old-ca-store", "[http]") {
    auto ca_dir = getenv("TLSUV_TEST_OLD_CA_DIR");
    if (ca_dir == nullptr) {
        SKIP("TLSUV_TEST_OLD_CA_DIR is not set");
        return;
    }
    auto loop = uv_loop_new();
    tlsuv_http_t clt{};
    tlsuv_http_init(loop, &clt, "https://google.com");

    auto tls = tlsWithCA(ca_dir, 0);
    tlsuv_http_set_ssl(&clt, tls);

    struct result_t {
        int code{0};
        std::string msg;
    } result;
    tlsuv_http_req(&clt, "GET", "/",
                   [](tlsuv_http_resp_t *resp, void *res){
                       auto r = (result_t*)res;
                       r->code = resp->code;
                       r->msg = resp->status;
                   },
                   &result);
    uv_run(loop, UV_RUN_DEFAULT);

    // should get HTTP response here
    INFO(result.msg);
    CHECK(result.code >= 200);

    tlsuv_http_close(&clt, nullptr);
    uv_run(loop, UV_RUN_DEFAULT);
    uv_loop_delete(loop);
}

TEST_CASE("http-prefix", "[http]") {
    auto loop = uv_loop_new();
    tlsuv_http_t clt{};
    tlsuv_http_init(loop, &clt, "https://google.com");
    CHECK(clt.prefix == nullptr);

    tlsuv_http_set_path_prefix(&clt, "//////");
    CHECK(clt.prefix == nullptr);

    tlsuv_http_set_path_prefix(&clt, "search");
    CHECK_THAT(clt.prefix, Equals("/search"));

    tlsuv_http_set_path_prefix(&clt, "///search");
    CHECK_THAT(clt.prefix, Equals("/search"));

    tlsuv_http_set_path_prefix(&clt, "///search///");
    CHECK_THAT(clt.prefix, Equals("/search///"));

    char req_buf[1024];
    auto req = tlsuv_http_req(&clt, "GET", "/foo", nullptr, nullptr);
    http_req_write(req, req_buf, sizeof(req_buf));
    CHECK_THAT(req_buf, StartsWith("GET /search///foo "));

    req = tlsuv_http_req(&clt, "GET", "/////foo", nullptr, nullptr);
    http_req_write(req, req_buf, sizeof(req_buf));
    CHECK_THAT(req_buf, StartsWith("GET /search///foo "));

    req = tlsuv_http_req(&clt, "GET", "foo", nullptr, nullptr);
    http_req_write(req, req_buf, sizeof(req_buf));
    CHECK_THAT(req_buf, StartsWith("GET /search///foo "));

    req = tlsuv_http_req(&clt, "GET", nullptr, nullptr, nullptr);
    http_req_write(req, req_buf, sizeof(req_buf));
    CHECK_THAT(req_buf, StartsWith("GET /search/// "));

    req = tlsuv_http_req(&clt, "GET", "?foo", nullptr, nullptr);
    http_req_write(req, req_buf, sizeof(req_buf));
    CHECK_THAT(req_buf, StartsWith("GET /search///?foo "));

    tlsuv_http_set_path_prefix(&clt, nullptr);
    req = tlsuv_http_req(&clt, "GET", "foo", nullptr, nullptr);
    http_req_write(req, req_buf, sizeof(req_buf));
    CHECK_THAT(req_buf, StartsWith("GET /foo "));

    req = tlsuv_http_req(&clt, "GET", "/foo", nullptr, nullptr);
    http_req_write(req, req_buf, sizeof(req_buf));
    CHECK_THAT(req_buf, StartsWith("GET /foo "));

    req = tlsuv_http_req(&clt, "GET", "/", nullptr, nullptr);
    http_req_write(req, req_buf, sizeof(req_buf));
    CHECK_THAT(req_buf, StartsWith("GET / "));

    req = tlsuv_http_req(&clt, "GET", "", nullptr, nullptr);
    http_req_write(req, req_buf, sizeof(req_buf));
    CHECK_THAT(req_buf, StartsWith("GET / "));

    req = tlsuv_http_req(&clt, "GET", nullptr, nullptr, nullptr);
    http_req_write(req, req_buf, sizeof(req_buf));
    CHECK_THAT(req_buf, StartsWith("GET / "));

    tlsuv_http_set_path_prefix(&clt, "/");
    req = tlsuv_http_req(&clt, "GET", "foo", nullptr, nullptr);
    http_req_write(req, req_buf, sizeof(req_buf));
    CHECK_THAT(req_buf, StartsWith("GET /foo "));

    req = tlsuv_http_req(&clt, "GET", "/foo", nullptr, nullptr);
    http_req_write(req, req_buf, sizeof(req_buf));
    CHECK_THAT(req_buf, StartsWith("GET /foo "));

    req = tlsuv_http_req(&clt, "GET", "/", nullptr, nullptr);
    http_req_write(req, req_buf, sizeof(req_buf));
    CHECK_THAT(req_buf, StartsWith("GET / "));

    req = tlsuv_http_req(&clt, "GET", "", nullptr, nullptr);
    http_req_write(req, req_buf, sizeof(req_buf));
    CHECK_THAT(req_buf, StartsWith("GET / "));

    req = tlsuv_http_req(&clt, "GET", nullptr, nullptr, nullptr);
    http_req_write(req, req_buf, sizeof(req_buf));
    CHECK_THAT(req_buf, StartsWith("GET / "));

    tlsuv_http_close(&clt, nullptr);
    uv_run(loop, UV_RUN_DEFAULT);
    uv_loop_delete(loop);
}

TEST_CASE("path = null", "[http]") {
    std::string scheme = GENERATE("http", "https");

    WHEN("test " + scheme) {
        UvLoopTest test;

        tlsuv_http_t clt;
        resp_capture resp(resp_body_cb);


        tlsuv_http_init(test.loop, &clt, testServerURL(scheme).c_str());
        tlsuv_http_set_ssl(&clt, testServerTLS());
        tlsuv_http_set_path_prefix(&clt, "json");
        tlsuv_http_req_t *req = tlsuv_http_req(&clt, "GET", nullptr, resp_capture_cb, &resp);

        test.run();

        CHECK(resp.code == 200);
        CHECK(resp.status == "OK");

        tlsuv_http_close(&clt, nullptr);
        test.run();
    }
}

TEST_CASE("failed active request", "[http]") {
    std::string scheme = GENERATE("http", "https");

    WHEN("test " + scheme) {
        UvLoopTest test;

        tlsuv_http_t clt;
        struct resp_s {
            int status;
            int called;
            tlsuv_http_t *clt;
        } resp{
            .clt = &clt,
        };

        tlsuv_http_init(test.loop, &clt, (scheme + "://g00gle.comm").c_str());
        tlsuv_http_set_ssl(&clt, testServerTLS());
        tlsuv_http_req_t *req = tlsuv_http_req(
                &clt, "GET", nullptr,
                [](tlsuv_http_resp_t *resp, void *data){
                    auto r = (resp_s*)data;
                    r->status = resp->code;
                    r->called++;
                    tlsuv_http_close(r->clt, nullptr);
                },
                &resp);

        test.run();
        INFO(uv_strerror(resp.status));
        CHECK(resp.status == UV_EAI_NONAME);
        CHECK(resp.called == 1);
    }
}

struct failed_body_ctx {
    enum class stop { none, cancel_all, close, cancel_req, timeout };

    tlsuv_http_t clt{};
    tlsuv_http_req_t *req = nullptr;
    uv_timer_t timer{};
    stop how = stop::none; // how the application ends the request, 10ms after the response headers
    bool closed = false;
    std::vector<int> resp_codes;    // the code of every response callback call
    std::vector<ssize_t> body_ends; // every body callback call that is not data
    std::vector<int> end_codes;     // resp.code as seen by each of those body callback calls
};

// the response callback runs once per request: a failure after the response headers is reported
// to the body callback, as its last call
TEST_CASE("failure after the response headers", "[http]") {
    using stop = failed_body_ctx::stop;
    const std::string partial = "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nshort";

    // UV_EOF would read as the end of a complete body, so a truncated one is not reported with it
    auto [name, reply, trailer, how, expected] = GENERATE_COPY(table<std::string, std::string, std::string, stop, int>({
        {"server closes before the body is complete", partial, "", stop::none, UV_ECONNRESET},
        {"body can not be parsed", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", "", stop::none, UV_EINVAL},
        {"all requests are cancelled", partial, "x", stop::cancel_all, UV_ECANCELED},
        {"client is closed", partial, "x", stop::close, UV_ECANCELED},
        {"request is cancelled", partial, "x", stop::cancel_req, UV_ECANCELED},
        {"request times out", partial, "x", stop::timeout, UV_ETIMEDOUT},
    }));
    INFO(name);

    UvLoopTest lt;
    canned_server server(lt.loop, reply, trailer);
    failed_body_ctx ctx;
    ctx.how = how;
    uv_timer_init(lt.loop, &ctx.timer);
    ctx.timer.data = &ctx;
    DEFER {
        server.close();
        uv_close((uv_handle_t *) &ctx.timer, nullptr);
        if (!ctx.closed) tlsuv_http_close(&ctx.clt, nullptr);
        lt.drain();
    };

    REQUIRE(tlsuv_http_init(lt.loop, &ctx.clt, server.url("http").c_str()) == 0);
    ctx.req = tlsuv_http_req(&ctx.clt, "GET", "/", [](tlsuv_http_resp_t *resp, void *data) {
        auto c = static_cast<failed_body_ctx *>(data);
        c->resp_codes.push_back(resp->code);
        if (c->resp_codes.size() > 1) return;

        resp->body_cb = [](tlsuv_http_req_t *req, char *, ssize_t len) {
            auto c = static_cast<failed_body_ctx *>(req->data);
            if (len <= 0) {
                c->body_ends.push_back(len);
                c->end_codes.push_back(req->resp.code);
            }
        };
        if (c->how == stop::none) return;
        if (c->how == stop::timeout) {
            // the timeout runs from now, well before the server sends the rest of the response
            tlsuv_http_req_timeout(c->req, 20);
            return;
        }
        // the client must not be stopped from within a callback
        uv_timer_start(&c->timer, [](uv_timer_t *t) {
            auto c = static_cast<failed_body_ctx *>(t->data);
            if (c->how == stop::cancel_all) {
                tlsuv_http_cancel_all(&c->clt);
            } else if (c->how == stop::cancel_req) {
                tlsuv_http_req_cancel(&c->clt, c->req);
            } else {
                c->closed = true;
                tlsuv_http_close(&c->clt, nullptr);
            }
        }, 10, 0);
    }, &ctx);
    // only a running request timer is re-armed by the shorter timeout set after the response headers
    if (how == stop::timeout) tlsuv_http_req_timeout(ctx.req, 5000);

    lt.run(UNTIL(ctx.resp_codes.size() > 1 || !ctx.body_ends.empty()));

    CHECK(ctx.resp_codes == std::vector<int>{HTTP_STATUS_OK});
    CHECK(ctx.body_ends == std::vector<ssize_t>{expected});
    // the failure is in the body callback's `len`; the response keeps the status it was sent with
    CHECK(ctx.end_codes == std::vector<int>{HTTP_STATUS_OK});
}

// llhttp is still running on a request while the application is called back from it,
// so a request stopped from inside such a callback has to outlive that callback
struct stop_in_cb_ctx {
    enum class where { resp_cb, body_data, body_end };
    enum class how { cancel_req, cancel_all, close };

    tlsuv_http_t clt{};
    tlsuv_http_req_t *req = nullptr;
    where at = where::resp_cb;
    how by = how::close;
    bool closed = false;
    std::vector<int> resp_codes;
    std::string body;
    std::vector<ssize_t> body_ends; // every body callback call that is not data

    void stop() {
        switch (by) {
            case how::cancel_req:
                tlsuv_http_req_cancel(&clt, req);
                break;
            case how::cancel_all:
                tlsuv_http_cancel_all(&clt);
                break;
            case how::close:
                closed = true;
                tlsuv_http_close(&clt, nullptr);
                break;
        }
    }
};

TEST_CASE("stop the client from a response or body callback", "[http]") {
    using ctx_t = stop_in_cb_ctx;
    auto at = GENERATE(ctx_t::where::resp_cb, ctx_t::where::body_data, ctx_t::where::body_end);
    auto by = GENERATE(ctx_t::how::cancel_req, ctx_t::how::cancel_all, ctx_t::how::close);
    static const char *const at_names[] = {"response callback", "body data callback", "final body callback"};
    static const char *const by_names[] = {"tlsuv_http_req_cancel", "tlsuv_http_cancel_all", "tlsuv_http_close"};
    auto tls = GENERATE(false, true);
    INFO("stopped from the " << at_names[(int) at] << " by " << by_names[(int) by] << (tls ? ", over TLS" : ""));

    UvLoopTest lt;
    // the whole response arrives in one read, so llhttp keeps parsing after the callback that stops the client
    canned_server server(lt.loop, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", "");
    ctx_t ctx;
    ctx.at = at;
    ctx.by = by;
    DEFER {
        server.close();
        if (!ctx.closed) tlsuv_http_close(&ctx.clt, nullptr);
        lt.drain();
    };

    REQUIRE(tlsuv_http_init(lt.loop, &ctx.clt, (tls ? testServerURL("https") : server.url("http")).c_str()) == 0);
    if (tls) tlsuv_http_set_ssl(&ctx.clt, testServerTLS());
    ctx.req = tlsuv_http_req(&ctx.clt, "GET", tls ? "/bytes/5" : "/", [](tlsuv_http_resp_t *resp, void *data) {
        auto c = static_cast<ctx_t *>(data);
        c->resp_codes.push_back(resp->code);
        resp->body_cb = [](tlsuv_http_req_t *req, char *chunk, ssize_t len) {
            auto c = static_cast<ctx_t *>(req->data);
            if (len > 0) {
                c->body.append(chunk, len);
                if (c->at == ctx_t::where::body_data) c->stop();
            } else {
                c->body_ends.push_back(len);
                if (c->at == ctx_t::where::body_end && len == UV_EOF) c->stop();
            }
        };
        if (c->at == ctx_t::where::resp_cb) c->stop();
    }, &ctx);

    lt.run(UNTIL(!ctx.body_ends.empty()));

    CHECK(ctx.resp_codes == std::vector<int>{HTTP_STATUS_OK});
    if (at == ctx_t::where::resp_cb) {
        // stopped before any of the body: its last call is the only one
        CHECK(ctx.body.empty());
        CHECK(ctx.body_ends == std::vector<ssize_t>{UV_ECANCELED});
    } else if (at == ctx_t::where::body_data) {
        CHECK(ctx.body.size() == 5);
        CHECK(ctx.body_ends == std::vector<ssize_t>{UV_ECANCELED});
    } else {
        // the final call has been made, stopping the client does not make another one
        CHECK(ctx.body.size() == 5);
        CHECK(ctx.body_ends == std::vector<ssize_t>{UV_EOF});
    }
}

// a server closing the connection is the same failure for the response callback as for the body callback
TEST_CASE("server closes before the response headers", "[http]") {
    UvLoopTest lt;
    canned_server server(lt.loop, "HTTP/1.1 200 OK\r\nContent-Le", "");
    failed_body_ctx ctx;
    DEFER {
        server.close();
        tlsuv_http_close(&ctx.clt, nullptr);
        lt.drain();
    };

    REQUIRE(tlsuv_http_init(lt.loop, &ctx.clt, server.url("http").c_str()) == 0);
    tlsuv_http_req(&ctx.clt, "GET", "/", [](tlsuv_http_resp_t *resp, void *data) {
        auto c = static_cast<failed_body_ctx *>(data);
        c->resp_codes.push_back(resp->code);
        resp->body_cb = [](tlsuv_http_req_t *req, char *, ssize_t len) {
            auto c = static_cast<failed_body_ctx *>(req->data);
            if (len <= 0) c->body_ends.push_back(len);
        };
    }, &ctx);

    lt.run(UNTIL(!ctx.resp_codes.empty()));

    CHECK(ctx.resp_codes == std::vector<int>{UV_ECONNRESET});
    CHECK(ctx.body_ends.empty());
}

// what the callbacks of a request were told
struct response_log {
    tlsuv_http_t clt{};
    std::vector<int> resp_codes;
    std::vector<ssize_t> body_ends; // every body callback call that is not data
    std::string body;

    static void resp_cb(tlsuv_http_resp_t *resp, void *data) {
        static_cast<response_log *>(data)->resp_codes.push_back(resp->code);
        resp->body_cb = [](tlsuv_http_req_t *req, char *body, ssize_t len) {
            auto c = static_cast<response_log *>(req->data);
            if (len > 0) {
                c->body.append(body, len);
            } else {
                c->body_ends.push_back(len);
            }
        };
    }
};

// extra bytes after a complete response fail the connection, not the request: the response is
// delivered once, and the requests queued behind it still run
TEST_CASE("data after a complete response", "[http]") {
    auto [name, reply] = GENERATE(table<std::string, std::string>({
        {"connection close", "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nokEXTRA"},
        {"keep-alive", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokEXTRA"},
    }));
    INFO(name);

    // the extra bytes have to arrive with the end of the response, in the same read
    UvLoopTest lt(3);
    canned_server server(lt.loop, reply, "");
    response_log ctx;
    DEFER {
        server.close();
        tlsuv_http_close(&ctx.clt, nullptr);
        lt.drain();
    };

    REQUIRE(tlsuv_http_init(lt.loop, &ctx.clt, server.url("http").c_str()) == 0);
    tlsuv_http_req(&ctx.clt, "GET", "/", response_log::resp_cb, &ctx);
    tlsuv_http_req(&ctx.clt, "GET", "/", response_log::resp_cb, &ctx);

    lt.run(UNTIL(ctx.body_ends.size() == 2));

    CHECK(ctx.resp_codes == std::vector<int>{HTTP_STATUS_OK, HTTP_STATUS_OK});
    CHECK(ctx.body_ends == std::vector<ssize_t>{UV_EOF, UV_EOF});
    CHECK(ctx.body == "okok");
}

// a client has asked for one response: what follows it on a keep-alive connection is unsolicited. An
// empty line is ignored, anything that starts another message is not parsed and the connection is closed
TEST_CASE("unsolicited data after a complete response", "[http]") {
    const std::string response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    auto [name, reply, closed] = GENERATE_COPY(table<std::string, std::string, bool>({
        {"nothing", response, false},
        {"an empty line", response + "\r\n", false},
        {"the start of a message", response + "HTT", true},
        {"another response", response + response, true},
    }));
    INFO(name);

    UvLoopTest lt(3);
    canned_server server(lt.loop, reply, "");
    server.keep_open = true; // the server must not be the one to close the connection
    response_log ctx;
    DEFER {
        server.close();
        tlsuv_http_close(&ctx.clt, nullptr);
        lt.drain();
    };

    REQUIRE(tlsuv_http_init(lt.loop, &ctx.clt, server.url("http").c_str()) == 0);
    // by default an idle connection is closed at once, which would hide the difference
    tlsuv_http_idle_keepalive(&ctx.clt, 10000);
    tlsuv_http_req(&ctx.clt, "GET", "/", response_log::resp_cb, &ctx);

    lt.run(UNTIL(!ctx.body_ends.empty()));

    CHECK(ctx.resp_codes == std::vector<int>{HTTP_STATUS_OK});
    CHECK(ctx.body_ends == std::vector<ssize_t>{UV_EOF});
    CHECK(ctx.body == "ok");
    // the loop stops right after the read that completed the request
    CHECK((ctx.clt.tr == nullptr) == closed);
}

// interim (1xx) responses come before the final one: the application sees only the final response,
// without the headers of the interim ones
TEST_CASE("interim responses before the final response", "[http]") {
    const std::string final_resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    const std::string early_hints = "HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n";
    auto [name, reply, trailer] = GENERATE_COPY(table<std::string, std::string, std::string>({
        {"103 in the same read", early_hints + final_resp, ""},
        {"103 in an earlier read", early_hints, final_resp},
        {"100 continue", "HTTP/1.1 100 Continue\r\n\r\n" + final_resp, ""},
        {"several interim responses", "HTTP/1.1 100 Continue\r\n\r\n" + early_hints + early_hints + final_resp, ""},
        {"an unknown 1xx", "HTTP/1.1 199 Whatever\r\nX-Interim: 1\r\n\r\n" + final_resp, ""},
        {"103 with connection close", "HTTP/1.1 103 Early Hints\r\nConnection: close\r\n\r\n" + final_resp, ""},
        {"HTTP/1.0 100 continue", "HTTP/1.0 100 Continue\r\n\r\n" + final_resp, ""},
    }));
    INFO(name);

    struct interim_log : response_log {
        std::string status;
        bool interim_headers = false; // a header of an interim response reached the application
    };
    UvLoopTest lt(3);
    canned_server server(lt.loop, reply, trailer);
    interim_log ctx;
    DEFER {
        server.close();
        tlsuv_http_close(&ctx.clt, nullptr);
        lt.drain();
    };

    REQUIRE(tlsuv_http_init(lt.loop, &ctx.clt, server.url("http").c_str()) == 0);
    tlsuv_http_req(&ctx.clt, "GET", "/", [](tlsuv_http_resp_t *resp, void *data) {
        auto c = static_cast<interim_log *>(data);
        c->status = resp->status ? resp->status : "";
        c->interim_headers = tlsuv_http_resp_header(resp, "link") != nullptr ||
                             tlsuv_http_resp_header(resp, "x-interim") != nullptr;
        response_log::resp_cb(resp, data);
    }, &ctx);

    lt.run(UNTIL(!ctx.body_ends.empty()));

    CHECK(ctx.resp_codes == std::vector<int>{HTTP_STATUS_OK});
    CHECK(ctx.status == "OK");
    CHECK_FALSE(ctx.interim_headers);
    CHECK(ctx.body_ends == std::vector<ssize_t>{UV_EOF});
    CHECK(ctx.body == "ok");
}

// a server may switch protocols only for a request that asked for it with an Upgrade header: an unsolicited
// 101 fails the request, and the connection, no longer speaking HTTP, is closed
TEST_CASE("101 switching protocols for a request without upgrade", "[http]") {
    UvLoopTest lt(3);
    canned_server server(lt.loop, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
                                  "\x81\x03" "abc", "");
    server.keep_open = true; // the server must not be the one to close the connection
    response_log ctx;
    DEFER {
        server.close();
        tlsuv_http_close(&ctx.clt, nullptr);
        lt.drain();
    };

    REQUIRE(tlsuv_http_init(lt.loop, &ctx.clt, server.url("http").c_str()) == 0);
    tlsuv_http_idle_keepalive(&ctx.clt, 10000);
    tlsuv_http_req(&ctx.clt, "GET", "/", response_log::resp_cb, &ctx);

    lt.run(UNTIL(!ctx.resp_codes.empty()));

    CHECK(ctx.resp_codes == std::vector<int>{UV_EINVAL});
    CHECK(ctx.body.empty());
    CHECK(ctx.clt.tr == nullptr);
}

// tlsuv_http_close() may be called from the final body callback also when the response is followed
// by extra bytes: the request is still being parsed then, and is released only after the parse
TEST_CASE("close http client from the final body callback of a response with extra data", "[http]") {
    UvLoopTest lt(3);
    canned_server server(lt.loop, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nokEXTRA", "");
    failed_body_ctx ctx;
    ctx.clt.data = &ctx;
    DEFER {
        server.close();
        lt.drain();
    };

    REQUIRE(tlsuv_http_init(lt.loop, &ctx.clt, server.url("http").c_str()) == 0);
    tlsuv_http_req(&ctx.clt, "GET", "/", [](tlsuv_http_resp_t *resp, void *data) {
        static_cast<failed_body_ctx *>(data)->resp_codes.push_back(resp->code);
        resp->body_cb = [](tlsuv_http_req_t *req, char *, ssize_t len) {
            if (len > 0) return;
            auto c = static_cast<failed_body_ctx *>(req->data);
            c->body_ends.push_back(len);
            tlsuv_http_close(&c->clt, [](tlsuv_http_t *h) { static_cast<failed_body_ctx *>(h->data)->closed = true; });
        };
    }, &ctx);

    lt.run(UNTIL(ctx.closed));

    CHECK(ctx.resp_codes == std::vector<int>{HTTP_STATUS_OK});
    CHECK(ctx.body_ends == std::vector<ssize_t>{UV_EOF});
    CHECK(ctx.closed);
}

TEST_CASE("http_proxy_connector", "[http]") {
    UvLoopTest test;

    tlsuv_http_t clt;
    resp_capture resp(resp_body_cb);
    tlsuv_http_init(test.loop, &clt, testServerURL("https").c_str());
    tlsuv_http_set_ssl(&clt, testServerTLS());

    const tlsuv_connector_t *proxy_conn = tlsuv_new_proxy_connector(tlsuv_PROXY_HTTP, "127.0.0.1", "13128");
    tlsuv_http_set_connector(&clt, proxy_conn);

    tlsuv_http_req_t *req = tlsuv_http_req(&clt, "GET", "/json", resp_capture_cb, &resp);

    test.run();

    THEN("request should succeed via proxy") {
        CHECK(resp.code == HTTP_STATUS_OK);
        CHECK_THAT(resp.http_version, Equals("1.1"));
        CHECK_THAT(resp.status, Equals("OK"));

        CHECK_THAT(resp.headers["Content-Type"], Catch::Matchers::StartsWith("application/json"));
    }

    tlsuv_http_close(&clt, nullptr);
    proxy_conn->free((tlsuv_connector_t*)proxy_conn);
    test.run();
}

#ifdef TEST_HAVE_OPENSSL_API
// Client authentication where the private key never leaves the keychain: the
// TLS stack has to sign CertificateVerify through the keychain. The test server
// requests a client certificate and checks that proof of possession, but not
// the certificate chain, so a throwaway issuer is enough.
static void keychain_client_auth(tls_context *tls, tlsuv_private_key_t pk) {
    UvLoopTest test;
    tlsuv_http_t clt{};
    resp_capture resp(resp_body_cb);
    tlsuv_certificate_t cert{};
    DEFER {
        tlsuv_http_close(&clt, nullptr);
        test.drain();
        if (cert) cert->free(cert);
    };

    char *pem = nullptr;
    size_t pemlen = 0;
    REQUIRE(tls->generate_csr_to_pem(pk, &pem, &pemlen, "CN", "keychain-test", NULL) == 0);
    std::string csr(pem, pemlen);
    free(pem);

    auto cert_pem = cert_from_csr(csr);
    REQUIRE(!cert_pem.empty());
    REQUIRE(tls->load_cert(&cert, cert_pem.c_str(), cert_pem.size()) == 0);
    REQUIRE(tls->set_own_cert(tls, pk, cert) == 0);

    tlsuv_http_init(test.loop, &clt, testServerURL("auth").c_str());
    tlsuv_http_set_ssl(&clt, tls);
    tlsuv_http_req(&clt, "GET", "/", resp_capture_cb, &resp);

    test.run();

    CHECK(resp.code == HTTP_STATUS_OK);
    CHECK_THAT(resp.body, Catch::Matchers::StartsWith("you are 'CN=keychain-test'"));
}

TEST_CASE("keychain_client_cert_test", "[http]") {
    mock_keychain_register(); // platforms without a keychain use the software one
    tls_context *tls = tlsWithCA(test_server_CA, strlen(test_server_CA));
    if (tls->generate_keychain_key == nullptr || tls->generate_csr_to_pem == nullptr) {
        tls->free_ctx(tls);
        SKIP("keychain or CSR generation not supported");
    }

    uv_timeval64_t now;
    uv_gettimeofday(&now);
    auto name = "testauth-" + std::to_string(now.tv_usec);

    tlsuv_private_key_t pk{};
    REQUIRE(tls->generate_keychain_key(&pk, name.c_str()) == 0);
    DEFER {
        if (pk) pk->free(pk);
        tls->remove_keychain_key(name.c_str());
        tls->free_ctx(tls);
    };

    keychain_client_auth(tls, pk);
}

// software keychain: EC and RSA keys
TEST_CASE("mock_keychain_client_cert_test", "[http]") {
    MockKeychainScope mock_scope;

    auto type = GENERATE(keychain_key_ec, keychain_key_rsa);
    auto &mock = mock_keychain();
    mock.set_format(MockFormat::SPKI);

    tls_context *tls = tlsWithCA(test_server_CA, strlen(test_server_CA));
    REQUIRE(tls->load_keychain_key != nullptr);

    std::string name = "mock-auth-key";
    REQUIRE(mock.add(name, type));

    tlsuv_private_key_t pk{};
    REQUIRE(tls->load_keychain_key(&pk, name.c_str()) == 0);
    DEFER {
        pk->free(pk);
        mock.remove(name);
        tls->free_ctx(tls);
    };

    keychain_client_auth(tls, pk);
}
#endif

// A canned_server on a loop of its own, in its own thread: it answers while the client's loop is held.
struct threaded_canned_server {
    uv_loop_t loop{};
    std::unique_ptr<canned_server> server;
    uv_async_t stop{};
    std::thread thread;

    explicit threaded_canned_server(std::string reply) {
        REQUIRE(uv_loop_init(&loop) == 0);
        server = std::make_unique<canned_server>(&loop, std::move(reply), "");
        // closing the connection with request body bytes unread resets it, and on Windows the reset drops the
        // reply the client has not read yet: the client closes the connection
        server->keep_open = true;
        stop.data = server.get();
        uv_async_init(&loop, &stop, [](uv_async_t *a) {
            static_cast<canned_server *>(a->data)->close();
            uv_close((uv_handle_t *) a, nullptr);
        });
        thread = std::thread([this] { uv_run(&loop, UV_RUN_DEFAULT); });
    }

    ~threaded_canned_server() {
        uv_async_send(&stop);
        thread.join();
        CHECK(uv_loop_close(&loop) == 0);
    }
};

// The client writes a request from its idle handle, and libuv calls the write callbacks only after the next
// poll. Holding the client's loop between those writes and that poll, until `held_until` is true (5 seconds at
// most), lets a server in another thread answer before that poll, so the poll reads the response first.
// `hold_if` says when the request is written, `before_hold` runs then. A request that fails before that is
// freed: its response callback calls stop(), so `hold_if` does not read it.
struct hold_before_poll {
    uv_prepare_t prepare{};
    std::function<bool()> hold_if;
    std::function<void()> before_hold;
    std::function<bool()> held_until;

    hold_before_poll(uv_loop_t *loop, std::function<bool()> cond, std::function<void()> action,
                     std::function<bool()> until = nullptr) :
            hold_if(std::move(cond)), before_hold(std::move(action)), held_until(std::move(until)) {
        uv_prepare_init(loop, &prepare);
        prepare.data = this;
        uv_prepare_start(&prepare, [](uv_prepare_t *p) {
            auto h = static_cast<hold_before_poll *>(p->data);
            if (!h->hold_if()) return;
            uv_prepare_stop(p);
            h->before_hold();
            if (!h->held_until) return;
            const uint64_t deadline = uv_hrtime() + 5 * 1000 * 1000 * 1000ULL;
            while (!h->held_until() && uv_hrtime() < deadline) {
                uv_sleep(1);
            }
            CHECK(h->held_until());
        });
    }

    void stop() {
        uv_prepare_stop(&prepare);
    }

    void close() {
        if (!uv_is_closing((uv_handle_t *) &prepare)) uv_close((uv_handle_t *) &prepare, nullptr);
    }
};

// The body callback of a chunk whose write completes after the response must get a live request.
TEST_CASE("response read before the request body write completes", "[http]") {
    threaded_canned_server srv("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");

    struct ctx_s {
        hold_before_poll *hold = nullptr;
        int resp_code = 0;
        bool resp_done = false;
        std::vector<ssize_t> body_writes; // status of each call of the request body callback
    } ctx;

    UvLoopTest lt;
    tlsuv_http_t clt{};
    REQUIRE(tlsuv_http_init(lt.loop, &clt, srv.server->url("http").c_str()) == 0);
    tlsuv_http_req_t *req = tlsuv_http_req(&clt, "POST", "/post", [](tlsuv_http_resp_t *resp, void *data) {
        auto c = static_cast<ctx_s *>(data);
        c->resp_code = resp->code;
        if (resp->code < 0) c->hold->stop();
        resp->body_cb = [](tlsuv_http_req_t *req, char *, ssize_t len) {
            if (len < 0) static_cast<ctx_s *>(req->data)->resp_done = true;
        };
    }, &ctx);
    static const char body[] = "this is a test message";
    tlsuv_http_req_data(req, body, strlen(body), [](tlsuv_http_req_t *req, char *, ssize_t status) {
        static_cast<ctx_s *>(req->data)->body_writes.push_back(status);
    });

    hold_before_poll hold(lt.loop, [req] { return req->state >= body_sent; }, [] {},
                          [&srv] { return srv.server->replied.load(); });
    ctx.hold = &hold;
    DEFER {
        tlsuv_http_close(&clt, nullptr);
        hold.close();
        lt.drain();
    };

    lt.run(UNTIL(ctx.resp_done && !ctx.body_writes.empty()));

    CHECK(ctx.resp_code == HTTP_STATUS_OK);
    CHECK(ctx.body_writes == std::vector<ssize_t>{0});
}

// The request can end before its whole body is sent: the response is complete, or the application cancels the
// request or closes the client while a chunk is being written and another one waits to be sent.
// Every chunk gets its callback, UV_ECANCELED for the ones that were not sent, in the order they were given.
TEST_CASE("request ends before its body is sent", "[http]") {
    enum class end_by { response, cancel, close };
    auto by = GENERATE(end_by::response, end_by::cancel, end_by::close);
    static const char *const by_names[] = {"complete response", "tlsuv_http_req_cancel", "tlsuv_http_close"};
    INFO("ended by " << by_names[(int) by]);

    threaded_canned_server srv("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");

    struct ctx_s {
        hold_before_poll *hold = nullptr;
        std::vector<std::pair<std::string, ssize_t>> body_cbs; // chunk and status, in the order of the callbacks
    } ctx;

    UvLoopTest lt;
    tlsuv_http_t clt{};
    bool closed = false;
    REQUIRE(tlsuv_http_init(lt.loop, &clt, srv.server->url("http").c_str()) == 0);
    tlsuv_http_req_t *req = tlsuv_http_req(&clt, "POST", "/post", [](tlsuv_http_resp_t *resp, void *data) {
        if (resp->code < 0) static_cast<ctx_s *>(data)->hold->stop();
    }, &ctx);
    static tlsuv_http_body_cb body_cb = [](tlsuv_http_req_t *req, char *chunk, ssize_t status) {
        static_cast<ctx_s *>(req->data)->body_cbs.emplace_back(chunk, status);
    };
    tlsuv_http_req_header(req, "Transfer-Encoding", "chunked");
    tlsuv_http_req_data(req, "part1", 5, body_cb);

    // part1 is written, its callback waits for the next poll; part2 and the end of the body wait for the next
    // idle callback, and the response, the cancel or the close comes first
    hold_before_poll hold(lt.loop,
                          [req] { return req->state >= headers_sent && req->req_body == nullptr; },
                          [&] {
                              tlsuv_http_req_data(req, "part2", 5, body_cb);
                              tlsuv_http_req_end(req);
                              if (by == end_by::cancel) {
                                  tlsuv_http_req_cancel(&clt, req);
                              } else if (by == end_by::close) {
                                  tlsuv_http_close(&clt, nullptr);
                                  closed = true;
                              }
                          },
                          [&srv] { return srv.server->replied.load(); });
    ctx.hold = &hold;
    DEFER {
        if (!closed) tlsuv_http_close(&clt, nullptr);
        hold.close();
        lt.drain();
    };

    lt.run(UNTIL(ctx.body_cbs.size() == 2));

    REQUIRE(ctx.body_cbs.size() == 2);
    CHECK(ctx.body_cbs[0].first == "part1");
    CHECK(ctx.body_cbs[1] == std::pair<std::string, ssize_t>{"part2", UV_ECANCELED});
    if (by == end_by::response) {
        CHECK(ctx.body_cbs[0].second == 0);
    }
}

// Over TLS a write can complete at once, so the body chunk callback could run while the client is still
// writing the body. A callback that cancels the request must not free it under the client.
// (Over plain http the callback comes after the next poll, which can read the response first.)
TEST_CASE("cancel the request from its body chunk callback", "[http]") {
    std::string scheme = "https";

    struct ctx_s {
        tlsuv_http_t clt{};
        int resp_code = 0;
        std::vector<ssize_t> body_cbs;
    } ctx;

    UvLoopTest lt;
    REQUIRE(tlsuv_http_init(lt.loop, &ctx.clt, testServerURL(scheme).c_str()) == 0);
    tlsuv_http_set_ssl(&ctx.clt, testServerTLS());
    DEFER {
        tlsuv_http_close(&ctx.clt, nullptr);
        lt.drain();
    };

    tlsuv_http_req_t *req = tlsuv_http_req(&ctx.clt, "POST", "/post", [](tlsuv_http_resp_t *resp, void *data) {
        static_cast<ctx_s *>(data)->resp_code = resp->code;
    }, &ctx);
    tlsuv_http_req_data(req, "abc", 3, [](tlsuv_http_req_t *req, char *, ssize_t status) {
        auto c = static_cast<ctx_s *>(req->data);
        c->body_cbs.push_back(status);
        tlsuv_http_req_cancel(&c->clt, req);
    });

    lt.run(UNTIL(!ctx.body_cbs.empty() && ctx.resp_code != 0));

    CHECK(ctx.body_cbs == std::vector<ssize_t>{0});
    CHECK(ctx.resp_code == UV_ECANCELED);
}

// A request the client is done with (cancelled, or its client closed) lives on until the callback of a chunk
// still being written, which reports the write. The application can still call into the request from that
// callback: a streaming application sends its next chunk. The request refuses more body (data, end or form), and
// still has its client: a closed client calls its close callback after the request's last callback.
TEST_CASE("calls on a request from its chunk callback after a cancel or close", "[http]") {
    auto close_client = GENERATE(false, true);
    INFO((close_client ? "client closed" : "request cancelled"));

    UvLoopTest lt;
    canned_server server(lt.loop, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", "");

    struct ctx_s {
        tlsuv_http_t clt{};
        hold_before_poll *hold = nullptr;
        bool closed = false;
        std::vector<std::string> events; // the chunk callback, the end of the response and the close callback
        int resp_code = 0;
        std::vector<ssize_t> body_cbs;
        int next_data_rc = 0;
        int form_rc = 0;
        int timeout_rc = -1;
        tlsuv_http_t *client = nullptr; // req->client in the chunk callback
        bool body_left = false; // a chunk was left in the request body by the calls after the cancel
    } ctx;

    ctx.clt.data = &ctx;
    REQUIRE(tlsuv_http_init(lt.loop, &ctx.clt, server.url("http").c_str()) == 0);
    tlsuv_http_req_t *req = tlsuv_http_req(&ctx.clt, "POST", "/post", [](tlsuv_http_resp_t *resp, void *data) {
        auto c = static_cast<ctx_s *>(data);
        c->resp_code = resp->code;
        c->events.emplace_back("response end");
        c->hold->stop();
    }, &ctx);
    tlsuv_http_req_header(req, "Transfer-Encoding", "chunked");
    tlsuv_http_req_data(req, "part1", 5, [](tlsuv_http_req_t *req, char *, ssize_t status) {
        auto c = static_cast<ctx_s *>(req->data);
        c->body_cbs.push_back(status);
        c->events.emplace_back("chunk");
        c->client = req->client;
        c->timeout_rc = tlsuv_http_req_timeout(req, 1000);
        c->next_data_rc = tlsuv_http_req_data(req, "part2", 5, [](tlsuv_http_req_t *, char *, ssize_t) {});
        tlsuv_http_pair form[] = {{"name", "value"}};
        c->form_rc = tlsuv_http_req_form(req, 1, form);
        tlsuv_http_req_end(req);
        c->body_left = req->req_body != nullptr;
    });

    // part1 is written and its callback waits for the next poll: end the request before that
    hold_before_poll hold(lt.loop,
                          [req] { return req->state >= headers_sent && req->req_body == nullptr; },
                          [&] {
                              if (close_client) {
                                  tlsuv_http_close(&ctx.clt, [](tlsuv_http_t *clt) {
                                      static_cast<ctx_s *>(clt->data)->events.emplace_back("close");
                                  });
                                  ctx.closed = true;
                              } else {
                                  tlsuv_http_req_cancel(&ctx.clt, req);
                              }
                          });
    ctx.hold = &hold;
    DEFER {
        if (!ctx.closed) tlsuv_http_close(&ctx.clt, nullptr);
        hold.close();
        server.close();
        lt.drain();
    };

    size_t expected = close_client ? 3 : 2;
    lt.run(UNTIL(ctx.events.size() == expected));

    CHECK(ctx.resp_code == UV_ECANCELED);
    CHECK(ctx.body_cbs.size() == 1);
    CHECK(ctx.client == &ctx.clt);
    // the end of the response comes at the cancel or the close, the chunk callback when its write is done
    if (close_client) {
        CHECK(ctx.events == std::vector<std::string>{"response end", "chunk", "close"});
    } else {
        CHECK(ctx.events == std::vector<std::string>{"response end", "chunk"});
    }
    CHECK(ctx.timeout_rc == 0);
    CHECK(ctx.next_data_rc == UV_EINVAL);
    CHECK(ctx.form_rc == UV_EINVAL);
    CHECK_FALSE(ctx.body_left);
}

// A request is cancelled before its body is sent: its chunk callbacks get UV_ECANCELED, before the end of the
// response. The response is over, so a chunk sent from one of those callbacks is refused: it would get its
// callback after the end of the response.
TEST_CASE("body data from the callback of a cancelled chunk", "[http]") {
    UvLoopTest lt;

    struct ctx_s {
        std::vector<std::string> events;
        int next_data_rc = 0;
    } ctx;

    tlsuv_http_t clt{};
    REQUIRE(tlsuv_http_init(lt.loop, &clt, "http://127.0.0.1:1") == 0);
    DEFER {
        tlsuv_http_close(&clt, nullptr);
        lt.drain();
    };
    tlsuv_http_req_t *req = tlsuv_http_req(&clt, "POST", "/post", [](tlsuv_http_resp_t *resp, void *data) {
        static_cast<ctx_s *>(data)->events.push_back("response end " + std::to_string(resp->code));
    }, &ctx);
    tlsuv_http_req_header(req, "Transfer-Encoding", "chunked");
    tlsuv_http_req_data(req, "part1", 5, [](tlsuv_http_req_t *req, char *, ssize_t status) {
        auto c = static_cast<ctx_s *>(req->data);
        c->events.push_back("part1 " + std::to_string(status));
        c->next_data_rc = tlsuv_http_req_data(req, "part2", 5, [](tlsuv_http_req_t *req, char *, ssize_t status) {
            static_cast<ctx_s *>(req->data)->events.push_back("part2 " + std::to_string(status));
        });
    });

    REQUIRE(tlsuv_http_req_cancel(&clt, req) == 0);

    CHECK(ctx.next_data_rc == UV_EINVAL);
    CHECK(ctx.events == std::vector<std::string>{"part1 " + std::to_string(UV_ECANCELED),
                                                 "response end " + std::to_string(UV_ECANCELED)});
}

// Like a closing libuv handle, a closing client takes no more calls: no new requests, and the request functions take
// the NULL it returns instead
TEST_CASE("calls on the client after it is closed", "[http]") {
    UvLoopTest lt;
    tlsuv_http_t clt{};
    REQUIRE(tlsuv_http_init(lt.loop, &clt, "http://127.0.0.1:1") == 0);

    bool closed = false;
    clt.data = &closed;
    REQUIRE(tlsuv_http_close(&clt, [](tlsuv_http_t *c) { *static_cast<bool *>(c->data) = true; }) == 0);

    tlsuv_http_req_t *req = tlsuv_http_req(&clt, "POST", "/post", [](tlsuv_http_resp_t *, void *) {}, nullptr);
    CHECK(req == nullptr);
    tlsuv_http_pair pairs[] = {{"name", "value"}};
    CHECK(tlsuv_http_req_header(req, "Transfer-Encoding", "chunked") == UV_EINVAL);
    CHECK(tlsuv_http_req_timeout(req, 1000) == UV_EINVAL);
    CHECK(tlsuv_http_req_query(req, 1, pairs) == UV_EINVAL);
    CHECK(tlsuv_http_req_data(req, "abc", 3, [](tlsuv_http_req_t *, char *, ssize_t) {}) == UV_EINVAL);
    CHECK(tlsuv_http_req_form(req, 1, pairs) == UV_EINVAL);
    tlsuv_http_req_end(req);
    CHECK(tlsuv_http_req_cancel(&clt, req) == UV_EINVAL);

    CHECK(tlsuv_http_set_url(&clt, "http://127.0.0.1:2") == UV_EINVAL);
    CHECK(tlsuv_http_set_path_prefix(&clt, "/prefix") == UV_EINVAL);
    CHECK(tlsuv_http_idle_keepalive(&clt, 1000) == UV_EINVAL);
    CHECK(tlsuv_http_connect_timeout(&clt, 1000) == UV_EINVAL);
    CHECK(tlsuv_http_request_timeout(&clt, 1000) == UV_EINVAL);
    CHECK(tlsuv_http_set_ssl(&clt, testServerTLS()) == UV_EINVAL);
    CHECK(tlsuv_http_set_connector(&clt, tlsuv_global_connector()) == UV_EINVAL);
    CHECK(tlsuv_http_header(&clt, "X-Test", "value") == UV_EINVAL);
    CHECK(tlsuv_http_cancel_all(&clt) == UV_EINVAL);
    // a second close would close the handle twice
    CHECK(tlsuv_http_close(&clt, nullptr) == UV_EINVAL);

    lt.run(UNTIL(closed));
    lt.drain();
}

// a client whose init failed is left zeroed: it has no handle to run requests on
TEST_CASE("requests on a client that is not initialized", "[http]") {
    UvLoopTest lt;
    tlsuv_http_t clt{};

    SECTION("zeroed") {
    }
    SECTION("init failed") {
        REQUIRE(tlsuv_http_init(lt.loop, &clt, "ftp://127.0.0.1:1") == UV_EINVAL);
    }

    CHECK(tlsuv_http_req(&clt, "GET", "/", [](tlsuv_http_resp_t *, void *) {}, nullptr) == nullptr);
    CHECK(tlsuv_http_close(&clt, nullptr) == UV_EINVAL);
    lt.drain();
}
