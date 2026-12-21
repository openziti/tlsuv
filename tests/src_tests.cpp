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

// tests for HTTP and websocket clients running over a caller-supplied source link (tlsuv_src_t)

#include <catch2/catch_all.hpp>
#include "canned_server.h"
#include "engine_fixtures.h"
#include "fixtures.h"
#include "http_capture.h"

#include <string>
#include <vector>

#include <tlsuv/http.h>
#include <tlsuv/src_t.h>
#include <tlsuv/websocket.h>
#include <uv.h>
#include <uv_link_t.h>

#if _WIN32
#include <ws2tcpip.h>
#else
#include <netdb.h>
#endif

// minimal tlsuv_src_t over a plain TCP connection, so HTTPS goes through tls_link
// (the set_io engine path) instead of tlsuv_stream_t
struct tcp_src {
    tlsuv_SRC_FIELDS
    uv_tcp_t tcp;
    uv_link_source_t source;
    uv_connect_t conn_req;
};

static int tcp_src_connect(tlsuv_src_t *sl, const char *host, const char *port,
                           tlsuv_src_connect_cb cb, void *ctx) {
    auto src = (tcp_src *) sl;
    src->connect_cb = cb;
    src->connect_ctx = ctx;

    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo *ai = nullptr;
    if (getaddrinfo(host, port, &hints, &ai) != 0) {
        return UV_EAI_NONAME;
    }

    uv_tcp_init(src->loop, &src->tcp);
    src->conn_req.data = src;
    int rc = uv_tcp_connect(&src->conn_req, &src->tcp, ai->ai_addr, [](uv_connect_t *r, int status) {
        auto src = (tcp_src *) r->data;
        if (status == 0) {
            uv_link_source_init(&src->source, (uv_stream_t *) &src->tcp);
            src->link = (uv_link_t *) &src->source;
        }
        src->connect_cb((tlsuv_src_t *) src, status, src->connect_ctx);
    });
    freeaddrinfo(ai);
    return rc;
}

static void tcp_src_release(tlsuv_src_t *sl) {
    auto src = (tcp_src *) sl;
    // closing the source link already closes the stream
    if (!uv_is_closing((uv_handle_t *) &src->tcp)) {
        uv_close((uv_handle_t *) &src->tcp, nullptr);
    }
}

TEST_CASE("https over custom src", "[http]") {
    UvLoopTest test;

    tcp_src src{};
    src.loop = test.loop;
    src.connect = tcp_src_connect;
    src.release = tcp_src_release;
    src.cancel = [](tlsuv_src_t *) {};

    tlsuv_http_t clt{};
    tlsuv_http_init_with_src(test.loop, &clt, testServerURL("https").c_str(), (tlsuv_src_t *) &src);
    tlsuv_http_set_ssl(&clt, testServerTLS());

    // small response, then a larger one on the same connection: the latter takes
    // several TLS records and (with async engines) several wakeups to deliver
    // note: not "small" -- windows headers #define small char
    resp_capture json_resp(resp_body_cb);
    resp_capture bytes_resp(resp_body_cb);
    DEFER {
        tlsuv_http_close(&clt, nullptr);
        test.drain();
    };
    tlsuv_http_req(&clt, "GET", "/json", resp_capture_cb, &json_resp);
    tlsuv_http_req(&clt, "GET", "/bytes/100000", resp_capture_cb, &bytes_resp);

    // resp_capture starts with code = -666, so wait for the body only (the fixture timeout bounds a hang)
    test.run(UNTIL(bytes_resp.resp_body_end_called));

    CHECK(json_resp.code == HTTP_STATUS_OK);
    CHECK(json_resp.resp_body_end_called);
    CHECK_THAT(json_resp.headers["Content-Type"], Catch::Matchers::StartsWith("application/json"));

    REQUIRE(bytes_resp.code == HTTP_STATUS_OK);
    CHECK(bytes_resp.resp_body_end_called);
    CHECK(bytes_resp.body.size() == 100000);
}

// The application ends the client from a callback while the TLS link still has more of the response to deliver.
// Closing the client releases its TLS engine and closes the links: the link must not read from the engine, or
// deliver anything more, after the callback returns.
TEST_CASE("stop the client from a callback over custom src", "[http]") {
    enum class where { resp_cb, body_data };
    enum class how { cancel_req, cancel_all, close };
    auto at = GENERATE(where::resp_cb, where::body_data);
    auto by = GENERATE(how::cancel_req, how::cancel_all, how::close);
    INFO("stopped from the " << (at == where::resp_cb ? "response" : "body data") << " callback by "
                             << (by == how::cancel_req ? "tlsuv_http_req_cancel" :
                                 by == how::cancel_all ? "tlsuv_http_cancel_all" : "tlsuv_http_close"));

    UvLoopTest test;

    tcp_src src{};
    src.loop = test.loop;
    src.connect = tcp_src_connect;
    src.release = tcp_src_release;
    src.cancel = [](tlsuv_src_t *) {};

    struct ctx_t {
        tlsuv_http_t clt{};
        tlsuv_http_req_t *req = nullptr;
        where at = where::resp_cb;
        how by = how::close;
        bool stopped = false;
        bool closed = false;
        int chunks_after_stop = 0;
        std::vector<ssize_t> body_ends; // every body callback call that is not data

        void stop() {
            stopped = true;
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
    } ctx;
    ctx.at = at;
    ctx.by = by;

    tlsuv_http_init_with_src(test.loop, &ctx.clt, testServerURL("https").c_str(), (tlsuv_src_t *) &src);
    tlsuv_http_set_ssl(&ctx.clt, testServerTLS());
    DEFER {
        if (!ctx.closed) tlsuv_http_close(&ctx.clt, nullptr);
        test.drain();
    };

    // several TLS records: the link has more to deliver when the callback ends the client
    ctx.req = tlsuv_http_req(&ctx.clt, "GET", "/bytes/100000", [](tlsuv_http_resp_t *resp, void *data) {
        auto c = static_cast<ctx_t *>(data);
        resp->body_cb = [](tlsuv_http_req_t *req, char *, ssize_t len) {
            auto c = static_cast<ctx_t *>(req->data);
            if (len > 0) {
                if (c->stopped) c->chunks_after_stop++;
                else if (c->at == where::body_data) c->stop();
            } else {
                c->body_ends.push_back(len);
            }
        };
        if (c->at == where::resp_cb) c->stop();
    }, &ctx);

    test.run(UNTIL(!ctx.body_ends.empty()));

    CHECK(ctx.body_ends == std::vector<ssize_t>{UV_ECANCELED});
    CHECK(ctx.chunks_after_stop == 0);
}

// an engine that always has more to read, and counts the reads
struct stub_engine {
    tlsuv_engine_s api;
    int reads;
    bool released;
};

// Closing the client from a read callback releases the TLS engine while the link is still delivering what the
// engine read. Real engines only report more data (TLS_MORE_AVAILABLE) when a read fills the link's buffer, which
// is a matter of timing, so this one always does: the link must not read from the engine again.
TEST_CASE("tls link does not read an engine released from a read callback", "[http]") {
    stub_engine eng{};
    eng.api.set_io = [](tlsuv_engine_t, io_ctx, io_read, io_write) {};
    eng.api.handshake_state = [](tlsuv_engine_t) { return TLS_HS_COMPLETE; };
    eng.api.handshake = [](tlsuv_engine_t) { return TLS_HS_COMPLETE; };
    eng.api.read = [](tlsuv_engine_t self, char *out, size_t *out_bytes, size_t) -> int {
        ((stub_engine *) self)->reads++;
        out[0] = 'x';
        *out_bytes = 1;
        return TLS_MORE_AVAILABLE;
    };
    eng.api.free = [](tlsuv_engine_t self) { ((stub_engine *) self)->released = true; };

    tls_link_t tls{};
    REQUIRE(tlsuv_tls_link_init(&tls, nullptr, &eng.api, [](tls_link_t *, int) {}) == 0);
    tls.hs_reported = true;
    tls.data = &eng;
    // the link has no child, its read callback is the application's
    tls.read_cb = [](uv_link_t *l, ssize_t, const uv_buf_t *buf) {
        if (buf) free(buf->base);
        auto tls = (tls_link_t *) l;
        auto eng = (stub_engine *) l->data;
        if (tls->engine == &eng->api) {
            // what closing the client does: the link still references the engine when it is released
            tls->engine = nullptr;
            eng->api.free(&eng->api);
        }
    };

    static const uv_link_methods_t parent_methods{};
    uv_link_t parent;
    uv_link_init(&parent, &parent_methods);
    REQUIRE(uv_link_chain(&parent, (uv_link_t *) &tls) == 0);

    // a byte of ciphertext arrives
    uv_buf_t buf;
    uv_link_propagate_alloc_cb(&parent, 1024, &buf);
    uv_link_propagate_read_cb(&parent, 1, &buf);

    CHECK(eng.released);
    CHECK(eng.reads == 1);

    uv_link_unchain(&parent, (uv_link_t *) &tls);
    tlsuv_tls_link_free(&tls);
}

// request body callbacks in the order they ran, an empty chunk shows as "<empty>"
static std::vector<std::string> chunk_cb_order;
static void ordered_chunk_cb(tlsuv_http_req_t *, char *chunk, ssize_t status) {
    chunk_cb_order.push_back(status != 0 ? "<error>" : (chunk && *chunk ? chunk : "<empty>"));
}

// a src whose stream takes no writes: it is shut down for writing before the connection is reported,
// so every write fails at once, with no write callback
struct no_write_src : tcp_src {
    tlsuv_src_connect_cb http_cb;
    void *http_ctx;
    uv_shutdown_t shutdown_req;
};

static int no_write_src_connect(tlsuv_src_t *sl, const char *host, const char *port,
                                tlsuv_src_connect_cb cb, void *ctx) {
    auto src = (no_write_src *) sl;
    src->http_cb = cb;
    src->http_ctx = ctx;
    return tcp_src_connect(sl, host, port, [](tlsuv_src_t *sl, int status, void *) {
        auto src = (no_write_src *) sl;
        if (status == 0) {
            uv_shutdown(&src->shutdown_req, (uv_stream_t *) &src->tcp, [](uv_shutdown_t *, int) {});
        }
        src->http_cb(sl, status, src->http_ctx);
    }, nullptr);
}

// a body chunk whose write fails at once still gets its callback, with the error
TEST_CASE("body chunk write that fails at once", "[http]") {
    UvLoopTest test;
    canned_server server(test.loop, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", "");

    no_write_src src{};
    src.loop = test.loop;
    src.connect = no_write_src_connect;
    src.release = tcp_src_release;
    src.cancel = [](tlsuv_src_t *) {};

    tlsuv_http_t clt{};
    tlsuv_http_init_with_src(test.loop, &clt, server.url("http").c_str(), (tlsuv_src_t *) &src);

    struct ctx_s {
        int resp_code = 0;
        std::vector<ssize_t> body_cbs;
    } ctx;
    DEFER {
        tlsuv_http_close(&clt, nullptr);
        server.close();
        test.drain();
    };
    tlsuv_http_req_t *req = tlsuv_http_req(&clt, "POST", "/post", [](tlsuv_http_resp_t *resp, void *data) {
        static_cast<ctx_s *>(data)->resp_code = resp->code;
    }, &ctx);
    tlsuv_http_req_data(req, "abc", 3, [](tlsuv_http_req_t *req, char *, ssize_t status) {
        static_cast<ctx_s *>(req->data)->body_cbs.push_back(status);
    });

    test.run(UNTIL(!ctx.body_cbs.empty() && ctx.resp_code != 0));

    CHECK(ctx.body_cbs == std::vector<ssize_t>{UV_EPIPE});
    CHECK(ctx.resp_code < 0);
}

// a chunk callback that cancels its request when the write fails at once: the chunk callbacks wait for the end of
// the loop that sends the body, so the second chunk has failed to write too before the first callback runs
TEST_CASE("chunk callback that cancels its request when the write fails at once", "[http]") {
    auto chunked = GENERATE(false, true);
    INFO((chunked ? "chunked body" : "body with Content-Length"));

    UvLoopTest test;
    canned_server server(test.loop, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", "");

    no_write_src src{};
    src.loop = test.loop;
    src.connect = no_write_src_connect;
    src.release = tcp_src_release;
    src.cancel = [](tlsuv_src_t *) {};

    tlsuv_http_t clt{};
    tlsuv_http_init_with_src(test.loop, &clt, server.url("http").c_str(), (tlsuv_src_t *) &src);

    struct ctx_s {
        tlsuv_http_t *clt;
        int resp_code = 0;
        std::vector<ssize_t> body_cbs;
    } ctx;
    ctx.clt = &clt;
    DEFER {
        tlsuv_http_close(&clt, nullptr);
        server.close();
        test.drain();
    };
    tlsuv_http_req_t *req = tlsuv_http_req(&clt, "POST", "/post", [](tlsuv_http_resp_t *resp, void *data) {
        static_cast<ctx_s *>(data)->resp_code = resp->code;
    }, &ctx);
    tlsuv_http_req_header(req, chunked ? "Transfer-Encoding" : "Content-Length", chunked ? "chunked" : "6");
    auto cb = [](tlsuv_http_req_t *req, char *, ssize_t status) {
        auto c = static_cast<ctx_s *>(req->data);
        c->body_cbs.push_back(status);
        if (c->body_cbs.size() == 1) {
            tlsuv_http_req_cancel(c->clt, req);
        }
    };
    tlsuv_http_req_data(req, "abc", 3, cb);
    tlsuv_http_req_data(req, "def", 3, cb);

    test.run(UNTIL(ctx.body_cbs.size() == 2 && ctx.resp_code != 0));

    CHECK(ctx.body_cbs == std::vector<ssize_t>{UV_EPIPE, UV_EPIPE});
    CHECK(ctx.resp_code == UV_ECANCELED);
}

// HTTPS over custom src writes through the TLS link. A TLS link write that fails at once must report the error to
// the writer once: either as the return value or through the callback, never both.
// The test engine runs `tls_write_hook` before each of its application data writes.
static tls_context *hooked_tls;
static int (*engine_write)(tlsuv_engine_t, const char *, size_t);
static int (*tls_write_hook)(tlsuv_engine_t, const char *, size_t);
static uv_tcp_t *hooked_tcp;

static tlsuv_engine_t hooked_engine(tls_context *, const char *host) {
    tlsuv_engine_t e = hooked_tls->new_engine(hooked_tls, host);
    engine_write = e->write;
    e->write = [](tlsuv_engine_t e, const char *data, size_t len) { return tls_write_hook(e, data, len); };
    return e;
}

TEST_CASE("TLS write that fails at once over custom src", "[http]") {
    enum class fail_by { engine, source };
    auto by = GENERATE(fail_by::engine, fail_by::source);
    INFO((by == fail_by::engine ? "the engine fails to write" : "the source link fails to write"));

    UvLoopTest test;
    tcp_src src{};
    src.loop = test.loop;
    src.connect = tcp_src_connect;
    src.release = tcp_src_release;
    src.cancel = [](tlsuv_src_t *) {};

    hooked_tls = testServerTLS();
    hooked_tcp = &src.tcp;
    if (by == fail_by::engine) {
        tls_write_hook = [](tlsuv_engine_t, const char *, size_t) { return (int) TLS_ERR; };
    } else {
        // the engine wraps the data, and the source link fails to write it: it is shut down for writing
        tls_write_hook = [](tlsuv_engine_t e, const char *data, size_t len) {
            static uv_shutdown_t shutdown_req;
            if (uv_is_writable((uv_stream_t *) hooked_tcp)) {
                uv_shutdown(&shutdown_req, (uv_stream_t *) hooked_tcp, [](uv_shutdown_t *, int) {});
            }
            return engine_write(e, data, len);
        };
    }
    tls_context tls = *testServerTLS();
    tls.new_engine = hooked_engine;

    tlsuv_http_t clt{};
    tlsuv_http_init_with_src(test.loop, &clt, testServerURL("https").c_str(), (tlsuv_src_t *) &src);
    tlsuv_http_set_ssl(&clt, &tls);

    struct ctx_s {
        std::vector<ssize_t> body_cbs;
    } ctx;
    DEFER {
        tlsuv_http_close(&clt, nullptr);
        test.drain();
    };
    tlsuv_http_req_t *req = tlsuv_http_req(&clt, "POST", "/post", [](tlsuv_http_resp_t *, void *) {}, &ctx);
    tlsuv_http_req_data(req, "abc", 3, [](tlsuv_http_req_t *req, char *, ssize_t status) {
        static_cast<ctx_s *>(req->data)->body_cbs.push_back(status);
    });

    test.run(UNTIL(!ctx.body_cbs.empty()));

    // the request header write failed the same way before the chunk: its buffer is freed once
    CHECK(ctx.body_cbs == std::vector<ssize_t>{by == fail_by::engine ? UV_ECONNABORTED : UV_EPIPE});
}

// A src that breaks the uv_write() rule the way the TLS link used to: once `failing`, a write calls back with the
// error and also returns it. The write still ends once.
struct both_src : tcp_src {
    tlsuv_src_connect_cb http_cb;
    void *http_ctx;
    uv_link_methods_t methods;
    int (*write)(uv_link_t *, uv_link_t *, const uv_buf_t[], unsigned int, uv_stream_t *, uv_link_write_cb, void *);
};
static both_src *failing_src;
static bool failing;

static int both_src_connect(tlsuv_src_t *sl, const char *host, const char *port,
                            tlsuv_src_connect_cb cb, void *ctx) {
    auto src = (both_src *) sl;
    src->http_cb = cb;
    src->http_ctx = ctx;
    return tcp_src_connect(sl, host, port, [](tlsuv_src_t *sl, int status, void *) {
        auto src = (both_src *) sl;
        if (status == 0) {
            src->methods = *src->link->methods;
            src->write = src->methods.write;
            src->methods.write = [](uv_link_t *l, uv_link_t *source, const uv_buf_t bufs[], unsigned int nbufs,
                                    uv_stream_t *send_handle, uv_link_write_cb cb, void *arg) {
                if (!failing) {
                    return failing_src->write(l, source, bufs, nbufs, send_handle, cb, arg);
                }
                cb(source, UV_EPIPE, arg);
                return (int) UV_EPIPE;
            };
            src->link->methods = &src->methods;
        }
        src->http_cb(sl, status, src->http_ctx);
    }, nullptr);
}

TEST_CASE("body chunk write over a src that calls back from a write it fails", "[http]") {
    auto scheme = GENERATE("http", "https");
    INFO(scheme);

    UvLoopTest test;
    both_src src{};
    src.loop = test.loop;
    src.connect = both_src_connect;
    src.release = tcp_src_release;
    src.cancel = [](tlsuv_src_t *) {};
    failing_src = &src;
    // over TLS the handshake goes through first: the source fails from the first application data on
    failing = std::string(scheme) == "http";

    hooked_tls = testServerTLS();
    tls_write_hook = [](tlsuv_engine_t e, const char *data, size_t len) {
        failing = true;
        return engine_write(e, data, len);
    };
    tls_context tls = *testServerTLS();
    tls.new_engine = hooked_engine;

    tlsuv_http_t clt{};
    tlsuv_http_init_with_src(test.loop, &clt, testServerURL(scheme).c_str(), (tlsuv_src_t *) &src);
    tlsuv_http_set_ssl(&clt, &tls);

    struct ctx_s {
        std::vector<ssize_t> body_cbs;
    } ctx;
    DEFER {
        tlsuv_http_close(&clt, nullptr);
        test.drain();
    };
    tlsuv_http_req_t *req = tlsuv_http_req(&clt, "POST", "/post", [](tlsuv_http_resp_t *, void *) {}, &ctx);
    tlsuv_http_req_data(req, "abc", 3, [](tlsuv_http_req_t *req, char *, ssize_t status) {
        static_cast<ctx_s *>(req->data)->body_cbs.push_back(status);
    });

    test.run(UNTIL(!ctx.body_cbs.empty()));
    // a second callback of the same write would come at once
    test.run(1);

    // each write ends once (ASan reports a second free of its request)
    CHECK(ctx.body_cbs == std::vector<ssize_t>{UV_EPIPE});
}

// A src that writes the request headers, then holds every write after them until its link is closed, like a
// transport that can not write the body: closing completes the held writes with UV_ECANCELED. With `delay`, it calls
// them back a moment after the close, the way a transport can call back after the client's handle is closed.
struct held_write_src : tcp_src {
    tlsuv_src_connect_cb http_cb;
    void *http_ctx;
    bool delay;
    bool first_written;
    uv_link_t hold;
    struct held_write {
        uv_link_t *source;
        uv_link_write_cb cb;
        void *arg;
    };
    std::vector<held_write> held;
};

static int held_link_write(uv_link_t *link, uv_link_t *source, const uv_buf_t bufs[], unsigned int nbufs,
                           uv_stream_t *send_handle, uv_link_write_cb cb, void *arg) {
    auto src = (held_write_src *) link->data;
    if (!src->first_written) {
        src->first_written = true;
        return uv_link_propagate_write(link->parent, source, bufs, nbufs, send_handle, cb, arg);
    }
    src->held.push_back({source, cb, arg});
    return 0;
}

static void cancel_held_writes(std::vector<held_write_src::held_write> *held) {
    for (auto &w : *held) {
        w.cb(w.source, UV_ECANCELED, w.arg);
    }
    delete held;
}

static void held_link_close(uv_link_t *link, uv_link_t *source, uv_link_close_cb cb) {
    auto src = (held_write_src *) link->data;
    auto held = new std::vector<held_write_src::held_write>(std::move(src->held));
    src->held.clear();
    if (!src->delay) {
        cancel_held_writes(held);
        cb(source);
        return;
    }
    cb(source);
    auto t = new uv_timer_t;
    uv_timer_init(src->loop, t);
    t->data = held;
    uv_timer_start(t, [](uv_timer_t *t) {
        cancel_held_writes((std::vector<held_write_src::held_write> *) t->data);
        uv_close((uv_handle_t *) t, [](uv_handle_t *h) { delete (uv_timer_t *) h; });
    }, 20, 0);
}

static const uv_link_methods_t held_link_methods = {
    .read_start = uv_link_default_read_start,
    .read_stop = uv_link_default_read_stop,
    .write = held_link_write,
    .try_write = uv_link_default_try_write,
    .shutdown = uv_link_default_shutdown,
    .close = held_link_close,
    .alloc_cb_override = uv_link_default_alloc_cb_override,
    .read_cb_override = uv_link_default_read_cb_override,
};

static int held_write_src_connect(tlsuv_src_t *sl, const char *host, const char *port,
                                  tlsuv_src_connect_cb cb, void *ctx) {
    auto src = (held_write_src *) sl;
    src->http_cb = cb;
    src->http_ctx = ctx;
    return tcp_src_connect(sl, host, port, [](tlsuv_src_t *sl, int status, void *) {
        auto src = (held_write_src *) sl;
        if (status == 0) {
            uv_link_init(&src->hold, &held_link_methods);
            src->hold.data = src;
            uv_link_chain((uv_link_t *) &src->source, &src->hold);
            src->link = &src->hold;
        }
        src->http_cb(sl, status, src->http_ctx);
    }, nullptr);
}

// The client is closed while a body write is in flight. Like a libuv handle, the client calls its close callback
// last: after the end of the response, and after the callback of the chunk, which the close of the connection ends,
// also when the transport reports the write after the client's handle is closed.
// Directly over TCP, the write waits for a server that stopped reading; a custom src holds it.
TEST_CASE("close the client with a body write in flight", "[http]") {
    enum class via { direct, src, delayed_src };
    auto how = GENERATE(via::direct, via::src, via::delayed_src);
    static const char *const names[] = {"direct", "custom src", "custom src with delayed write callbacks"};
    INFO(names[(int) how]);

    UvLoopTest test;
    canned_server server(test.loop, "", ""); // no reply
    server.keep_open = true;
    server.stop_reading = true;

    held_write_src src{};
    src.loop = test.loop;
    src.connect = held_write_src_connect;
    src.delay = how == via::delayed_src;
    src.release = tcp_src_release;
    src.cancel = [](tlsuv_src_t *) {};

    struct ctx_s {
        tlsuv_http_t *clt;
        std::vector<std::string> events;
    } ctx;

    // directly over TCP, more than the socket buffers of both ends hold
    static std::vector<char> body(64 * 1024 * 1024, 'x');

    tlsuv_http_t clt{};
    ctx.clt = &clt;
    clt.data = &ctx;
    if (how != via::direct) {
        tlsuv_http_init_with_src(test.loop, &clt, server.url("http").c_str(), (tlsuv_src_t *) &src);
    } else {
        tlsuv_http_init(test.loop, &clt, server.url("http").c_str());
    }
    tlsuv_http_req_t *req = tlsuv_http_req(&clt, "POST", "/upload", [](tlsuv_http_resp_t *resp, void *data) {
        auto c = static_cast<ctx_s *>(data);
        c->events.push_back("response end " + std::to_string(resp->code));
        // a request made while the client closes goes without its callbacks, and does not hold up the close
        tlsuv_http_req(c->clt, "GET", "/retry", [](tlsuv_http_resp_t *resp, void *data) {
            static_cast<ctx_s *>(data)->events.push_back("retry " + std::to_string(resp->code));
        }, c);
    }, &ctx);
    tlsuv_http_req_data(req, body.data(), body.size(), [](tlsuv_http_req_t *req, char *, ssize_t status) {
        static_cast<ctx_s *>(req->data)->events.push_back(status < 0 ? "body failed" : "body written");
    });
    bool closed = false;
    DEFER {
        if (!closed) tlsuv_http_close(&clt, nullptr);
        server.close();
        test.drain();
    };

    // the whole body is given to the transport, which can not write it
    test.run(UNTIL(req->state >= body_sent && server.reading_stopped != nullptr));

    tlsuv_http_close(&clt, [](tlsuv_http_t *clt) {
        static_cast<ctx_s *>(clt->data)->events.emplace_back("close");
    });
    closed = true;
    test.run(UNTIL(ctx.events.size() == 3));
    test.run(1);

#if defined(_WIN32)
    if (how == via::direct && ctx.events.front() == "body written") {
        SKIP("the socket took the whole body: no write was in flight");
    }
#endif
    CHECK(ctx.events == std::vector<std::string>{"response end " + std::to_string(UV_ECANCELED), "body failed", "close"});
}

// an empty chunk has nothing to write, its callback still has to run after those of the chunks before it,
// which are only done once the source link has written them
TEST_CASE("empty body chunk over custom src", "[http]") {
    auto scheme = GENERATE(as<std::string>{}, "http", "https");
    INFO("scheme: " << scheme);
    UvLoopTest test;

    tcp_src src{};
    src.loop = test.loop;
    src.connect = tcp_src_connect;
    src.release = tcp_src_release;
    src.cancel = [](tlsuv_src_t *) {};

    tlsuv_http_t clt{};
    tlsuv_http_init_with_src(test.loop, &clt, testServerURL(scheme).c_str(), (tlsuv_src_t *) &src);
    tlsuv_http_set_ssl(&clt, testServerTLS());

    resp_capture resp(resp_body_cb);
    DEFER {
        tlsuv_http_close(&clt, nullptr);
        test.drain();
    };
    tlsuv_http_req_t *req = tlsuv_http_req(&clt, "POST", "/post", resp_capture_cb, &resp);
    tlsuv_http_req_header(req, "Transfer-Encoding", "chunked");

    chunk_cb_order.clear();
    tlsuv_http_req_data(req, "abc", 3, ordered_chunk_cb);
    tlsuv_http_req_data(req, "", 0, ordered_chunk_cb);
    tlsuv_http_req_data(req, "def", 3, ordered_chunk_cb);
    tlsuv_http_req_end(req);

    test.run(UNTIL(resp.resp_body_end_called));

    REQUIRE(resp.code == HTTP_STATUS_OK);
    CHECK(chunk_cb_order == std::vector<std::string>{"abc", "<empty>", "def"});
}

TEST_CASE("close http over custom src after a failed connect", "[http]") {
    UvLoopTest test;

    tcp_src src{};
    src.loop = test.loop;
    src.connect = tcp_src_connect;
    src.release = tcp_src_release;
    src.cancel = [](tlsuv_src_t *) {};

    // nothing listens on port 1: the src connect fails, so the http links are never made
    tlsuv_http_t clt{};
    tlsuv_http_init_with_src(test.loop, &clt, "https://127.0.0.1:1", (tlsuv_src_t *) &src);
    tlsuv_http_set_ssl(&clt, testServerTLS());

    resp_capture resp(resp_body_cb);
    DEFER {
        tlsuv_http_close(&clt, nullptr);
        // the client releases a src only after closing its links, so close the failed one here
        tcp_src_release((tlsuv_src_t *) &src);
        test.drain();
    };
    tlsuv_http_req(&clt, "GET", "/json", resp_capture_cb, &resp);

    test.run(UNTIL(resp.code != -666));
    CHECK(resp.code == UV_ECONNREFUSED);
}

// websocket echo endpoints of the local test server (tests/test_server)
#define WS_TEST_URL "ws://localhost:8080/ws/echo"
#define WSS_TEST_URL "wss://localhost:8443/ws/echo"

// a websocket over a tcp_src, and what its callbacks reported
struct ws_src_run {
    UvLoopTest test;
    tcp_src src{};
    tlsuv_websocket_t ws{};
    uv_connect_t conn_req{};

    std::vector<int> connect_status; // one entry per call of the connect callback
    std::vector<std::string> received;
    std::vector<ssize_t> read_errors;
    int write_after_failure = 0; // what a write from the failed connect callback returned
    int write_rc = 1; // what the write from the connect callback returned
    std::vector<int> write_status; // one entry per call of its write callback
    bool close_on_connect_error = true;
    bool closing = false;
    bool closed = false;

    ws_src_run() {
        src.loop = test.loop;
        src.connect = tcp_src_connect;
        src.release = tcp_src_release;
        // the websocket client calls cancel, not release, when it is done with its connection
        src.cancel = tcp_src_release;
        tlsuv_websocket_init_with_src(test.loop, &ws, (tlsuv_src_t *) &src);
        ws.data = this;
        conn_req.data = this;
    }

    int connect(const char *url) {
        return tlsuv_websocket_connect(&conn_req, &ws, url, on_connect, on_data);
    }

    void close() {
        if (closing) return;
        closing = true;
        tlsuv_websocket_close(&ws, [](uv_handle_t *h) {
            ((ws_src_run *) ((tlsuv_websocket_t *) h)->data)->closed = true;
        });
    }

    // run until the websocket is closed, and its source connection with it
    void wait_closed() {
        test.run(UNTIL(closed));
        test.drain();
    }

    static void on_connect(uv_connect_t *req, int status) {
        auto run = (ws_src_run *) req->data;
        run->connect_status.push_back(status);
        static char msg[] = "hello over src";
        uv_buf_t buf = uv_buf_init(msg, sizeof(msg) - 1);
        auto wr = new uv_write_t;
        wr->data = run;
        int rc = tlsuv_websocket_write(wr, &run->ws, &buf, [](uv_write_t *w, int status) {
            ((ws_src_run *) w->data)->write_status.push_back(status);
            delete w;
        });
        // like uv_write(): a write that fails at once is not called back
        if (rc != 0) delete wr;
        run->write_rc = rc;
        if (status != 0) {
            run->write_after_failure = rc;
            if (run->close_on_connect_error) run->close();
        }
    }

    static void on_data(uv_stream_t *s, ssize_t nread, const uv_buf_t *buf) {
        auto run = (ws_src_run *) ((tlsuv_websocket_t *) s)->data;
        if (nread < 0) {
            run->read_errors.push_back(nread);
            return;
        }
        run->received.emplace_back(buf->base, nread);
        run->close();
    }
};

static void check_echo_over_src(const char *url, tls_context *tls) {
    ws_src_run run;
    if (tls) tlsuv_websocket_set_tls(&run.ws, tls);

    REQUIRE(run.connect(url) == 0);
    run.wait_closed();

    CHECK(run.connect_status == std::vector<int>{0});
    CHECK(run.received == std::vector<std::string>{"hello over src"});
    CHECK(run.read_errors.empty());
}

TEST_CASE("ws over custom src", "[websocket]") {
    check_echo_over_src(WS_TEST_URL, nullptr);
}

TEST_CASE("wss over custom src", "[websocket]") {
    check_echo_over_src(WSS_TEST_URL, testServerTLS());
}

// the connect callback reports a failed handshake once, and nothing else is reported for a websocket that never connected
TEST_CASE("wss over custom src with an untrusted certificate", "[websocket]") {
    ws_src_run run;
    // the application does not close from its connect callback
    run.close_on_connect_error = false;

    // the default TLS context does not trust the test CA
    REQUIRE(run.connect(WSS_TEST_URL) == 0);
    run.test.run(UNTIL(!run.connect_status.empty()));
    // give what the server still sends (and its close) time to arrive
    run.test.run(1);
    run.close();
    run.wait_closed();

    // the status depends on the engine: a failed handshake, or the connection closing under it
    REQUIRE(run.connect_status.size() == 1);
    CHECK(run.connect_status[0] < 0);
    // the websocket is closed by the time the app hears about it
    CHECK(run.write_after_failure == UV_ECONNRESET);
    CHECK(run.read_errors.empty());
}

// The message the application writes once connected fails at once: the TLS engine fails to encrypt it, or the
// source link fails to write it. Like uv_write(), the write returns the error and is not called back.
TEST_CASE("wss write that fails at once over custom src", "[websocket]") {
    enum class fail_by { engine, source };
    static fail_by by;
    by = GENERATE(fail_by::engine, fail_by::source);
    INFO((by == fail_by::engine ? "the engine fails to write" : "the source link fails to write"));

    static int app_writes;
    app_writes = 0;
    hooked_tls = testServerTLS();
    // the first write is the upgrade request, the second the application's message
    tls_write_hook = [](tlsuv_engine_t e, const char *data, size_t len) {
        if (++app_writes == 1) {
            return engine_write(e, data, len);
        }
        if (by == fail_by::engine) {
            return (int) TLS_ERR;
        }
        static uv_shutdown_t shutdown_req;
        if (uv_is_writable((uv_stream_t *) hooked_tcp)) {
            uv_shutdown(&shutdown_req, (uv_stream_t *) hooked_tcp, [](uv_shutdown_t *, int) {});
        }
        return engine_write(e, data, len);
    };
    tls_context tls = *testServerTLS();
    tls.new_engine = hooked_engine;

    ws_src_run run;
    hooked_tcp = &run.src.tcp;
    tlsuv_websocket_set_tls(&run.ws, &tls);
    REQUIRE(run.connect(WSS_TEST_URL) == 0);
    run.test.run(UNTIL(run.write_rc != 1));
    run.close();
    run.wait_closed();

    CHECK(run.connect_status == std::vector<int>{0});
    CHECK(run.write_rc == (by == fail_by::engine ? UV_ECONNABORTED : UV_EPIPE));
    CHECK(run.write_status.empty());
}

// A write or a ping before the upgrade completes fails, and the websocket still connects
TEST_CASE("websocket write and ping before it is connected", "[websocket]") {
    ws_src_run run;
    REQUIRE(run.connect(WS_TEST_URL) == 0);

    CHECK(tlsuv_websocket_ping(&run.ws) == UV_ENOTCONN);
    static char msg[] = "too early";
    uv_buf_t buf = uv_buf_init(msg, sizeof(msg) - 1);
    uv_write_t wr{};
    static std::vector<int> early_status;
    early_status.clear();
    CHECK(tlsuv_websocket_write(&wr, &run.ws, &buf, [](uv_write_t *, int status) {
        early_status.push_back(status);
    }) == UV_ENOTCONN);
    run.wait_closed();
    // not called back, like uv_write()
    CHECK(early_status.empty());

    CHECK(run.connect_status == std::vector<int>{0});
    CHECK(run.write_status == std::vector<int>{0});
    CHECK(run.received == std::vector<std::string>{"hello over src"});
}

TEST_CASE("close websocket over custom src after a failed connect", "[websocket]") {
    ws_src_run run;

    // nothing listens on port 1: the src connect fails, so the websocket links are never made
    REQUIRE(run.connect("wss://127.0.0.1:1/") == 0);
    run.wait_closed();

    CHECK(run.connect_status == std::vector<int>{UV_ECONNREFUSED});
    CHECK(run.write_after_failure == UV_ECONNRESET);
}

// an upgrade the server does not accept is reported to the app once, and then nothing is passed on
// for a websocket that never connected, whatever the server still sends
static void check_failed_upgrade(const char *reply) {
    ws_src_run run;
    // a frame, in case the client takes what follows for websocket data
    canned_server server(run.test.loop, reply, std::string("\x81\x03" "abc"));
    DEFER { server.close(); run.test.drain(); };
    run.close_on_connect_error = false;

    REQUIRE(run.connect(server.url().c_str()) == 0);
    run.test.run(UNTIL(server.done));
    // the client reads until the server's close, which ends its reading
    run.test.run(UNTIL(!uv_is_active((uv_handle_t *) &run.src.tcp)));
    run.close();
    run.wait_closed();

    REQUIRE(run.connect_status.size() == 1);
    CHECK(run.connect_status[0] < 0);
    CHECK(run.write_after_failure == UV_ECONNRESET);
    CHECK(run.read_errors.empty());
    CHECK(run.received.empty());
}

TEST_CASE("websocket over custom src with a refused upgrade", "[websocket]") {
    check_failed_upgrade("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
}

TEST_CASE("websocket over custom src with a reply that is not HTTP", "[websocket]") {
    check_failed_upgrade("this is not an HTTP reply\r\n\r\n");
}

// closes the client from the final body callback of its request, as tlsuv_http_close() documents
struct close_at_eof {
    tlsuv_http_t clt{};
    int eof_count = 0;
    bool closed = false;
};

static void close_at_eof_body_cb(tlsuv_http_req_t *req, char *, ssize_t len) {
    if (len != UV_EOF) return;
    auto ctx = (close_at_eof *) req->data;
    ctx->eof_count++;
    tlsuv_http_close(&ctx->clt, [](tlsuv_http_t *h) { ((close_at_eof *) h->data)->closed = true; });
}

static void close_at_eof_resp_cb(tlsuv_http_resp_t *resp, void *) {
    resp->body_cb = close_at_eof_body_cb;
}

TEST_CASE("close http client from the final body callback", "[http]") {
    auto scheme = GENERATE(as<std::string>{}, "http", "https");
    auto use_src = GENERATE(false, true);
    // the second takes many reads (and TLS records) to arrive
    auto path = GENERATE(as<std::string>{}, "/json", "/bytes/300000");
    INFO("scheme: " << scheme << ", custom src: " << use_src << ", path: " << path);
    UvLoopTest test;

    tcp_src src{};
    src.loop = test.loop;
    src.connect = tcp_src_connect;
    src.release = tcp_src_release;
    src.cancel = [](tlsuv_src_t *) {};

    close_at_eof ctx;
    ctx.clt.data = &ctx;
    tlsuv_http_init_with_src(test.loop, &ctx.clt, testServerURL(scheme).c_str(), use_src ? (tlsuv_src_t *) &src : nullptr);
    tlsuv_http_set_ssl(&ctx.clt, testServerTLS());
    tlsuv_http_req(&ctx.clt, "GET", path.c_str(), close_at_eof_resp_cb, &ctx);

    test.run();

    CHECK(ctx.eof_count == 1);
    CHECK(ctx.closed);
}

// ---------------------------------------------------------------------------------------------------------------
// tls_link over an in-memory wire, with a TLS server engine as the peer: the test decides what the link's reader
// allocates and when ciphertext arrives, and nothing depends on socket timing.

// stands in for the transport below the TLS link: keeps what the link writes, and hands the link ciphertext the
// way a socket source does (alloc from the link, fill, read callback)
struct wire_link {
    uv_link_t link;
    std::string written;

    static int read_start(uv_link_t *) { return 0; }

    static int write(uv_link_t *l, uv_link_t *source, const uv_buf_t bufs[], unsigned int nbufs,
                     uv_stream_t *, uv_link_write_cb cb, void *arg) {
        auto w = (wire_link *) l;
        for (unsigned i = 0; i < nbufs; i++) w->written.append(bufs[i].base, bufs[i].len);
        cb(source, 0, arg);
        return 0;
    }

    static void close(uv_link_t *, uv_link_t *source, uv_link_close_cb cb) { cb(source); }

    void deliver(const std::string &data) {
        size_t off = 0;
        while (off < data.size()) {
            uv_buf_t buf;
            uv_link_propagate_alloc_cb(&link, data.size() - off, &buf);
            REQUIRE(buf.len > 0); // a test never fills the link's whole buffer
            size_t n = std::min<size_t>(buf.len, data.size() - off);
            memcpy(buf.base, data.data() + off, n);
            off += n;
            uv_link_propagate_read_cb(&link, (ssize_t) n, &buf);
        }
    }
};

// the reader above the TLS link, which allocates buffers of a size it chooses (an HTTP client asks for 64K)
struct reader_link {
    uv_link_t link;
    size_t buf_size = 0;
    std::string received;
    std::vector<ssize_t> errors;

    static void alloc(uv_link_t *l, size_t, uv_buf_t *buf) {
        size_t n = ((reader_link *) l)->buf_size;
        *buf = uv_buf_init((char *) malloc(n), n);
    }

    static void read(uv_link_t *l, ssize_t nread, const uv_buf_t *buf) {
        auto r = (reader_link *) l;
        if (nread > 0) {
            r->received.append(buf->base, nread);
        } else if (nread < 0) {
            r->errors.push_back(nread);
        }
        if (buf && buf->base) free(buf->base);
    }
};

// When the reader's buffer fills up exactly on a TLS record boundary, the engine has nothing decrypted left
// (it reports no more data), but the link still holds the following records as ciphertext. Nothing else is coming
// from the transport, so the link has to read on by itself: nobody wakes it up again.
TEST_CASE("tls link delivers the buffered records when the reader's buffer fills", "[http][engine]") {
    // 1, 7: many small reads, a record ends on a read's end only for 1; 16384: one record per read;
    // 16385: a read ends inside a record; 32768: two records per read, one left; 49152: everything in one read
    auto buf_size = GENERATE(1, 7, 16384, 16385, 32768, 49152);
    INFO("reader buffer: " << buf_size);

    tls_ctx_holder srv_ctx(nullptr);
    SKIP_UNLESS_SERVER_SUPPORTED(srv_ctx);
    srv_ctx.set_identity();
    tls_ctx_holder clt_ctx(test_ca);

    // the server side talks to two queues; the client engine is attached to the link below
    mem_pipe to_srv, to_clt;
    mem_endpoint srv_ep{&to_srv, &to_clt};

    engine_holder srv_eng(srv_ctx.tls->new_server_engine(srv_ctx.tls));
    engine_holder clt_eng(clt_ctx.tls->new_engine(clt_ctx.tls, test_host));
    REQUIRE(srv_eng.e != nullptr);
    REQUIRE(clt_eng.e != nullptr);
    if (clt_eng->setup_async != nullptr) {
        // the link is woken from the engine's thread and the loop: this test drives the link by hand
        SKIP("asynchronous TLS engine");
    }

    srv_eng->set_io(srv_eng, &srv_ep, mem_read, mem_write);

    wire_link wire{};
    uv_link_init(&wire.link, nullptr);
    uv_link_methods_t wire_methods{};
    wire_methods.read_start = wire_link::read_start;
    wire_methods.write = wire_link::write;
    wire_methods.close = wire_link::close;
    wire.link.methods = &wire_methods;

    reader_link reader{};
    uv_link_methods_t reader_methods{};
    reader_methods.read_start = uv_link_default_read_start;
    reader_methods.read_stop = uv_link_default_read_stop;
    reader_methods.write = uv_link_default_write;
    reader_methods.close = uv_link_default_close;
    reader_methods.alloc_cb_override = reader_link::alloc;
    reader_methods.read_cb_override = reader_link::read;
    uv_link_init(&reader.link, &reader_methods);
    reader.buf_size = 16 * 1024;

    tls_link_t tls{};
    bool handshake_done = false;
    REQUIRE(tlsuv_tls_link_init(&tls, nullptr, clt_eng, [](tls_link_t *l, int status) {
        if (status == TLS_HS_COMPLETE) *(bool *) l->data = true;
    }) == 0);
    tls.data = &handshake_done; // after the init, which clears the link
    DEFER { tlsuv_tls_link_free(&tls); };
    uv_link_chain(&wire.link, (uv_link_t *) &tls);
    uv_link_chain((uv_link_t *) &tls, &reader.link);

    // handshake: ping-pong the two sides until the link reports it done
    REQUIRE(uv_link_read_start(&reader.link) == 0);
    for (int i = 0; i < MAX_ITERATIONS && !(handshake_done && srv_eng->handshake_state(srv_eng) == TLS_HS_COMPLETE); i++) {
        to_srv.buf.insert(to_srv.buf.end(), wire.written.begin(), wire.written.end());
        wire.written.clear();
        srv_eng->handshake(srv_eng);
        std::string out(to_clt.buf.begin(), to_clt.buf.end());
        to_clt.buf.clear();
        if (!out.empty()) wire.deliver(out);
    }
    REQUIRE(handshake_done);
    REQUIRE(srv_eng->handshake_state(srv_eng) == TLS_HS_COMPLETE);

    // three full records
    std::string data;
    for (int i = 0; i < 3 * 16384; i++) data += (char) ('a' + i % 26);
    size_t sent = 0;
    while (sent < data.size()) {
        int rc = srv_eng->write(srv_eng, data.data() + sent, data.size() - sent);
        REQUIRE(rc > 0);
        sent += rc;
    }
    std::string ciphertext(to_clt.buf.begin(), to_clt.buf.end());
    to_clt.buf.clear();
    REQUIRE(ciphertext.size() < 64 * 1024 - 1); // the link's buffer takes it in one piece

    reader.buf_size = buf_size;
    wire.deliver(ciphertext);

    CHECK(reader.received.size() == data.size());
    // not CHECK(a == b): a mismatch would print the whole text
    CHECK(data.compare(0, reader.received.size(), reader.received) == 0);
    CHECK(reader.errors.empty());
}
