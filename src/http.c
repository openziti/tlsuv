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

#include "tlsuv/http.h"
#include "tlsuv/tls_link.h"

#include <stdlib.h>
#include <string.h>

#include "um_debug.h"
#include "win32_compat.h"
#include "http_req.h"
#include "compression.h"
#include "util.h"
#include "tlsuv/tlsuv.h"

#define DEFAULT_IDLE_TIMEOUT 0

#define to_str1(s) #s
#define to_str(s) to_str1(s)
#ifdef TLSUV_VERSION
#define TLSUV_DEFAULT_UA "tlsuv/" to_str(TLSUV_VERSION)
#else
#define TLSUV_DEFAULT_UA "tlsuv/<unknown>"
#endif
#define CLT_LOG(lvl, fmt, ...) UM_LOG(lvl, "http[%s:%s%s](%p): " fmt, \
    c->host, c->port, c->prefix ? c->prefix : "", c, ##__VA_ARGS__)

#define DUMP_REQ(lvl, r, fmt, ...) do {                      \
UM_LOG(lvl, "req[%s %s%s%s]: " fmt, (r)->method, (r)->path, (r)->query ? "?" : "", (r)->query ? (r)->query : "", ##__VA_ARGS__); \
UM_LOG(lvl, "status[%d %s] state(%d) body(%zd bytes)", r->resp.code, r->resp.status, r->state, r->resp.body_bytes); \
tlsuv_http_hdr *h = LIST_FIRST(&(r)->resp.headers);                                                                 \
while (h) {                                                                                                         \
    UM_LOG(lvl, "%s: %s", h->name, h->value);                                   \
    h = LIST_NEXT(h, _next);                                                    \
}                                                                               \
} while(0)

extern tls_context *get_default_tls(void);

static void clt_read_cb(tlsuv_http_t *c, ssize_t nread, const uv_buf_t *buf);
static void http_read_cb(uv_link_t *link, ssize_t nread, const uv_buf_t *buf);
static void tr_read_cb(uv_stream_t *s, ssize_t nread, const uv_buf_t *buf);
static void tr_alloc_cb(uv_handle_t *s, size_t suggested_size, uv_buf_t *buf);

static void fail_active_request(tlsuv_http_t *c, int code, const char *msg);
static void free_req(tlsuv_http_req_t *req);
static void finish_close(tlsuv_http_t *clt);

#define close_connection(c) close_connection1(c, __FUNCTION__, __LINE__)
static void close_connection1(tlsuv_http_t *c, const char *src_fn, int src_line);

static void free_http(tlsuv_http_t *clt);

static void process_requests(uv_idle_t *ar);

// like a closing libuv handle, a client that tlsuv_http_close() was called on takes no more calls
static inline bool clt_closing(tlsuv_http_t *c) {
    return uv_is_closing((const uv_handle_t *) &c->proc);
}

// initiate processing at the top of the next loop iteration
static inline void safe_continue(tlsuv_http_t *c) {
    if (c && !uv_is_closing((const uv_handle_t *) &c->proc)) {
        uv_ref((uv_handle_t*)&c->proc);
        uv_idle_start(&c->proc, process_requests);
    }
}

enum status {
    Disconnected,
    Connecting,
    Handshaking,
    Connected
};

static void request_timeout(uv_timer_t* t) {
    tlsuv_http_t* c = t->data;
    if (c->active == NULL) return;

    CLT_LOG(WARN, "request[%s] timed out", c->active->path);
    http_req_cancel_err(c, c->active, UV_ETIMEDOUT, uv_strerror(UV_ETIMEDOUT));
}

static void start_req_timer(tlsuv_http_t* c) {
    if (c->conn_timer && c->active && c->active->timeout > 0) {
        CLT_LOG(VERB, "starting request[%s] timeout[%ld]", c->active->path, c->active->timeout);
        uv_timer_start(c->conn_timer, request_timeout, c->active->timeout, 0);
    }
}

// conn_timer is shared, only stop it if it is being used for the request timeout
static void stop_req_timer(tlsuv_http_t* c) {
    if (c->conn_timer && c->conn_timer->timer_cb == request_timeout) {
        uv_timer_stop(c->conn_timer);
    }
}

static const uv_link_methods_t http_methods = {
        .close = uv_link_default_close,
        .read_start = uv_link_default_read_start,
        .write = uv_link_default_write,
        .alloc_cb_override = uv_link_default_alloc_cb_override,
        .read_cb_override = http_read_cb
};

static const char *supported_alpn[] = {
    "http/1.1"
};

static const int supported_apln_num = sizeof(supported_alpn)/ sizeof(*supported_alpn);

static void tr_alloc_cb(uv_handle_t *s, size_t suggested_size, uv_buf_t *buf) {
    tlsuv_http_t *clt = (tlsuv_http_t *) s->data;
    assert(clt != NULL);
    assert(clt->tr == (uv_handle_t*)s);

    *buf = uv_buf_init(tlsuv__malloc(suggested_size), suggested_size);
}

static void tr_read_cb(uv_stream_t *s, ssize_t nread, const uv_buf_t *buf) {
    tlsuv_http_t *clt = (tlsuv_http_t *) s->data;
    if (clt != NULL) {
        assert(clt->tr == (uv_handle_t*)s);
        clt_read_cb(clt, nread, buf);
    } else {
        UM_LOG(WARN, "read on disconnected handle");
        tlsuv__free(buf->base);
    }
}

static void http_read_cb(uv_link_t *link, ssize_t nread, const uv_buf_t *buf) {
    tlsuv_http_t *c = link->data;
    clt_read_cb(c, nread, buf);
}

static void clt_read_cb(tlsuv_http_t *c, ssize_t nread, const uv_buf_t *buf) {
    CLT_LOG(TRACE, "read[%zd]", nread);
    tlsuv_http_req_t *ar = c->active;
    if (ar == NULL) {
        if (nread > 0) {
            CLT_LOG(ERR, "received %zd bytes without active request", nread);
        }
        if (nread == 0) {
            safe_continue(c);
        } else {
            close_connection(c);
        }
        if (buf && buf->base) {
            tlsuv__free(buf->base);
        }
        return;
    }

    bool keepalive = nread >= 0;
    bool closed = false; // the connection was closed already, by the application from a callback
    if (nread > 0) {
        bool parsed = http_req_process(ar, buf->base, nread) >= 0;
        if (ar->stopped) {
            // the application ended the request from a callback: cancelling the request or the requests or
            // closing the client closed the connection, and the request is not the active one anymore.
            // The parser is done with it, so it can be released now
            free_req(ar);
            closed = true;
        } else if (ar->state == completed) {
            // the request is done even when what follows its response does not parse:
            // that only makes the connection unusable for the next request
            if (!parsed) {
                CLT_LOG(WARN, "unexpected data after the response to request[%s %s]", ar->method, ar->path);
            }
            keepalive = parsed && c->keepalive && ar->keepalive;
            stop_req_timer(c);
            c->active = NULL;
            free_req(ar);
        } else if (!parsed) {
            CLT_LOG(ERR, "failed to parse HTTP response");
            DUMP_REQ(ERR, ar, "failed to parse HTTP response");
            fail_active_request(c, UV_EINVAL, "failed to parse HTTP response");
            keepalive = false;
        }
    } else if (nread == UV_EOF) {
        if (http_req_finish(ar) == 0 && ar->state == completed) {
            stop_req_timer(c);
            c->active = NULL;
            free_req(ar);
        } else {
            DUMP_REQ(ERR, ar, "EOF before request could complete");
            // the server cut the response short; UV_EOF would read as the end of a complete body
            fail_active_request(c, UV_ECONNRESET, uv_strerror(UV_ECONNRESET));
        }
    } else if (nread < 0) {
        const char *err = uv_strerror((int)nread);
        CLT_LOG(ERR, "error[%zd/%s] before active request[%s %s] could complete",
                nread, err, ar->method, ar->path);
        DUMP_REQ(ERR, ar, "error[%zd/%s] before completion", nread, err);
        fail_active_request(c, (int)nread, err);
    }
    if (closed) {
        // closing the connection scheduled what comes next
    } else if (keepalive) {
        safe_continue(c);
    } else {
        close_connection(c);
    }
    if (buf && buf->base) {
        tlsuv__free(buf->base);
    }
}

// A body chunk taken off req_body joins the body_done queue: it is done once its write completes or when it is
// cancelled, and the callbacks are called from the head of the queue, so the application gets them in the order
// it gave the chunks, even when a write completes after the response or after the cancel of the chunks behind it.
static void body_done_add(tlsuv_http_req_t *req, struct body_chunk_s *chunk) {
    chunk->next = NULL;
    struct body_chunk_s **tail = (struct body_chunk_s **) &req->body_done;
    while (*tail) {
        tail = &(*tail)->next;
    }
    *tail = chunk;
}

// A chunk being written refers to its request: its write callback can run after the response is complete or
// the connection is closed, so a released request with chunks in the queue is freed after the last callback.
static void run_body_cbs(tlsuv_http_req_t *req) {
    // a callback that ends the request comes back here: the callbacks still go in order, from the outer call
    if (req->body_cbs_held) return;
    req->body_cbs_held = true;

    struct body_chunk_s *chunk;
    while ((chunk = req->body_done) != NULL && chunk->done) {
        req->body_done = chunk->next;
        if (chunk->cb) {
            chunk->cb(req, chunk->chunk, chunk->status);
        }
        tlsuv__free(chunk);
    }

    req->body_cbs_held = false;
    if (req->released && req->body_done == NULL) {
        tlsuv_http_t *c = req->client;
        http_req_free(req);
        tlsuv__free(req);
        c->live_reqs--;
        finish_close(c); // the last request of a closed client
    }
}

// the chunks not sent yet are cancelled with `code`
static void clear_req_body(tlsuv_http_req_t *req, int code) {
    struct body_chunk_s *chunk = req->req_body;
    req->req_body = NULL;
    while (chunk) {
        struct body_chunk_s *next = chunk->next;
        chunk->done = true;
        chunk->status = code;
        body_done_add(req, chunk);
        chunk = next;
    }
    run_body_cbs(req);
}

// The client is done with the request: the body chunks not sent yet are cancelled (the response can be
// complete before the whole body is sent), and the request is freed after the callback of its last chunk.
// The client waits for that before its close callback.
static void free_req(tlsuv_http_req_t *req) {
    req->released = true;
    clear_req_body(req, UV_ECANCELED);
}

// The parser runs on the request while it calls the application back, so a request that the application ends
// from one of those callbacks is released by clt_read_cb once the parser has returned.
static void release_req(tlsuv_http_req_t *req) {
    if (req->parsing) {
        req->stopped = true;
        return;
    }
    free_req(req);
}

static void fail_active_request(tlsuv_http_t *c, int code, const char *msg) {
    tlsuv_http_req_t *req = c->active;

    if (req == NULL || req->state == completed) return;
    stop_req_timer(c);
    c->active = NULL;
    req->resp_ended = true;

    if (req->state < headers_received && req->resp_cb != NULL) { // resp_cb has not been called yet
        req->resp.code = code;
        http_resp_set_status(&req->resp, msg, msg ? strlen(msg) : 0);
        req->resp_cb(&req->resp, req->data);
        req->resp_cb = NULL;
    } else if (req->resp.body_cb != NULL) {
        req->resp.body_cb(req, NULL, code);
    }

    clear_req_body(req, code);
    release_req(req);
}

static void fail_all_requests(tlsuv_http_t *c, int code, const char *msg) {
    // move the queue to avoid failing requests added
    // during error handing
    struct req_q queue = c->requests;
    STAILQ_INIT(&c->requests);

    fail_active_request(c, code, msg);

    while (!STAILQ_EMPTY(&queue)) {
        tlsuv_http_req_t *r = STAILQ_FIRST(&queue);
        STAILQ_REMOVE_HEAD(&queue, _next);
        r->resp_ended = true;
        if (r->resp_cb != NULL) {
            r->resp.code = code;
            http_resp_set_status(&r->resp, msg, msg ? strlen(msg) : 0);
            r->resp_cb(&r->resp, r->data);
            uv_unref((uv_handle_t *) &c->proc);
        }
        clear_req_body(r, code);
        free_req(r);
    }

    // app added new requests during error handling
    if (!STAILQ_EMPTY(&c->requests)) {
        safe_continue(c);
    }
}

static void on_tls_handshake(tls_link_t *tls, int status) {
    tlsuv_http_t *c = tls->data;

    switch (status) {
        case TLS_HS_COMPLETE:
            c->connected = Connected;
            CLT_LOG(TRACE, "handshakce completed with alpn[%s]", c->engine->get_alpn(c->engine));
            safe_continue(c);
            break;

        case TLS_HS_ERROR: {
            const char *err = tls->engine->strerror(tls->engine);
            // if the TLS error is null, the connection was dropped by peer (most likely)
            if (err == NULL) {
                err = uv_strerror(UV_ECONNRESET);
            }
            CLT_LOG(ERR, "handshake failed status[%d]: %s", status, err);
            close_connection(c);
            fail_all_requests(c, UV_ECONNABORTED, err);
            break;
        }

        default:
            CLT_LOG(ERR, "unexpected handshake status[%d]", status);
            close_connection(c);
            fail_all_requests(c, UV_ECONNRESET, "unexpected TLS handshake status");
    }
}

// tls_link keeps its own reference to the engine: clear it too, so that
// tlsuv_tls_link_free() does not try to detach from a freed engine
static void free_engine(tlsuv_http_t *c) {
    if (c->engine) {
        if (c->tls_link.engine == c->engine) {
            c->tls_link.engine = NULL;
        }
        c->engine->free(c->engine);
        c->engine = NULL;
    }
}

static void make_links(tlsuv_http_t *c, uv_link_t *conn_src) {
    uv_link_init(&c->http_link, &http_methods);
    c->http_link.data = c;

    if (c->ssl) {
        if (c->tls == NULL) {
            c->tls = get_default_tls();
            CLT_LOG(VERB, "using TLS[%s]", c->tls->version());
        }

        if (c->host_change) {
            free_engine(c);
            c->host_change = false;
        }

        if (!c->engine) {
            c->engine = c->tls->new_engine(c->tls, c->host);
            c->engine->set_protocols(c->engine, supported_alpn, supported_apln_num);
        }

        tlsuv_tls_link_free(&c->tls_link);
        tlsuv_tls_link_init(&c->tls_link, c->proc.loop, c->engine, on_tls_handshake);
        c->tls_link.data = c;

        uv_link_chain(conn_src, (uv_link_t *) &c->tls_link);
        uv_link_chain((uv_link_t *) &c->tls_link, &c->http_link);
        c->connected = Handshaking;
    }
    else {
        uv_link_chain(conn_src, &c->http_link);
    }

    uv_link_read_start(&c->http_link);

    if (!c->ssl) {
        c->connected = Connected;
        safe_continue(c);
    }
}

static void link_close_cb(uv_link_t *l) {
    tlsuv_http_t *clt = l->data;
    if (clt) {
        free_engine(clt);
        clt->src->release(clt->src);
        safe_continue(clt);
    }
}

static int tls_write_shim(uv_write_t *r, uv_handle_t *s, uv_buf_t *b, int n, uv_write_cb cb) {
    return tlsuv_stream_write(r, (tlsuv_stream_t*)s, b, cb);
}

static void on_tls_connect(uv_connect_t *req, int status) {
    tlsuv_http_t *c = req->data;
    tlsuv_stream_t *s = (tlsuv_stream_t*)req->handle;
    assert(s);

    if (status == UV_ECANCELED) {
        // http client called close before handshake could complete
        // http client may already be gone
        assert(s->data == NULL); // http client should have cleared it
        UM_LOG(WARN, "http[%s] TLS handshake was canceled", s->host);
        tlsuv__free(req);
        return;
    }

    // make sure everything aligns: http client <-> tlsuv stream <-> connect req
    assert(c == s->data);
    assert(c->tr == (uv_handle_t*)s);
    tlsuv__free(req);

    uv_timer_stop(c->conn_timer);

    if (status < 0) {
        // a failed handshake is always UV_ECONNABORTED: the engine knows why (e.g. the certificate is not trusted).
        // the stream (and its engine) is released on its close callback, after the requests are failed below
        const char *reason = status == UV_ECONNABORTED ? tlsuv_stream_get_error(s) : NULL;
        if (reason == NULL || *reason == '\0') {
            reason = uv_strerror(status);
        }
        CLT_LOG(ERR, "handshake failed on TLS stream[%p]: %s", s, reason);
        c->connected = Disconnected;
        c->tr = NULL;
        s->data = NULL;
        int rc = tlsuv_stream_close(s, (uv_close_cb) tlsuv__free);
        if (rc != 0) {
            CLT_LOG(WARN, "failed to close TLS stream[%p]: %s", s, uv_strerror(rc));
        }
        fail_all_requests(c, status, reason);
        safe_continue(c);
        return;
    }

    CLT_LOG(VERB, "handshake completed on TLS stream[%p] alpn[%s]", s, tlsuv_stream_get_protocol(s));
    status = tlsuv_stream_read_start(s, tr_alloc_cb, tr_read_cb);
    if (status == 0) {
        c->connected = Connected;
        safe_continue(c);
        return;
    }
    CLT_LOG(ERR, "failed to start reading from TLS stream[%p]: %s", s, uv_strerror(status));
    close_connection(c);
}

static void tr_connect_cb(uv_os_sock_t sock, int status, void *ctx) {
    if (status == UV_ECANCELED) {
        // clean up for this connector request should've already been handled
        // avoid messing up the next connection attempt
        return;
    }

    tlsuv_http_t *c = ctx;
    assert(c->tr == NULL);
    assert(c->connected == Connecting);

    CLT_LOG(DEBG, "tr_connect_cb sock[%ld] status = %d", (long)sock, status);
    c->connect_req = NULL;
    if (status < 0) goto on_error;

    if (c->ssl) {
        tlsuv_stream_t *s = tlsuv__calloc(1, sizeof(tlsuv_stream_t));
        tlsuv_stream_init(c->proc.loop, s, c->tls ? c->tls : get_default_tls());
        s->data = c;
        // set close callback now incase it is needed when the connection fails
        c->tr_close = (void (*)(uv_handle_t *, uv_close_cb)) tlsuv_stream_close;
        c->tr_write = tls_write_shim;
        tlsuv_stream_set_hostname(s, c->host);

        uv_connect_t *cr = tlsuv__calloc(1, sizeof(*cr));
        cr->data = c;
        tlsuv_stream_set_protocols(s, supported_apln_num, supported_alpn);
        CLT_LOG(VERB, "starting TLS handshake");
        c->tr = (uv_handle_t*)s;
        c->connected = Handshaking;
        status = tlsuv_stream_open(cr, s, sock, on_tls_connect);
        if (status != 0) {
            CLT_LOG(WARN, "failed to start TLS on socket: %s", uv_strerror(status));
            c->tr = NULL;
            tlsuv__free(cr);
            tlsuv_stream_free(s);
            tlsuv__free(s);
            goto on_error;
        }
        // HTTP connections should be short-lived,
        // so enable keepalive to avoid waiting too long for responses on dead connections
        tlsuv_stream_keepalive(s, 1, 10);
        tlsuv_stream_nodelay(s, 1);
        CLT_LOG(TRACE, "created TLS tr[%p] with fd[%ld]", s, (long) sock);
    } else {
        uv_tcp_t *tcp = tlsuv__calloc(1, sizeof(uv_tcp_t));
        uv_tcp_init(c->proc.loop, tcp);
        status = uv_tcp_open(tcp, sock);
        if (status != 0) {
            uv_close((uv_handle_t*)tcp, (uv_close_cb)free);
            goto on_error;
        }
        uv_tcp_keepalive(tcp, 1, 10);
        uv_tcp_nodelay(tcp, 1);

        uv_timer_stop(c->conn_timer);
        tcp->data = c;
        c->tr = (uv_handle_t*)tcp;
        c->tr_close = uv_close;
        c->tr_write = (int (*)(uv_write_t *, uv_handle_t *, uv_buf_t *, int, uv_write_cb)) uv_write;
        uv_read_start((uv_stream_t*)tcp, tr_alloc_cb, tr_read_cb);
        c->connected = Connected;
        safe_continue(c);
        CLT_LOG(TRACE, "created TCP tr[%p] with fd[%ld]", tcp, (long) sock);
    }
    return;
on_error:
    uv_timer_stop(c->conn_timer);
    CLT_LOG(ERR, "connection failed: %s", uv_strerror(status));
    c->connected = Disconnected;
    fail_all_requests(c, status, uv_strerror(status));
    safe_continue(c);
}

static void src_connect_cb(tlsuv_src_t *src, int status, void *ctx) {
    tlsuv_http_t *c = ctx;
    CLT_LOG(VERB, "src connected status = %d", status);
    if (c->conn_timer != NULL) {
        uv_timer_stop(c->conn_timer);
    }
    if (status == 0) {
        switch (c->connected) {
            case Connecting:
                make_links(c, (uv_link_t *) src->link);
                break;

            case Disconnected:
                CLT_LOG(WARN, "src connected after timeout: state = %d", c->connected);
                c->src->cancel(c->src);
                break;

            default:
                CLT_LOG(ERR, "src connected for client in state[%d]", c->connected);
        }
    } 
    else {
        CLT_LOG(DEBG, "failed to connect: %d(%s)", status, uv_strerror(status));
        c->connected = Disconnected;
        fail_all_requests(c, status, uv_strerror(status));
        safe_continue(c);
    }
}

static void src_connect_timeout(uv_timer_t *t) {
    tlsuv_http_t *c = t->data;
    CLT_LOG(WARN, "connection timed out");

    if (c->src) {
        src_connect_cb(c->src, UV_ETIMEDOUT, c);
        c->src->cancel(c->src);
        return;
    }

    fail_all_requests(c, UV_ETIMEDOUT, uv_strerror(UV_ETIMEDOUT));
    close_connection(c);
}

static void req_write_cb(int status, void *arg) {
    UM_LOG(VERB, "request write completed: %d", status);
    tlsuv__free(arg);
}

static void req_write_body_cb(int status, void *arg) {
    UM_LOG(VERB, "request body write completed: %d", status);
    struct body_chunk_s *chunk = arg;
    chunk->done = true;
    chunk->status = status;
    run_body_cbs(chunk->req);
}

static void chunk_hdr_wcb(int status, void *arg) {
    if (arg != NULL) {
        tlsuv__free(arg);
    }
}

struct tr_write_req_s {
    uv_write_t uv_req;
    void (*cb)(int status, void *arg);
    void *arg;
    bool returned;  // the transport's write call has returned
    bool completed; // the transport called back before that
    int status;
};

static void write_done(struct tr_write_req_s *wr, int status) {
    if (!wr->returned) {
        // called back from inside the write call: clt_write completes the write once that returns
        wr->completed = true;
        wr->status = status;
        return;
    }
    if (wr->cb) {
        wr->cb(status, wr->arg);
    }
    tlsuv__free(wr);
}

static void link_write_cb(uv_link_t *l, int nwrote, void *data) {
    write_done(data, nwrote);
}

static void tr_write_cb(uv_write_t *req, int status) {
    write_done((struct tr_write_req_s *) req, status);
}

// `cb` is called once, also for a write that fails at once (the transport does not call back then),
// and for a transport that both calls back and returns an error
static void clt_write(tlsuv_http_t *clt, uv_buf_t *buf, void(*cb)(int,void*), void *arg) {
    struct tr_write_req_s *wr = tlsuv__calloc(1, sizeof(*wr));
    wr->cb = cb;
    wr->arg = arg;
    int rc;
    if (clt->src) {
        rc = uv_link_write(&clt->http_link, buf, 1, NULL, link_write_cb, wr);
    } else if (clt->tr) {
        rc = clt->tr_write((uv_write_t*)wr, clt->tr, buf, 1, tr_write_cb);
    } else {
        rc = UV_ENOTCONN; // the connection was closed
    }

    wr->returned = true;
    if (wr->completed && rc < 0) {
        UM_LOG(WARN, "http[%s:%s] transport called back from a write it failed (%d/%s): the write ends once",
               clt->host, clt->port, rc, uv_strerror(rc));
    } else if (rc < 0) {
        UM_LOG(WARN, "http[%s:%s] write failed: %d/%s", clt->host, clt->port, rc, uv_strerror(rc));
    }
    if (wr->completed || rc < 0) {
        write_done(wr, wr->completed ? wr->status : rc);
    }
}

static void send_body(tlsuv_http_req_t *req) {
    tlsuv_http_t *c = req->client;
    if (c->active != req) {
        CLT_LOG(ERR, "attempt to send body for inactive request");
    }

    // a write can complete (or fail) at once, calling back from clt_write: its chunk callback waits for the end
    // of the loop, so the application can not end the request while it is being written
    bool held = req->body_cbs_held;
    req->body_cbs_held = true;

    uv_buf_t buf;
    while (req->req_body != NULL) {
        struct body_chunk_s *b = req->req_body;
        req->req_body = b->next;
        CLT_LOG(VERB, "sending body chunk %zd bytes", b->len);
        req->body_sent_size += b->len;

        if (req->req_chunked) {
            if (b->len > 0) {
                size_t hsz = sizeof(b->len) * 2 + 3;
                buf.base = tlsuv__malloc(hsz);
                buf.len = snprintf(buf.base, hsz, "%zx\r\n", b->len);
                clt_write(c, &buf, chunk_hdr_wcb, buf.base);

                buf.base = (char*)b->chunk;
                buf.len = b->len;
                body_done_add(req, b);
                clt_write(c, &buf, req_write_body_cb, b);
                if (c->active != req) break;

                buf.base = "\r\n";
                buf.len = 2;
                clt_write(c, &buf, NULL, NULL);
            } else if (b->end) { // last chunk
                buf.base = "0\r\n\r\n";
                buf.len = 5;
                clt_write(c, &buf, NULL, NULL);
                tlsuv__free(b);
                req->state = body_sent;
            } else {
                // an empty chunk is not the end of the body and puts nothing on the wire,
                // writing no bytes only keeps its callback in order
                buf = uv_buf_init(b->chunk, 0);
                body_done_add(req, b);
                clt_write(c, &buf, req_write_body_cb, b);
                if (c->active != req) break;
            }
        }
        else {
            buf = uv_buf_init(b->chunk, (unsigned int)b->len);
            body_done_add(req, b);
            clt_write(c, &buf, req_write_body_cb, b);
            if (c->active != req) break;
            if (req->body_sent_size > req->req_body_size) {
                CLT_LOG(WARN, "Supplied data[%zd] is larger than provided Content-Length[%zd]",
                        req->body_sent_size, req->req_body_size);
            }

            if (req->body_sent_size >= req->req_body_size) {
                req->state = body_sent;
            }
        }
    }

    req->body_cbs_held = held;
    if (!held) {
        run_body_cbs(req); // can free the request
    }
}

static void close_connection1(tlsuv_http_t *c, const char *src_fn, int src_line) {
    CLT_LOG(VERB, "%s:%d: closing connection", src_fn, src_line);
    if (c->conn_timer) {
        uv_timer_stop(c->conn_timer);
    }

    if (c->connect_req) {
        const tlsuv_connector_t *connector = c->connector ? c->connector : tlsuv_global_connector();
        connector->cancel(c->connect_req);
        c->connect_req = NULL;
    }

    if (c->tr) {
        uv_handle_t *tr = c->tr;
        c->tr = NULL;
        tr->data = NULL;
        c->tr_close(tr, (uv_close_cb) tlsuv__free);
    }

    // the links exist only between make_links() and their close: closing before the src
    // connected (or twice) would close a link that was never initialized
    if (c->src && c->http_link.parent != NULL) {
        uv_link_close((uv_link_t *) &c->http_link, link_close_cb);
    }
    c->connected = Disconnected;
    safe_continue(c);
}

static void idle_timeout(uv_timer_t *t) {
    tlsuv_http_t *c = t->data;
    CLT_LOG(VERB, "idle timeout triggered timer[%p]", t);
    close_connection(c);
}

static void process_requests(uv_idle_t *ar) {
    tlsuv_http_t *c = ar->data;

    // the processing will reset it via safe_continue if needed
    uv_idle_stop(ar);

    if (c->active == NULL && !STAILQ_EMPTY(&c->requests)) {
        c->active = STAILQ_FIRST(&c->requests);
        STAILQ_REMOVE_HEAD(&c->requests, _next);

        // if not keepalive close connection before next request
        if (!c->keepalive) {
            close_connection(c);
        }
        if (c->active) {
            CLT_LOG(VERB, "starting request[%s]", c->active->path);
        }
    }

    if (c->active == NULL) {
        if (c->connected == Connected && c->idle_time >= 0) {
            CLT_LOG(VERB, "no more requests, scheduling idle(%ld) close", c->idle_time);
            uv_timer_start(c->conn_timer, idle_timeout, c->idle_time, 0);
        }
        uv_unref((uv_handle_t *) &c->proc);
        return;
    }

    if (c->connected == Disconnected) {
        assert(c->tr == NULL);
        assert(c->connect_req == NULL);

        c->connected = Connecting;
        CLT_LOG(VERB, "client not connected, starting connect sequence timeout[%ld]", c->connect_timeout);
        if (c->connect_timeout > 0) {
            uv_timer_start(c->conn_timer, src_connect_timeout, c->connect_timeout, 0);
        }
        if (c->src) {
            int rc = c->src->connect(c->src, c->host, c->port, src_connect_cb, c);
            if (rc != 0) {
                src_connect_cb(c->src, rc, c);
            }
        } else {
            CLT_LOG(VERB, "staring connect");
            const tlsuv_connector_t *connector = c->connector ? c->connector : tlsuv_global_connector();
            c->connect_req = connector->connect(c->proc.loop, connector, c->host, c->port, NULL, tr_connect_cb, c);
        }
    } else if (c->connected == Connected) {
        CLT_LOG(VERB, "client connected, processing request[%s] state[%d]", c->active->path, c->active->state);
        if (c->active->state < headers_sent) {
            CLT_LOG(VERB, "sending request[%s] headers", c->active->path);
            start_req_timer(c);
            uv_buf_t req;
            req.base = tlsuv__malloc(8196);
            ssize_t header_len = http_req_write(c->active, req.base, 8196);
            if (header_len == UV_ENOMEM) {
                tlsuv__free(req.base);
                fail_active_request(c, (int)header_len, "request header too big");
                safe_continue(c);
                return;
            } else {
                req.len = header_len;
                CLT_LOG(TRACE, "writing request >>> %.*s", (int) req.len, req.base);
                clt_write(c, &req, req_write_cb, req.base);
                c->active->state = headers_sent;
            }
        }

        // send body
        if (c->active->state < body_sent) {
            CLT_LOG(VERB, "sending request[%s] body", c->active->path);
            send_body(c->active);
        }
    }
}

static void on_clt_close(uv_handle_t *h) {
    tlsuv_http_t *clt = h->data;
    clt->proc_closed = true;
    finish_close(clt);
}

// Like a libuv handle, the client calls its close callback last: once its handle is closed and its last request is
// freed, after the callbacks of the body chunks still being written when it was closed.
static void finish_close(tlsuv_http_t *clt) {
    if (!clt->proc_closed || clt->live_reqs > 0) {
        return;
    }
    // the close ended every request, and a closing client takes no new ones
    assert(clt->active == NULL && STAILQ_EMPTY(&clt->requests));
    free_http(clt);
    if (clt->close_cb) {
        clt->close_cb(clt);
    }
}

int tlsuv_http_close(tlsuv_http_t *clt, tlsuv_http_close_cb close_cb) {
    // a second close would close the handle twice
    if (clt->proc.type != UV_IDLE || clt_closing(clt)) {
        return UV_EINVAL;
    }

    if (clt->conn_timer) {
        uv_close((uv_handle_t *) clt->conn_timer, (uv_close_cb) tlsuv__free);
        clt->conn_timer = NULL;
    }

    uv_ref((uv_handle_t *) &clt->proc);
    clt->close_cb = close_cb;
    uv_close((uv_handle_t *) &clt->proc, on_clt_close);
    fail_all_requests(clt, UV_ECANCELED, uv_strerror(UV_ECANCELED));
    close_connection(clt);

    free_engine(clt);
    clt->tls = NULL;
    return 0;
}

static void http_set_prefix(tlsuv_http_t *clt, const char *pfx, size_t pfx_len) {
    if (clt->prefix) {
        tlsuv__free(clt->prefix);
        clt->prefix = NULL;
    }
    if (pfx == NULL)
        return;

    // drop extra leading slashes
    while(pfx_len > 0 && pfx[0] == '/') {
        pfx_len--;
        pfx++;
    }

    if (pfx && pfx_len > 0) {
        clt->prefix = tlsuv__calloc(1, pfx_len + 2);
        snprintf(clt->prefix, pfx_len + 2, "/%.*s",
                 (int)pfx_len, pfx
                 );
    }
}

int tlsuv_http_set_url(tlsuv_http_t *clt, const char *url) {
    if (clt_closing(clt)) return UV_EINVAL;

    struct tlsuv_url_s u;

    if (tlsuv_parse_url(&u, url) != 0) {
        UM_LOG(ERR, "invalid URL[%s]", url);
        return UV_EINVAL;
    }

    if (u.scheme == NULL) {
        UM_LOG(ERR, "invalid URL: no scheme");
        return UV_EINVAL;
    }

    if (u.hostname == NULL) {
        UM_LOG(ERR, "invalid URL: no host");
        return UV_EINVAL;
    }

    uint16_t port;
    if (strncasecmp("http", u.scheme, u.scheme_len) == 0) {
        port = 80;
    } else if (strncasecmp("https", u.scheme, u.scheme_len) == 0) {
        port = 443;
        clt->ssl = true;
    } else {
        UM_LOG(ERR, "scheme(%.*s) is not supported", (int)u.scheme_len, u.scheme);
        return UV_EINVAL;
    }

    if (clt->host) {
        clt->host_change = true;
        tlsuv__free(clt->host);
    }
    set_http_header(&clt->headers, "Host", NULL);

    clt->host = tlsuv__strndup(u.hostname, u.hostname_len);
    if (u.port != 0) {
        port = u.port;
    }
    char *host_hdr = http_host_header(clt->host, u.port);
    tlsuv_http_header(clt, "Host", host_hdr);
    tlsuv__free(host_hdr);

    snprintf(clt->port, sizeof(clt->port), "%d", port);

    if (u.path != NULL) {
        http_set_prefix(clt, u.path, u.path_len);
    }
    return 0;
}

int tlsuv_http_init_with_src(uv_loop_t *l, tlsuv_http_t *clt, const char *url, tlsuv_src_t *src) {
    void *data = clt->data; // callers may set it before init, as libuv allows
    memset(clt, 0, sizeof(*clt));
    clt->data = data;
    STAILQ_INIT(&clt->requests);
    LIST_INIT(&clt->headers);
    clt->src = src;

    int rc = tlsuv_http_set_url(clt, url);
    if (rc != 0) {
        return rc;
    }

    clt->keepalive = true;
    clt->connect_timeout = 0;
    clt->request_timeout = 0;
    clt->idle_time = DEFAULT_IDLE_TIMEOUT;
    clt->conn_timer = tlsuv__calloc(1, sizeof(uv_timer_t));
    uv_timer_init(l, clt->conn_timer);
    uv_unref((uv_handle_t *) clt->conn_timer);
    clt->conn_timer->data = clt;

    tlsuv_http_header(clt, "Connection", "keep-alive");
    tlsuv_http_header(clt, "User-Agent", TLSUV_DEFAULT_UA);
    if (um_available_encoding() != NULL) {
        tlsuv_http_header(clt, "Accept-Encoding", um_available_encoding());
    }

    uv_idle_init(l, &clt->proc);
    clt->proc.data = clt;
    uv_unref((uv_handle_t *) &clt->proc);

    return 0;
}

int tlsuv_http_set_path_prefix(tlsuv_http_t *clt, const char *prefix) {
    if (clt_closing(clt)) return UV_EINVAL;

    http_set_prefix(clt, prefix, prefix ? strlen(prefix) : 0);
    return 0;
}

int tlsuv_http_init(uv_loop_t *l, tlsuv_http_t *clt, const char *url) {
    return tlsuv_http_init_with_src(l, clt, url, NULL);
}

int tlsuv_http_connect_timeout(tlsuv_http_t *clt, long millis) {
    if (clt_closing(clt)) return UV_EINVAL;

    clt->connect_timeout = millis;
    return 0;
}

int tlsuv_http_request_timeout(tlsuv_http_t* clt, long millis) {
    if (clt_closing(clt)) return UV_EINVAL;

    clt->request_timeout = millis;
    return 0;
}

int tlsuv_http_req_timeout(tlsuv_http_req_t* req, long millis) {
    if (req == NULL) return UV_EINVAL;
    req->timeout = millis;

    // only re-arm if the shared timer is already running the request timeout for this request.
    // while connecting the timer belongs to the connect timeout, and the request timer is armed
    // with the new value when the request is sent out
    tlsuv_http_t* clt = req->client;
    if (clt && clt->active == req && clt->conn_timer &&
        clt->conn_timer->timer_cb == request_timeout) {
        stop_req_timer(clt);
        start_req_timer(clt);
    }
    return 0;
}

int tlsuv_http_idle_keepalive(tlsuv_http_t *clt, long millis) {
    if (clt_closing(clt)) return UV_EINVAL;

    clt->keepalive = true;
    clt->idle_time = millis;
    return 0;
}

int tlsuv_http_set_ssl(tlsuv_http_t *clt, tls_context *tls) {
    if (clt_closing(clt)) return UV_EINVAL;

    clt->tls = tls;
    return 0;
}

int tlsuv_http_set_connector(tlsuv_http_t *clt, const tlsuv_connector_t *connector) {
    if (clt->src || clt_closing(clt)) {
        return UV_EINVAL;
    }

    clt->connector = connector;
    return 0;
}

tlsuv_http_req_t *tlsuv_http_req(tlsuv_http_t *clt, const char *method, const char *path, tlsuv_http_resp_cb resp_cb, void *ctx) {
    // a zeroed client, or one whose init failed, has no handle to run requests on
    if (clt->proc.type != UV_IDLE || clt_closing(clt)) {
        return NULL;
    }

    tlsuv_http_req_t *r = tlsuv__calloc(1, sizeof(tlsuv_http_req_t));
    http_req_init(r, method, path);

    r->client = clt;
    clt->live_reqs++;
    r->timeout = clt->request_timeout;
    r->resp_cb = resp_cb;
    r->data = ctx;

    // copy client headers
    tlsuv_http_hdr *h;
    LIST_FOREACH(h, &clt->headers, _next) {
        set_http_header(&r->req_headers, h->name, h->value);
    }

    STAILQ_INSERT_TAIL(&clt->requests, r, _next);
    if (clt->conn_timer != NULL && clt->conn_timer->timer_cb == idle_timeout) {
        uv_timer_stop(clt->conn_timer);
    }
    uv_ref((uv_handle_t *) &clt->proc);
    safe_continue(clt);

    return r;
}

int tlsuv_http_cancel_all(tlsuv_http_t *clt) {
    if (clt_closing(clt)) return UV_EINVAL;

    fail_all_requests(clt, UV_ECANCELED, uv_strerror(UV_ECANCELED));
    close_connection(clt);
    return 0;
}

int tlsuv_http_req_cancel(tlsuv_http_t *clt, tlsuv_http_req_t *req) {
    if (req == NULL) return UV_EINVAL;
    return http_req_cancel_err(clt, req, UV_ECANCELED, NULL);
}

int http_req_cancel_err(tlsuv_http_t *clt, tlsuv_http_req_t *req, int error, const char *msg) {

    tlsuv_http_req_t *r = NULL;
    STAILQ_FOREACH(r, &clt->requests, _next) {
        if (r == req) break;
    }

    if (r == req || req == clt->active) { // req is in the queue
        if (req == clt->active && req->state == completed) {
            // its last callback is being delivered: there is nothing left to cancel
            return 0;
        }
        if (req == clt->active) {
            stop_req_timer(clt);
            clt->active = NULL;
            // since active request is being canceled we don't want to consume what's left on the wire for it
            // and need to close connection
            close_connection(clt);
        } else {
            STAILQ_REMOVE(&clt->requests, req, tlsuv_http_req_s, _next);
        }

        req->resp_ended = true;

        // once the headers are received the response keeps its status, the error goes to the body callback
        if (req->state < headers_received) {
            req->resp.code = error;
            const char *status = msg ? msg : uv_strerror(error);
            http_resp_set_status(&req->resp, status, strlen(status));
        }
        clear_req_body(req, error);

        if (req->state < headers_received && req->resp_cb) { // resp_cb has not been called yet
            req->resp_cb(&req->resp, req->data);
            req->resp_cb = NULL;
        } else if (req->resp.body_cb) {
            req->resp.body_cb(req, NULL, error);
        }

        release_req(req);
        return 0;
    } else {
        return UV_EINVAL;
    }
}


int tlsuv_http_header(tlsuv_http_t *clt, const char *name, const char *value) {
    if (clt_closing(clt)) return UV_EINVAL;

    set_http_header(&clt->headers, name, value);
    return 0;
}

int tlsuv_http_req_header(tlsuv_http_req_t *req, const char *name, const char *value) {
    if (req == NULL) return UV_EINVAL;
    if (strcasecmp(name, "transfer-encoding") == 0 &&
        strcmp(value, "chunked") == 0) {

        // Content-Length was set already
        if (req->req_body_size != -1) {
            return UV_EINVAL;
        }

        req->req_chunked = true;
    }

    if (strcasecmp(name, "Content-Length") == 0) {
        // Transfer-Encoding: chunked was set already
        if (req->req_chunked) {
            return UV_EINVAL;
        }
        req->req_body_size = strtol(value, NULL, 10);
        req->req_chunked = false;
    }

    set_http_header(&req->req_headers, name, value);
    return 0;
}

// the end marker is always the last chunk, nothing is queued behind it
static bool end_queued(const tlsuv_http_req_t *req) {
    const struct body_chunk_s *last = req->req_body;
    while (last != NULL && last->next != NULL) {
        last = last->next;
    }
    return last != NULL && last->end;
}

void tlsuv_http_req_end(tlsuv_http_req_t *req) {
    if (req != NULL && req->req_chunked) {
        // the body ends once: ignore a repeated call, one that comes after the body was sent,
        // and one for a request whose response is over
        if (req->released || req->resp_ended || req->state > headers_sent || end_queued(req)) {
            return;
        }

        struct body_chunk_s *chunk = tlsuv__calloc(1, sizeof(struct body_chunk_s));

        chunk->len = 0;
        chunk->end = true;
        chunk->next = NULL;
        chunk->req = req;

        if (req->req_body == NULL) {
            req->req_body = chunk;
        }
        else {
            struct body_chunk_s *prev = req->req_body;
            while (prev->next != NULL) {
                prev = prev->next;
            }

            prev->next = chunk;
        }

        safe_continue(req->client);
    }
}

int tlsuv_http_req_data(tlsuv_http_req_t *req, const char *body, size_t bodylen, tlsuv_http_body_cb cb) {
    if (req == NULL) return UV_EINVAL;
    if (strcmp(req->method, "POST") != 0 &&
        strcmp(req->method, "PUT") != 0 &&
        strcmp(req->method, "PATCH") != 0 &&
        strcmp(req->method, "DELETE") != 0) {
        return UV_EINVAL;
    }

    // the response is over (complete, failed or cancelled): the request only waits for the callbacks of its chunks
    if (req->released || req->resp_ended || req->state > headers_sent || end_queued(req)) {
        return UV_EINVAL;
    }

    struct body_chunk_s *chunk = tlsuv__calloc(1, sizeof(struct body_chunk_s));
    chunk->chunk = (char*)body;
    chunk->len = bodylen;
    chunk->cb = cb;
    chunk->next = NULL;
    chunk->req = req;

    if (req->req_body == NULL) {
        req->req_body = chunk;
    }
    else {
        struct body_chunk_s *prev = req->req_body;
        while (prev->next != NULL) {
            prev = prev->next;
        }

        prev->next = chunk;
    }

    safe_continue(req->client);
    return 0;
}

static void free_http(tlsuv_http_t *clt) {
    free_hdr_list(&clt->headers);
    tlsuv__free(clt->host);
    if (clt->prefix) tlsuv__free(clt->prefix);

    if (clt->src) {
        tlsuv_tls_link_free(&clt->tls_link);
    }
}

