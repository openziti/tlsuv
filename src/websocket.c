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

#include "tlsuv/websocket.h"

#include <assert.h>

#include "alloc.h"
#include "http_req.h"
#include "portable_endian.h"
#include "um_debug.h"
#include "win32_compat.h"

#include <string.h>
#include <tlsuv/http.h>

#include "util.h"
#include "tlsuv/tlsuv.h"
static const char *DEFAULT_PATH = "/";

#define WS_FIN 0x80U
#define WS_OP_BITS 0xFU
#define WS_MASK 0x80U

enum OpCode {
    OpCode_TXT = 0x1U,
    OpCode_BIN = 0x2U,
    OpCode_Close = 0x8U,
    OpCode_Ping = 0x9U,
    OpCode_Pong = 0xAU
};

typedef struct ws_write_s {
    uv_write_t r;
    uv_write_t *uv_req;
    bool returned;  // the transport's write call has returned
    bool completed; // the transport called back before that
    int status;
} ws_write_t;

static void ws_write_done(tlsuv_websocket_t *ws, ws_write_t *ws_wreq, int status);

extern tls_context *get_default_tls(void);

static void src_connect_cb(tlsuv_src_t *sl, int status, void *connect_ctx);
static void ws_read_cb(uv_link_t* link,
                                ssize_t nread,
                                const uv_buf_t* buf);
static void ws_write_cb(uv_link_t *l, int nwrote, void *data);
static void send_pong(tlsuv_websocket_t* ws, const char* ping_data, size_t len);
static void tls_hs_cb(tls_link_t *tls, int status);

static int ws_read_start(uv_link_t *l);
static void ws_tr_write_cb(uv_write_t *req, int status);
void ws_process_read(tlsuv_websocket_t *ws, ssize_t nread, const uv_buf_t *buf);

static const uv_link_methods_t ws_methods = {
        .close = uv_link_default_close,
        .read_start = ws_read_start,
        .write = uv_link_default_write,
        .alloc_cb_override = uv_link_default_alloc_cb_override,
        .read_cb_override = ws_read_cb
};


int tlsuv_websocket_init_with_src(uv_loop_t *loop, tlsuv_websocket_t *ws, tlsuv_src_t *src) {
    void *data = ws->data; // callers may set it before init, as libuv allows
    memset(ws, 0, sizeof(tlsuv_websocket_t));
    ws->data = data;
    ws->loop = loop;
    ws->type = UV_IDLE;
    ws->src = src;
    if (src != NULL) {
        // tlsuv_websocket_close() closes the link whether or not the source ever connected
        uv_link_init(&ws->ws_link, &ws_methods);
        ws->ws_link.data = ws;
    }
    ws->req = tlsuv__calloc(1, sizeof(tlsuv_http_req_t));

    char randbuf[24];
    uv_random(NULL, NULL, randbuf, sizeof(randbuf), 0, NULL);
    char key[25];
    for (int i = 0; i < 22; i++) {
        int v = randbuf[i] & 0x3f;
        if (v < 26) {
            key[i] = (char)('A' + v);
        } else if (v < 52) {
            key[i] = (char)('a' + v - 26);
        } else if (v < 62) {
            key[i] = (char)('a' + v - 52);
        } else if (v == 62){
            key[i] = '+';
        } else {
            key[i] = '/';
        }
    }
    key[22] = '=';
    key[23] = '=';
    key[24] = 0;
    set_http_header(&ws->req->req_headers, "Upgrade", "websocket");
    set_http_header(&ws->req->req_headers, "Connection", "Upgrade");
    set_http_header(&ws->req->req_headers, "Sec-WebSocket-Key", key);
    set_http_header(&ws->req->req_headers, "Sec-WebSocket-Version", "13");

    return 0;
}

int tlsuv_websocket_init(uv_loop_t *loop, tlsuv_websocket_t *ws) {
    return tlsuv_websocket_init_with_src(loop, ws, NULL);
}

void tlsuv_websocket_set_header(tlsuv_websocket_t *ws, const char *name, const char *value) {
    set_http_header(&ws->req->req_headers, name, value);
}

static void ws_write_end(tlsuv_websocket_t *ws, ws_write_t *ws_wreq, int status, bool call_back) {
    // the link of a websocket that is closed already has no websocket
    if (status < 0 && ws != NULL) {
        ws->closed = true;
    }
    uv_write_t *wr = ws_wreq->uv_req;
    tlsuv__free(ws_wreq->r.data);
    tlsuv__free(ws_wreq);
    if (wr && call_back) {
        wr->cb(wr, status);
    }
}

// Like uv_write(): a write that fails at once returns the error, and its callback is not called. That includes a
// failure the transport reports by calling back from inside its write call (whether or not it also returns it).
static int ws_write_returned(tlsuv_websocket_t *ws, ws_write_t *ws_wreq, int rc) {
    ws_wreq->returned = true;
    if (ws_wreq->completed && rc < 0) {
        UM_LOG(WARN, "transport called back from a write it failed (%d/%s): the write ends once", rc, uv_strerror(rc));
    }
    if (ws_wreq->completed && rc >= 0) {
        rc = ws_wreq->status < 0 ? ws_wreq->status : 0;
        if (rc == 0) {
            ws_write_end(ws, ws_wreq, 0, true);
            return 0;
        }
    }
    if (rc < 0) {
        UM_LOG(WARN, "write failed: %d/%s", rc, uv_strerror(rc));
        ws_write_end(ws, ws_wreq, rc, false);
    }
    return rc;
}

static void ws_write_done(tlsuv_websocket_t *ws, ws_write_t *ws_wreq, int status) {
    if (!ws_wreq->returned) {
        // called back from inside the write call: ws_write_returned() ends the write once that returns
        ws_wreq->completed = true;
        ws_wreq->status = status;
        return;
    }
    ws_write_end(ws, ws_wreq, status, true);
}

static void ws_tr_write_http_req(tlsuv_websocket_t *ws) {
    uv_buf_t buf;
    buf.base = tlsuv__malloc(8196);
    buf.len = http_req_write(ws->req, buf.base, 8196);

    UM_LOG(VERB, "starting WebSocket handshake(sending %zd bytes)[%.*s]", (size_t)buf.len, (int)buf.len, buf.base);

    ws_write_t *ws_wreq = tlsuv__calloc(1, sizeof(ws_write_t));
    ws_wreq->r.data = buf.base;

    ws_write_returned(ws, ws_wreq, ws->tr_write((uv_write_t*)ws_wreq, ws->tr, &buf, 1, ws_tr_write_cb));
}

static void ws_tr_read_cb(uv_stream_t *t, ssize_t status, const uv_buf_t *b) {
    tlsuv_websocket_t *ws = t->data;
    ws_process_read(ws, status, b);
}

static void ws_alloc(uv_handle_t *s, size_t suggested_size, uv_buf_t *buf) {
    buf->base = tlsuv__malloc(suggested_size);
    buf->len = suggested_size;
}

static void on_tls_connect(uv_connect_t* req, int status){
    tlsuv_websocket_t *ws = (tlsuv_websocket_t*)req->data;
    if (status != 0) {
        uv_connect_t *r = ws->conn_req;
        ws->conn_req = NULL;
        r->cb(r, status);
    } else {
        assert(ws->tr);
        assert(ws->tr_write);
        tlsuv_stream_read_start(ws->tr, ws_alloc, ws_tr_read_cb);
        ws_tr_write_http_req(ws);
    }

    tlsuv__free(req);
}

static int tls_write_shim(uv_write_t *r, tlsuv_stream_t *s, uv_buf_t *b, int c, uv_write_cb cb) {
    return tlsuv_stream_write(r, s, b, cb);
}

static void on_connect(uv_os_sock_t sock, int status, void *connect_ctx) {
    uv_connect_t *req = (uv_connect_t *) connect_ctx;
    tlsuv_websocket_t *ws = (tlsuv_websocket_t *) req->handle;

    ws->connect_req = NULL;

    if (status < 0) {
        UM_LOG(ERR, "connection failed: %s", uv_strerror(status));
        ws->conn_req = NULL;
        req->cb(req, status);
        return;
    }

    if (ws->tls != NULL) {
        tlsuv_stream_t *s = tlsuv__calloc(1, sizeof(tlsuv_stream_t));
        tlsuv_stream_init(ws->loop, s, ws->tls);
        s->data = ws;
        tlsuv_stream_set_hostname(s, ws->host);

        uv_connect_t *conn_req = tlsuv__calloc(1, sizeof(*conn_req));
        conn_req->data = ws;
        ws->tr = s;
        ws->tr_close = (void (*)(void *, uv_close_cb)) tlsuv_stream_close;
        ws->tr_write = (int (*)(uv_write_t *, void *, uv_buf_t *, int, uv_write_cb)) tls_write_shim;
        tlsuv_stream_open(conn_req, s, sock, on_tls_connect);
    } else {
        uv_tcp_t *tcp = tlsuv__calloc(1, sizeof(uv_tcp_t));
        uv_tcp_init(ws->loop, tcp);

        int rc = uv_tcp_open(tcp, sock);
        if (rc == 0) {
            tcp->data = ws;
            ws->tr = tcp;
            ws->tr_close = (void (*)(void *, uv_close_cb)) uv_close;
            ws->tr_write = (int (*)(uv_write_t *, void *, uv_buf_t *, int, uv_write_cb)) uv_write;
            uv_read_start((uv_stream_t*)tcp, ws_alloc, ws_tr_read_cb);
            ws_tr_write_http_req(ws);
        } else {
            ws->conn_req = NULL;
            req->cb(req, rc);
            UM_LOG(ERR, "uv_tcp_open failed: %s", uv_strerror(rc));
            uv_close((uv_handle_t*)tcp, (uv_close_cb)tlsuv__free);
        }
    }
}

int tlsuv_websocket_connect(uv_connect_t *req, tlsuv_websocket_t *ws, const char *url, uv_connect_cb conn_cb, uv_read_cb data_cb) {

    struct tlsuv_url_s u;
    if (tlsuv_parse_url(&u, url) != 0) {
        UM_LOG(ERR, "invalid websocket URL: %s", url);
        return UV_EINVAL;
    }

    bool ssl = false;
    int port;
    char *host;

    if (u.scheme != NULL) {
        if (strncasecmp("ws", u.scheme, u.scheme_len) == 0) {
            port = 80;
        }
        else if (strncasecmp("wss", u.scheme, u.scheme_len) == 0) {
            port = 443;
            ssl = true;
        }
        else {
            UM_LOG(ERR, "scheme(%.*s) is not supported", (int)u.scheme_len, u.scheme);
            return UV_EINVAL;
        }
    }
    else {
        UM_LOG(ERR, "invalid URL: no scheme");
        return UV_EINVAL;
    }

    if (ssl && ws->tls == NULL) {
        tlsuv_websocket_set_tls(ws, get_default_tls());
    }

    if (u.hostname != NULL) {
        host = tlsuv__strndup(u.hostname, u.hostname_len);
    }
    else {
        UM_LOG(ERR, "invalid URL: no host");
        return UV_EINVAL;
    }

    if (u.port != 0) {
        port = u.port;
    }

    char portstr[6];
    snprintf(portstr, sizeof(portstr), "%d", port);

    req->handle = (uv_stream_t *) ws;
    req->cb = conn_cb;
    ws->conn_req = req;

    const char *path = DEFAULT_PATH;
    if (u.path != NULL) {
        path = tlsuv__strndup(u.path, u.path_len);
    }

    http_req_init(ws->req, "GET", path);
    if (path != DEFAULT_PATH) {
        tlsuv__free((char*)path);
    }
    // like the HTTP client, the port goes into the header only if the URL has one
    char *host_hdr = http_host_header(host, u.port);
    set_http_header(&ws->req->req_headers, "host", host_hdr);
    tlsuv__free(host_hdr);

    ws->host = host;
    ws->read_cb = data_cb;
    UM_LOG(DEBG, "connecting to '%s:%d'", host, port);

    if (ws->src) {
        // ws:// has no TLS context, and no TLS link
        if (ws->tls != NULL) {
            tlsuv_tls_link_init(&ws->tls_link, ws->loop, ws->tls->new_engine(ws->tls, host), tls_hs_cb);
        }
        return ws->src->connect(ws->src, host, portstr, src_connect_cb, req);
    }

    const tlsuv_connector_t *c = ws->connector ? ws->connector : tlsuv_global_connector();
    ws->connect_req = c->connect(ws->loop, c, host, portstr, NULL, on_connect, req);
    return 0;
}

int tlsuv_websocket_write(uv_write_t *req, tlsuv_websocket_t *ws, uv_buf_t *buf, uv_write_cb cb) {
    if (ws->closed) {
        return UV_ECONNRESET;
    }
    // before the upgrade completes there is nothing to write to: the write fails, the websocket carries on
    if (!ws->connected) {
        return UV_ENOTCONN;
    }

    UM_LOG(TRACE, "tlsuv_websocket_write(%zd bytes)", buf->len);
    req->cb = cb;
    req->handle = (uv_stream_t *) ws;

    uv_buf_t bufs;
    int headerlen = 6;
    if (buf->len > 125) {
        headerlen += 2;
    }
    if (buf->len > 0xffff) {
        headerlen += 6;
    }
    uint8_t mask[4];
    uv_random(NULL, NULL, mask, sizeof(mask), 0, NULL);
    char *frame = tlsuv__malloc(headerlen + buf->len);

    frame[0] = WS_FIN | OpCode_BIN;
    char *ptr = frame + 1;
    if (buf->len < 126) {
        *ptr++ = WS_MASK | (uint8_t)buf->len;
    } else if (buf->len <= 0xffff) {
        uint16_t v = htobe16(buf->len);
        *ptr++ = WS_MASK | 126U;
        memcpy(frame + 2, &v, sizeof(v));
        ptr += sizeof(v);
    } else {
        uint64_t v = htobe64(buf->len);
        *ptr++ = WS_MASK | 127U;
        memcpy(frame + 2, &v, sizeof(v));
        ptr += sizeof(v);
    }
    memcpy(ptr, mask, sizeof(mask));
    ptr += sizeof(mask);

    for (size_t i = 0; i < buf->len; i++) {
        *((char*)ptr + i) = (char)(mask[i % 4] ^ buf->base[i]);
    }

    bufs.len = headerlen + buf->len;
    bufs.base = frame;

    ws_write_t *ws_wreq = tlsuv__calloc(1, sizeof(ws_write_t));
    ws_wreq->uv_req = req;
    ws_wreq->r.data = frame;

    if (ws->tr) {
        return ws_write_returned(ws, ws_wreq, ws->tr_write((uv_write_t*)ws_wreq, ws->tr, &bufs, 1, ws_tr_write_cb));
    }
    return ws_write_returned(ws, ws_wreq, uv_link_write(&ws->ws_link, &bufs, 1, NULL, ws_write_cb, ws_wreq));
}


static void src_connect_cb(tlsuv_src_t *sl, int status, void *connect_ctx) {
    UM_LOG(DEBG, "connect rc = %d", status);
    uv_connect_t *req = connect_ctx;
    tlsuv_websocket_t *ws = (tlsuv_websocket_t *) req->handle;

    if (status < 0) {
        ws->closed = true;
        req->cb(req, status);
        return;
    }

    ws->conn_req = req;

    if (ws->tls != NULL) {
        ws->tls_link.data = ws;
        uv_link_chain(sl->link, (uv_link_t *) &ws->tls_link);
        uv_link_chain((uv_link_t *) &ws->tls_link, &ws->ws_link);
        uv_link_read_start((uv_link_t *) &ws->tls_link);
    } else {
        uv_link_chain(sl->link, &ws->ws_link);
        uv_link_read_start(&ws->ws_link);
    }
}

static void ws_tr_write_cb(uv_write_t *req, int status) {
    UM_LOG(VERB, "ws_tr_write_cb status = %d", status);
    ws_write_done(req->handle->data, (ws_write_t *) req, status);
}
static void ws_write_cb(uv_link_t *l, int nwrote, void *data) {
    UM_LOG(VERB, "write complete rc = %d", nwrote);
    ws_write_done(l->data, data, nwrote);
}

int ws_read_start(uv_link_t *l) {
    UM_LOG(VERB, "starting ws");
    uv_link_default_read_start(l);

    tlsuv_websocket_t *ws = l->data;
    uv_buf_t buf;
    buf.base = tlsuv__malloc(8196);
    buf.len = http_req_write(ws->req, buf.base, 8196);

    UM_LOG(VERB, "starting WebSocket handshake(sending %zd bytes)[%.*s]", (size_t)buf.len, (int)buf.len, buf.base);

    ws_write_t *ws_wreq = tlsuv__calloc(1, sizeof(ws_write_t));
    ws_wreq->r.data = buf.base;

    return ws_write_returned(ws, ws_wreq, uv_link_propagate_write(l->parent, l, &buf, 1, NULL, ws_write_cb, ws_wreq));
}

void ws_read_cb(uv_link_t *l, ssize_t nread, const uv_buf_t *buf) {
    tlsuv_websocket_t *ws = l->data;
    ws_process_read(ws, nread, buf);
}

static void ws_free_req(tlsuv_websocket_t *ws) {
    http_req_free(ws->req);
    tlsuv__free(ws->req);
    ws->req = NULL;
}

// A failed connect is reported to the app once, and the websocket is closed from then on.
// The failure can be seen more than once: a failed handshake, then the connection closing under it.
// The app may free the websocket in the callback: it is the last thing done with the websocket.
static void ws_connect_failed(tlsuv_websocket_t *ws, int status) {
    uv_connect_t *req = ws->conn_req;
    if (req == NULL) {
        return;
    }
    ws->conn_req = NULL;
    ws->closed = true;
    req->cb(req, status);
}

typedef struct ws_frame_s {
    uint8_t op;
    uint8_t mask[4]; // all zero for a frame that is not masked
    const char *payload;
    size_t len;
} ws_frame_t;

// Parses the frame at the start of `data`, which is all there is: the `avail` bytes that were read.
// The lengths in the frame are the peer's word: it is a frame only if its header and its whole
// payload are within those bytes. Frames that are split across reads are not put together.
static bool ws_parse_frame(const uint8_t *data, size_t avail, ws_frame_t *f) {
    if (avail < 2) {
        return false;
    }

    f->op = data[0] & WS_OP_BITS;
    bool masked = (data[1] & WS_MASK) != 0;
    uint64_t len = data[1] & 0x7fU;
    size_t hdr = 2;
    if (len == 126) {
        uint16_t v;
        if (avail - hdr < sizeof(v)) {
            return false;
        }
        memcpy(&v, data + hdr, sizeof(v));
        len = be16toh(v);
        hdr += sizeof(v);
    } else if (len == 127) {
        uint64_t v;
        if (avail - hdr < sizeof(v)) {
            return false;
        }
        memcpy(&v, data + hdr, sizeof(v));
        len = be64toh(v);
        hdr += sizeof(v);
    }

    if (masked) {
        if (avail - hdr < sizeof(f->mask)) {
            return false;
        }
        memcpy(f->mask, data + hdr, sizeof(f->mask));
        hdr += sizeof(f->mask);
    } else {
        memset(f->mask, 0, sizeof(f->mask));
    }

    if (len > avail - hdr) {
        return false;
    }
    f->payload = (const char *) data + hdr;
    f->len = (size_t) len;
    return true;
}

void ws_process_read(tlsuv_websocket_t *ws, ssize_t nread, const uv_buf_t *buf) {
    UM_LOG(VERB, "ws_read_cb nread = %zd", nread);
    if (nread < 0) {
        ws->closed = true;
        if (ws->conn_req != NULL) {
            // still connecting
            ws_connect_failed(ws, (int)nread);
        } else if (ws->connected) {
            // a websocket that never connected has been reported to the app already
            ws->read_cb((uv_stream_t *) ws, nread, buf);
        }
        return;
    }

    if (ws->conn_req == NULL && !ws->connected) {
        // the connect has failed and the app knows: nothing to parse, nothing to pass on
        tlsuv__free(buf->base);
        return;
    }

    if (ws->closed) {
        // The websocket failed (UV_EPROTO) or the app closed it, and the transport has not stopped
        // yet. The app has been told, and the bytes are not at a frame boundary: drop them.
        tlsuv__free(buf->base);
        return;
    }

    ssize_t processed = 0;
    bool failed = false;
    if (ws->conn_req != NULL) {
        processed = http_req_process(ws->req, buf->base, nread);
        if (processed < 0) {
            UM_LOG(ERR, "failed to parse connect/upgrade response");
            ws_free_req(ws);
            ws_connect_failed(ws, -1);
            failed = true;
        } else {
            UM_LOG(VERB, "processed %zd out of %zd", processed, nread);
            if (ws->req->state == completed) {
                if (ws->req->resp.code == 101) {
                    UM_LOG(VERB, "websocket connected");
                    uv_connect_t *req = ws->conn_req;
                    ws->conn_req = NULL;
                    ws->connected = true;
                    ws_free_req(ws);
                    req->cb(req, 0);
                    if (ws->closed) {
                        // the app closed the websocket from the callback
                        tlsuv__free(buf->base);
                        return;
                    }
                } else {
                    UM_LOG(ERR, "failed to connect to websocket: %s(%d)", ws->req->resp.status, ws->req->resp.code);
                    ws_free_req(ws);
                    ws_connect_failed(ws, -1);
                    failed = true;
                }
            }
        }
    }

    if (failed || processed == nread) {
        tlsuv__free(buf->base);
        return;
    }

    // Every frame in the read, in order.
    const char *end = buf->base + nread;
    const char *pos = buf->base + processed;
    while (pos < end) {
        ws_frame_t frame;
        if (!ws_parse_frame((const uint8_t *) pos, (size_t) (end - pos), &frame)) {
            UM_LOG(ERR, "invalid websocket frame: not all of it is in the %zd bytes read", end - pos);
            // nothing of it is used, and the websocket is of no use after it: the app closes it
            ws->closed = true;
            ws->read_cb((uv_stream_t *) ws, UV_EPROTO, buf);
            break;
        }
        pos = frame.payload + frame.len;

        switch (frame.op) {
            case OpCode_TXT:
            case OpCode_BIN: {
                UM_LOG(TRACE, "got data %zd", frame.len);
                // the payload is unmasked where it is, so that the frames behind it stay as they
                // are, and the app gets a buffer that starts at it
                char *payload = (char *) frame.payload; // the read buffer is the websocket's
                for (size_t i = 0; i < frame.len; i++) {
                    payload[i] ^= (char) frame.mask[i % 4];
                }
                uv_buf_t data = uv_buf_init(payload, (unsigned int) frame.len);
                ws->read_cb((uv_stream_t *) ws, (ssize_t) frame.len, &data);
                break;
            }
            case OpCode_Close:
                UM_LOG(TRACE, "got close");
                ws->read_cb((uv_stream_t *) ws, UV_EOF, buf);
                break;
            case OpCode_Ping:
                UM_LOG(TRACE, "got ping len=%zd", frame.len);
                send_pong(ws, frame.payload, frame.len);
                break;
            case OpCode_Pong:
                UM_LOG(TRACE, "got pong");
                break;
            default:
                UM_LOG(INFO, "got unsupported frame %d", frame.op);
        }

        if (frame.op == OpCode_Close || ws->closed) {
            // Nothing behind a close frame counts. The app may also have closed the websocket from
            // the callback; the close itself is deferred, so ws is still here, and what is left of
            // the read is for a websocket that is closed.
            break;
        }
    }

    tlsuv__free(buf->base);
}

static void send_pong(tlsuv_websocket_t* ws, const char* ping_data, size_t len) {
    UM_LOG(TRACE, "send_pong len=%zd", len);
    if (len > 125) {
        // PONG is a control frame with 125 bytes max payload
        len = 125;
    }
    uint8_t mask[4];
    uv_buf_t buf;
    buf.len = 2 + sizeof(mask) + len;
    buf.base = tlsuv__malloc(buf.len);

    buf.base[0] = WS_FIN | OpCode_Pong;
    buf.base[1] = (char)(WS_MASK | len);

    char *ptr = buf.base + 2;
    uv_random(NULL, NULL, mask, sizeof(mask), 0, NULL);
    memcpy(ptr, mask, sizeof(mask));
    ptr += sizeof(mask);

    if (ping_data != NULL && len > 0) {
        for (size_t i = 0; i < len; i++) {
            *(ptr + i) = (char)(mask[i % 4] ^ *(ping_data + i));
        }
    }

    ws_write_t *ws_wreq = tlsuv__calloc(1, sizeof(ws_write_t));
    ws_wreq->r.data = buf.base;

    if (ws->src) {
        ws_write_returned(ws, ws_wreq, uv_link_write(&ws->ws_link, &buf, 1, NULL, ws_write_cb, ws_wreq));
    } else if (ws->tr) {
        ws_write_returned(ws, ws_wreq, ws->tr_write((uv_write_t*)ws_wreq, ws->tr, &buf, 1, ws_tr_write_cb));
    } else {
        tlsuv__free(buf.base);
        tlsuv__free(ws_wreq);
    }
}

int tlsuv_websocket_ping(tlsuv_websocket_t *ws) {
    if (ws == NULL) {
        return UV_EINVAL;
    }
    if (ws->closed) {
        return UV_ECONNRESET;
    }
    if (!ws->connected) {
        return UV_ENOTCONN;
    }

    UM_LOG(TRACE, "sending ping frame");
    uint8_t mask[4];
    uv_buf_t buf;
    // Ping frame with no payload: FIN + opcode (1 byte), mask bit + len=0 (1 byte), mask (4 bytes)
    buf.len = 2 + sizeof(mask);
    buf.base = tlsuv__malloc(buf.len);
    if (buf.base == NULL) {
        return UV_ENOMEM;
    }

    buf.base[0] = WS_FIN | OpCode_Ping;
    buf.base[1] = (char)(WS_MASK | 0);  // masked, zero-length payload

    char *ptr = buf.base + 2;
    uv_random(NULL, NULL, mask, sizeof(mask), 0, NULL);
    memcpy(ptr, mask, sizeof(mask));

    ws_write_t *ws_wreq = tlsuv__calloc(1, sizeof(ws_write_t));
    if (ws_wreq == NULL) {
        tlsuv__free(buf.base);
        return UV_ENOMEM;
    }
    ws_wreq->r.data = buf.base;

    if (ws->src) {
        return ws_write_returned(ws, ws_wreq, uv_link_write(&ws->ws_link, &buf, 1, NULL, ws_write_cb, ws_wreq));
    }
    if (ws->tr) {
        return ws_write_returned(ws, ws_wreq, ws->tr_write((uv_write_t*)ws_wreq, ws->tr, &buf, 1, ws_tr_write_cb));
    }
    tlsuv__free(buf.base);
    tlsuv__free(ws_wreq);
    return 0;
}

static void on_ws_close(tlsuv_websocket_t *ws) {
    if (ws == NULL) return;

    if (ws->req) {
        http_req_free(ws->req);
        tlsuv__free(ws->req);
        ws->req = NULL;
    }
    if (ws->host) {
        tlsuv__free(ws->host);
        ws->host = NULL;
    }
    if (ws->tls && ws->tls_link.engine) {
        ws->tls_link.engine->free(ws->tls_link.engine);
        ws->tls_link.engine = NULL;
        tlsuv_tls_link_free(&ws->tls_link);
    }

    if (ws->src) {
        ws->src->cancel(ws->src);
        ws->src = NULL;
    }

    if (ws->close_cb) {
        ws->close_cb((uv_handle_t *) ws);
    }
}

static void ws_close_cb(uv_link_t *l) {
    tlsuv_websocket_t *ws = l->data;
    l->data = NULL;

    on_ws_close(ws);
}

static void ws_tr_closed(uv_handle_t *h) {
    tlsuv_websocket_t *ws = h->data;
    tlsuv__free(h);
    on_ws_close(ws);
}

int tlsuv_websocket_close(tlsuv_websocket_t *ws, uv_close_cb cb) {
    ws->closed = true;
    ws->close_cb = cb;

    if (ws->connect_req) {
        UM_LOG(TRACE, "closing ws connect req");
        const tlsuv_connector_t *c = ws->connector ? ws->connector : tlsuv_global_connector();
        tlsuv_connector_req cr = ws->connect_req;
        ws->connect_req = NULL;
        c->cancel(cr);
    }

    if (ws->src != NULL) {
        UM_LOG(TRACE, "closing ws link");
        uv_link_close(&ws->ws_link, ws_close_cb);
        return 0;

    }

    if (ws->tr != NULL) {
        UM_LOG(TRACE, "closing ws transport");
        // the close callback comes with the transport's: the websocket may be in use further up the stack
        void *tr = ws->tr;
        ws->tr = NULL;
        ws->tr_close(tr, ws_tr_closed);
        return 0;
    }
    on_ws_close(ws);
    return 0;
}

void tlsuv_websocket_set_tls(tlsuv_websocket_t *ws, tls_context *ctx) {
    ws->tls = ctx;
}

int tlsuv_websocket_set_connector(tlsuv_websocket_t *ws, const tlsuv_connector_t *connector) {
    if (ws->src) {
        // source is doing connection
        return UV_EINVAL;
    }

    ws->connector = connector;
    return 0;
}

static void tls_hs_cb(tls_link_t *tls, int status) {
    tlsuv_websocket_t *ws = tls->data;
    UM_LOG(DEBG, "tls HS complete %d", status);
    if (status == TLS_HS_COMPLETE) {
        uv_link_read_start(&ws->ws_link);
    } else {
        // a failed handshake is reported more than once (the link has no failed state)
        ws_connect_failed(ws, UV_ECONNABORTED);
    }
}
