// Copyright (c) 2026.  NetFoundry Inc
//
// 	Licensed under the Apache License, Version 2.0 (the "License");
// 	you may not use this file except in compliance with the License.
// 	You may obtain a copy of the License at
//
// 	https://www.apache.org/licenses/LICENSE-2.0
//
// 	Unless required by applicable law or agreed to in writing, software
// 	distributed under the License is distributed on an "AS IS" BASIS,
// 	WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// 	See the License for the specific language governing permissions and
// 	limitations under the License.

#include "alloc.h"
#include "http_req.h"
#include "um_debug.h"
#include "win32_compat.h"
#include <string.h>
#include <ctype.h>
#include "compression.h"

static void free_hdr(tlsuv_http_hdr * hdr);

static int http_message_begin_cb(llhttp_t * parser);
static int http_headers_complete_cb(llhttp_t * p);
static int http_header_field_cb(llhttp_t* parser, const char* f, size_t len);
static int http_header_value_cb(llhttp_t* parser, const char* v, size_t len);
static int http_status_cb(llhttp_t* parser, const char* status, size_t len);
static int http_message_cb(llhttp_t * parser);
static int http_body_cb(llhttp_t* parser, const char* body, size_t len);

static llhttp_settings_t HTTP_PROC = {
    .on_message_begin = http_message_begin_cb,
    .on_header_field = http_header_field_cb,
    .on_header_value = http_header_value_cb,
    .on_headers_complete = http_headers_complete_cb,
    .on_status = http_status_cb,
    .on_message_complete = http_message_cb,
    .on_body = http_body_cb
};

void http_req_init(tlsuv_http_req_t* r, const char* method, const char* path) {
    r->method = tlsuv__strdup(method);
    r->path = path ? tlsuv__strdup(path) : NULL;
    r->req_body = NULL;
    r->req_chunked = false;
    r->req_body_size = -1;
    r->body_sent_size = 0;
    r->state = created;
    r->resp.req = r;

    llhttp_init(&r->parser, HTTP_RESPONSE, &HTTP_PROC);
    r->parser.data = r;
}

void http_resp_set_status(tlsuv_http_resp_t *resp, const char *status, size_t len) {
    // the status can be set more than once for the same request: llhttp reports
    // one for each response it parses, and a request that fails after its
    // headers arrived replaces it with the error message.
    if (resp->status) {
        tlsuv__free(resp->status);
    }
    resp->status = tlsuv__strndup(status, len);
}

void http_req_free(tlsuv_http_req_t* req) {
    if (req == NULL) return;

    free_hdr_list(&req->req_headers);
    free_hdr_list(&req->resp.headers);
    tlsuv__free(req->resp.curr_header);
    if (req->resp.status) {
        tlsuv__free(req->resp.status);
    }
    if (req->inflater) {
        um_free_inflater(req->inflater);
    }
    tlsuv__free(req->query);
    tlsuv__free(req->path);
    tlsuv__free(req->method);
}

static int printable_len(const unsigned char* buf, size_t len) {
    const unsigned char* p = buf;
    while (p - buf < len && (isprint(*p) || isspace(*p))) p++;
    return (int)(p - buf);
}

int http_req_finish(tlsuv_http_req_t* req) {
    if (!llhttp_message_needs_eof(&req->parser)) {
        UM_LOG(WARN, "req[%s %s] does not need EOF", req->method, req->path);
    }

    llhttp_errno_t err = llhttp_finish(&req->parser);
    if (err == HPE_OK)
        return 0;

    UM_LOG(ERR, "failed to process[%s %s]: %s", req->method, req->path, llhttp_errno_name(err));
    return -1;
}

ssize_t http_req_process(tlsuv_http_req_t* req, const char* buf, ssize_t len) {
    UM_LOG(TRACE, "processing %zd bytes\n%.*s", len, printable_len((const unsigned char*)buf, len), buf);
    req->parsing = true;
    llhttp_errno_t err = llhttp_execute(&req->parser, buf, len);
    req->parsing = false;
    ssize_t processed = -1;
    if (req->stopped) {
        // the application ended the request from a callback, the callback that stopped the parser is not an error
        UM_LOG(VERB, "req[%s %s] was stopped while processing", req->method, req->path);
    } else if (err == HPE_OK) {
        processed = len;
        UM_LOG(VERB, "processed %zd of %zd", processed, len);
    } else if (err == HPE_PAUSED_UPGRADE) {
        processed = llhttp_get_error_pos(&req->parser) - buf;
        UM_LOG(VERB, "websocket upgrade: processed %zd out of %zd", processed, len);
        llhttp_resume_after_upgrade(&req->parser);
    } else if (req->state == completed) {
        // the response was complete: an error now is about what follows it, not about this request.
        // The caller reports that, an ERR here would make a successful request look like a failure
        UM_LOG(VERB, "stopped at data after the response[%s %s]: %s", req->method, req->path, llhttp_errno_name(err));
    } else {
        UM_LOG(ERR, "failed to process[%s %s]: %s", req->method, req->path, llhttp_errno_name(err));
    }
    return processed;
}

static void free_hdr(tlsuv_http_hdr* hdr) {
    tlsuv__free(hdr->name);
    tlsuv__free(hdr->value);
    tlsuv__free(hdr);
}

void free_hdr_list(um_header_list* l) {
    tlsuv_http_hdr* h;
    while (!LIST_EMPTY(l)) {
        h = LIST_FIRST(l);
        LIST_REMOVE(h, _next);
        free_hdr(h);
    }
}

// Percent-encodes `str` into `buf`, which gets no terminator: every byte but the unreserved
// characters of RFC 3986 (A-Z a-z 0-9 - . _ ~) becomes %XX, so that a form or query parser can
// only read a value as data. A byte is taken as unsigned, whatever the signedness of char.
//
// returns the number of bytes written, or UV_ENOMEM if `maxlen` is too small
static ssize_t write_url_encoded(char* buf, size_t maxlen, const char* str) {
    static const char hex[] = "0123456789ABCDEF";
    char* p = buf;

#define CHECK_APPEND(ptr, c)  if (ptr - buf < maxlen)  *ptr++ = (c); else return UV_ENOMEM

    for (const unsigned char* s = (const unsigned char*) str; *s != 0; s++) {
        unsigned char c = *s;
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '.' || c == '_' || c == '~') {
            CHECK_APPEND(p, (char) c);
        } else {
            CHECK_APPEND(p, '%');
            CHECK_APPEND(p, hex[c >> 4]);
            CHECK_APPEND(p, hex[c & 0xf]);
        }
    }
#undef CHECK_APPEND
    return p - buf;
}

static void free_body_cb(tlsuv_http_req_t* r, char* body, ssize_t i) {
    tlsuv__free(body);
}

static char* encode_query(size_t count, const tlsuv_http_pair* pairs, size_t* outlen) {
#define MAX_FORM (16 * 1024)
    // the encoded text may fill MAX_FORM bytes, and the terminator comes after it
    char* body = tlsuv__malloc(MAX_FORM + 1);
    if (body == NULL) {
        return NULL;
    }

    size_t len = 0;
    for (int i = 0; i < count; i++) {
        if (len >= MAX_FORM) { goto error; }

        if (i > 0) {
            body[len++] = '&';
        }
        ssize_t l = write_url_encoded(body + len, MAX_FORM - len, pairs[i].name);
        if (l < 0) { goto error; }
        len += l;

        if (len >= MAX_FORM) { goto error; }
        body[len++] = '=';

        l = write_url_encoded(body + len, MAX_FORM - len, pairs[i].value);
        if (l < 0) { goto error; }
        len += l;
    }
    body[len] = '\0';
    if (outlen)
        *outlen = len;
    return body;
error:
    tlsuv__free(body);
    return NULL;
}

int tlsuv_http_req_query(tlsuv_http_req_t* req, size_t count, const tlsuv_http_pair params[]) {
    if (req == NULL) return UV_EINVAL;
    if (req->state > headers_sent) {
        return UV_EINVAL;
    }

    char* query = NULL;

    if (count > 0 && params != NULL) {
        query = encode_query(count, params, NULL);
        if (query == NULL) {
            return UV_EINVAL;
        }
    }

    tlsuv__free(req->query);
    req->query = query;
    return 0;
}

int tlsuv_http_req_form(tlsuv_http_req_t* req, size_t count, const tlsuv_http_pair pairs[]) {
    if (req == NULL) return UV_EINVAL;
    if (strcmp(req->method, "POST") != 0 &&
        strcmp(req->method, "PUT") != 0 &&
        strcmp(req->method, "PATCH") != 0 &&
        strcmp(req->method, "DELETE") != 0) {
        return UV_EINVAL;
    }

    if (count == 0 || pairs == NULL) {
        return UV_EINVAL;
    }

    // the response is over (complete, failed or cancelled): the request only waits for the callbacks of its chunks
    if (req->released || req->resp_ended || req->state > headers_sent) {
        return UV_EINVAL;
    }


    size_t len = 0;
    char* body = encode_query(count, pairs, &len);
    if (body == NULL) {
        http_req_cancel_err(req->client, req, UV_ENOMEM, "form data too big");
        return UV_ENOMEM;
    }

    tlsuv_http_req_header(req, "Content-Type", "application/x-www-form-urlencoded");

    char content_len[16];
    snprintf(content_len, sizeof(content_len), "%zd", len);
    tlsuv_http_req_header(req, "Content-Length", content_len);

    UM_LOG(VERB, "form: %.*s", (int)len, body);
    int rc = tlsuv_http_req_data(req, body, len, free_body_cb);
    tlsuv_http_req_end(req);
    return rc;
}


ssize_t http_req_write(tlsuv_http_req_t* req, char* buf, size_t maxlen) {
    const char* pfx = "/";
    if (req->client && req->client->prefix) {
        pfx = req->client->prefix;
    }

    size_t len = 0;

#define CHECK_APPEND(l, op) do { \
ssize_t a_size = op;             \
if (a_size < 0 || a_size >= maxlen - l) return UV_ENOMEM; \
l += a_size;\
} while(0)

    const char* path = req->path ? req->path : "";
    while (path[0] == SLASH[0]) {
        path++;
    }

    const char* slash = SLASH;
    if (pfx[strlen(pfx) - 1] == SLASH[0] || path[0] == '?' || path[0] == '\0') {
        slash = "";
    }
    CHECK_APPEND(len, snprintf(buf, maxlen - len, "%s %s%s%s",
                     req->method, pfx, slash, path));
    if (req->query) {
        CHECK_APPEND(len, snprintf(buf + len, maxlen - len, "?%s", req->query));
    }
    CHECK_APPEND(len, snprintf(buf + len, maxlen - len, " HTTP/1.1\r\n"));

    if (strcmp(req->method, "POST") == 0 ||
        strcmp(req->method, "PUT") == 0 ||
        strcmp(req->method, "DELETE") == 0 ||
        strcmp(req->method, "PATCH") == 0) {
        if (!req->req_chunked && req->req_body_size == -1) {
            size_t req_len = 0;
            struct body_chunk_s* chunk = req->req_body;
            while (chunk != NULL) {
                req_len += chunk->len;
                chunk = chunk->next;
            }
            req->req_body_size = (ssize_t)req_len;
            char length_str[16];
            snprintf(length_str, sizeof(length_str), "%zd", req_len);
            set_http_header(&req->req_headers, "Content-Length", length_str);
        }
    }

    tlsuv_http_hdr* h;
    LIST_FOREACH(h, &req->req_headers, _next)
    {
        CHECK_APPEND(len, snprintf(buf + len, maxlen - len, "%s: %s\r\n", h->name, h->value));
    }

    CHECK_APPEND(len, snprintf(buf + len, maxlen - len, "\r\n"));
    return (ssize_t)len;
}

void add_http_header(um_header_list* hl, const char* name, const char* value, size_t vallen) {
    tlsuv_http_hdr* h = tlsuv__malloc(sizeof(tlsuv_http_hdr));
    h->name = tlsuv__strdup(name);
    h->value = tlsuv__strndup(value, vallen);
    LIST_INSERT_HEAD(hl, h, _next);
}

void remove_http_header(um_header_list* hl, const char* name) {
    if (LIST_EMPTY(hl)) return;

    tlsuv_http_hdr* h = LIST_FIRST(hl);
    while (h != NULL) {
        tlsuv_http_hdr* n = LIST_NEXT(h, _next);
        if (strcasecmp(h->name, name) == 0) {
            LIST_REMOVE(h, _next);
            free_hdr(h);
        }
        h = n;
    }
}

void set_http_header(um_header_list* hl, const char* name, const char* value) {
    if (value == NULL) {
        remove_http_header(hl, name);
        return;
    }

    tlsuv_http_hdr* h = tlsuv__malloc(sizeof(tlsuv_http_hdr));
    h->name = tlsuv__strdup(name);
    h->value = tlsuv__strdup(value);
    LIST_INSERT_HEAD(hl, h, _next);
}

char *http_host_header(const char *host, uint16_t port) {
    // only an IPv6 literal has a ':' in it, and it is bracketed to tell it from the port
    bool ipv6 = strchr(host, ':') != NULL;
    const char *lb = ipv6 ? "[" : "";
    const char *rb = ipv6 ? "]" : "";

    size_t len = strlen(host) + 2 + 1 + 5 + 1; // brackets, ':', port, '\0'
    char *hdr = tlsuv__malloc(len);
    if (port != 0) {
        snprintf(hdr, len, "%s%s%s:%u", lb, host, rb, (unsigned) port);
    } else {
        snprintf(hdr, len, "%s%s%s", lb, host, rb);
    }
    return hdr;
}

const char* tlsuv_http_resp_header(tlsuv_http_resp_t* resp, const char* name) {
    tlsuv_http_hdr* h;
    LIST_FOREACH(h, &resp->headers, _next)
    {
        if (strcasecmp(h->name, name) == 0) {
            return h->value;
        }
    }
    return NULL;
}

static void inflator_cb(void* ctx, const char* chunk, ssize_t len) {
    tlsuv_http_req_t* req = (tlsuv_http_req_t*)ctx;
    // one inflate call can produce several chunks: none after the application has ended the request
    if (req->resp.body_cb != NULL && !req->stopped) {
        req->resp.body_bytes += len;
        req->resp.body_cb(req, (char*)chunk, len);
    }
}

// a request gets one response: whatever starts another message after it was not asked for.
// Stop parsing before any callback of that message runs; the caller closes the connection.
static int http_message_begin_cb(llhttp_t* parser) {
    tlsuv_http_req_t* req = parser->data;
    llhttp_set_lenient_keep_alive(parser, 0); // set for an interim response only
    return req->state == completed ? HPE_USER : 0;
}

static bool has_header(um_header_list* hl, const char* name) {
    tlsuv_http_hdr* h;
    LIST_FOREACH(h, hl, _next) {
        if (strcasecmp(h->name, name) == 0) return true;
    }
    return false;
}

// an interim response (100 Continue, 103 Early Hints, ...) comes before the final one and is not delivered.
// 101 is not interim: it switches the protocol (websocket upgrade)
static bool is_interim(const llhttp_t* p) {
    return p->status_code >= 100 && p->status_code < 200 && p->status_code != HTTP_STATUS_SWITCHING_PROTOCOLS;
}

static int http_headers_complete_cb(llhttp_t* p) {
    UM_LOG(VERB, "headers complete");

    tlsuv_http_req_t* req = p->data;
    if (is_interim(p)) {
        UM_LOG(VERB, "skipping interim response[%d %s]", p->status_code, req->resp.status);
        // an interim response that is not keep-alive (Connection: close, or HTTP/1.0) would close the parser
        // before the final response: only the final response decides whether the connection stays open
        // (the next message clears this)
        llhttp_set_lenient_keep_alive(p, 1);
        return 1; // no body, go on parsing the next response
    }
    if (p->status_code == HTTP_STATUS_SWITCHING_PROTOCOLS && !has_header(&req->req_headers, "upgrade")) {
        // the server switched to a protocol the request did not ask for: the connection does not speak HTTP anymore
        UM_LOG(ERR, "req[%s %s] got 101 without asking for an upgrade", req->method, req->path);
        return HPE_USER; // fails the request
    }
    req->state = headers_received;

    const char* compression = tlsuv_http_resp_header(&req->resp, "content-encoding");
    if (compression) {
        set_http_header(&req->resp.headers, "content-length", NULL);
        set_http_header(&req->resp.headers, "transfer-encoding", "chunked");
    }
    if (req->resp_cb != NULL) {
        req->resp_cb(&req->resp, req->data);
    }
    if (req->stopped) return HPE_USER; // the application ended the request, nothing more to deliver
    if (compression && req->resp.body_cb) {
        req->inflater = um_get_inflater(compression, inflator_cb, req);
    }
    return 0;
}

static int http_header_field_cb(llhttp_t* parser, const char* f, size_t len) {
    tlsuv_http_req_t* req = parser->data;
    req->resp.curr_header = tlsuv__strndup(f, len);
    return 0;
}

static int http_header_value_cb(llhttp_t* parser, const char* v, size_t len) {
    tlsuv_http_req_t* req = parser->data;

    if (len > 0) {
        if (req->resp.curr_header) {
            add_http_header(&req->resp.headers, req->resp.curr_header, v, len);
        } else {
            UM_LOG(WARN, "Invalid HTTP parsing state, received header value[%.*s] without header name", (int)len, v);
        }
    }
    if (req->resp.curr_header) tlsuv__free(req->resp.curr_header);
    req->resp.curr_header = NULL;
    return 0;
}

static int http_status_cb(llhttp_t* parser, const char* status, size_t len) {
    UM_LOG(VERB, "status = %d %.*s", parser->status_code, (int)len, status);
    tlsuv_http_req_t* r = parser->data;
    r->resp.code = (int)parser->status_code;
    snprintf(r->resp.http_version, sizeof(r->resp.http_version), "%1d.%1d", parser->http_major, parser->http_minor);
    http_resp_set_status(&r->resp, status, len);
    return 0;
}


static int http_message_cb(llhttp_t* parser) {
    UM_LOG(VERB, "message complete");
    tlsuv_http_req_t* r = parser->data;
    if (is_interim(parser)) {
        // keep waiting for the final response, its headers must not mix with the interim ones
        free_hdr_list(&r->resp.headers);
        return 0;
    }
    r->state = completed;
    r->keepalive = llhttp_should_keep_alive(parser);

    if (r->resp.body_cb) {
        if (r->inflater == NULL || um_inflate_state(r->inflater) == 1) {
            r->resp.body_cb(r, NULL, UV_EOF);
        } else {
            UM_LOG(ERR, "incomplete decompression at the end of HTTP message");
            r->resp.body_cb(r, NULL, UV_EINVAL);
        }
    }

    return 0;
}

static int http_body_cb(llhttp_t* parser, const char* body, size_t len) {
    tlsuv_http_req_t* r = parser->data;
    if (r->inflater) {
        um_inflate(r->inflater, body, len);
    } else {
        r->resp.body_bytes += len;
        if (r->resp.body_cb != NULL) {
            r->resp.body_cb(r, (char*)body, (ssize_t)len);
        }
    }
    return r->stopped ? HPE_USER : 0; // the application ended the request, nothing more to deliver
}