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

/**
 * @file http.h
 * @brief HTTP client header file
 *
 * @see sample/um-curl.c
 */

#ifndef TLSUV_HTTP_H
#define TLSUV_HTTP_H

#include <tlsuv/config.h>


#include <stdbool.h>
#include "queue.h"
#include "tls_engine.h"

#include "connector.h"

#ifdef TLSUV_HTTP
#include <llhttp.h>
#include <uv_link_t.h>

#include "src_t.h"
#include "tls_link.h"
#endif


#ifdef __cplusplus
extern "C" {
#endif

#ifdef TLSUV_HTTP
/**
 * HTTP Header struct.
 */
typedef struct tlsuv_http_hdr_s {
    char *name;
    char *value;

    LIST_ENTRY(tlsuv_http_hdr_s) _next;
} tlsuv_http_hdr;

/**
 * List of HTTP headers
 */
typedef LIST_HEAD(hdr_list, tlsuv_http_hdr_s) um_header_list;

typedef struct tlsuv_http_resp_s tlsuv_http_resp_t;
typedef struct tlsuv_http_req_s tlsuv_http_req_t;
typedef struct tlsuv_http_s tlsuv_http_t;
typedef struct tlsuv_http_inflater_s tlsuv_http_inflater_t;
/**
 * HTTP response callback type.
 */
typedef void (*tlsuv_http_resp_cb)(tlsuv_http_resp_t *resp, void *ctx);

/**
 * HTTP body callback type.
 */
typedef void (*tlsuv_http_body_cb)(tlsuv_http_req_t *req, char *body, ssize_t len);

typedef void (*tlsuv_http_close_cb)(tlsuv_http_t *);
/**
 * @brief State of HTTP request.
 */
typedef enum http_request_state {
    created,
    headers_sent,
    body_sent,
    headers_received,
    completed
} http_request_state;

/**
 * @brief HTTP response object passed into #um_http_resp_cb.
 */
struct tlsuv_http_resp_s {
    tlsuv_http_req_t *req;

    char http_version[8];
    int code;
    char *status;

    char *curr_header;
    um_header_list headers;

    /**
     * @brief callback called with response body data. May be called multiple times.
     *
     * The last call has `len` of `UV_EOF` when the body is complete, or an error code if the request failed after
     * the response headers were received (a response cut short by the server is reported as `UV_ECONNRESET`,
     * as it is by #resp_cb). Then the response keeps the `code` and status it was received with: the error
     * is only in `len`, whether the request failed, timed out or was cancelled.
     */
    tlsuv_http_body_cb body_cb;
    size_t body_bytes;
};

/**
 * HTTP request object.
 *
 */
struct tlsuv_http_req_s {

    struct tlsuv_http_s *client;
    char *method;
    char *path;
    char *query;
    llhttp_t parser;
    enum http_request_state state;
    bool keepalive;
    // internal: llhttp is running on this request (the parser is a part of it), so it can not be released
    bool parsing;
    // internal: the application ended this request from a callback while it was parsing
    bool stopped;
    // internal: body chunks taken off req_body, written or cancelled, waiting for their callback, in order
    void *body_done;
    // internal: the client is done with this request, the last body chunk callback frees it
    bool released;
    // internal: the body chunk callbacks wait: they are being called, or the client is writing the body
    bool body_cbs_held;
    // internal: the response is over (complete, failed or cancelled): the request takes no more body
    bool resp_ended;
    long timeout;

    bool req_chunked;
    ssize_t req_body_size;
    size_t body_sent_size;
    void *req_body;
    um_header_list req_headers;

    /**
     * @brief callback called after server has sent response headers. Called before #body_cb.
     *
     * Called once per request. If the request fails before the headers are received, it is called with
     * the error code in `resp->code` (`UV_ECONNRESET` if the server closed the connection before the response was
     * complete); a failure after that is reported to #body_cb.
     */
    tlsuv_http_resp_cb resp_cb;
    tlsuv_http_inflater_t *inflater;

    /*! request context */
    void *data;

    tlsuv_http_resp_t resp;

    STAILQ_ENTRY(tlsuv_http_req_s) _next;
};

/**
 * @brief HTTP client struct
 */
struct tlsuv_http_s {
    char *host;
    char port[6];
    char *prefix;
    bool host_change;

    bool ssl;
    tls_context *tls;
    tlsuv_engine_t engine;

    um_header_list headers;

    int connected;
    bool keepalive;

    const tlsuv_connector_t *connector;
    tlsuv_connector_req connect_req;

    uv_handle_t *tr; // tlsuv_stream_t | uv_tcp_t
    void (*tr_close)(uv_handle_t *, uv_close_cb);
    int (*tr_write)(uv_write_t *, uv_handle_t *, uv_buf_t *, int, uv_write_cb);

    tlsuv_src_t *src;
    uv_link_t http_link;
    tls_link_t tls_link;

    long connect_timeout;
    long idle_time;
    long request_timeout;
    uv_timer_t *conn_timer;

    uv_idle_t proc;
    tlsuv_http_req_t *active;
    STAILQ_HEAD(req_q, tlsuv_http_req_s) requests;

    void *data;
    tlsuv_http_close_cb close_cb;
    // internal: requests not freed yet; each is freed after its last callback, and close_cb waits for them
    unsigned live_reqs;
    // internal: the client's handle is closed, close_cb comes once its last request is freed
    bool proc_closed;
};

typedef struct tlsuv_http_pair {
    const char *name;
    const char *value;
} tlsuv_http_pair;

/**
 * Initialize HTTP client
 * @param l libuv loop to execute
 * @param clt client struct
 * @param url url to initialize client with. Only scheme, host, port(optional),
 *        path( [tlsuv_http_set_path_prefix] ) are used.
 * @return 0 or error code
 *
 * @see tlsuv_http_set_path_prefix
 * @see tlsuv_http_set_url
 */
int tlsuv_http_init(uv_loop_t *l, tlsuv_http_t *clt, const char *url);

/**
 * @brief Initialize HTTP client with source link
 * 
 * Initialize HTTP client with a source link that will be used in place of TCP link source
 * 
 * @param l libuv loop to execute
 * @param clt client struct
 * @param url url to initialize client with. Only scheme, host, port(optional), path(optional) are used.
 * @param src source link to be used in place of TCP
 * 
 * @return 0 or error code
 *
 * @see tlsuv_http_set_path_prefix
 * @see tlsuv_http_set_url
 */
int tlsuv_http_init_with_src(uv_loop_t *l, tlsuv_http_t *clt, const char *url, tlsuv_src_t *src);


/**
 * change the base URL for the given client.
 *
 * Note: this call leaves current connection intact if it is established.
 * The new host/port will be used the next time connection has to be established.
 *
 * @param clt client struct
 * @param url new base URL
 * @return 0 or error code; `UV_EINVAL` once tlsuv_http_close() was called
 */
 int tlsuv_http_set_url(tlsuv_http_t *clt, const char *url);

/**
 * @brief Set path prefix on the client.
 *
 * Any request going out after this will be re-written to prepend prefix to request path.
 * @param clt
 * @param prefix path prefix, NULL to clear it
 * @return 0, or `UV_EINVAL` once tlsuv_http_close() was called
 */
int tlsuv_http_set_path_prefix(tlsuv_http_t *clt, const char *prefix);

/**
 * \brief Set idle timeout.
 *
 * Sets the length of time client will keep connection open after the last request was processed.
 * Timeout of 0 will cause connection to be closed as soon as the last request in the queue is completed,
 * client will re-establish connection for any consequent requests.
 * Note: this only controls client side of the connection, server side may close it at any time before timeout expires.
 * @param clt
 * @param millis timeout in milliseconds, use -1 to defer to server side closing connection, default is 0
 * @return 0, or `UV_EINVAL` once tlsuv_http_close() was called
 */
int tlsuv_http_idle_keepalive(tlsuv_http_t *clt, long millis);

/**
 * \brief Set connect timeout.
 *
 * Sets the length of time client wait for connection to be established.
 * Timeout of 0 will rely on system level timeout.
 * Note: if timeout is larger than system default it has no practical effect.
 * @param clt
 * @param millis timeout in milliseconds, use 0 to use system level TCP timeout, default is 0
 * @return 0, or `UV_EINVAL` once tlsuv_http_close() was called
 */
int tlsuv_http_connect_timeout(tlsuv_http_t *clt, long millis);

/**
 * \brief Set request timeout.
 *
 * Sets the length of time client will wait for a request to complete.
 * The timeout only applies to the currently active request: it starts when the request
 * becomes active (is sent out on an established connection) and runs until the response
 * is fully received. Requests waiting in the queue are not charged for that time.
 * Establishing the connection is governed separately by tlsuv_http_connect_timeout().
 * A request that times out is failed with `UV_ETIMEDOUT`.
 *
 * Only requests created after this call are affected.
 * @see tlsuv_http_req_timeout
 * @param clt
 * @param millis timeout in milliseconds, use 0 to disable, default is 0.
 *        Any value <= 0 disables the timeout.
 * @return 0, or `UV_EINVAL` once tlsuv_http_close() was called
 */
int tlsuv_http_request_timeout(tlsuv_http_t* clt, long millis);

/**
 * @brief Set #tls_context on the client.
 *
 * Useful if you have custom TLS context (different implementation)
 * or default TLS context configured with custom CA or client certificate.
 * This operation only makes sense if client was initialized with `https` URL.
 * @see tlsuv_http_init()
 * @see tls_context
 * @return 0, or `UV_EINVAL` once tlsuv_http_close() was called
 */
int tlsuv_http_set_ssl(tlsuv_http_t *clt, tls_context *tls);

/**
 * @brief Set a custom connector on the client.
 *
 * The connector will be used to establish connections for HTTP requests.
 * This is useful for scenarios where custom transport is needed (e.g. proxy, Ziti).
 * If a custom connector is set, the client will use the globally set connector.
 * This function must be called before any requests are made.
 *
 * @param clt the client
 * @param connector the connector to use
 * @return 0, or `UV_EINVAL` for a client with a source, or once tlsuv_http_close() was called
 */
int tlsuv_http_set_connector(tlsuv_http_t *clt, const tlsuv_connector_t *connector);

/**
 * @brief Set a header on the client.
 *
 * All requests executed by the client will get that request header.
 * Calling it multiple times with the same name will add another header with the same name.
 * Pass `value==NULL` to unset all values for the given name.
 * @param clt
 * @param name name of the header
 * @param value value
 * @return 0, or `UV_EINVAL` once tlsuv_http_close() was called
 */
int tlsuv_http_header(tlsuv_http_t *clt, const char *name, const char *value);

/**
 * close client and release all resources associate with it
 *
 * Can be called from any callback of a request. A request that is not complete yet is cancelled, see
 * #tlsuv_http_cancel_all. Like a closing libuv handle, the client takes no more calls from then on:
 * tlsuv_http_req() returns NULL, and the other client functions (this one included) return `UV_EINVAL`.
 * @param clt
 * @param close_cb callback called last, after the callbacks of all the client's requests (a body chunk still
 *        being written gets its callback when the connection closes) and after all resources are released.
 *        The client must stay valid until then. May be NULL.
 * @return 0, or `UV_EINVAL` for a client that is not initialized or is closed already
 */
int tlsuv_http_close(tlsuv_http_t *clt, tlsuv_http_close_cb close_cb);

/**
 * Create HTTP request with given client and queue it for execution.
 * Request lifecycle is managed by the client: the request is released after its last callback (the final
 * body callback, or the one that reports a failure or a cancellation), and the pointer must not be used after that.
 * @param clt HTTP client
 * @param method HTTP method
 * @param path request URI (including query)
 * @param resp_cb callback called after server has sent response headers.
 * @param ctx arbitrary data passed back in #resp_cb
 * @return request that should be modified by setting callbacks, headers, etc, or NULL once tlsuv_http_close() was
 *         called, and for a zeroed client or one whose init failed. The functions that take a request accept NULL:
 *         they return `UV_EINVAL`, tlsuv_http_req_end() does nothing.
 */
tlsuv_http_req_t *tlsuv_http_req(tlsuv_http_t *clt, const char *method, const char *path, tlsuv_http_resp_cb resp_cb, void *ctx);

/**
 * Set request header
 * @param req
 * @param name
 * @param value
 * @return o or error code
 */
int tlsuv_http_req_header(tlsuv_http_req_t *req, const char *name, const char *value);

/**
 * Set timeout for this request, overriding the value inherited from the client.
 *
 * @see tlsuv_http_request_timeout
 * @param req
 * @param millis timeout in milliseconds, use 0 to disable.
 *        Any value <= 0 disables the timeout.
 * @return 0 or error code
 */
int tlsuv_http_req_timeout(tlsuv_http_req_t* req, long millis);

/**
 * Write request body. Could be called multiple times.
 *
 * `body` is not copied, it has to stay valid until `cb` is called. `cb` is called once for each chunk, in the
 * order the chunks were given: with the status of the write, or with `UV_ECANCELED` if the request ends before the
 * chunk is sent (it is cancelled or fails, its client is closed, or the response is complete first).
 * A chunk being written when the request ends gets its callback after the request's last response callback. All of
 * them come before the client's close callback (see tlsuv_http_close()). Once the response is over the request
 * takes no more body.
 *
 * An empty chunk (`bodylen` of 0) is allowed: nothing is written for it, and with
 * `Transfer-Encoding: chunked` it does not end the body (use `tlsuv_http_req_end()`), but `cb` is still called.
 *
 * @param req
 * @param body
 * @param bodylen
 * @param cb
 * @return 0 for success, or `UV_EINVAL` if the request method does not take a body,
 *         its body was already sent or ended, or the request was cancelled, failed or completed
 * @see tlsuv_http_req_end
 */
int tlsuv_http_req_data(tlsuv_http_req_t *req, const char *body, size_t bodylen, tlsuv_http_body_cb cb);

/**
 * Convenience method to send a form request. Can only be done once.
 * set request's `Content-Type` to `application/x-www-form-urlencoded`
 * and encodes the form values into the body of the request.
 *
 * Names and values are percent-encoded: every byte except `A-Z a-z 0-9 - . _ ~` is sent as `%XX`.
 * Pass values as they are, a value that is already encoded is encoded again.
 *
 * Form size is limited to 16K encoded bytes. If that size is exceeded UV_ENOMEM is returned
 * and request is cancelled (request callback is called with appropriate error code/message)
 *
 * @param req
 * @param count number of name/value pairs
 * @param pairs name/value pairs
 * @return 0 for success, or error code
 */
int tlsuv_http_req_form(tlsuv_http_req_t *req, size_t count, const tlsuv_http_pair pairs[]);

/**
 * Convenience method to set query parameters on the given request.
 *
 * Names and values are percent-encoded as in `tlsuv_http_req_form()`.
 *
 * Repeated calls will override the query, i.e. only parameters from the last call will be preserved.
 * Call with `count=0` or `params=NULL` to clear previously set parameters
 *
 * @param req
 * @param count number of name/value pairs
 * @param params name/value pairs
 * @return 0 for success, or error code
 */
int tlsuv_http_req_query(tlsuv_http_req_t *req, size_t count, const tlsuv_http_pair params[]);

/**
 * Indicate the end of the request body. Only needed if `Transfer-Encoding` header was set to `chunked`
 *
 * The body ends once: calling it again, or after the body was sent, has no effect.
 * No more data can be added with `tlsuv_http_req_data()` after it.
 * @param req
 */
void tlsuv_http_req_end(tlsuv_http_req_t *req);

/**
 * Cancels provided request
 *
 * Can be called from any callback of the request. Once the request is complete there is nothing left to cancel,
 * so a call from its final body callback does nothing.
 * @param clt client
 * @param req request to be cancelled
 * @return 0, or error code
 */
int tlsuv_http_req_cancel(tlsuv_http_t *clt, tlsuv_http_req_t *req);

/**
 * Cancels all (active and queued) requests for the given client.
 * All pending requests would have their callbacks called with cancellation code.
 * If there is an active request, either resp_cb or body_cb (depending on the state) will be called with cancellation code.
 * Can be called from any callback of a request.
 *
 * @param clt client
 * @return 0, or `UV_EINVAL` once tlsuv_http_close() was called
 */
int tlsuv_http_cancel_all(tlsuv_http_t *clt);

/**
 * @brief return response header
 * @param resp HTTP response
 * @param name header name
 * @return value of the header or NULL
 */
const char *tlsuv_http_resp_header(tlsuv_http_resp_t *resp, const char *name);
#endif /* TLSUV_HTTP */

/**
 * parsed URL
 */
struct tlsuv_url_s {
    const char *scheme;
    size_t scheme_len;
    const char *username;
    size_t username_len;
    const char *password;
    size_t password_len;
    const char *hostname;
    size_t hostname_len;
    uint16_t port;
    const char *path;
    size_t path_len;
    const char *query;
    size_t query_len;
};

/**
 * Zero-copy URL parser. [url] fields point to the parsed [str].
 *
 * An IPv6 literal host must be bracketed in [str] (`http://[::1]:8080/`),
 * and only an IPv6 literal may be. The parsed `hostname` is the address without
 * the brackets (`::1`), so it can be passed to a resolver as is. Callers that
 * format a `Host` header or an authority from it must add the brackets back.
 * A zone id (`[fe80::1%25eth0]`) is accepted and ignored: `hostname` is the address
 * alone, so a link-local address cannot be reached through such a URL.
 * @param url parsed URL structure
 * @param str URL in string form
 * @return 0 on success, -1 on failure
 */
int tlsuv_parse_url(struct tlsuv_url_s *url, const char *str);

#ifdef __cplusplus
}
#endif

#endif//TLSUV_HTTP_H
