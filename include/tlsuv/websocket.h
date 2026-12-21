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

#ifndef TLSUV_WEBSOCKET_H
#define TLSUV_WEBSOCKET_H

#include "http.h"
#include <uv.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct tlsuv_websocket_s tlsuv_websocket_t;

/**
 * @brief Websocket object.
 */
struct tlsuv_websocket_s {
    UV_HANDLE_FIELDS

    char *host;
    tls_context *tls;
    uv_connect_t *conn_req;

    const tlsuv_connector_t *connector;
    tlsuv_connector_req connect_req;

    uv_read_cb read_cb;
    tlsuv_http_req_t *req;

    void *tr; // tlsuv_stream_t | uv_tcp_t
    void (*tr_close)(void *, uv_close_cb);
    int (*tr_write)(uv_write_t *, void *, uv_buf_t *, int, uv_write_cb);

    tlsuv_src_t *src;
    uv_link_t ws_link;
    tls_link_t tls_link;

    bool closed;
    bool connected; // the server accepted the upgrade
};

/**
 * @brief Initialize websocket
 * @param loop loop for execution
 * @param ws websocket object
 * @return error code
 */
int tlsuv_websocket_init(uv_loop_t *loop, tlsuv_websocket_t *ws);

int tlsuv_websocket_init_with_src(uv_loop_t *loop, tlsuv_websocket_t *ws, tlsuv_src_t *src);

/**
 * @brief set #tls_context on the client.
 * @param ws websocket
 * @param ctx TLS context to use for `wss://` connection
 */
void tlsuv_websocket_set_tls(tlsuv_websocket_t *ws, tls_context *ctx);

/**
 * @brief set connector to use for connection.
 * This is only effective if the websocket is using the default source.
 * @param ws websocket
 * @param connector connector to use
 * @return 0 on success, or error code
 */
int tlsuv_websocket_set_connector(tlsuv_websocket_t *ws, const tlsuv_connector_t *connector);

/**
 * @brief set additional headers for initial websocket request
 * @param ws websocket
 * @param name header name
 * @param value header value
 */
void tlsuv_websocket_set_header(tlsuv_websocket_t *ws, const char *name, const char *value);

/**
 * @brief Connect websocket to a service with given URL
 * @param req connect request
 * @param ws websocket
 * @param url address of the websocket server
 * @param conn_cb callback called after websocket is connected, or failed to connect
 * @param data_cb callback called when data is received from the server
 * @return error code
 */
int tlsuv_websocket_connect(uv_connect_t *req, tlsuv_websocket_t *ws, const char *url, uv_connect_cb conn_cb, uv_read_cb data_cb);

/**
 * @brief write data to websocket
 * @param req write request
 * @param ws websocket
 * @param buf data
 * @param cb callback called once, after the write is completed or failed. Like uv_write(), it is not called when
 *        this returns an error.
 * @return 0, or an error, and then `cb` is not called: `UV_ECONNRESET` for a closed websocket, `UV_ENOTCONN`
 *         before it is connected, or the error of a write that failed at once
 */
int tlsuv_websocket_write(uv_write_t *req, tlsuv_websocket_t *ws, uv_buf_t *buf, uv_write_cb cb);

/**
 * @brief send a ping frame to the websocket server
 * @param ws websocket
 * @return 0 on success, error code on failure
 */
int tlsuv_websocket_ping(tlsuv_websocket_t *ws);

/**
 * @brief close websocket
 * @param ws websocket
 * @param cb callback called after close operation completes
 * @return error code
 */
int tlsuv_websocket_close(tlsuv_websocket_t *ws, uv_close_cb cb);

#ifdef __cplusplus
}
#endif

#endif//TLSUV_WEBSOCKET_H
