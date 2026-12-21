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

#include <assert.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <sys/stat.h>

#include "../alloc.h"
#include "../um_debug.h"

#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/ssl.h>
#include <openssl/crypto.h>

#include "ca_dir.h"
#include "keys.h"

#if __APPLE__
#include <Security/Security.h>
#endif

struct openssl_ctx {
    tls_context api;
    SSL_CTX* ctx;

    // own client/server cert
    EVP_PKEY* pkey;
    X509_STORE* store;

    // explicit CA bundle set with set_ca_bundle(); NULL means none (system store).
    // Kept so server engines can verify client certificates against it only.
    X509_STORE* ca_store;

    int (*cert_verify_f)(const struct tlsuv_certificate_s* cert, void* v_ctx);
    void* verify_ctx;

    // require_fips() was applied. Makes require_fips() idempotent and avoids re-applying the
    // compliance policy, which also resets the min/max protocol versions (see require_fips())
    bool fips_policy;
};

struct openssl_engine {
    struct tlsuv_engine_s api;
    SSL* ssl;
    bool is_server;
    char* alpn;

    // server engines only: ALPN protocol list in wire format. alpn_select_cb
    // hands BoringSSL a pointer into this buffer, so it must outlive the handshake.
    unsigned char* alpn_protocols;
    size_t alpn_protocols_len;

    BIO* bio;
    io_ctx io;
    io_read read_f;
    io_write write_f;

    // client/server key when it lives in the keychain: signing goes through
    // kc_key_method. Holds a reference, it keeps the keychain handle alive.
    EVP_PKEY* kc_pkey;

    unsigned long error;
};

extern const char* tlsuv_get_config_path();

static int is_self_signed(X509 * cert);
static const char* name_str(const X509_NAME* n);
static void init_ssl_context(struct openssl_ctx* c);
static int tls_set_own_cert(tls_context* ctx, tlsuv_private_key_t key,
                            tlsuv_certificate_t cert);

static int set_ca_bundle(tls_context* tls, const char* ca, size_t ca_len);

tlsuv_engine_t new_boringssl_engine(tls_context* ctx, const char* host);
tlsuv_engine_t new_boringssl_server_engine(tls_context* ctx);
static void set_io(tlsuv_engine_t, io_ctx, io_read, io_write);
static void set_io_fd(tlsuv_engine_t, tlsuv_sock_t);
static void set_protocols(tlsuv_engine_t self, const char** protocols, int len);

static tls_handshake_state tls_hs_state(tlsuv_engine_t engine);
static tls_handshake_state
tls_continue_hs(tlsuv_engine_t self);

static const char* tls_get_alpn(tlsuv_engine_t self);

static int tls_write(tlsuv_engine_t self, const char* data, size_t data_len);

static int tls_read(tlsuv_engine_t self, char*, size_t*, size_t);

static int tls_close(tlsuv_engine_t self);

static int tls_reset(tlsuv_engine_t self);

static const char* tls_lib_version();
static enum tls_fips_status tls_fips_status(tls_context* ctx, char* module, size_t modulelen);
static enum tls_fips_status tls_require_fips(tls_context* ctx);
static const char* tls_eng_error(tlsuv_engine_t self);

static void tls_free(tlsuv_engine_t self);
static void tls_free_ctx(tls_context * ctx);

static void tls_set_cert_verify(tls_context * ctx,
                                int (*verify_f)(const struct tlsuv_certificate_s* cert, void* v_ctx),
                                void *v_ctx);

static int parse_pkcs7_certs(tlsuv_certificate_t* chain, const char* pkcs7, size_t pkcs7len);

static int load_cert(tlsuv_certificate_t* cert, const char* buf, size_t buflen);

static int generate_csr(tlsuv_private_key_t key, char** pem, size_t* pemlen, ...);

static void msg_cb(int write_p, int version, int content_type, const void* buf, size_t len, SSL* ssl, void* arg);
static void info_cb(const SSL* s, int where, int ret);

static int tls_set_partial_vfy(tls_context* ctx, int allow);
static int tls_set_min_version(tls_context *ctx, enum tls_version min);

static int alpn_select_cb(SSL* ssl, const uint8_t** out, uint8_t* outlen,
                          const uint8_t* in, unsigned int inlen, void* arg);

static int tls_set_cert_internal(SSL* ssl, X509_STORE* store, EVP_PKEY* pkey);

static int tls_get_peer_cert(tlsuv_engine_t self, tlsuv_certificate_t* cert);

static BIO_METHOD* BIO_s_engine(void);

static tls_context openssl_context_api = {
    .version = tls_lib_version,
    .fips_status = tls_fips_status,
    .set_min_version = tls_set_min_version,
    .require_fips = tls_require_fips,
        .strerror = (const char *(*)(long))tls_error,
    .new_engine = new_boringssl_engine,
    .new_server_engine = new_boringssl_server_engine,
    .free_ctx = tls_free_ctx,
    .set_ca_bundle = set_ca_bundle,
    .set_own_cert = tls_set_own_cert,
    .allow_partial_chain = tls_set_partial_vfy,
    .set_cert_verify = tls_set_cert_verify,
    .parse_pkcs7_certs = parse_pkcs7_certs,
    .generate_key = gen_key,
    .generate_key_ex = gen_key_ex,
    .load_key = load_key,
    // no PKCS11 support in the BoringSSL backend;
    // keychain hooks are set per context, see new_boringssl_ctx()
    .load_cert = load_cert,
    .generate_csr_to_pem = generate_csr,
};


static struct tlsuv_engine_s openssl_engine_api = {
    .set_io = set_io,
    .set_io_fd = set_io_fd,
    .set_protocols = set_protocols,
    .handshake_state = tls_hs_state,
    .handshake = tls_continue_hs,
    .get_alpn = tls_get_alpn,
    .close = tls_close,
    .write = tls_write,
    .read = tls_read,
    .reset = tls_reset,
    .get_peer_cert = tls_get_peer_cert,
    .free = tls_free,
    .strerror = tls_eng_error,
};

int configure_boringssl() {
    // BoringSSL has no OSSL_LIB_CTX/provider concept, so there is no
    // config file to (re)load here.
    return 0;
}

static const char* tls_lib_version() {
    return "BoringSSL";
}

static enum tls_fips_status tls_fips_status(tls_context* ctx, char* module, size_t modulelen) {
    if (module && modulelen > 0) *module = 0;

    // BoringSSL has no runtime switch: FIPS_mode() reports whether the linked
    // libcrypto was built as the BoringCrypto module (BORINGSSL_FIPS)
    if (!FIPS_mode()) {
        return TLS_FIPS_DISABLED;
    }

    if (module && modulelen > 0) {
        // FIPS_version() is 0 unless this is a validated release build
        uint32_t v = FIPS_version();
        if (v) {
            snprintf(module, modulelen, "%s %u", FIPS_module_name(), v);
        } else {
            snprintf(module, modulelen, "%s", FIPS_module_name());
        }
    }

    return TLS_FIPS_ENABLED;
}

static enum tls_fips_status tls_require_fips(tls_context* tls) {
    struct openssl_ctx* c = (struct openssl_ctx*)tls;

    if (!c->fips_policy) {
        // the policy resets the minimum to TLS 1.2: keep a higher one from set_min_version()
        uint16_t min_version = SSL_CTX_get_min_proto_version(c->ctx);
        // BoringSSL's own definition of the approved set (TLS 1.2/1.3, AES-GCM,
        // P-256/P-384, SHA-2 signatures); valid even if not built as BoringCrypto
        if (SSL_CTX_set_compliance_policy(c->ctx, ssl_compliance_policy_fips_202205)) {
            c->fips_policy = true;
            if (min_version > TLS1_2_VERSION) {
                SSL_CTX_set_min_proto_version(c->ctx, min_version);
            }
        } else {
            UM_LOG(ERR, "failed to apply FIPS compliance policy");
            // do not run unrestricted: no protocol version is left to negotiate
            SSL_CTX_set_min_proto_version(c->ctx, TLS1_3_VERSION);
            SSL_CTX_set_max_proto_version(c->ctx, TLS1_2_VERSION);
        }
    }

    return tls_fips_status(tls, NULL, 0);
}

const char* tls_error(unsigned long code) {
    static char err_buf[32];
    if (code == 0) return "no error";

    const char* lib_err = ERR_lib_error_string(code);
    if (lib_err) return lib_err;

    snprintf(err_buf, sizeof(err_buf), "error[%lX]", code);
    return err_buf;
}

static const char* tls_eng_error(tlsuv_engine_t self) {
    struct openssl_engine* e = (struct openssl_engine*)self;
    const char* err = ERR_reason_error_string(e->error);
    return err;
}

tls_context* new_boringssl_ctx(void) {
    OPENSSL_init_ssl(OPENSSL_INIT_SSL_DEFAULT, NULL);

    struct openssl_ctx* c = tlsuv__calloc(1, sizeof(struct openssl_ctx));
    c->api = openssl_context_api;
    // the keychain may be registered by the application (tlsuv_set_keychain()),
    // it has to be in place before the context is created
    if (tlsuv_keychain() != NULL) {
        c->api.generate_keychain_key = gen_keychain_key;
        c->api.load_keychain_key = load_keychain_key;
        c->api.remove_keychain_key = remove_keychain_key;
    }
    init_ssl_context(c);

    return &c->api;
}

int tlsuv__add_ca_dir(X509_STORE* store, const char* dir) {
    if (store == NULL || dir == NULL) {
        return -1;
    }

    // BoringSSL's directory lookup tries both the current and the legacy (MD5) subject hash,
    // and X509_STORE_add_lookup() returns the existing lookup of this kind, so repeating the
    // call for the same store and directory (add_cert_dir() skips duplicates) is harmless.
    X509_LOOKUP* lookup = X509_STORE_add_lookup(store, X509_LOOKUP_hash_dir());
    if (lookup == NULL) {
        UM_LOG(WARN, "failed to set up the CA directory lookup for [%s]", dir);
        return -1;
    }
    if (!X509_LOOKUP_add_dir(lookup, dir, X509_FILETYPE_PEM)) {
        UM_LOG(WARN, "failed to add CA directory [%s]", dir);
        return -1;
    }
    return 0;
}

// returns NULL if the bundle is unusable: unreadable file, or non-empty buffer with no certificates
static X509_STORE* load_certs(const char* buf, size_t buf_len) {
    X509_STORE* certs = X509_STORE_new();
    X509* c;
    bool ok = true;

    // try as file
    struct stat fstat;
    if (stat(buf, &fstat) == 0) {
        if (fstat.st_mode & S_IFREG) {
            if (!X509_STORE_load_locations(certs, buf, NULL)) {
                UM_LOG(ERR, "failed to load certs from [%s]", buf);
                ok = false;
            }
        } else if (fstat.st_mode & S_IFDIR) {
            // BoringSSL does not support directory-based (hashed) CA
            // bundles the way OpenSSL does (no X509_STORE_load_path);
            // callers must supply a file or PEM buffer instead.
            UM_LOG(ERR, "directory-based CA bundle[%s] is not supported with the BoringSSL backend", buf);
            ok = false;
        } else {
            UM_LOG(ERR, "cert bundle[%s] is not a regular file", buf);
            ok = false;
        }
    } else {
        // try as PEM
        BIO* crt_bio = BIO_new_mem_buf(buf, (int)buf_len);
        int count = 0;
        while ((c = PEM_read_bio_X509(crt_bio, NULL, NULL, NULL)) != NULL) {
            int root = is_self_signed(c);
            UM_LOG(VERB, "%s root[%s]",
                   name_str(X509_get_subject_name(c)), root ? "true" : "false");
            X509_STORE_add_cert(certs, c);
            X509_free(c);
            count++;
        }
        BIO_free(crt_bio);
        if (count == 0 && buf_len > 0) {
            UM_LOG(ERR, "no certificates found in CA bundle");
            ok = false;
        }
    }
    if (!ok) {
        X509_STORE_free(certs);
        return NULL;
    }
    return certs;
}

static int load_cert(tlsuv_certificate_t* cert, const char* buf, size_t buflen) {
    X509_STORE* store = load_certs(buf, buflen);
    if (store == NULL) {
        return -1;
    }

    STACK_OF(X509_OBJECT) * certs = X509_STORE_get0_objects(store);
    int count = sk_X509_OBJECT_num(certs);
    if (count == 0) {
        X509_STORE_free(store);
        return -1;
    }

    struct cert_s* crt = tlsuv__calloc(1, sizeof(*crt));
    cert_init(crt);
    crt->cert = store;
    *cert = (tlsuv_certificate_t)crt;
    return 0;
}

static int is_self_signed(X509* cert) {
    X509_NAME* subj = X509_get_subject_name(cert);
    X509_NAME* issuer = X509_get_issuer_name(cert);
    if (X509_NAME_cmp(subj, issuer) != 0) {
        return 0;
    }

    EVP_PKEY* pub = X509_get0_pubkey(cert);
    return X509_verify(cert, pub);
}

static const char* name_str(const X509_NAME* n) {
    static char buf[1024];
    BIO* b = BIO_new(BIO_s_mem());
    X509_NAME_print(b, n, 0);
    BIO_read(b, buf, sizeof(buf));
    BIO_free(b);
    return buf;
}

#if __APPLE__
static int apple_ca_verify(int pre_verify, X509_STORE_CTX* st) {
    CFMutableArrayRef certs = CFArrayCreateMutable(kCFAllocatorDefault, 10, &kCFTypeArrayCallBacks);

    STACK_OF(X509) * chain = X509_STORE_CTX_get1_chain(st);
    for (int i = 0; i < sk_X509_num(chain); i++) {
        X509* x = sk_X509_value(chain, i);
        uint8_t* der = NULL;
        int der_len = i2d_X509(x, &der);
        CFDataRef d = CFDataCreate(kCFAllocatorDefault, der, der_len);
        OPENSSL_free(der);

        SecCertificateRef c = SecCertificateCreateWithData(kCFAllocatorDefault, d);
        CFArrayAppendValue(certs, c);
        CFRelease(d);
        CFRelease(c);
    }
    sk_X509_pop_free(chain, X509_free);

    SecTrustRef trust = NULL;
    SecPolicyRef policy = SecPolicyCreateBasicX509();

    CFErrorRef err = NULL;
    bool result =
        SecTrustCreateWithCertificates(certs, policy, &trust) == errSecSuccess &&
        SecTrustEvaluateWithError(trust, &err);
    if (err) CFRelease(err);
    if (trust) CFRelease(trust);
    CFRelease(policy);
    CFRelease(certs);

    return result;
}
#endif

static int set_ca_bundle(tls_context* tls, const char* ca, size_t ca_len) {
    struct openssl_ctx* c = (struct openssl_ctx*)tls;
    SSL_CTX* ctx = c->ctx;

    // a bad bundle leaves the current one in place
    bool custom = ca != NULL && ca_len > 0;
    X509_STORE* store = NULL;
    if (custom) {
        store = load_certs(ca, ca_len);
        if (store == NULL) {
            return -1;
        }
    }

    // may be called more than once on the same context
    X509_STORE_free(c->ca_store);
    c->ca_store = NULL;

    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    if (custom) {
        // set0 hands our reference to the SSL_CTX: take another one for server engines
        X509_STORE_up_ref(store);
        SSL_CTX_set0_verify_cert_store(ctx, store);
        c->ca_store = store;
    } else {
        // the verify store takes precedence over the cert store the default
        // loader below fills, so drop the one a previous bundle set
        SSL_CTX_set0_verify_cert_store(ctx, NULL);
        // try loading default CA stores
#if __APPLE__
        // Apple deprecated all access to system CA roots store on macOS and iOS(was never available).
        // use native Apple trust verification
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, apple_ca_verify);
#elif defined(ANDROID) || defined(__ANDROID__)
        // Android has no /etc/ssl, the system CAs are in a directory of files named with the
        // legacy (MD5) subject hash: the Conscrypt APEX one if the device has it (root updates
        // go there since Android 14), otherwise /etc/security/cacerts.
        tlsuv__add_ca_dir(SSL_CTX_get_cert_store(ctx), tlsuv__android_ca_dir());
        // The default paths (/etc/ssl) do not exist here, but SSL_CERT_FILE and SSL_CERT_DIR
        // still name extra CAs through them, as they did before the system store was added.
        SSL_CTX_set_default_verify_paths(ctx);
#else
        SSL_CTX_set_default_verify_paths(ctx);
#endif
    }
    return 0;
}

static void init_ssl_context(struct openssl_ctx* c) {
    // a single SSL_CTX serves both roles; the role is fixed per-SSL with
    // SSL_set_connect_state()/SSL_set_accept_state()
    const SSL_METHOD* method = TLS_method();
    SSL_CTX* ctx = SSL_CTX_new(method);
    if (ctx == NULL) {
        ERR_print_errors_fp(stderr);
        UM_LOG(ERR, "FATAL: failed to create SSL_CTX: %s", tls_error(ERR_get_error()));
        abort();
    }
    SSL_CTX_set_app_data(ctx, c);
    c->ctx = ctx;

    // BoringSSL has no per-SSL ALPN select callback. This one is only ever
    // invoked for SSL objects in accept state, and finds the per-engine
    // protocol list through SSL_get_app_data().
    SSL_CTX_set_alpn_select_cb(ctx, alpn_select_cb, NULL);
    // TLS_method() enables the server session cache, but tlsuv implements no
    // session resumption - don't grow a cache nothing reads.
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);

    set_ca_bundle((tls_context*)c, NULL, 0);
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);

    // BoringSSL signs with ECDSA P-521, Ed25519 and ML-DSA but does not accept them from
    // the peer by default: its default verify list, plus those (as the OpenSSL backend does).
    // require_fips() replaces this list with the approved one.
    static const uint16_t verify_algs[] = {
        SSL_SIGN_ECDSA_SECP256R1_SHA256,
        SSL_SIGN_RSA_PSS_RSAE_SHA256,
        SSL_SIGN_RSA_PKCS1_SHA256,
        SSL_SIGN_ECDSA_SECP384R1_SHA384,
        SSL_SIGN_RSA_PSS_RSAE_SHA384,
        SSL_SIGN_RSA_PKCS1_SHA384,
        SSL_SIGN_RSA_PSS_RSAE_SHA512,
        SSL_SIGN_ECDSA_SECP521R1_SHA512,
        SSL_SIGN_RSA_PKCS1_SHA512,
        SSL_SIGN_ED25519,
#if defined(SSL_SIGN_ML_DSA_44) // BoringSSL 2026-08 and later
        SSL_SIGN_ML_DSA_44,
        SSL_SIGN_ML_DSA_65,
        SSL_SIGN_ML_DSA_87,
#endif
        SSL_SIGN_RSA_PKCS1_SHA1,
    };
    if (SSL_CTX_set_verify_algorithm_prefs(ctx, verify_algs, sizeof(verify_algs) / sizeof(verify_algs[0])) != 1) {
        UM_LOG(WARN, "failed to set the accepted signature algorithms: %s", tls_error(ERR_get_error()));
    }

    char* tls_debug = getenv("TLS_DEBUG");
    if (tls_debug) {
        SSL_CTX_set_msg_callback(ctx, msg_cb);
        SSL_CTX_set_info_callback(ctx, info_cb);
    }
}

typedef struct string_int_pair_st {
    const char* name;
    int retval;
} OPT_PAIR, STRINT_PAIR;

typedef struct openssl_ctx openssl_ctx;

static const char* lookup(int val, const STRINT_PAIR* list, const char* def) {
    for (; list->name; ++list)
        if (list->retval == val)
            return list->name;
    return def;
}

static STRINT_PAIR handshakes[] = {
    {", HelloRequest", SSL3_MT_HELLO_REQUEST},
    {", ClientHello", SSL3_MT_CLIENT_HELLO},
    {", ServerHello", SSL3_MT_SERVER_HELLO},
    {", HelloVerifyRequest", DTLS1_MT_HELLO_VERIFY_REQUEST},
    {", NewSessionTicket", SSL3_MT_NEWSESSION_TICKET},
    {", EndOfEarlyData", SSL3_MT_END_OF_EARLY_DATA},
    {", EncryptedExtensions", SSL3_MT_ENCRYPTED_EXTENSIONS},
    {", Certificate", SSL3_MT_CERTIFICATE},
    {", ServerKeyExchange", SSL3_MT_SERVER_KEY_EXCHANGE},
    {", CertificateRequest", SSL3_MT_CERTIFICATE_REQUEST},
    {", ServerHelloDone", SSL3_MT_SERVER_DONE},
    {", CertificateVerify", SSL3_MT_CERTIFICATE_VERIFY},
    {", ClientKeyExchange", SSL3_MT_CLIENT_KEY_EXCHANGE},
    {", Finished", SSL3_MT_FINISHED},
    {", CertificateStatus", SSL3_MT_CERTIFICATE_STATUS},
    {", SupplementalData", SSL3_MT_SUPPLEMENTAL_DATA},
    {", KeyUpdate", SSL3_MT_KEY_UPDATE},
#ifndef OPENSSL_NO_NEXTPROTONEG
    {", NextProto", SSL3_MT_NEXT_PROTO},
#endif
    {", MessageHash", SSL3_MT_MESSAGE_HASH},
    {NULL}
};


static STRINT_PAIR alert_types[] = {
    {" close_notify", 0},
    {" end_of_early_data", 1},
    {" unexpected_message", 10},
    {" bad_record_mac", 20},
    {" decryption_failed", 21},
    {" record_overflow", 22},
    {" decompression_failure", 30},
    {" handshake_failure", 40},
    {" bad_certificate", 42},
    {" unsupported_certificate", 43},
    {" certificate_revoked", 44},
    {" certificate_expired", 45},
    {" certificate_unknown", 46},
    {" illegal_parameter", 47},
    {" unknown_ca", 48},
    {" access_denied", 49},
    {" decode_error", 50},
    {" decrypt_error", 51},
    {" export_restriction", 60},
    {" protocol_version", 70},
    {" insufficient_security", 71},
    {" internal_error", 80},
    {" inappropriate_fallback", 86},
    {" user_canceled", 90},
    {" no_renegotiation", 100},
    {" missing_extension", 109},
    {" unsupported_extension", 110},
    {" certificate_unobtainable", 111},
    {" unrecognized_name", 112},
    {" bad_certificate_status_response", 113},
    {" bad_certificate_hash_value", 114},
    {" unknown_psk_identity", 115},
    {" certificate_required", 116},
    {NULL}
};

static STRINT_PAIR ssl_versions[] = {
    {"SSL 3.0", SSL3_VERSION},
    {"TLS 1.0", TLS1_VERSION},
    {"TLS 1.1", TLS1_1_VERSION},
    {"TLS 1.2", TLS1_2_VERSION},
    {"TLS 1.3", TLS1_3_VERSION},
    {"DTLS 1.0", DTLS1_VERSION},
    {NULL}
};

static void msg_cb(int write_p, int version, int content_type, const void* buf, size_t len, SSL* ssl, void* arg) {
    const char* str_write_p = write_p ? ">>>" : "<<<";

    const char *str_content_type = "", *str_details1 = "", *str_details2 = "";
    const char* str_version = lookup(version, ssl_versions, "???");

    const unsigned char* bp = buf;

    if (version == SSL3_VERSION ||
        version == TLS1_VERSION ||
        version == TLS1_1_VERSION ||
        version == TLS1_2_VERSION ||
        version == TLS1_3_VERSION ||
        version == DTLS1_VERSION) {
        switch (content_type) {
        case 20:
            str_content_type = ", ChangeCipherSpec";
            break;
        case 21:
            str_content_type = ", Alert";
            str_details1 = ", ???";
            if (len == 2) {
                switch (bp[0]) {
                case 1:
                    str_details1 = ", warning";
                    break;
                case 2:
                    str_details1 = ", fatal";
                    break;
                }
                str_details2 = lookup((int)bp[1], alert_types, " ???");
            }
            break;
        case 22:
            str_content_type = ", Handshake";
            str_details1 = "???";
            if (len > 0)
                str_details1 = lookup((int)bp[0], handshakes, "???");
            break;
        case 23:
            str_content_type = ", ApplicationData";
            break;
        }
    } else if (version == 0 && content_type == SSL3_RT_HEADER) {
        str_version = "";
        str_content_type = "TLS Header";
    }

    UM_LOG(TRACE, "%s %s%s [length %04lx]%s%s", str_write_p, str_version,
           str_content_type, (unsigned long)len, str_details1,
           str_details2);
}

void info_cb(const SSL* s, int where, int ret) {
    const char* str;
    int w = where & ~SSL_ST_MASK;

    if (w & SSL_ST_CONNECT)
        str = "SSL_connect";
    else if (w & SSL_ST_ACCEPT)
        str = "SSL_accept";
    else
        str = "undefined";

    if (where & SSL_CB_LOOP) {
        UM_LOG(TRACE, "%s:%s", str, SSL_state_string_long(s));
    } else if (where & SSL_CB_ALERT) {
        str = (where & SSL_CB_READ) ? "read" : "write";
        UM_LOG(VERB, "SSL3 alert %s:%s:%s",
               str,
               SSL_alert_type_string_long(ret),
               SSL_alert_desc_string_long(ret));
    } else if (where & SSL_CB_EXIT) {
        if (ret == 0)
            UM_LOG(VERB, "%s:failed in %s", str, SSL_state_string_long(s));
        else if (ret < 0)
            UM_LOG(VERB, "%s:error in %s", str, SSL_state_string_long(s));
    }
}

tlsuv_engine_t new_boringssl_engine(tls_context* ctx, const char* host) {
    struct openssl_ctx* context = (openssl_ctx*)ctx;

    struct openssl_engine* engine = tlsuv__calloc(1, sizeof(struct openssl_engine));
    engine->api = openssl_engine_api;

    engine->ssl = SSL_new(context->ctx);

    SSL_set_tlsext_host_name(engine->ssl, host);

    // unlike OpenSSL's SSL_set1_host(), BoringSSL's does not auto-detect an
    // IP-address-literal host and match it against iPAddress SANs - it only
    // ever checks dNSName SANs. Detect IP literals and use the IP-specific
    // verify param instead so hostname verification works for both forms.
    // unlike OpenSSL's SSL_set1_host(), BoringSSL's crashes on a NULL
    // hostname instead of treating it as "no check", so guard explicitly.
    if (host != NULL) {
        ASN1_OCTET_STRING* host_ip = a2i_IPADDRESS(host);
        if (host_ip != NULL) {
            ASN1_OCTET_STRING_free(host_ip);
            X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(engine->ssl), host);
        } else {
            SSL_set1_host(engine->ssl, host);
        }
    }

    SSL_set_connect_state(engine->ssl);

    SSL_set_app_data(engine->ssl, engine);

    if (context->pkey != NULL) {
        if (tls_set_cert_internal(engine->ssl, context->store, context->pkey) != 0) {
            UM_LOG(ERR, "failed to set cert/key pair");
        }
    }

    return &engine->api;
}

// subject names of the CA certificates in the given store, for advertising
// acceptable client CAs. Returns NULL when there is nothing to advertise.
static STACK_OF(X509_NAME) *ca_subject_names(X509_STORE* store) {
    STACK_OF(X509_NAME) *names = sk_X509_NAME_new_null();
    STACK_OF(X509_OBJECT) *objs = X509_STORE_get0_objects(store);
    for (size_t i = 0; i < sk_X509_OBJECT_num(objs); i++) {
        X509* x = X509_OBJECT_get0_X509(sk_X509_OBJECT_value(objs, i));
        if (x == NULL || X509_check_ca(x) == 0) continue;

        X509_NAME* n = X509_NAME_dup(X509_get_subject_name(x));
        if (n != NULL && sk_X509_NAME_push(names, n) == 0) {
            X509_NAME_free(n);
        }
    }
    if (sk_X509_NAME_num(names) == 0) {
        sk_X509_NAME_free(names);
        return NULL;
    }
    return names;
}

static void setup_client_auth(struct openssl_ctx* c, SSL* ssl) {
    // Client certificates are only requested when there is something to verify
    // them against: an explicit CA bundle or a verify callback. The system trust
    // store is never used for client certificates.
    if (c->ca_store == NULL && c->cert_verify_f == NULL) {
        SSL_set_verify(ssl, SSL_VERIFY_NONE, NULL);
        return;
    }

    // Once requested, a certificate is required: a client that sends none fails
    // the handshake (same on every backend).
    // SSL_set_verify also replaces any verify callback inherited from the
    // SSL_CTX. That is deliberate: on Apple the context callback is
    // apple_ca_verify, which validates against the *system* trust store - the
    // wrong store for client certificates.
    SSL_set_verify(ssl, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);

    if (c->ca_store != NULL) {
        SSL_set1_verify_cert_store(ssl, c->ca_store);
        // advertise acceptable client CAs so clients can pick a usable identity
        STACK_OF(X509_NAME) *names = ca_subject_names(c->ca_store);
        if (names != NULL) {
            SSL_set_client_CA_list(ssl, names); // takes ownership of the stack
        }
    }
}

tlsuv_engine_t new_boringssl_server_engine(tls_context* ctx) {
    struct openssl_ctx* context = (openssl_ctx*)ctx;

    if (context->pkey == NULL || context->store == NULL) {
        UM_LOG(ERR, "server engine requires server credentials: "
               "call tls_context->set_own_cert() first");
        return NULL;
    }

    struct openssl_engine* engine = tlsuv__calloc(1, sizeof(struct openssl_engine));
    engine->api = openssl_engine_api;
    engine->is_server = true;

    engine->ssl = SSL_new(context->ctx);
    if (engine->ssl == NULL) {
        UM_LOG(ERR, "failed to create SSL: %s", tls_error(ERR_get_error()));
        tlsuv__free(engine);
        return NULL;
    }

    SSL_set_accept_state(engine->ssl);
    SSL_set_app_data(engine->ssl, engine);

    if (tls_set_cert_internal(engine->ssl, context->store, context->pkey) != 0) {
        UM_LOG(ERR, "failed to set server cert/key pair");
        SSL_free(engine->ssl);
        tlsuv__free(engine);
        return NULL;
    }

    setup_client_auth(context, engine->ssl);

    return &engine->api;
}

static void set_io(tlsuv_engine_t self, io_ctx io, io_read rdf, io_write wrtf) {
    struct openssl_engine* e = (struct openssl_engine*)self;
    assert(e->bio == NULL);

#ifdef SSL_OP_IGNORE_UNEXPECTED_EOF
    // treat unexpected EOF like normal TLS shutdown (close notify)
    SSL_set_options(e->ssl, SSL_OP_IGNORE_UNEXPECTED_EOF);
#endif
    e->bio = BIO_new(BIO_s_engine());
    BIO_set_data(e->bio, e);
    BIO_set_init(e->bio, true);
    SSL_set_bio(e->ssl, e->bio, e->bio);

    e->io = io;
    e->read_f = rdf;
    e->write_f = wrtf;
}

static void set_io_fd(tlsuv_engine_t self, tlsuv_sock_t fd) {
    struct openssl_engine* e = (struct openssl_engine*)self;
    assert(e->bio == NULL);

    e->bio = BIO_new_socket((int)fd, false);
    SSL_set_bio(e->ssl, e->bio, e->bio);
}

static void set_protocols(tlsuv_engine_t self, const char** protocols, int len) {
    struct openssl_engine* e = (struct openssl_engine*)self;

    size_t protolen = 0;
    for (int i = 0; i < len; i++) {
        protolen += strlen(protocols[i]) + 1;
    }

    unsigned char* alpn_protocols = tlsuv__malloc(protolen + 1);
    unsigned char* p = alpn_protocols;
    for (int i = 0; i < len; i++) {
        size_t plen = strlen(protocols[i]);
        *p++ = (unsigned char)plen;
        memcpy(p, protocols[i], plen);
        p += plen;
    }
    *p = 0;

    if (e->is_server) {
        // kept for the lifetime of the engine: alpn_select_cb returns a pointer
        // into this buffer and BoringSSL requires it to stay valid
        tlsuv__free(e->alpn_protocols);
        e->alpn_protocols = alpn_protocols;
        e->alpn_protocols_len = protolen;
    } else {
        SSL_set_alpn_protos(e->ssl, alpn_protocols, (unsigned int)protolen);
        tlsuv__free(alpn_protocols);
    }
}

// Selects the first protocol from the server's supported list that the client
// also offered. Deliberately hand-rolled: SSL_select_next_proto() falls back to
// the client's first protocol when there is no overlap, which would negotiate
// something we do not support.
static int alpn_select_cb(SSL* ssl, const uint8_t** out, uint8_t* outlen,
                          const uint8_t* in, unsigned int inlen, void* arg) {
    struct openssl_engine* e = SSL_get_app_data(ssl);
    if (e == NULL || e->alpn_protocols == NULL) {
        return SSL_TLSEXT_ERR_NOACK; // no ALPN configured, proceed without it
    }

    const uint8_t* sp = e->alpn_protocols;
    const uint8_t* s_end = sp + e->alpn_protocols_len;
    while (sp < s_end) {
        uint8_t slen = *sp++;
        if (slen == 0 || sp + slen > s_end) break; // malformed list
        for (const uint8_t* cp = in; cp < in + inlen;) {
            uint8_t clen = *cp++;
            if (clen == 0 || cp + clen > in + inlen) break;
            if (clen == slen && memcmp(cp, sp, slen) == 0) {
                *out = sp; // stable: owned by the engine
                *outlen = slen;
                UM_LOG(VERB, "ALPN selected %.*s", (int)slen, (char*)sp);
                return SSL_TLSEXT_ERR_OK;
            }
            cp += clen;
        }
        sp += slen;
    }

    UM_LOG(VERB, "no mutually supported ALPN protocol");
    return SSL_TLSEXT_ERR_NOACK; // continue without ALPN rather than aborting
}

static int cert_verify_cb(X509_STORE_CTX* certs, void* ctx) {
    struct openssl_ctx* c = ctx;

    X509_STORE* store = X509_STORE_new();
    X509* crt = X509_STORE_CTX_get0_cert(certs);
    X509_STORE_add_cert(store, crt);

    char n[1024];
    X509_NAME_oneline(X509_get_subject_name(crt), n, 1024);
    UM_LOG(VERB, "verifying %s", n);

    int rc = 1;
    struct cert_s cert;
    cert_init(&cert);
    cert.cert = store;
    if (c->cert_verify_f && c->cert_verify_f((const struct tlsuv_certificate_s*)&cert, c->verify_ctx) != 0) {
        UM_LOG(WARN, "verify failed for certificate[%s]", n);
        rc = 0;
    }
    X509_STORE_free(store);
    return rc;
}

int tls_set_partial_vfy(tls_context* ctx, int allow) {
    struct openssl_ctx* c = (struct openssl_ctx*)ctx;
    X509_VERIFY_PARAM* vfy = SSL_CTX_get0_param(c->ctx);
    if (allow) {
        X509_VERIFY_PARAM_set_flags(vfy, X509_V_FLAG_PARTIAL_CHAIN);
    } else {
        X509_VERIFY_PARAM_clear_flags(vfy, X509_V_FLAG_PARTIAL_CHAIN);
    }
    return 0;
}

static int tls_set_min_version(tls_context *ctx, enum tls_version min) {
    struct openssl_ctx *c = (struct openssl_ctx *) ctx;
    int version;
    switch (min) {
        case TLSUV_TLS12: version = TLS1_2_VERSION; break;
        case TLSUV_TLS13: version = TLS1_3_VERSION; break;
        default: return -1;
    }
    return SSL_CTX_set_min_proto_version(c->ctx, version) == 1 ? 0 : -1;
}

static void tls_set_cert_verify(tls_context * ctx,
                                int (*verify_f)(const struct tlsuv_certificate_s* cert, void* v_ctx),
                                void *v_ctx) {
    struct openssl_ctx* c = (struct openssl_ctx*)ctx;
    c->cert_verify_f = verify_f;
    c->verify_ctx = v_ctx;
    SSL_CTX_set_verify(c->ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_cert_verify_callback(c->ctx, cert_verify_cb, c);
}


static void tls_free_ctx(tls_context* ctx) {
    struct openssl_ctx* c = (struct openssl_ctx*)ctx;

    EVP_PKEY_free(c->pkey);
    X509_STORE_free(c->store);
    X509_STORE_free(c->ca_store);
    SSL_CTX_free(c->ctx);
    tlsuv__free(c);
}

static int tls_reset(tlsuv_engine_t self) {
    struct openssl_engine* e = (struct openssl_engine*)self;
    ERR_clear_error();

    e->bio = NULL;

    tlsuv__free(e->alpn);
    e->alpn = NULL;

    if (!SSL_clear(e->ssl)) {
        int err = SSL_get_error(e->ssl, 0);
        UM_LOG(ERR, "error resetting TSL enging: %d(%s)", err, tls_error(err));
        return -1;
    }

    // SSL_clear() is documented to retain the connect/accept state; be explicit
    if (e->is_server) {
        SSL_set_accept_state(e->ssl);
    } else {
        SSL_set_connect_state(e->ssl);
    }

    // the engine's supported ALPN protocols do not change between connections,
    // so e->alpn_protocols is intentionally kept
    return 0;
}

static void tls_free(tlsuv_engine_t self) {
    struct openssl_engine* e = (struct openssl_engine*)self;
    SSL_free(e->ssl);
    EVP_PKEY_free(e->kc_pkey);

    if (e->alpn) {
        tlsuv__free(e->alpn);
    }
    tlsuv__free(e->alpn_protocols);
    tlsuv__free(e);
}


#define SSL_OP_CHECK(op, desc) do{ \
if ((op) != 1) { \
        uint32_t err = ERR_get_error(); \
        UM_LOG(ERR, "failed to " desc ": %d(%s)", err, tls_error(err)); \
        return TLS_ERR; \
    }} while(0)


static enum ssl_private_key_result_t kc_sign(SSL* ssl, uint8_t* out, size_t* out_len, size_t max_out,
                                             uint16_t sigalg, const uint8_t* in, size_t in_len) {
    struct openssl_engine* e = SSL_get_app_data(ssl);
    const EVP_MD* md = SSL_get_signature_algorithm_digest(sigalg);
    if (e == NULL || e->kc_pkey == NULL || md == NULL) {
        UM_LOG(ERR, "keychain key cannot sign with signature algorithm 0x%04x", sigalg);
        return ssl_private_key_failure;
    }

    uint8_t digest[EVP_MAX_MD_SIZE];
    unsigned int digestlen = 0;
    if (EVP_Digest(in, in_len, digest, &digestlen, md, NULL) != 1) {
        return ssl_private_key_failure;
    }

    size_t siglen = max_out;
    int rc = SSL_is_signature_algorithm_rsa_pss(sigalg)
                 ? keychain_sign_digest_pss(e->kc_pkey, md, digest, digestlen, out, &siglen)
                 : keychain_sign_digest(e->kc_pkey, md, digest, digestlen, out, &siglen);
    if (rc != 0) {
        return ssl_private_key_failure;
    }
    *out_len = siglen;
    return ssl_private_key_success;
}

// keychain signing is synchronous, there is nothing to decrypt (RSA key exchange
// is not used in TLS 1.3/ECDHE) and nothing to complete
static enum ssl_private_key_result_t kc_decrypt(SSL* ssl, uint8_t* out, size_t* out_len, size_t max_out,
                                                const uint8_t* in, size_t in_len) {
    return ssl_private_key_failure;
}

static enum ssl_private_key_result_t kc_complete(SSL* ssl, uint8_t* out, size_t* out_len, size_t max_out) {
    return ssl_private_key_failure;
}

static const SSL_PRIVATE_KEY_METHOD kc_key_method = {
    .sign = kc_sign,
    .decrypt = kc_decrypt,
    .complete = kc_complete,
};

// keychain keys only hold the public key in the EVP_PKEY: sign through the keychain
static int set_keychain_key(SSL* ssl, EVP_PKEY* pkey) {
    struct openssl_engine* e = SSL_get_app_data(ssl);
    assert(e);

    // require_fips() applied the compliance policy to the context: this per-connection
    // preference replaces it, so it must stay inside the approved subset
    struct openssl_ctx* c = SSL_CTX_get_app_data(SSL_get_SSL_CTX(ssl));
    bool fips = c && c->fips_policy;
    static const uint16_t ec_fips[] = {
        SSL_SIGN_ECDSA_SECP256R1_SHA256,
        SSL_SIGN_ECDSA_SECP384R1_SHA384,
    };
    static const uint16_t rsa_fips[] = {
        SSL_SIGN_RSA_PKCS1_SHA256,
        SSL_SIGN_RSA_PKCS1_SHA384,
        SSL_SIGN_RSA_PSS_RSAE_SHA256,
        SSL_SIGN_RSA_PSS_RSAE_SHA384,
        SSL_SIGN_RSA_PSS_RSAE_SHA512,
    };

    // keychains sign ECDSA and raw RSA: RSA-PSS (the only RSA scheme in TLS 1.3) is padded here,
    // RSA PKCS#1 v1.5 is left for TLS 1.2
    static const uint16_t ec_algs[] = {
        SSL_SIGN_ECDSA_SECP256R1_SHA256,
        SSL_SIGN_ECDSA_SECP384R1_SHA384,
        SSL_SIGN_ECDSA_SECP521R1_SHA512,
    };
    static const uint16_t rsa_algs[] = {
        SSL_SIGN_RSA_PKCS1_SHA256,
        SSL_SIGN_RSA_PKCS1_SHA384,
        SSL_SIGN_RSA_PKCS1_SHA512,
        SSL_SIGN_RSA_PSS_RSAE_SHA256,
        SSL_SIGN_RSA_PSS_RSAE_SHA384,
        SSL_SIGN_RSA_PSS_RSAE_SHA512,
    };

    int rc;
    if (EVP_PKEY_id(pkey) == EVP_PKEY_RSA) {
        rc = fips ? SSL_set_signing_algorithm_prefs(ssl, rsa_fips, sizeof(rsa_fips) / sizeof(rsa_fips[0]))
                  : SSL_set_signing_algorithm_prefs(ssl, rsa_algs, sizeof(rsa_algs) / sizeof(rsa_algs[0]));
    } else {
        rc = fips ? SSL_set_signing_algorithm_prefs(ssl, ec_fips, sizeof(ec_fips) / sizeof(ec_fips[0]))
                  : SSL_set_signing_algorithm_prefs(ssl, ec_algs, sizeof(ec_algs) / sizeof(ec_algs[0]));
    }
    if (rc != 1) {
        UM_LOG(ERR, "failed to configure signing for keychain key: %s", tls_error(ERR_get_error()));
        return -1;
    }

    EVP_PKEY_up_ref(pkey);
    EVP_PKEY_free(e->kc_pkey);
    e->kc_pkey = pkey;
    SSL_set_private_key_method(ssl, &kc_key_method);
    return 0;
}

static int tls_set_cert_internal(SSL* ssl, X509_STORE* store, EVP_PKEY* pkey) {
    STACK_OF(X509_OBJECT) * certs = X509_STORE_get0_objects(store);
    int num = sk_X509_OBJECT_num(certs);

    // Find the certificate matching the private key — X509_STORE sorts
    // by subject name hash, not insertion order, so the leaf may not be
    // at index 0.
    X509* leaf = NULL;
    int leaf_idx = -1;
    for (int i = 0; i < num; i++) {
        X509* x509 = X509_OBJECT_get0_X509(sk_X509_OBJECT_value(certs, i));
        if (x509 && X509_check_private_key(x509, pkey) == 1) {
            leaf = x509;
            leaf_idx = i;
            break;
        }
    }

    if (leaf == NULL) {
        UM_LOG(ERR, "no certificate matching the private key was found");
        return -1;
    }

    if (SSL_use_certificate(ssl, leaf) != 1) {
        UM_LOG(ERR, "failed to set certificate");
        return -1;
    }
    if (pkey_keychain_key(pkey) != NULL) {
        // cert/key match is already verified by the caller (public key comparison)
        if (set_keychain_key(ssl, pkey) != 0) {
            return -1;
        }
    } else {
        if (SSL_use_PrivateKey(ssl, pkey) != 1) {
            UM_LOG(ERR, "failed to set private key");
            return -1;
        }
        if (SSL_check_private_key(ssl) != 1) {
            UM_LOG(ERR, "cert/key mismatch");
            return -1;
        }
    }

    // rest of certs go to chain
    for (int i = 0; i < num; i++) {
        if (i == leaf_idx) continue;
        X509* x509 = X509_OBJECT_get0_X509(sk_X509_OBJECT_value(certs, i));
        if (x509) {
            SSL_add1_chain_cert(ssl, x509);
        }
    }
    return 0;
}

static int tls_set_own_cert(tls_context* ctx, tlsuv_private_key_t key,
                            tlsuv_certificate_t cert) {
    struct openssl_ctx* c = (struct openssl_ctx*)ctx;
    struct priv_key_s* pk = (struct priv_key_s*)key;
    struct cert_s* crt = (struct cert_s*)cert;

    EVP_PKEY_free(c->pkey);
    c->pkey = NULL;
    X509_STORE_free(c->store);
    c->store = NULL;

    if (key == NULL) {
        return 0;
    }

    X509_STORE* store = NULL;
    if (crt == NULL) {
        if (key->get_certificate) {
            if (key->get_certificate(key, (tlsuv_certificate_t*)&crt) != 0) {
                return -1;
            }
            store = crt->cert;
            tlsuv__free(crt);
        }
    } else {
        // owned by the caller
        store = crt->cert;
        X509_STORE_up_ref(crt->cert);
    }

    if (store == NULL) {
        return -1;
    }

    STACK_OF(X509_OBJECT)* certs = X509_STORE_get0_objects(store);
    size_t num = sk_X509_OBJECT_num(certs);

    // Find the certificate matching the private key — X509_STORE sorts
    // by subject name hash, not insertion order, so the leaf may not be
    // at index 0.
    X509* leaf = NULL;
    for (int i = 0; i < num; i++) {
        X509* x509 = X509_OBJECT_get0_X509(sk_X509_OBJECT_value(certs, i));
        if (x509 && X509_check_private_key(x509, pk->pkey) == 1) {
            leaf = x509;
            break;
        }
    }
    if (leaf == NULL) {
        UM_LOG(ERR, "invalid cert/key pair");
        X509_STORE_free(store);
        return -1;
    }

    EVP_PKEY_up_ref(pk->pkey);
    c->pkey = pk->pkey;
    c->store = store;

    return 0;
}


static tls_handshake_state tls_hs_state(tlsuv_engine_t engine) {
    struct openssl_engine* eng = (struct openssl_engine*)engine;
    int state = SSL_get_state(eng->ssl);
    switch (state) {
    case TLS_ST_OK: return TLS_HS_COMPLETE;
    case TLS_ST_BEFORE: return TLS_HS_BEFORE;
    default: return TLS_HS_CONTINUE;
    }
}

static int print_err_cb(const char* e, size_t len, void* v) {
    UM_LOG(WARN, "%.*s", (int)len, e);
    return 1;
}

static tls_handshake_state
tls_continue_hs(tlsuv_engine_t self) {
    struct openssl_engine* eng = (struct openssl_engine*)self;
    ERR_clear_error();

    int rc = SSL_do_handshake(eng->ssl);

    if (rc != 1) {
        eng->error = ERR_peek_error();
        ERR_print_errors_cb(print_err_cb, NULL);
    }

    if (rc == 1) {
        // handshake completed
        eng->error = 0;
        return TLS_HS_COMPLETE;
    }

    int err = SSL_get_error(eng->ssl, rc);

    if (rc == 0) {
        // handshake encountered an error and was shutdown
        UM_LOG(ERR, "openssl: handshake was terminated: %s", tls_error(eng->error));
        return TLS_HS_ERROR;
    }

    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
        return TLS_HS_CONTINUE;
    } else {
        // something else is wrong
        UM_LOG(ERR, "openssl: handshake was terminated: %s", tls_error(eng->error));
        return TLS_HS_ERROR;
    }
}

static const char* tls_get_alpn(tlsuv_engine_t self) {
    struct openssl_engine* eng = (struct openssl_engine*)self;
    const unsigned char* proto;
    unsigned int protolen;
    SSL_get0_alpn_selected(eng->ssl, &proto, &protolen);

    tlsuv__free(eng->alpn);
    eng->alpn = tlsuv__calloc(1, protolen + 1);
    if (protolen > 0) {
        memcpy(eng->alpn, proto, protolen);
    }
    return eng->alpn;
}

static int tls_get_peer_cert(tlsuv_engine_t self, tlsuv_certificate_t* cert) {
    struct openssl_engine* e = (struct openssl_engine*)self;
    if (cert == NULL) return TLS_ERR;
    *cert = NULL;

    X509* leaf = SSL_get_peer_certificate(e->ssl);
    if (leaf == NULL) {
        UM_LOG(VERB, "peer presented no certificate");
        return TLS_ERR;
    }

    X509_STORE* store = X509_STORE_new();
    X509_STORE_add_cert(store, leaf); // takes its own reference
    X509_free(leaf);

    // the full chain always starts with the leaf (SSL_get_peer_cert_chain() omits it
    // on a server); duplicate adds are a no-op
    STACK_OF(X509)* chain = SSL_get_peer_full_cert_chain(e->ssl);
    for (size_t i = 0; chain != NULL && i < sk_X509_num(chain); i++) {
        X509_STORE_add_cert(store, sk_X509_value(chain, i));
    }

    struct cert_s* c = tlsuv__calloc(1, sizeof(*c));
    cert_init(c);
    c->cert = store;
    *cert = (tlsuv_certificate_t)c;
    return 0;
}

static int tls_write(tlsuv_engine_t self, const char* data, size_t data_len) {
    struct openssl_engine* eng = (struct openssl_engine*)self;
    ERR_clear_error();

    if (data_len > INT_MAX) {
        data_len = INT_MAX;
    }

    size_t wrote = 0;
    while (data_len > wrote) {
        int to_write = (int)(data_len - wrote > INT_MAX ? INT_MAX : data_len - wrote);
        int written = SSL_write(eng->ssl, (const unsigned char*)(data + wrote), to_write);
        if (written <= 0) {
            int err = SSL_get_error(eng->ssl, written);
            if (err == SSL_ERROR_WANT_WRITE) {
                if (wrote > 0) {
                    return (int)wrote;
                } else {
                    return TLS_AGAIN;
                }
            } else {
                eng->error = ERR_peek_last_error();
                UM_LOG(ERR, "openssl: write[%d] error: %s", err, tls_error(eng->error));
                return -1;
            }
        }
        wrote += (size_t)written;
    }

    return (int)wrote;
}


static int
tls_read(tlsuv_engine_t self, char* out, size_t* out_bytes, size_t maxout) {
    struct openssl_engine* eng = (struct openssl_engine*)self;

    int err = SSL_ERROR_NONE;
    uint8_t* writep = (uint8_t*)out;
    size_t total_out = 0;

    ERR_clear_error();
    while (maxout - total_out > 0) {
        int to_read = (int)(maxout - total_out > INT_MAX ? INT_MAX : maxout - total_out);
        int rc = SSL_read(eng->ssl, writep, to_read);
        if (rc <= 0) {
            err = SSL_get_error(eng->ssl, rc);
            break;
        }

        total_out += (size_t)rc;
        writep += rc;
    }

    if (total_out > 0) {
        *out_bytes = total_out;
        return SSL_pending(eng->ssl) ? TLS_MORE_AVAILABLE : TLS_OK;
    }

    *out_bytes = 0;

    if (SSL_get_shutdown(eng->ssl)) {
        return TLS_EOF;
    }

    unsigned long err_code = ERR_peek_last_error();
    switch (err) {
    case SSL_ERROR_NONE:
        // should not be here
        UM_LOG(WARN, "openssl read: SSL_ERROR_NONE with 0 bytes read");
        return TLS_OK;
    case SSL_ERROR_ZERO_RETURN:
        return TLS_EOF;
    case SSL_ERROR_WANT_WRITE:
    case SSL_ERROR_WANT_READ:
        return TLS_AGAIN;
    case SSL_ERROR_SYSCALL:
    case SSL_ERROR_SSL:
        eng->error = err_code;
        UM_LOG(WARN, "openssl read[%d]: %lX/%s", err, err_code, tls_error(err_code));

        return TLS_ERR;
    default:
        UM_LOG(WARN, "openssl read: unexpected err[%d] code[%lX]", err, err_code);
        break;
    }
    return TLS_OK;
}

static int tls_close(tlsuv_engine_t self) {
    struct openssl_engine* eng = (struct openssl_engine*)self;
    ERR_clear_error();

    int rc = SSL_shutdown(eng->ssl);
    if (rc < 0) {
        int err = SSL_get_error(eng->ssl, rc);
        unsigned long err_code = ERR_peek_last_error();
        UM_LOG(WARN, "openssl shutdown[%d]: %lX/%s", err, err_code, tls_error(err_code));
    }
    return 0;
}

static int parse_pkcs7_certs(tlsuv_certificate_t* chain, const char* pkcs7buf, size_t pkcs7len) {
    // BoringSSL removed the BIO_f_base64() implementation (the declaration
    // is kept but unimplemented), so decode the (possibly PEM-style,
    // multi-line) base64 input with the streaming EVP_Decode* API instead.
    EVP_ENCODE_CTX* b64_ctx = EVP_ENCODE_CTX_new();
    EVP_DecodeInit(b64_ctx);

    uint8_t* der = tlsuv__malloc(pkcs7len);
    int total = 0, out_len = 0;
    int rc = EVP_DecodeUpdate(b64_ctx, der, &out_len, (const uint8_t*)pkcs7buf, pkcs7len);
    if (rc < 0) {
        tlsuv__free(der);
        EVP_ENCODE_CTX_free(b64_ctx);
        return -1;
    }
    total += out_len;

    rc = EVP_DecodeFinal(b64_ctx, der + total, &out_len);
    EVP_ENCODE_CTX_free(b64_ctx);
    if (rc < 0) {
        tlsuv__free(der);
        return -1;
    }
    total += out_len;

    const uint8_t* p = der;
    PKCS7* pkcs7 = d2i_PKCS7(NULL, &p, total);
    tlsuv__free(der);
    if (pkcs7 == NULL) {
        return -1;
    }

    STACK_OF(X509) * certs;
    if (PKCS7_type_is_signed(pkcs7)) {
        certs = pkcs7->d.sign->cert;
    } else if (PKCS7_type_is_signedAndEnveloped(pkcs7)) {
        certs = pkcs7->d.signed_and_enveloped->cert;
    } else {
        PKCS7_free(pkcs7);
        return -1;
    }

    X509_STORE* store = X509_STORE_new();
    for (int i = 0; i < sk_X509_num(certs); i++) {
        X509* c = sk_X509_value(certs, i);
        X509_STORE_add_cert(store, c);
    }

    struct cert_s* c = tlsuv__calloc(1, sizeof(*c));
    cert_init(c);
    c->cert = store;
    *chain = (tlsuv_certificate_t)c;
    PKCS7_free(pkcs7);
    return 0;
}


static int generate_csr(tlsuv_private_key_t key, char** pem, size_t* pemlen, ...) {
    struct priv_key_s* privkey = (struct priv_key_s*)key;
    int ret = 0;
    const char* op;
    EVP_PKEY* pk = privkey->pkey;
    X509_REQ* req = X509_REQ_new();
    X509_NAME* subj = X509_REQ_get_subject_name(req);
    BIO* b = BIO_new(BIO_s_mem());


    va_list va;
    va_start(va, pemlen);
    while (true) {
        char* id = va_arg(va, char*);
        if (id == NULL) { break; }

        const uint8_t* val = va_arg(va, uint8_t *);
        if (val == NULL) { break; }

        X509_NAME_add_entry_by_txt(subj, id, MBSTRING_ASC, val, -1, -1, 0);
    }
    va_end(va);

#define ssl_check(OP) do{ \
op = #OP;                 \
if((OP) == 0) {           \
ret = ERR_get_error();    \
goto on_error;            \
}}while(0)

    ssl_check(X509_REQ_set_pubkey(req, pk));
    if (pkey_keychain_key(pk) != NULL) {
        // BoringSSL cannot sign with an external key: sign the request body through the keychain
        if (keychain_sign_csr(req, pk) != 0) {
            // keychain_sign_csr() already logged the details
            op = "keychain_sign_csr";
            ret = -1;
            goto on_error;
        }
    } else {
        ssl_check(X509_REQ_sign(req, pk, csr_digest(pk)));
    }
    ssl_check(PEM_write_bio_X509_REQ(b, req));

on_error:
    if (ret) {
        UM_LOG(WARN, "%s => %s", op, tls_error(ret));
    } else {
        size_t len = BIO_ctrl_pending(b);
        *pem = tlsuv__calloc(1, len + 1);
        BIO_read(b, *pem, (int)len);
        if (pemlen) {
            *pemlen = len;
        }
    }

    BIO_free(b);
    X509_REQ_free(req);

    return ret;
}


static int engine_bio_write(BIO* b, const char* data, int len) {
    struct openssl_engine* e = BIO_get_data(b);
    assert(e);
    assert(e->write_f);

    ssize_t r = e->write_f(e->io, data, (size_t)len);
    if (r > 0) {
        return (int)r;
    }

    if (r == TLS_AGAIN) {
        BIO_set_retry_write(b);
        return -1;
    }

    return (int)r;
}

static int engine_bio_read(BIO* b, char* data, int len) {
    struct openssl_engine* e = BIO_get_data(b);

    assert(e->read_f);

    ssize_t rc = e->read_f(e->io, data, (size_t)len);
    if (rc > 0) {
        return (int)rc;
    } else if (rc == TLS_AGAIN) {
        BIO_set_retry_read(b);
        return -1;
    }
    return (int)rc;
}

static long engine_bio_ctrl(BIO* b, int cmd, long larg, void* pargs) {
    long ret = 0;

    fflush(stderr);

    switch (cmd) {
    case BIO_CTRL_FLUSH: // 11
    case BIO_CTRL_DGRAM_GET_PEER: // 46
        ret = 1;
        break;
    case BIO_CTRL_WPENDING: // 13
        ret = 0;
        break;
    case BIO_CTRL_DGRAM_QUERY_MTU: // 40
    case BIO_CTRL_DGRAM_GET_FALLBACK_MTU: // 47
        ret = 1500;
        break;
    case BIO_CTRL_PUSH: // 6
    case BIO_CTRL_POP: // 7
        ret = 0;
        break;
    default:
        UM_LOG(WARN, "unknown cmd: BIO[%p], cmd[%d], larg[%ld]", b, cmd, larg);
        ret = 0;
        break;
    }

    return ret;
}

static int engine_bio_create(BIO* b) {
    return 1;
}

static int engine_bio_destroy(BIO* b) {
    return 1;
}

static BIO_METHOD* engine_bio_meth = NULL;

BIO_METHOD* BIO_s_engine(void) {
    if (engine_bio_meth == NULL) {
        engine_bio_meth = BIO_meth_new(BIO_get_new_index() | BIO_TYPE_SOURCE_SINK, "BIO_s_engine");

        BIO_meth_set_write(engine_bio_meth, engine_bio_write);
        BIO_meth_set_read(engine_bio_meth, engine_bio_read);
        BIO_meth_set_ctrl(engine_bio_meth, engine_bio_ctrl);
        BIO_meth_set_create(engine_bio_meth, engine_bio_create);
        BIO_meth_set_destroy(engine_bio_meth, engine_bio_destroy);
    }
    return engine_bio_meth;
}
