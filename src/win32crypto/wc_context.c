// Copyright (c) 2025. NetFoundry Inc
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
//
// You may obtain a copy of the License at
//         https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
//

#include <tlsuv/tls_engine.h>

#include "../alloc.h"
#include "../um_debug.h"
#include "cert.h"
#include "engine.h"
#include "keys.h"
#include <wincrypt.h>

#include <sddl.h>
#include <stdbool.h>

static void dump_key(NCRYPT_KEY_HANDLE kh, LPWSTR name);

struct win32tls {
    tls_context api;
    int (*cert_verify_f)(const struct tlsuv_certificate_s * cert, void *v_ctx);
    void *verify_ctx;
    unsigned char *alpn_protocols;

    HCERTSTORE ca_bundle;
    const CERT_CONTEXT *own_cert;
    HCERTSTORE own_store;
    enum tls_version min_version;
    bool fips_required;
};

static tls_context win32tls_context_api;

int configure_win32crypto() {
    return 0;
}

const char* win32_error(DWORD code) {
    static char msg[1024];

  FormatMessageA(
      FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS | FORMAT_MESSAGE_MAX_WIDTH_MASK,
                   NULL, code, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                   (LPSTR)msg, sizeof(msg), NULL);
    return msg;
}

tls_context * new_win32crypto_ctx(void) {
    struct win32tls *ctx = tlsuv__calloc(1, sizeof(*ctx));
    ctx->api = win32tls_context_api;
    return (tls_context*)ctx;
}

static void tls_free_ctx (tls_context *ctx) {
    struct win32tls *c = (struct win32tls*)ctx;
    if (c->alpn_protocols) {
        tlsuv__free(c->alpn_protocols);
    }

    if (c->ca_bundle != NULL) {
        CertCloseStore(c->ca_bundle, 0);
    }
    tlsuv__free(c);
}

static const char* tls_lib_version() {
    static char version[256];
    if (*version == 0) {
        NCRYPT_PROV_HANDLE ph = 0;
        DWORD ncrypt_ver = 0;
        DWORD l;
        if (NCryptOpenStorageProvider(&ph, MS_PLATFORM_KEY_STORAGE_PROVIDER, 0) == ERROR_SUCCESS &&
            NCryptGetProperty(ph, NCRYPT_VERSION_PROPERTY, (PVOID)&ncrypt_ver, sizeof(ncrypt_ver), &l, 0) == ERROR_SUCCESS) {
            NCryptFreeObject(ph);
        }
        BOOLEAN fips = FALSE;
        BCryptGetFipsAlgorithmMode(&fips);

        snprintf(version, sizeof(version), "win32crypto(CNG): ncrypt[%d.%d] %s",
                 HIWORD(ncrypt_ver), LOWORD(ncrypt_ver), fips ? "FIPS" : "");
    }
    return version;
}

static int set_min_version(tls_context* ctx, enum tls_version min) {
    if (min != TLSUV_TLS12 && min != TLSUV_TLS13) return -1;
    ((struct win32tls*) ctx)->min_version = min;
    return 0;
}

static enum tls_fips_status tls_fips_status(tls_context* ctx, char* module, size_t modulelen) {
    if (module && modulelen > 0) *module = 0;

    BOOLEAN fips = FALSE;
    if (!BCRYPT_SUCCESS(BCryptGetFipsAlgorithmMode(&fips)) || !fips) {
        return TLS_FIPS_DISABLED;
    }

    // CNG has no equivalent of OpenSSL's provider name/version parameters.
    // The NCrypt version reported by tls_lib_version() describes the key
    // storage provider, not the validated module, so it is not used here.
    if (module && modulelen > 0) {
        snprintf(module, modulelen, "Windows CNG");
    }

    return TLS_FIPS_ENABLED;
}

static enum tls_fips_status tls_require_fips(tls_context* ctx) {
    // applied when each engine acquires its Schannel credentials
    ((struct win32tls*)ctx)->fips_required = true;
    return tls_fips_status(ctx, NULL, 0);
}

static int parse_pkcs7_certs(tlsuv_certificate_t *ctx, const char *data, size_t len) {
    if (data == NULL || len == 0) {
        UM_LOG(ERR, "no data to parse");
        return -1;
    }

    BYTE *bin = NULL;
    DWORD bin_len = 0;
    if (!CryptStringToBinaryA(data, len, CRYPT_STRING_BASE64, bin, &bin_len, NULL, NULL)) {
        LOG_LAST_ERROR(ERR, "failed to get binary length");
        return -1;
    }

    bin = tlsuv__malloc(bin_len);
    if (!CryptStringToBinaryA(data, len, CRYPT_STRING_BASE64, bin, &bin_len, NULL, NULL)) {
        tlsuv__free(bin);
        return -1;
    }

    HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_PKCS7, PKCS_7_ASN_ENCODING | X509_ASN_ENCODING,
                                     (HCRYPTPROV_LEGACY) NULL, 0,
                                     &(CRYPT_DATA_BLOB) {
                                             .cbData = bin_len,
                                             .pbData = bin
                                     }
    );
    tlsuv__free(bin);
    if (!store) {
        DWORD err = GetLastError();
        UM_LOG(ERR, "failed to parse PKCS7 cert store: %s", win32_error(err));
        return -1;
    }

    *ctx = (tlsuv_certificate_t) win32_new_cert(NULL, store);
    return 0;
}

static int load_cert_internal(HCERTSTORE *storep, PCCERT_CONTEXT *crt, const char *buf, size_t buf_len) {
    if (buf == NULL || buf_len == 0) {
        UM_LOG(ERR, "no data to load certificate");
        return -1;
    }

    const char *pem = buf;
    size_t file_len;
    char *file_data = win32_read_file(buf, &file_len);
    if (file_data != NULL) {
        pem = file_data;
        buf_len = file_len;
    }

    HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_MEMORY,
                                     PKCS_7_ASN_ENCODING | X509_ASN_ENCODING,
                                     (HCRYPTPROV_LEGACY) NULL, 0, NULL);
    if (!store) {
        LOG_LAST_ERROR(ERR, "failed to open memory store");
        if (pem != buf) {
            tlsuv__free((void*)pem);
        }
        return -1;
    }

    const char *p = pem;
    DWORD cert_len = 0;
    bool first = true;
    while(CryptStringToBinaryA(p, buf_len - (p - pem), CRYPT_STRING_BASE64HEADER, NULL, &cert_len, NULL, NULL)) {
        BYTE *cert_bin = tlsuv__malloc(cert_len);
        CryptStringToBinaryA(p, buf_len - (p - pem), CRYPT_STRING_BASE64HEADER, cert_bin, &cert_len, NULL, NULL);
        p += cert_len;
        PCCERT_CONTEXT cert_ctx = CertCreateCertificateContext(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, cert_bin, cert_len);
        if (cert_ctx == NULL || !CertAddCertificateContextToStore(store, cert_ctx, CERT_STORE_ADD_ALWAYS, NULL)) {
            LOG_LAST_ERROR(WARN, "failed to create certificate context");
            CertFreeCertificateContext(cert_ctx);
            cert_ctx = NULL;
        }

        if (first && crt != NULL) {
          *crt = cert_ctx;
        }
        first = false;
        tlsuv__free(cert_bin);
    }

    if (pem != buf) {
        tlsuv__free((void*)pem);
    }

    if (first) { // could not find any certs
        UM_LOG(ERR, "did not find any certs");
        CertCloseStore(store, 0);
        *storep = INVALID_HANDLE_VALUE;
        if (crt) *crt = NULL;
        return -1;
    }

    *storep = store;
    return 0;
}

static int load_cert(tlsuv_certificate_t *cert, const char *buf, size_t buf_len) {
    HCERTSTORE store;
    PCCERT_CONTEXT crt;
    if (load_cert_internal(&store, &crt, buf, buf_len) || store == INVALID_HANDLE_VALUE) {
        *cert = NULL;
        return -1;
    }
    *cert = (tlsuv_certificate_t) win32_new_cert(crt, store);
    return 0;
}

static void tls_set_cert_verify(
    tls_context *ctx,
    int (*verify_f)(const struct tlsuv_certificate_s * cert, void *v_ctx),
    void *v_ctx) {
    struct win32tls *c = (struct win32tls*)ctx;

    c->cert_verify_f = verify_f;
    c->verify_ctx = v_ctx;
}

static int set_ca_bundle(tls_context *ctx, const char *ca, size_t ca_len) {
    struct win32tls *c = (struct win32tls*)ctx;

    HCERTSTORE store = NULL;
    // NULL (or empty) bundle means system CA store
    if (ca != NULL && ca_len > 0) {
        // a bad bundle leaves the current one in place
        if (load_cert_internal(&store, NULL, ca, ca_len) || store == INVALID_HANDLE_VALUE) {
            return -1;
        }
    }

    // engines hold their own reference to the store
    if (c->ca_bundle != NULL) {
        CertCloseStore(c->ca_bundle, 0);
    }
    c->ca_bundle = store;
    return 0;
}

static int set_own_cert(tls_context *ctx, tlsuv_private_key_t key, tlsuv_certificate_t cert) {
    struct win32tls *c = (struct win32tls*)ctx;
    win32_cert_t *crt = (win32_cert_t*)cert;
    struct win32crypto_private_key_s *pk = (struct win32crypto_private_key_s*)key;

    if (c->own_cert && c->own_cert != INVALID_HANDLE_VALUE) {
        CertFreeCertificateContext(c->own_cert);
        CertCloseStore(c->own_store, 0);
        c->own_cert = INVALID_HANDLE_VALUE;
    }

    if (crt == NULL || pk == NULL) {
        return 0;
    }
    DWORD len;
    wchar_t prov_name[128] = {};
    SECURITY_STATUS rc = NCryptGetProperty(pk->provider, NCRYPT_NAME_PROPERTY, (PVOID)prov_name, sizeof(prov_name), &len, 0);
    if (rc != ERROR_SUCCESS) {
        LOG_ERROR(ERR, rc, "failed to get provider from key");
    }

    CryptExportPublicKeyInfo(pk->key, 0, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, NULL, &len);
    CERT_PUBLIC_KEY_INFO *pub_info = tlsuv__malloc(len);
    CryptExportPublicKeyInfo(pk->key, 0, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, pub_info, &len);

    PCCERT_CONTEXT pcc = CertFindCertificateInStore(crt->store, X509_ASN_ENCODING, 0, CERT_FIND_PUBLIC_KEY, pub_info, NULL);
    tlsuv__free(pub_info);

    if (pcc == NULL) {
        UM_LOG(ERR, "cert/key mismatch");
        return -1;
    }

    wchar_t *key_name = NULL;
    rc = NCryptGetProperty(pk->key, NCRYPT_NAME_PROPERTY, (PVOID)NULL, 0, &len, 0);
    if (BCRYPT_SUCCESS(rc)) {
        key_name = tlsuv__malloc(len);
        NCryptGetProperty(pk->key, NCRYPT_NAME_PROPERTY, (PVOID)key_name, len, &len, 0);
    } else if (rc == NTE_NOT_SUPPORTED) {
        // this probably means that key is not persisted
        // we need to store it in order to use it for mutual auth
        // step 1: stable key name
        BYTE kid[64] = {};
        DWORD kid_len = sizeof(kid);
        if (!CertGetCertificateContextProperty(pcc, CERT_KEY_IDENTIFIER_PROP_ID, kid, &kid_len)) {
            LOG_LAST_ERROR(ERR, "failed to get key id from the certificate");
            CertFreeCertificateContext(pcc);
            return -1;
        }

        CryptBinaryToStringW(kid, kid_len, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, NULL, &len);
        key_name = tlsuv__calloc(len + 1, sizeof(*key_name));
        if (!CryptBinaryToStringW(kid, kid_len, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, key_name, &len)) {
            LOG_LAST_ERROR(ERR,"key name error");
            tlsuv__free(key_name);
            CertFreeCertificateContext(pcc);
            return -1;
        }

        // step 2: export
        const wchar_t *exp_type = NCRYPT_PKCS8_PRIVATE_KEY_BLOB;
        DWORD key_blob_len = 0;
        rc = NCryptExportKey(pk->key, 0, exp_type, NULL, NULL, 0, &key_blob_len, 0);
        if (rc != 0) {
            LOG_ERROR(ERR, rc, "failed to export the key");
            tlsuv__free(key_name);
            CertFreeCertificateContext(pcc);
            return -1;
        }
        // plaintext private key: wiped before every free below
        DWORD key_blob_size = key_blob_len;
        BYTE *key_blob = tlsuv__malloc(key_blob_size);
        rc = NCryptExportKey(pk->key, 0, exp_type, NULL, key_blob, key_blob_size, &key_blob_len, 0);
        if (rc != ERROR_SUCCESS) {
            LOG_ERROR(ERR, rc, "failed to export the key");
            SecureZeroMemory(key_blob, key_blob_size);
            tlsuv__free(key_blob);
            tlsuv__free(key_name);
            CertFreeCertificateContext(pcc);
            return -1;
        }

        // step 3: import the key with the name to make it persistent
        NCRYPT_KEY_HANDLE imported = 0;
        NCryptBuffer name_buf ={
            .BufferType = NCRYPTBUFFER_PKCS_KEY_NAME,
            .pvBuffer = (PVOID)key_name,
            .cbBuffer = (len + 1) * sizeof(wchar_t),
        };
        NCryptBufferDesc name_desc = {
            .pBuffers = &name_buf,
            .cBuffers = 1,
        };
        rc = NCryptImportKey(pk->provider, 0, exp_type,
                             &name_desc,
                             &imported,
                             key_blob, key_blob_len, 0);
        SecureZeroMemory(key_blob, key_blob_size);
        tlsuv__free(key_blob);
        if (rc != ERROR_SUCCESS) {
            // Schannel only uses persisted keys, so there is no fallback. The user key store
            // is not reachable when the process runs without its user profile loaded
            // (e.g. LogonUser without LoadUserProfile), which fails with file not found
            UM_LOG(ERR, "failed to persist key[%ls] to provider[%ls]: 0x%lX/%s%s",
                   key_name, prov_name, (unsigned long)rc, win32_error(rc),
                   rc == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) ? " (is the user profile loaded?)" : "");
            tlsuv__free(key_name);
            CertFreeCertificateContext(pcc);
            return -1;
        }
        NCryptFreeObject(imported);

    } else {
        LOG_ERROR(ERR, rc, "unexpected key error");
        CertFreeCertificateContext(pcc);
        return -1;
    }

    c->own_store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, (HCRYPTPROV)NULL, 0, NULL);
    CertAddCertificateContextToStore(c->own_store, pcc, CERT_STORE_ADD_ALWAYS, &c->own_cert);

    CRYPT_KEY_PROV_INFO key_info = {
        .pwszContainerName = key_name,
        .pwszProvName = prov_name,
    };
    if (!CertSetCertificateContextProperty(c->own_cert, CERT_KEY_PROV_INFO_PROP_ID, 0, &key_info)) {
        LOG_LAST_ERROR(ERR, "failed to set cert key");
    }
    tlsuv__free(key_name);
    CertFreeCertificateContext(pcc);

    pcc = CertEnumCertificatesInStore(crt->store, NULL);
    while (pcc) {
        CertAddCertificateContextToStore(c->own_store, pcc, CERT_STORE_ADD_USE_EXISTING, NULL);
        pcc = CertEnumCertificatesInStore(crt->store, pcc);
    }

    return 0;
}

#define DN_MAX_ATTRS (8)
static const char* get_obj_id(const char *id) {
    if (strcmp(id, "C") == 0) return szOID_COUNTRY_NAME;
    if (strcmp(id, "ST") == 0) return szOID_STATE_OR_PROVINCE_NAME;
    if (strcmp(id, "L") == 0) return szOID_LOCALITY_NAME;
    if (strcmp(id, "O") == 0) return szOID_ORGANIZATION_NAME;
    if (strcmp(id, "OU") == 0) return szOID_ORGANIZATIONAL_UNIT_NAME;
    if (strcmp(id, "CN") == 0) return szOID_COMMON_NAME;
    if (strcmp(id, "DC") == 0) return szOID_DOMAIN_COMPONENT;
    return NULL;
}

// RSA keys sign with RSA and SHA-256; ECDSA P-384 is paired with SHA-384 and
// P-521 with SHA-512, every other EC key keeps SHA-256
static LPSTR csr_signature_oid(NCRYPT_KEY_HANDLE key) {
    DWORD len = 0;
    WCHAR group[16] = {};
    if (NCryptGetProperty(key, NCRYPT_ALGORITHM_GROUP_PROPERTY, (PBYTE)group, sizeof(group), &len, 0) == ERROR_SUCCESS &&
        wcscmp(group, NCRYPT_RSA_ALGORITHM_GROUP) == 0) {
        return (LPSTR)szOID_RSA_SHA256RSA;
    }

    DWORD bits = 0;
    if (NCryptGetProperty(key, NCRYPT_LENGTH_PROPERTY, (PBYTE)&bits, sizeof(bits), &len, 0) == ERROR_SUCCESS) {
        if (bits == 384) return (LPSTR)szOID_ECDSA_SHA384;
        if (bits == 521) return (LPSTR)szOID_ECDSA_SHA512;
    }
    return (LPSTR)szOID_ECDSA_SHA256;
}

static int win32crypto_generate_csr(tlsuv_private_key_t pk, char **pem, size_t *pemlen, ...) {
    struct win32crypto_private_key_s *key = (struct win32crypto_private_key_s*) pk;
    CERT_RDN_ATTR attrs[8] = {};
    int attr_idx = 0;

    va_list va;
    va_start(va, pemlen);
    while (attr_idx < DN_MAX_ATTRS) {
        char *id = va_arg(va, char*);
        if (id == NULL) { break; }

        const char *val = va_arg(va, char*);
        if (val == NULL) { break; }

        const char *objId = get_obj_id(id);
        if (objId == NULL) continue;
        attrs[attr_idx].pszObjId = (char*)objId;
        attrs[attr_idx].dwValueType = CERT_RDN_PRINTABLE_STRING;
        attrs[attr_idx].Value.pbData = (BYTE*)val;
        attrs[attr_idx].Value.cbData = strlen(val);
        attr_idx++;
    }
    va_end(va);
    CERT_REQUEST_INFO req = {
        .dwVersion = CERT_REQUEST_V1,
    };

    CERT_RDN cert_rdn = { .cRDNAttr = attr_idx, .rgRDNAttr = attrs };
    CERT_NAME_INFO cert_name = { 1, &cert_rdn };

    CryptEncodeObject(X509_ASN_ENCODING, X509_NAME, &cert_name, NULL, &req.Subject.cbData);
    req.Subject.pbData = tlsuv__malloc(req.Subject.cbData);
    CryptEncodeObject(X509_ASN_ENCODING, X509_NAME, &cert_name, req.Subject.pbData, &req.Subject.cbData);

    DWORD len = 0;
    CERT_PUBLIC_KEY_INFO *pub_info = NULL;
    CryptExportPublicKeyInfo(key->key, 0, X509_ASN_ENCODING, NULL, &len);
    pub_info = tlsuv__malloc(len);
    CryptExportPublicKeyInfo(key->key, 0, X509_ASN_ENCODING, pub_info, &len);
    req.SubjectPublicKeyInfo = *pub_info;

    CRYPT_ALGORITHM_IDENTIFIER signer = { csr_signature_oid(key->key) };
    BYTE *req_der = NULL;
    if (CryptSignAndEncodeCertificate(key->key, 0, X509_ASN_ENCODING,
        X509_CERT_REQUEST_TO_BE_SIGNED, &req, &signer, NULL, NULL, &len)) {
        req_der = tlsuv__malloc(len);
        CryptSignAndEncodeCertificate(key->key, 0, X509_ASN_ENCODING,
        X509_CERT_REQUEST_TO_BE_SIGNED, &req, &signer, NULL, req_der, &len);
    }

    DWORD pem_len;
    DWORD flags = CRYPT_STRING_BASE64REQUESTHEADER | CRYPT_STRING_NOCR;
    CryptBinaryToStringA(req_der, len, flags, NULL, &pem_len);
    char *p = tlsuv__calloc(pem_len + 1, 1);
    CryptBinaryToStringA(req_der, len, flags, p, &pem_len);

    *pem = p;
    if (pemlen) {
        *pemlen = pem_len;
    }

    tlsuv__free(req_der);
    tlsuv__free(pub_info);
    tlsuv__free(req.Subject.pbData);
    return 0;
}


static tlsuv_engine_t new_win32_engine(tls_context *ctx, const char *hostname) {
    struct win32tls *c = (struct win32tls*)ctx;

    return (tlsuv_engine_t) new_win32engine(
        hostname, c->ca_bundle, c->own_cert, c->cert_verify_f, c->verify_ctx, c->min_version,
        c->fips_required);
}

static tlsuv_engine_t new_win32_server(tls_context* ctx) {
    struct win32tls* c = (struct win32tls*)ctx;

    if (c->own_cert == NULL || c->own_cert == INVALID_HANDLE_VALUE) {
        UM_LOG(ERR, "server engine requires server credentials: "
               "call tls_context->set_own_cert() first");
        return NULL;
    }

    return (tlsuv_engine_t)new_win32_server_engine(
        c->ca_bundle, c->own_cert, c->cert_verify_f, c->verify_ctx, c->min_version,
        c->fips_required);
}

// NIST curves only on this backend (see tls_context_s::generate_key_ex())
static int gen_key_ex(tlsuv_private_key_t *key, enum tlsuv_key_type type) {
    *key = NULL;
    switch (type) {
        case TLSUV_KEY_EC_P256: return win32crypto_generate_ec_key(key, BCRYPT_ECDSA_P256_ALGORITHM);
        case TLSUV_KEY_EC_P384: return win32crypto_generate_ec_key(key, BCRYPT_ECDSA_P384_ALGORITHM);
        case TLSUV_KEY_EC_P521: return win32crypto_generate_ec_key(key, BCRYPT_ECDSA_P521_ALGORITHM);
        default:
            UM_LOG(WARN, "key type[%d] is not supported", (int) type);
            return -1;
    }
}

static tls_context win32tls_context_api = {
        .version = tls_lib_version,
        .fips_status = tls_fips_status,
        .set_min_version = set_min_version,
        .require_fips = tls_require_fips,
        .strerror = (const char *(*)(long)) win32_error,
        .new_engine = new_win32_engine,
        .new_server_engine = new_win32_server,
        .free_ctx = tls_free_ctx,
        .set_ca_bundle = set_ca_bundle,
        .set_own_cert = set_own_cert,
//        .allow_partial_chain = tls_set_partial_vfy,
        .set_cert_verify = tls_set_cert_verify,
//        .verify_signature =  tls_verify_signature,
        .parse_pkcs7_certs = parse_pkcs7_certs,
        .generate_key = win32crypto_generate_key,
        .generate_key_ex = gen_key_ex,
        .load_key = win32crypto_load_key,
//        .load_pkcs11_key = load_pkcs11_key,
//        .generate_pkcs11_key = gen_pkcs11_key,
        .generate_keychain_key = win32crypto_gen_keychain_key,
        .load_keychain_key = win32crypto_load_keychain_key,
        .remove_keychain_key = win32crypto_remove_keychain_key,
        .load_cert = load_cert,
        .generate_csr_to_pem = win32crypto_generate_csr,
};

static void dump_key(NCRYPT_KEY_HANDLE kh, LPWSTR name) {
  char buf2[1024] = {};
  DWORD len;
  printf("=========================\n");
  printf("key: %ls\n", name);

  DWORD val;
  len = sizeof(val);
  NCryptGetProperty(kh, NCRYPT_EXPORT_POLICY_PROPERTY, (PVOID)&val, len,  &len, 0);
  printf("export policy: 0x%lX\n", val);

  NCryptGetProperty(kh, NCRYPT_KEY_USAGE_PROPERTY, (PVOID)&val, len,  &len, 0);
  printf("key usage: 0x%lX\n", val);

  NCryptGetProperty(kh, NCRYPT_KEY_TYPE_PROPERTY, (PVOID)&val, len,  &len, 0);
  printf("key type: 0x%lX\n", val);

  long flags = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION |
               DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION;
  SECURITY_STATUS rc = NCryptGetProperty(kh, NCRYPT_SECURITY_DESCR_PROPERTY,
                                         (PVOID)buf2, sizeof(buf2), &len,
                                         flags);

  if (rc == ERROR_SUCCESS) {
    SECURITY_DESCRIPTOR *sd = (PSECURITY_DESCRIPTOR)buf2;

    LPSTR owner = NULL, group = NULL;
    ConvertSidToStringSidA(sd->Owner, &owner);
    ConvertSidToStringSidA(sd->Group, &group);
    printf ("owner[%s] group[%s]\n", owner, group);
    LocalFree(owner);
    LocalFree(group);
    BOOL present =0, defaulted = 0;
    PACL pacl;
    GetSecurityDescriptorDacl(sd, &present, &pacl, &defaulted);

    printf("present: %d/%d\n", present, defaulted);

    for (int i = 0; present && i < pacl->AceCount; i++) {
      void *ace;
      GetAce(pacl, i, &ace);

      PACE_HEADER ea = ace;

      printf("ace[%d]: type[%d] flags[%d]\n", i, ea->AceType, ea->AceFlags);
      if (ea->AceType == ACCESS_ALLOWED_ACE_TYPE) {
        ACCESS_ALLOWED_ACE *aaa = ace;
        char *sid = NULL;
        ConvertSidToStringSidA(&aaa->SidStart, &sid);
        printf("allowed mask[%lx] sid[%s]\n", aaa->Mask, sid);
      }
    }

    GetSecurityDescriptorSacl(sd, &present, &pacl, &defaulted);
    printf("sacl: %d/%d\n", present, defaulted);

    for (int i = 0; present && i < pacl->AceCount; i++) {
      void *ace;
      GetAce(pacl, i, &ace);

      PACE_HEADER ea = ace;

      printf("ace[%d]: type[%d] flags[%d]\n", i, ea->AceType, ea->AceFlags);
      if (ea->AceType == ACCESS_ALLOWED_ACE_TYPE) {
        ACCESS_ALLOWED_ACE *aaa = ace;
        char *sid = NULL;
        ConvertSidToStringSidA(&aaa->SidStart, &sid);
        printf("allowed mask[%lx] sid[%s]\n", aaa->Mask, sid);
      }
    }
  }
  printf("=========================\n");
}
