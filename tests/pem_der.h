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

// Looks inside PEM output without a crypto library, so the same assertions run on
// every TLS backend: which curve a public key is on, which signature algorithm a
// CSR carries.

#ifndef TLSUV_TESTS_PEM_DER_H
#define TLSUV_TESTS_PEM_DER_H

#include <cstring>
#include <string>

// DER bytes of the first PEM block in `pem` (standard base64 alphabet);
// empty if there is no block
inline std::string pem_der(const std::string &pem) {
    std::string out;
    const char *p = strstr(pem.c_str(), "-----BEGIN ");
    if (p == nullptr) return out;
    p = strchr(p, '\n');
    if (p == nullptr) return out;

    unsigned acc = 0;
    int bits = 0;
    for (++p; *p != '\0' && *p != '-'; ++p) {
        int v;
        char c = *p;
        if (c >= 'A' && c <= 'Z') v = c - 'A';
        else if (c >= 'a' && c <= 'z') v = c - 'a' + 26;
        else if (c >= '0' && c <= '9') v = c - '0' + 52;
        else if (c == '+') v = 62;
        else if (c == '/') v = 63;
        else continue; // line breaks, padding
        acc = (acc << 6) | (unsigned)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back((char)((acc >> bits) & 0xff));
        }
    }
    return out;
}

enum class Oid {
    Prime256v1,  // 1.2.840.10045.3.1.7, the curve of a P-256 public key
    Secp384r1,   // 1.3.132.0.34, the curve of a P-384 public key
    Secp521r1,   // 1.3.132.0.35, the curve of a P-521 public key
    Ed25519,     // 1.3.101.112, public key and signature algorithm
    EcdsaSha256, // 1.2.840.10045.4.3.2, signature algorithm
    EcdsaSha384, // 1.2.840.10045.4.3.3, signature algorithm
    EcdsaSha512, // 1.2.840.10045.4.3.4, signature algorithm
    RsaSha256,   // 1.2.840.113549.1.1.11, signature algorithm (sha256WithRSAEncryption)
    MlDsa44,     // 2.16.840.1.101.3.4.3.17, public key and signature algorithm
    MlDsa65,     // 2.16.840.1.101.3.4.3.18
    MlDsa87,     // 2.16.840.1.101.3.4.3.19
};

// true if `der` contains the full DER encoding (tag, length, value) of `oid`
inline bool der_has(const std::string &der, Oid oid) {
    static const std::string prime256v1("\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07", 10);
    static const std::string secp384r1("\x06\x05\x2b\x81\x04\x00\x22", 7);
    static const std::string secp521r1("\x06\x05\x2b\x81\x04\x00\x23", 7);
    static const std::string ed25519("\x06\x03\x2b\x65\x70", 5);
    static const std::string ecdsa_sha256("\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02", 10);
    static const std::string ecdsa_sha384("\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x03", 10);
    static const std::string ecdsa_sha512("\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x04", 10);
    static const std::string rsa_sha256("\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b", 11);
    static const std::string ml_dsa_44("\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x11", 11);
    static const std::string ml_dsa_65("\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x12", 11);
    static const std::string ml_dsa_87("\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x13", 11);

    switch (oid) {
    case Oid::Prime256v1: return der.find(prime256v1) != std::string::npos;
    case Oid::Secp384r1: return der.find(secp384r1) != std::string::npos;
    case Oid::Secp521r1: return der.find(secp521r1) != std::string::npos;
    case Oid::Ed25519: return der.find(ed25519) != std::string::npos;
    case Oid::EcdsaSha256: return der.find(ecdsa_sha256) != std::string::npos;
    case Oid::EcdsaSha384: return der.find(ecdsa_sha384) != std::string::npos;
    case Oid::EcdsaSha512: return der.find(ecdsa_sha512) != std::string::npos;
    case Oid::RsaSha256: return der.find(rsa_sha256) != std::string::npos;
    case Oid::MlDsa44: return der.find(ml_dsa_44) != std::string::npos;
    case Oid::MlDsa65: return der.find(ml_dsa_65) != std::string::npos;
    case Oid::MlDsa87: return der.find(ml_dsa_87) != std::string::npos;
    }
    return false;
}

#endif // TLSUV_TESTS_PEM_DER_H
