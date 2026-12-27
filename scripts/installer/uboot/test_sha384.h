// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include <cassert>
#if defined(__APPLE__)
#include <CommonCrypto/CommonDigest.h>
#else
#include <openssl/evp.h>
#endif
#include "IcelandVolumeVerifier.h"

using iceland_volume::Sha384Stream;
using iceland_volume::VolumeVerifier;

struct Hash {
#if defined(__APPLE__)
    CC_SHA512_CTX state = {};
#else
    EVP_MD_CTX *state = EVP_MD_CTX_new();
    ~Hash() { EVP_MD_CTX_free(state); }
#endif
    unsigned calls = 0, fail = 0, finishes = 0;
    static bool begin(void *ctx) {
        Hash &h = *static_cast<Hash *>(ctx);
        if (++h.calls == h.fail) return false;
#if defined(__APPLE__)
        return CC_SHA384_Init(&h.state) == 1;
#else
        return h.state && EVP_DigestInit_ex(h.state, EVP_sha384(), nullptr) == 1;
#endif
    }
    static bool update(void *ctx, const uint8_t *p, size_t n) {
        Hash &h = *static_cast<Hash *>(ctx);
        if (++h.calls == h.fail) return false;
        assert(p && n && n <= 4096u*1024);
#if defined(__APPLE__)
        return CC_SHA384_Update(&h.state, p, static_cast<CC_LONG>(n)) == 1;
#else
        return EVP_DigestUpdate(h.state, p, n) == 1;
#endif
    }
    static bool finish(void *ctx, uint8_t *out) {
        Hash &h = *static_cast<Hash *>(ctx);
        if (++h.calls == h.fail) return false;
        ++h.finishes;
#if defined(__APPLE__)
        return CC_SHA384_Final(out, &h.state) == 1;
#else
        unsigned bytes = 0;
        return EVP_DigestFinal_ex(h.state, out, &bytes) == 1 && bytes == 48;
#endif
    }
    Sha384Stream stream() { return {this, begin, update, finish}; }
};
