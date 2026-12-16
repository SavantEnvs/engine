/* Shared setup for the gost-engine fuzz harnesses (mayhem layer, not upstream code).
 * The engine and the provider are linked statically (upstream's BUILDING_ENGINE_AS_LIBRARY /
 * BUILDING_PROVIDER_AS_LIBRARY objects) and registered through OpenSSL's public APIs, exactly as an
 * application embedding them would. Everything set up here is created once and never modified by an
 * input. */
#ifndef GOST_FUZZ_COMMON_H
#define GOST_FUZZ_COMMON_H
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include "gost_fuzz_keys.h"

struct fixed_key { const unsigned char *der; size_t len; const char *md; };
static const struct fixed_key FIXED_KEYS[4] = {
    { key_gost2001_A, sizeof(key_gost2001_A), "md_gost94" },
    { key_gost2012_256_A, sizeof(key_gost2012_256_A), "md_gost12_256" },
    { key_gost2012_256_TCB, sizeof(key_gost2012_256_TCB), "md_gost12_256" },
    { key_gost2012_512_A, sizeof(key_gost2012_512_A), "md_gost12_512" },
};

#ifdef GOST_FUZZ_ENGINE
#include <openssl/engine.h>
#include "gost-engine.h"
static ENGINE *gost_fuzz_engine(void)
{
    static ENGINE *e;
    if (e == NULL) {
        ENGINE_load_gost();
        e = ENGINE_by_id("gost");
        if (e == NULL || !ENGINE_init(e) || !ENGINE_set_default(e, ENGINE_METHOD_ALL))
            abort();
    }
    return e;
}
#endif

#ifdef GOST_FUZZ_PROVIDER
#include <openssl/provider.h>
#include <openssl/core.h>
int GOST_provider_init(const OSSL_CORE_HANDLE *, const OSSL_DISPATCH *,
                       const OSSL_DISPATCH **, void **);
static void gost_fuzz_provider(void)
{
    static int done;
    if (done)
        return;
    if (!OSSL_PROVIDER_add_builtin(NULL, "gostprov", GOST_provider_init)
        || OSSL_PROVIDER_load(NULL, "gostprov") == NULL
        || OSSL_PROVIDER_load(NULL, "default") == NULL)
        abort();
    done = 1;
}
#endif

/* Decode one of the fixed keys (aborts if the fixture does not load: a setup bug, not an input). */
static EVP_PKEY *gost_fuzz_fixed_key(int idx)
{
    const unsigned char *p = FIXED_KEYS[idx].der;
    EVP_PKEY *k = d2i_AutoPrivateKey(NULL, &p, (long)FIXED_KEYS[idx].len);
    if (k == NULL) {
        ERR_print_errors_fp(stderr);
        abort();
    }
    return k;
}
#endif
