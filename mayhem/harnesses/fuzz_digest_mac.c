/* GOST digests and MACs through the gostprov provider (gosthash.c, gosthash2012.c, gost_omac.c,
 * gost_omac_acpkm.c, gost_prov_digest.c, gost_prov_mac.c). The same message is hashed in one call
 * and in fuzzer-chosen chunks; a mismatch is a correctness bug and aborts.
 * Input: byte0 = algorithm; byte1 = chunk size (0 -> 1); MACs: next byte = requested "size" param
 * (0 = default), then a 32-byte key; rest = message. */
#define GOST_FUZZ_PROVIDER
#include "gost_fuzz_common.h"
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <stdio.h>

static const char *const MDS[] = { "md_gost94", "md_gost12_256", "md_gost12_512" };
static const char *const MACS[] = { "gost-mac", "gost-mac-12", "magma-mac", "kuznyechik-mac",
                                    "kuznyechik-ctr-acpkm-omac" };
#define NMD (sizeof(MDS) / sizeof(MDS[0]))
#define NMAC (sizeof(MACS) / sizeof(MACS[0]))

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc; (void)argv;
    gost_fuzz_provider();
    return 0;
}

static int digest(EVP_MD *md, const uint8_t *m, size_t n, size_t chunk, unsigned char *out,
                  unsigned int *ol)
{
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    int ok = c != NULL && EVP_DigestInit_ex(c, md, NULL);
    for (size_t off = 0; ok && off < n; off += chunk)
        ok = EVP_DigestUpdate(c, m + off, n - off < chunk ? n - off : chunk);
    ok = ok && EVP_DigestFinal_ex(c, out, ol);
    EVP_MD_CTX_free(c);
    return ok;
}

static int mac(EVP_MAC *alg, const uint8_t *key, int size, const uint8_t *m, size_t n,
               size_t chunk, unsigned char *out, size_t *ol)
{
    EVP_MAC_CTX *c = EVP_MAC_CTX_new(alg);
    OSSL_PARAM ps[2] = { OSSL_PARAM_END, OSSL_PARAM_END };
    size_t sz = (size_t)size;
    if (size)
        ps[0] = OSSL_PARAM_construct_size_t(OSSL_MAC_PARAM_SIZE, &sz);
    int ok = c != NULL && EVP_MAC_init(c, key, 32, ps);
    for (size_t off = 0; ok && off < n; off += chunk)
        ok = EVP_MAC_update(c, m + off, n - off < chunk ? n - off : chunk);
    ok = ok && EVP_MAC_final(c, out, ol, *ol);
    EVP_MAC_CTX_free(c);
    return ok;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2)
        return 0;
    unsigned sel = data[0] % (NMD + NMAC);
    size_t chunk = data[1] ? data[1] : 1;
    const uint8_t *p = data + 2;
    size_t n = size - 2;
    unsigned char a[EVP_MAX_MD_SIZE], b[EVP_MAX_MD_SIZE];
    if (sel < NMD) {
        EVP_MD *md = EVP_MD_fetch(NULL, MDS[sel], NULL);
        unsigned int la = 0, lb = 0;
        if (md == NULL)
            abort(); /* provider registration is a setup invariant */
        int oa = digest(md, p, n, n ? n : 1, a, &la), ob = digest(md, p, n, chunk, b, &lb);
        if (oa != ob || (oa && (la != lb || memcmp(a, b, la) != 0))) {
            fprintf(stderr, "%s: one-shot and chunked digests differ\n", MDS[sel]);
            abort();
        }
        EVP_MD_free(md);
    } else {
        if (n < 33)
            return 0;
        EVP_MAC *alg = EVP_MAC_fetch(NULL, MACS[sel - NMD], NULL);
        if (alg == NULL)
            abort();
        int want = p[0];
        const uint8_t *key = p + 1, *m = p + 33;
        size_t mn = n - 33, la = sizeof a, lb = sizeof b;
        int oa = mac(alg, key, want, m, mn, mn ? mn : 1, a, &la);
        int ob = mac(alg, key, want, m, mn, chunk, b, &lb);
        if (oa != ob || (oa && (la != lb || memcmp(a, b, la) != 0))) {
            fprintf(stderr, "%s: one-shot and chunked MACs differ\n", MACS[sel - NMD]);
            abort();
        }
        EVP_MAC_free(alg);
    }
    ERR_clear_error();
    return 0;
}
