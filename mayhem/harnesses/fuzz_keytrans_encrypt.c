/* Key-transport blob creation through the GOST ENGINE (pkey_gost_encrypt: pkey_GOST_ECcp_encrypt and
 * pkey_gost2018_encrypt, RFC 9189 4.2.4.1/4.2.4.2, gost_ec_keyx.c, gost_kexp15 in gost_keyexpimp.c).
 * The caller controls the key being wrapped, its length, the UKM and the size of the output buffer.
 * Input: byte0 = fixed peer key (bits 0-1) + cipher (bits 2-3) + set UKM (bit 4); byte1 = output buffer
 * size (allocated exactly); if bit 4, next 8..32 bytes (length byte2 & 31 clamped) are the UKM;
 * rest = the session key to transport. With the CryptoPro scheme (default / gost89 cipher) the
 * transported key is a 256-bit GOST 28147-89 key by definition (RFC 4357 6.1 key wrap: "a 256-bit
 * key"), so exactly 32 bytes are passed there; the RFC 9189 schemes take the whole remainder. */
#define GOST_FUZZ_ENGINE
#include "gost_fuzz_common.h"
#include <stdio.h>

static EVP_PKEY *keys[4];
static const char *const ciphers[4] = { NULL, "magma-ctr", "kuznyechik-ctr", "gost89" };

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc; (void)argv;
    gost_fuzz_engine();
    for (int i = 0; i < 4; i++)
        keys[i] = gost_fuzz_fixed_key(i);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2)
        return 0;
    int k = data[0] & 3, c = (data[0] >> 2) & 3, ukm = (data[0] >> 4) & 1;
    size_t outlen = data[1];
    const uint8_t *p = data + 2;
    size_t n = size - 2;
    char ukmhex[2 * 32 + 1];
    ukmhex[0] = 0;
    if (ukm) {
        if (n < 1)
            return 0;
        size_t ul = p[0] & 31;
        p++, n--;
        if (ul > n)
            ul = n;
        for (size_t i = 0; i < ul; i++)
            snprintf(ukmhex + 2 * i, 3, "%02x", p[i]);
        ukmhex[2 * ul] = 0;
        p += ul, n -= ul;
    }
    if (c == 0 || c == 3) {
        if (n < 32)
            return -1;
        n = 32;
    }
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(keys[k], gost_fuzz_engine());
    unsigned char *out = malloc(outlen ? outlen : 1);
    if (ctx != NULL && out != NULL && EVP_PKEY_encrypt_init(ctx) > 0
        && (ciphers[c] == NULL || EVP_PKEY_CTX_ctrl_str(ctx, "cipher", ciphers[c]) > 0)
        && (!ukm || EVP_PKEY_CTX_ctrl_str(ctx, "ukmhex", ukmhex) > 0)) {
        size_t ol = outlen;
        EVP_PKEY_encrypt(ctx, out, &ol, p, n);
    }
    free(out);
    EVP_PKEY_CTX_free(ctx);
    ERR_clear_error();
    return 0;
}
