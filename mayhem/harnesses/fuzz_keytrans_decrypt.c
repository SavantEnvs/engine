/* Key-transport blob decryption through the GOST ENGINE (pkey_gost_decrypt:
 * GOST_KEY_TRANSPORT / RFC 4357 and PSKeyTransport_gost / RFC 9189 via d2i + VKO + key unwrap,
 * gost_ec_keyx.c, gost_keyexpimp.c). This is what CMS KeyTransRecipientInfo and TLS GOST key exchange
 * hand to EVP_PKEY_decrypt.
 * Input: byte0 = fixed key (bits 0-1) + cipher selection (bits 2-3); byte1 = output buffer size the
 * caller offers (allocated exactly, so an overrun is an ASan report); rest = the blob. */
#define GOST_FUZZ_ENGINE
#include "gost_fuzz_common.h"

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
    int k = data[0] & 3, c = (data[0] >> 2) & 3;
    size_t outlen = data[1];
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(keys[k], gost_fuzz_engine());
    unsigned char *out = malloc(outlen ? outlen : 1);
    if (ctx != NULL && out != NULL && EVP_PKEY_decrypt_init(ctx) > 0
        && (ciphers[c] == NULL || EVP_PKEY_CTX_ctrl_str(ctx, "cipher", ciphers[c]) > 0)) {
        size_t ol = outlen;
        EVP_PKEY_decrypt(ctx, out, &ol, data + 2, size - 2);
    }
    free(out);
    EVP_PKEY_CTX_free(ctx);
    ERR_clear_error();
    return 0;
}
