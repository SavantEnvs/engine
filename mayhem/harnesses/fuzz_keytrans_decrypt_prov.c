/* Key-transport blob decryption through the gostprov PROVIDER (gost_prov_asym_cipher.c:
 * gost_asym_cipher_gkt_decrypt for GOST_KEY_TRANSPORT / RFC 4357, gost_asym_cipher_keg_decrypt for
 * PSKeyTransport_gost / RFC 9189), the OpenSSL 3 path CMS takes with provider keys.
 * Same input format as fuzz_keytrans_decrypt: byte0 = fixed key (bits 0-1) + cipher (bits 2-3);
 * byte1 = output buffer size (allocated exactly); rest = the blob. */
#define GOST_FUZZ_PROVIDER
#include "gost_fuzz_common.h"
#include <openssl/core_names.h>
#include <openssl/params.h>

static EVP_PKEY *keys[4];
static const char *const ciphers[4] = { NULL, "magma-ctr", "kuznyechik-ctr", "gost89" };

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc; (void)argv;
    gost_fuzz_provider();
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
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, keys[k], NULL);
    unsigned char *out = malloc(outlen ? outlen : 1);
    OSSL_PARAM ps[2] = { OSSL_PARAM_END, OSSL_PARAM_END };
    if (ciphers[c] != NULL)
        ps[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_CIPHER, (char *)ciphers[c], 0);
    if (ctx != NULL && out != NULL && EVP_PKEY_decrypt_init_ex(ctx, ps) > 0) {
        size_t ol = outlen;
        EVP_PKEY_decrypt(ctx, out, &ol, data + 2, size - 2);
    }
    free(out);
    EVP_PKEY_CTX_free(ctx);
    ERR_clear_error();
    return 0;
}
