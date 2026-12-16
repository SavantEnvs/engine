/* GOST PKCS#8 PrivateKeyInfo decoding through the gostprov provider: priv_decode_gost (OCTET STRING,
 * INTEGER and masked-key forms, unmask_priv_key), public key derivation (gost_ameth.c,
 * gost_prov_decoder.c, gost_prov_keymgmt.c), then re-encode, print and sign a fixed digest.
 * Input: DER PKCS#8. */
#define GOST_FUZZ_PROVIDER
#include "gost_fuzz_common.h"
#include <openssl/bio.h>

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc; (void)argv;
    gost_fuzz_provider();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const unsigned char *p = data;
    EVP_PKEY *k = d2i_AutoPrivateKey(NULL, &p, (long)size);
    if (k != NULL) {
        unsigned char *der = NULL;
        i2d_PrivateKey(k, &der);
        BIO *b = BIO_new(BIO_s_mem());
        EVP_PKEY_print_private(b, k, 0, NULL);
        static const unsigned char dgst[64] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL);
        if (ctx != NULL && EVP_PKEY_sign_init(ctx) > 0) {
            size_t sl = 0;
            int bits = EVP_PKEY_get_bits(k);
            size_t dl = bits > 256 ? 64 : 32;
            if (EVP_PKEY_sign(ctx, NULL, &sl, dgst, dl) > 0 && sl > 0 && sl <= 1024) {
                unsigned char *sig = malloc(sl);
                if (sig != NULL)
                    EVP_PKEY_sign(ctx, sig, &sl, dgst, dl);
                free(sig);
            }
        }
        EVP_PKEY_CTX_free(ctx);
        BIO_free(b);
        OPENSSL_free(der);
        EVP_PKEY_free(k);
    }
    ERR_clear_error();
    return 0;
}
