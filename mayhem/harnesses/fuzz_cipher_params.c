/* Cipher AlgorithmIdentifier parameters for the GOST ENGINE ciphers, as CMS EnvelopedData hands them
 * to EVP_CIPHER_asn1_to_param (gost89_get_asn1_parameters / d2i_GOST_CIPHER_PARAMS in gost_crypt.c,
 * gost2015_get_asn1_params / GOST2015_CIPHER_PARAMS in gost_gost2015.c, grasshopper params), followed
 * by decrypting a few blocks with the resulting context.
 * Input: byte0 = cipher index; rest = DER ASN1_TYPE parameters. */
#define GOST_FUZZ_ENGINE
#include "gost_fuzz_common.h"
#include <openssl/asn1.h>

static const int *nids;
static int nnids;

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc; (void)argv;
    ENGINE *e = gost_fuzz_engine();
    ENGINE_CIPHERS_PTR f = ENGINE_get_ciphers(e);
    if (f == NULL || (nnids = f(e, NULL, &nids, 0)) <= 0)
        abort();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return 0;
    ENGINE *e = gost_fuzz_engine();
    const EVP_CIPHER *c = ENGINE_get_cipher(e, nids[data[0] % nnids]);
    if (c == NULL)
        return 0;
    const unsigned char *p = data + 1;
    ASN1_TYPE *t = d2i_ASN1_TYPE(NULL, &p, (long)(size - 1));
    static const unsigned char key[64] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
    static const unsigned char msg[64] = "GOST cipher parameter fuzzing: decrypt these 64 bytes";
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (t != NULL && ctx != NULL && EVP_DecryptInit_ex(ctx, c, e, NULL, NULL)
        && EVP_CIPHER_asn1_to_param(ctx, t) > 0
        && EVP_DecryptInit_ex(ctx, NULL, NULL, key, NULL)) {
        unsigned char out[64 + 64];
        int ol;
        if (!(EVP_CIPHER_get_flags(c) & EVP_CIPH_FLAG_AEAD_CIPHER)
            && EVP_DecryptUpdate(ctx, out, &ol, msg, sizeof msg))
            EVP_DecryptFinal_ex(ctx, out, &ol);
        ASN1_TYPE *back = ASN1_TYPE_new();
        if (back != NULL)
            EVP_CIPHER_param_to_asn1(ctx, back);
        ASN1_TYPE_free(back);
    }
    EVP_CIPHER_CTX_free(ctx);
    ASN1_TYPE_free(t);
    ERR_clear_error();
    return 0;
}
