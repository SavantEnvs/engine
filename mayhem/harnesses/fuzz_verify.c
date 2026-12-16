/* GOST R 34.10 signature verification through the gostprov provider (gost_prov_signature.c,
 * gost_ec_sign.c unpack_cp_signature/gost_ec_verify, Streebog/GOST94 digests), as in X509_verify /
 * CMS SignerInfo. Input: byte0 = fixed public key (bits 0-1); byte1 = signature length; then the
 * signature, then the signed message. */
#define GOST_FUZZ_PROVIDER
#include "gost_fuzz_common.h"

static EVP_PKEY *keys[4];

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
    int k = data[0] & 3;
    size_t sl = data[1];
    if (sl > size - 2)
        sl = size - 2;
    const uint8_t *sig = data + 2, *msg = data + 2 + sl;
    size_t ml = size - 2 - sl;
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    if (m != NULL
        && EVP_DigestVerifyInit_ex(m, NULL, FIXED_KEYS[k].md, NULL, NULL, keys[k], NULL) > 0)
        EVP_DigestVerify(m, sig, sl, msg, ml);
    EVP_MD_CTX_free(m);
    ERR_clear_error();
    return 0;
}
