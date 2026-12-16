/* GOST SubjectPublicKeyInfo decoding through the gostprov provider (as in a certificate): provider
 * decoder + pub_decode/gost_decode_nid_params (gost_prov_decoder.c, gost_ameth.c, gost_params.c),
 * then re-encode and print (gost_prov_encoder.c). Input: DER SubjectPublicKeyInfo. */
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
    EVP_PKEY *k = d2i_PUBKEY(NULL, &p, (long)size);
    if (k != NULL) {
        unsigned char *der = NULL;
        int n = i2d_PUBKEY(k, &der);
        BIO *b = BIO_new(BIO_s_mem());
        EVP_PKEY_print_public(b, k, 0, NULL);
        EVP_PKEY_print_params(b, k, 0, NULL);
        if (n > 0) {
            const unsigned char *q = der;
            EVP_PKEY *k2 = d2i_PUBKEY(NULL, &q, n);
            if (k2 != NULL)
                EVP_PKEY_eq(k, k2);
            EVP_PKEY_free(k2);
        }
        BIO_free(b);
        OPENSSL_free(der);
        EVP_PKEY_free(k);
    }
    ERR_clear_error();
    return 0;
}
