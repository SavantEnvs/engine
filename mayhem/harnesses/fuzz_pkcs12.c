/* PKCS#12 files through OpenSSL with the gostprov provider loaded, which registers the GOST PBE/PBMAC
 * algorithms and the CryptoPro key-bag cipher (gost_cryptopro_keybag.c, gost_cryptopro_keybag_asn1.c,
 * GOST MACs and KDFs). Input: a DER PKCS#12 file; it is opened with the fixed password "password",
 * as `openssl pkcs12 -passin pass:password` would. */
#define GOST_FUZZ_PROVIDER
#include "gost_fuzz_common.h"
#include <openssl/pkcs12.h>

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc; (void)argv;
    gost_fuzz_provider();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const unsigned char *p = data;
    PKCS12 *p12 = d2i_PKCS12(NULL, &p, (long)size);
    if (p12 != NULL) {
        EVP_PKEY *k = NULL;
        X509 *cert = NULL;
        STACK_OF(X509) *ca = NULL;
        PKCS12_verify_mac(p12, "password", -1);
        if (PKCS12_parse(p12, "password", &k, &cert, &ca)) {
            EVP_PKEY_free(k);
            X509_free(cert);
            OSSL_STACK_OF_X509_free(ca);
        }
        PKCS12_free(p12);
    }
    ERR_clear_error();
    return 0;
}
