/* Seed generator for fuzz_pkcs12 (mayhem layer; not built by build.sh, not a fuzz target).
 *
 * Writes GOST PKCS#12 files with the password "password" that fuzz_pkcs12 opens:
 *   engine mode   (link the lib_gost_engine objects, -DSEEDGEN_ENGINE): RFC 9337 PBES2 files
 *                 (Kuznyechik/Magma CTR-ACPKM, GOST 28147-89, PBKDF2 with HMAC-Streebog) with a
 *                 GOST HMAC outer MAC, made by PKCS12_create as upstream's test_pkcs12_rfc9337.c
 *                 does. The engine is used because stock OpenSSL 3.5 cannot emit them through the
 *                 provider without upstream's libcrypto patch (patches/pkcs12).
 *   provider mode (link the lib_gost_prov objects + libprov): PFX files whose shrouded key bag uses
 *                 the CryptoPro PBE OID 1.2.840.113549.1.12.1.80, the inverse of the decode pipeline
 *                 in gost_cryptopro_keybag.c: legacy_pbe_kdf -> CFB(CPBlob{.., payload hdr ||
 *                 CPExportBlob}) with the CEK ECB-wrapped under KDF_GOSTR3411_2012_256(K, ukm).
 *                 Every file is checked to round-trip through PKCS12_parse before it is written.
 * Build inside the commit image, linking it like a -standalone harness in mayhem/build.sh (same objects,
 * core libs, static OpenSSL, $SANITIZER_FLAGS), with -I/mayhem -I/mayhem/mayhem/harnesses and
 * -DSEEDGEN_ENGINE for the engine half.
 * Usage: seedgen <outdir>   (keybag salts/UKMs are fixed, so those files are deterministic) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/pkcs12.h>
#include <openssl/x509.h>
#include <openssl/asn1t.h>
#include "gost_fuzz_keys.h"

static const char *outdir;
static const char PASS[] = "password";

static void die(const char *what)
{
    fprintf(stderr, "seedgen: %s failed\n", what);
    ERR_print_errors_fp(stderr);
    exit(1);
}

static void write_p12(PKCS12 *p12, const char *name)
{
    unsigned char *der = NULL;
    int len = i2d_PKCS12(p12, &der);
    char path[4096];
    FILE *f;
    if (len <= 0)
        die("i2d_PKCS12");
    snprintf(path, sizeof(path), "%s/%s", outdir, name);
    f = fopen(path, "wb");
    if (f == NULL || fwrite(der, 1, (size_t)len, f) != (size_t)len || fclose(f) != 0)
        die(path);
    OPENSSL_free(der);
    printf("wrote %s (%d bytes)\n", path, len);
}

static void check_parse(PKCS12 *p12, const char *name)
{
    EVP_PKEY *k = NULL;
    X509 *c = NULL;
    STACK_OF(X509) *ca = NULL;
    if (!PKCS12_verify_mac(p12, PASS, -1))
        die("PKCS12_verify_mac");
    if (!PKCS12_parse(p12, PASS, &k, &c, &ca) || k == NULL)
        die(name);
    printf("%s: parsed key %s\n", name, EVP_PKEY_get0_type_name(k));
    EVP_PKEY_free(k);
    X509_free(c);
    OSSL_STACK_OF_X509_free(ca);
}

static EVP_PKEY *fixed_key(const unsigned char *der, size_t len)
{
    const unsigned char *p = der;
    EVP_PKEY *k = d2i_AutoPrivateKey(NULL, &p, (long)len);
    if (k == NULL)
        die("d2i_AutoPrivateKey");
    return k;
}

#ifdef SEEDGEN_ENGINE
#include <openssl/engine.h>
#include "gost-engine.h"

static X509 *self_signed(EVP_PKEY *k, const char *md)
{
    X509 *x = X509_new();
    X509_NAME *n = X509_NAME_new();
    ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)"gost-fuzz", -1, -1, 0);
    X509_set_subject_name(x, n);
    X509_set_issuer_name(x, n);
    X509_NAME_free(n);
    ASN1_TIME_set_string(X509_getm_notBefore(x), "20260101000000Z");
    ASN1_TIME_set_string(X509_getm_notAfter(x), "20360101000000Z");
    X509_set_version(x, 2);
    if (!X509_set_pubkey(x, k) || !X509_sign(x, k, EVP_get_digestbyname(md)))
        die("X509_sign");
    return x;
}

int main(int argc, char **argv)
{
    static const struct { const char *cipher, *mac, *file; int key; } cases[] = {
        { "kuznyechik-ctr-acpkm", "md_gost12_512", "rfc9337_kuznyechik_ctr_acpkm_mac512.p12", 1 },
        { "magma-ctr-acpkm", "md_gost12_256", "rfc9337_magma_ctr_acpkm_mac256.p12", 0 },
        { "kuznyechik-ctr-acpkm-omac", "md_gost12_256", "rfc9337_kuznyechik_ctr_acpkm_omac_mac256.p12", 0 },
        { "magma-ctr-acpkm-omac", "md_gost12_512", "rfc9337_magma_ctr_acpkm_omac_mac512.p12", 1 },
        { "gost89", "md_gost94", "gost89_pbe_mac94.p12", 0 },
    };
    ENGINE *e;
    EVP_PKEY *keys[2];
    X509 *certs[2];
    size_t i;
    if (argc != 2)
        return 2;
    outdir = argv[1];
    ENGINE_load_gost();
    e = ENGINE_by_id("gost");
    if (e == NULL || !ENGINE_init(e) || !ENGINE_set_default(e, ENGINE_METHOD_ALL))
        die("engine");
    keys[0] = fixed_key(key_gost2012_256_A, sizeof(key_gost2012_256_A));
    keys[1] = fixed_key(key_gost2012_512_A, sizeof(key_gost2012_512_A));
    certs[0] = self_signed(keys[0], "md_gost12_256");
    certs[1] = self_signed(keys[1], "md_gost12_512");
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        int nid = OBJ_sn2nid(cases[i].cipher);
        PKCS12 *p12;
        if (nid == NID_undef)
            die(cases[i].cipher);
        p12 = PKCS12_create(PASS, "gost-fuzz", keys[cases[i].key], certs[cases[i].key], NULL,
                            nid, nid, 1, 1, 0); /* iter 1: cheap per exec */
        if (p12 == NULL)
            die(cases[i].file);
        if (!PKCS12_set_mac(p12, PASS, -1, NULL, 0, 1, EVP_get_digestbyname(cases[i].mac)))
            die("PKCS12_set_mac");
        check_parse(p12, cases[i].file);
        write_p12(p12, cases[i].file);
        PKCS12_free(p12);
    }
    return 0;
}

#else /* provider mode: CryptoPro keybag */
#include <openssl/provider.h>
#include "gost89.h"
#include "gost_cryptopro_keybag_asn1.h"

int GOST_provider_init(const OSSL_CORE_HANDLE *, const OSSL_DISPATCH *, const OSSL_DISPATCH **,
                       void **);
int legacy_pbe_kdf(const char *pass, int passlen, const unsigned char *salt, size_t salt_len,
                   int iters, unsigned char out_K[32]);
int kdf_gostr3411_2012_256(const unsigned char K[32], const unsigned char *label, size_t label_len,
                           const unsigned char *seed, size_t seed_len, unsigned char out_Ke[32]);

static void set_os(ASN1_OCTET_STRING *s, const unsigned char *d, int n)
{
    if (!ASN1_OCTET_STRING_set(s, d, n))
        die("ASN1_OCTET_STRING_set");
}

static void set_obj(ASN1_OBJECT **o, const char *oid)
{
    ASN1_OBJECT_free(*o);
    *o = OBJ_txt2obj(oid, 1);
    if (*o == NULL)
        die(oid);
}

/* One keybag PFX. iters is the keybag KDF and outer-MAC iteration count (CSP uses 2000);
 * is512 selects the 64-byte key and the 0x42AA payload header. */
static void keybag(int is512, const EVP_MD *macmd, int iters, const char *file)
{
    static const unsigned char label[4] = { 0x26, 0xbd, 0xb8, 0x78 };
    unsigned char salt[16], ukm[8], K[32], Ke[32], raw[64], cek[64], hdr[16], mac4[4] = { 1, 2, 3, 4 };
    int raw_len = is512 ? 64 : 32, i, eb_len, blob_len, pv_len;
    unsigned char *eb_der = NULL, *blob_der = NULL, *pv_der = NULL, *payload, *ct;
    gost_ctx g;
    CPExportBlob *eb = CPExportBlob_new();
    CPBlob *blob = CPBlob_new();
    CPParamsValue *pv = CPParamsValue_new();
    X509_SIG *sig = X509_SIG_new();
    X509_ALGOR *alg;
    ASN1_OCTET_STRING *digest;
    ASN1_STRING *params;
    PKCS12_SAFEBAG *bag;
    STACK_OF(PKCS12_SAFEBAG) *bags = sk_PKCS12_SAFEBAG_new_null();
    STACK_OF(PKCS7) *safes = sk_PKCS7_new_null();
    PKCS7 *p7;
    PKCS12 *p12;

    for (i = 0; i < 16; i++)
        salt[i] = (unsigned char)(0xA0 + i + is512);
    for (i = 0; i < 8; i++)
        ukm[i] = (unsigned char)(0x50 + i);
    for (i = 0; i < raw_len; i++) /* little-endian scalar, well below the group order */
        raw[i] = (unsigned char)(i + 1);
    raw[raw_len - 1] = 0x01;

    if (!legacy_pbe_kdf(PASS, (int)strlen(PASS), salt, sizeof(salt), iters, K))
        die("legacy_pbe_kdf");
    if (!kdf_gostr3411_2012_256(K, label, sizeof(label), ukm, sizeof(ukm), Ke))
        die("kdf_gostr3411_2012_256");
    gost_init(&g, &Gost28147_CryptoProParamSetA);
    gost_key_nomask(&g, Ke);
    gost_enc(&g, raw, cek, raw_len / 8);
    gost_destroy(&g);

    /* CPExportBlob { CPExportBlob2 { ukm, cek{enc,mac}, [0] CPPrivateKeyInfo }, notused } */
    set_os(eb->value->ukm, ukm, sizeof(ukm));
    set_os(eb->value->cek->enc, cek, raw_len);
    set_os(eb->value->cek->mac, mac4, sizeof(mac4));
    if (!ASN1_BIT_STRING_set(eb->value->oids->version, (unsigned char *)"\0", 1))
        die("bitstring");
    set_obj(&eb->value->oids->privateKeyAlgorithm->algorithm,
            is512 ? "1.2.643.7.1.1.1.2" : "1.2.643.7.1.1.1.1");
    set_obj(&eb->value->oids->privateKeyAlgorithm->params->curve,
            is512 ? "1.2.643.7.1.2.1.2.1" : "1.2.643.7.1.2.1.1.1");
    set_obj(&eb->value->oids->privateKeyAlgorithm->params->digest,
            is512 ? "1.2.643.7.1.1.2.3" : "1.2.643.7.1.1.2.2");
    set_os(eb->notused, mac4, sizeof(mac4));
    eb_len = i2d_CPExportBlob(eb, &eb_der);
    if (eb_len <= 0)
        die("i2d_CPExportBlob");

    /* CPBlob { version, notused, value = 16-byte header (magic at [4:6]) || CPExportBlob } */
    memset(hdr, 0, sizeof(hdr));
    hdr[0] = 0x07; hdr[1] = 0x02;
    hdr[4] = is512 ? 0x42 : 0x46; hdr[5] = 0xAA;
    payload = OPENSSL_malloc(16 + (size_t)eb_len);
    memcpy(payload, hdr, 16);
    memcpy(payload + 16, eb_der, (size_t)eb_len);
    ASN1_INTEGER_set(blob->version, 0);
    blob->notused = ASN1_TYPE_new();
    ASN1_TYPE_set(blob->notused, V_ASN1_NULL, NULL);
    set_os(blob->value, payload, 16 + eb_len);
    blob_len = i2d_CPBlob(blob, &blob_der);
    if (blob_len <= 0)
        die("i2d_CPBlob");

    /* CFB-encrypt under K, IV = salt[:8] (inverse of cryptopro_cfb_decrypt). */
    ct = OPENSSL_malloc((size_t)blob_len);
    {
        unsigned char fb[8], ks[8];
        int j;
        gost_init(&g, &Gost28147_CryptoProParamSetA);
        gost_key_nomask(&g, K);
        memcpy(fb, salt, 8);
        for (i = 0; i < blob_len; i += 8) {
            gostcrypt(&g, fb, ks);
            for (j = 0; j < 8 && i + j < blob_len; j++)
                ct[i + j] = blob_der[i + j] ^ ks[j];
            if (i + 8 <= blob_len)
                memcpy(fb, ct + i, 8);
        }
        gost_destroy(&g);
    }

    /* Shrouded key bag: algorithm 1.2.840.113549.1.12.1.80 with CPParamsValue { salt, iters }. */
    set_os(pv->salt, salt, sizeof(salt));
    ASN1_INTEGER_set(pv->iters, iters);
    pv_len = i2d_CPParamsValue(pv, &pv_der);
    params = ASN1_STRING_type_new(V_ASN1_SEQUENCE);
    ASN1_STRING_set(params, pv_der, pv_len);
    X509_SIG_getm(sig, &alg, &digest);
    if (!X509_ALGOR_set0(alg, OBJ_txt2obj("1.2.840.113549.1.12.1.80", 1), V_ASN1_SEQUENCE, params))
        die("X509_ALGOR_set0");
    set_os(digest, ct, blob_len);
    bag = PKCS12_SAFEBAG_create0_pkcs8(sig);
    if (bag == NULL || !PKCS12_add_friendlyname_asc(bag, "gost-fuzz", -1))
        die("safebag");
    sk_PKCS12_SAFEBAG_push(bags, bag);
    p7 = PKCS12_pack_p7data(bags);
    if (p7 == NULL)
        die("PKCS12_pack_p7data");
    sk_PKCS7_push(safes, p7);
    p12 = PKCS12_init(NID_pkcs7_data);
    if (p12 == NULL || !PKCS12_pack_authsafes(p12, safes))
        die("PKCS12_pack_authsafes");
    if (!PKCS12_set_mac(p12, PASS, -1, NULL, 0, iters, macmd))
        die("PKCS12_set_mac");
    check_parse(p12, file);
    write_p12(p12, file);

    PKCS12_free(p12);
    sk_PKCS7_pop_free(safes, PKCS7_free);
    sk_PKCS12_SAFEBAG_pop_free(bags, PKCS12_SAFEBAG_free);
    CPExportBlob_free(eb);
    CPBlob_free(blob);
    CPParamsValue_free(pv);
    OPENSSL_free(eb_der);
    OPENSSL_free(blob_der);
    OPENSSL_free(pv_der);
    OPENSSL_free(payload);
    OPENSSL_free(ct);
}

int main(int argc, char **argv)
{
    if (argc != 2)
        return 2;
    outdir = argv[1];
    if (!OSSL_PROVIDER_add_builtin(NULL, "gostprov", GOST_provider_init)
        || OSSL_PROVIDER_load(NULL, "gostprov") == NULL
        || OSSL_PROVIDER_load(NULL, "default") == NULL)
        die("provider");
    keybag(0, EVP_sha256(), 2000, "cryptopro_keybag_256_macsha256.p12");
    keybag(1, EVP_sha256(), 1, "cryptopro_keybag_512_iter1_macsha256.p12");
    keybag(0, EVP_sha512(), 1, "cryptopro_keybag_256_iter1_macsha512.p12");
    return 0;
}
#endif
