/* Stateful use of every cipher the GOST ENGINE registers (GOST 28147-89 modes, Magma/Kuznyechik
 * ECB/CBC/CFB/OFB/CTR, CTR-ACPKM(-OMAC), MGM AEAD, key wrap ciphers; gost_crypt.c,
 * gost_grasshopper_cipher.c, gost_gost2015.c, gost_mgm_gf.c, gost_keyexpimp.c) driven by an op script,
 * including the EVP_CTRL_KEY_MESH section size, AEAD IV/tag controls and re-initialisation.
 * Input: byte0 = cipher index; byte1 bit0 = encrypt; then key and IV (cipher's own lengths), then ops:
 *   0 len  : CipherUpdate with the next len bytes (output buffer sized exactly to len + block size)
 *   1 a b  : ctrl(EVP_CTRL_KEY_MESH, (int16_t)(a<<8|b))
 *   2 len  : ctrl(EVP_CTRL_AEAD_SET_IVLEN, len)
 *   3 len  : ctrl(EVP_CTRL_AEAD_SET_TAG, len, next len bytes)
 *   4 len  : ctrl(EVP_CTRL_AEAD_GET_TAG, len) into an exact buffer
 *   5      : re-init with the same key/IV
 *   6      : CipherFinal
 *   7 len  : AEAD ciphers: CipherUpdate as AAD (out == NULL, the documented AAD form); others: as 0 */
#define GOST_FUZZ_ENGINE
#include "gost_fuzz_common.h"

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
    if (size < 2)
        return 0;
    ENGINE *e = gost_fuzz_engine();
    const EVP_CIPHER *c = ENGINE_get_cipher(e, nids[data[0] % nnids]);
    if (c == NULL)
        return 0;
    int enc = data[1] & 1;
    int aead = (EVP_CIPHER_get_flags(c) & EVP_CIPH_FLAG_AEAD_CIPHER) != 0;
    size_t kl = EVP_CIPHER_get_key_length(c), il = EVP_CIPHER_get_iv_length(c);
    size_t bs = EVP_CIPHER_get_block_size(c);
    const uint8_t *p = data + 2, *end = data + size;
    if ((size_t)(end - p) < kl + il)
        return 0;
    const uint8_t *key = p, *iv = il ? p + kl : NULL;
    p += kl + il;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL || !EVP_CipherInit_ex(ctx, c, e, key, iv, enc))
        goto done;
    while (p < end) {
        int op = *p++ % 8;
        unsigned char *buf;
        int ol;
        if (op == 5) {
            EVP_CipherInit_ex(ctx, NULL, NULL, key, iv, enc);
            continue;
        }
        if (op == 6) {
            buf = malloc(bs + 1);
            EVP_CipherFinal_ex(ctx, buf, &ol);
            free(buf);
            continue;
        }
        size_t len = p < end ? *p++ : 0;
        switch (op) {
        case 0:
        case 7:
            if (len > (size_t)(end - p))
                len = end - p;
            buf = op == 0 || !aead ? malloc(len + bs + 1) : NULL;
            EVP_CipherUpdate(ctx, buf, &ol, p, (int)len);
            free(buf);
            p += len;
            break;
        case 1: {
            int lo = p < end ? *p++ : 0;
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_KEY_MESH, (int16_t)((len << 8) | lo), NULL);
            break;
        }
        case 2:
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, (int)len, NULL);
            break;
        case 3:
            if (len > (size_t)(end - p))
                len = end - p;
            buf = malloc(len + 1);
            memcpy(buf, p, len);
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, (int)len, buf);
            free(buf);
            p += len;
            break;
        case 4:
            buf = malloc(len + 1);
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, (int)len, buf);
            free(buf);
            break;
        }
    }
done:
    EVP_CIPHER_CTX_free(ctx);
    ERR_clear_error();
    return 0;
}
