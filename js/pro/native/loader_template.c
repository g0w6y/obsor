#include <node_api.h>
#include <openssl/evp.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>

static const unsigned char SALT[]  = { %%SALT%% };
static const unsigned char NONCE[] = { %%NONCE%% };
static const unsigned char TAG[]   = { %%TAG%% };
static const unsigned char CT[]    = { %%CT%% };
static const size_t CT_LEN = %%CT_LEN%%;
static const char *KEY_ENV = "%%KEY_ENV%%";
static const char *ALIAS   = "%%ALIAS%%";

#define SC_N %%N%%
#define SC_R %%R%%
#define SC_P %%P%%
#define SC_MAXMEM ((uint64_t)256 * 1024 * 1024)
#define KEYLEN 32

static int derive_key(const unsigned char *secret, size_t slen, unsigned char *out) {
    return EVP_PBE_scrypt((const char *)secret, slen, SALT, sizeof(SALT),
                          SC_N, SC_R, SC_P, SC_MAXMEM, out, KEYLEN) == 1;
}

static int decrypt_payload(const unsigned char *key,
                           unsigned char **pt_out, int *pt_len) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return 0;
    int ok = 0, len = 0, total = 0;
    unsigned char *pt = (unsigned char *)malloc(CT_LEN ? CT_LEN : 1);
    if (!pt) { EVP_CIPHER_CTX_free(ctx); return 0; }
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) goto done;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int)sizeof(NONCE), NULL) != 1) goto done;
    if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, NONCE) != 1) goto done;
    if (EVP_DecryptUpdate(ctx, pt, &len, CT, (int)CT_LEN) != 1) goto done;
    total = len;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, (int)sizeof(TAG), (void *)TAG) != 1) goto done;
    if (EVP_DecryptFinal_ex(ctx, pt + total, &len) != 1) goto done;
    total += len;
    *pt_out = pt; *pt_len = total; ok = 1;
done:
    if (!ok) { OPENSSL_cleanse(pt, CT_LEN); free(pt); }
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

static napi_value env_var(napi_env env, const char *name) {
    const char *v = getenv(name);
    napi_value out;
    if (!v) { napi_get_undefined(env, &out); return out; }
    napi_create_string_utf8(env, v, NAPI_AUTO_LENGTH, &out);
    return out;
}

%%EXTRA_FUNCS%%

static napi_value Run(napi_env env, napi_callback_info info) {
    const char *secret = getenv(KEY_ENV);
    if (!secret || !*secret) { napi_throw_error(env, NULL, "init failed"); return NULL; }

    unsigned char key[KEYLEN];
    if (!derive_key((const unsigned char *)secret, strlen(secret), key)) {
        napi_throw_error(env, NULL, "init failed");
        return NULL;
    }

    unsigned char *pt = NULL; int ptlen = 0;
    int okd = decrypt_payload(key, &pt, &ptlen);
    OPENSSL_cleanse(key, KEYLEN);
    if (!okd) { napi_throw_error(env, NULL, "init failed"); return NULL; }

    napi_value script, result;
    napi_status st = napi_create_string_utf8(env, (const char *)pt, (size_t)ptlen, &script);
    OPENSSL_cleanse(pt, ptlen);
    free(pt);
    if (st != napi_ok) { napi_throw_error(env, NULL, "init failed"); return NULL; }

    if (napi_run_script(env, script, &result) != napi_ok) return NULL;
    return result;
}

static napi_value Init(napi_env env, napi_value exports) {
    napi_value run_fn;
    napi_create_function(env, "run", NAPI_AUTO_LENGTH, Run, NULL, &run_fn);
    napi_set_named_property(env, exports, "run", run_fn);

    if (ALIAS[0] != '\0') {
        napi_value global, native_obj;
        napi_get_global(env, &global);
        napi_create_object(env, &native_obj);
%%EXTRA_ATTACH%%
        napi_set_named_property(env, global, ALIAS, native_obj);
    }

    return exports;
}

NAPI_MODULE(NODE_GYP_MODULE_NAME, Init)
