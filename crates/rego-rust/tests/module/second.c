/* An OpenSSL provider for the tests of ../module.rs. Its algorithms claim
 * `fips=yes`, as the module's do. Every digest, MAC, signature, and shared secret
 * is 32 bytes of the value 7, and every signature verifies. The variable SECOND
 * selects its algorithms:
 *   a digest      only this digest
 *   a kind of key this kind of key, and all signatures, MACs, and ECDH
 *   generate      Ed25519 keys that the provider can generate but not import
 *   signatures    all signatures, MACs, and ECDH, without any kind of key */
#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <stdlib.h>
#include <string.h>

#define PROPERTIES "provider=second,fips=yes"
typedef void (*function)(void);

static char thing;

/* The headers of OpenSSL declare the type of each function. These declarations make
 * the compiler check the functions below, because a table has no types. */
static OSSL_FUNC_digest_newctx_fn make;
static OSSL_FUNC_digest_freectx_fn drop;
static OSSL_FUNC_digest_init_fn digest_init;
static OSSL_FUNC_digest_update_fn update;
static OSSL_FUNC_digest_final_fn sevens;
static OSSL_FUNC_digest_get_params_fn size;
static OSSL_FUNC_keymgmt_new_fn make;
static OSSL_FUNC_keymgmt_free_fn drop;
static OSSL_FUNC_keymgmt_has_fn key_has;
static OSSL_FUNC_keymgmt_gen_init_fn key_gen_init;
static OSSL_FUNC_keymgmt_gen_fn key_gen;
static OSSL_FUNC_keymgmt_gen_cleanup_fn drop;
static OSSL_FUNC_keymgmt_import_fn key_import;
static OSSL_FUNC_keymgmt_import_types_fn types;
static OSSL_FUNC_keymgmt_query_operation_name_fn ec_name;
static OSSL_FUNC_signature_newctx_fn signature_make;
static OSSL_FUNC_signature_freectx_fn drop;
static OSSL_FUNC_signature_digest_sign_init_fn signature_init;
static OSSL_FUNC_signature_digest_sign_fn sign;
static OSSL_FUNC_signature_digest_sign_update_fn update;
static OSSL_FUNC_signature_digest_sign_final_fn sevens;
static OSSL_FUNC_signature_digest_verify_init_fn signature_init;
static OSSL_FUNC_signature_digest_verify_fn verify;
static OSSL_FUNC_keyexch_newctx_fn make;
static OSSL_FUNC_keyexch_freectx_fn drop;
static OSSL_FUNC_keyexch_init_fn exchange_init;
static OSSL_FUNC_keyexch_set_peer_fn set_peer;
static OSSL_FUNC_keyexch_derive_fn sevens;
static OSSL_FUNC_provider_query_operation_fn query;

static void *make(void *provider) {
    (void)provider;
    return &thing;
}
static void drop(void *it) { (void)it; }
static int digest_init(void *context, const OSSL_PARAM params[]) {
    (void)context, (void)params;
    return 1;
}
static int update(void *context, const unsigned char *in, size_t length) {
    (void)context, (void)in, (void)length;
    return 1;
}
static int key_has(const void *key, int selection) {
    (void)key, (void)selection;
    return 1;
}
static void *key_gen_init(void *provider, int selection, const OSSL_PARAM params[]) {
    (void)selection, (void)params;
    return make(provider);
}
static void *key_gen(void *context, OSSL_CALLBACK *progress, void *argument) {
    (void)progress, (void)argument;
    return make(context);
}
static int key_import(void *key, int selection, const OSSL_PARAM params[]) {
    (void)key, (void)selection, (void)params;
    return 1;
}
static void *signature_make(void *provider, const char *properties) {
    (void)properties;
    return make(provider);
}
static int signature_init(void *context, const char *digest, void *key,
                          const OSSL_PARAM params[]) {
    (void)context, (void)digest, (void)key, (void)params;
    return 1;
}
static int verify(void *context, const unsigned char *signature, size_t signature_length,
                  const unsigned char *text, size_t length) {
    (void)context, (void)signature, (void)signature_length, (void)text, (void)length;
    return 1;
}
static int exchange_init(void *context, void *key, const OSSL_PARAM params[]) {
    (void)context, (void)key, (void)params;
    return 1;
}
static int set_peer(void *context, void *key) {
    (void)context, (void)key;
    return 1;
}

static int sevens(void *context, unsigned char *out, size_t *length, size_t size) {
    (void)context;
    if (out != NULL && size < 32)
        return 0;
    if (out != NULL)
        memset(out, 7, 32);
    *length = 32;
    return 1;
}
static int sign(void *context, unsigned char *out, size_t *length, size_t size,
                const unsigned char *text, size_t text_length) {
    (void)text, (void)text_length;
    return sevens(context, out, length, size);
}

/* The provider declares no import parameters. Its import callback accepts
 * any parameters for the selected key type. */
static const OSSL_PARAM *types(int selection) {
    (void)selection;
    static const OSSL_PARAM NONE[] = {OSSL_PARAM_END};
    return NONE;
}

/* The algorithms that use an EC key have other names than the key. */
static const char *ec_name(int operation) {
    return operation == OSSL_OP_KEYEXCH ? "ECDH" : "ECDSA";
}

static int size(OSSL_PARAM params[]) {
    OSSL_PARAM *one = OSSL_PARAM_locate(params, OSSL_DIGEST_PARAM_SIZE);
    if (one != NULL && !OSSL_PARAM_set_size_t(one, 32))
        return 0;
    one = OSSL_PARAM_locate(params, OSSL_DIGEST_PARAM_BLOCK_SIZE);
    return one == NULL || OSSL_PARAM_set_size_t(one, 64);
}

static const OSSL_DISPATCH DIGEST[] = {
    {OSSL_FUNC_DIGEST_NEWCTX, (function)make},
    {OSSL_FUNC_DIGEST_FREECTX, (function)drop},
    {OSSL_FUNC_DIGEST_INIT, (function)digest_init},
    {OSSL_FUNC_DIGEST_UPDATE, (function)update},
    {OSSL_FUNC_DIGEST_FINAL, (function)sevens},
    {OSSL_FUNC_DIGEST_GET_PARAMS, (function)size},
    {0, NULL},
};
#define MADE                                                                         \
    {OSSL_FUNC_KEYMGMT_NEW, (function)make}, {OSSL_FUNC_KEYMGMT_FREE, (function)drop}, \
        {OSSL_FUNC_KEYMGMT_HAS, (function)key_has},                                      \
        {OSSL_FUNC_KEYMGMT_GEN_INIT, (function)key_gen_init},                                \
        {OSSL_FUNC_KEYMGMT_GEN, (function)key_gen},                                     \
        {OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (function)drop}
#define TAKEN                                      \
    {OSSL_FUNC_KEYMGMT_IMPORT, (function)key_import}, {   \
        OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (function)types \
    }
static const OSSL_DISPATCH ONLY_MADE[] = {MADE, {0, NULL}};
static const OSSL_DISPATCH KEY[] = {MADE, TAKEN, {0, NULL}};
static const OSSL_DISPATCH KEY_OF_EC[] = {
    MADE, TAKEN, {OSSL_FUNC_KEYMGMT_QUERY_OPERATION_NAME, (function)ec_name}, {0, NULL}};
static const OSSL_DISPATCH SIGNATURE[] = {
    {OSSL_FUNC_SIGNATURE_NEWCTX, (function)signature_make},
    {OSSL_FUNC_SIGNATURE_FREECTX, (function)drop},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT, (function)signature_init},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN, (function)sign},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE, (function)update},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL, (function)sevens},
    {OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT, (function)signature_init},
    {OSSL_FUNC_SIGNATURE_DIGEST_VERIFY, (function)verify},
    {0, NULL},
};
static const OSSL_DISPATCH EXCHANGE[] = {
    {OSSL_FUNC_KEYEXCH_NEWCTX, (function)make},
    {OSSL_FUNC_KEYEXCH_FREECTX, (function)drop},
    {OSSL_FUNC_KEYEXCH_INIT, (function)exchange_init},
    {OSSL_FUNC_KEYEXCH_SET_PEER, (function)set_peer},
    {OSSL_FUNC_KEYEXCH_DERIVE, (function)sevens},
    {0, NULL},
};

static const OSSL_ALGORITHM SIGNATURES[] = {
    {"HMAC", PROPERTIES, SIGNATURE, NULL},
    {"RSA:rsaEncryption", PROPERTIES, SIGNATURE, NULL},
    {"ECDSA", PROPERTIES, SIGNATURE, NULL},
    {"ED25519", PROPERTIES, SIGNATURE, NULL},
    {"ML-DSA-44", PROPERTIES, SIGNATURE, NULL},
    {"ML-DSA-65", PROPERTIES, SIGNATURE, NULL},
    {"ML-DSA-87", PROPERTIES, SIGNATURE, NULL},
    {NULL, NULL, NULL, NULL},
};
static const OSSL_ALGORITHM EXCHANGES[] = {
    {"ECDH", PROPERTIES, EXCHANGE, NULL},
    {NULL, NULL, NULL, NULL},
};
static const char *const DIGESTS[][2] = {{"SHA1", "SHA1:SHA-1"},
                                         {"SHA256", "SHA2-256:SHA-256:SHA256"},
                                         {"SHA384", "SHA2-384:SHA-384:SHA384"},
                                         {"SHA512", "SHA2-512:SHA-512:SHA512"}};
static OSSL_ALGORITHM one[2];

static const OSSL_ALGORITHM *query(void *context, int kind, int *never_kept) {
    (void)context;
    *never_kept = 0;
    const char *has = getenv("SECOND");
    if (has == NULL)
        return NULL;
    one[0] = (OSSL_ALGORITHM){has, PROPERTIES, KEY, NULL};
    int is_digest = 0;
    for (size_t at = 0; at < sizeof DIGESTS / sizeof *DIGESTS; at++)
        if (strcmp(has, DIGESTS[at][0]) == 0) {
            is_digest = 1;
            one[0].algorithm_names = DIGESTS[at][1];
            one[0].implementation = DIGEST;
        }
    if (kind == OSSL_OP_DIGEST)
        return is_digest ? one : NULL;
    if (is_digest)
        return NULL;
    int is_key = strcmp(has, "signatures") != 0;
    if (kind == OSSL_OP_KEYMGMT && is_key) {
        if (strcmp(has, "generate") == 0)
            one[0] = (OSSL_ALGORITHM){"ED25519", PROPERTIES, ONLY_MADE, NULL};
        if (strcmp(has, "EC") == 0)
            one[0].implementation = KEY_OF_EC;
        return one;
    }
    if (strcmp(has, "generate") == 0)
        return NULL;
    if (kind == OSSL_OP_SIGNATURE)
        return SIGNATURES;
    if (kind == OSSL_OP_KEYEXCH)
        return EXCHANGES;
    return NULL;
}

static const OSSL_DISPATCH PROVIDER[] = {
    {OSSL_FUNC_PROVIDER_QUERY_OPERATION, (function)query},
    {0, NULL},
};

int OSSL_provider_init(const OSSL_CORE_HANDLE *handle, const OSSL_DISPATCH *in,
                       const OSSL_DISPATCH **out, void **context) {
    (void)handle;
    (void)in;
    *out = PROVIDER;
    *context = &thing;
    return 1;
}
