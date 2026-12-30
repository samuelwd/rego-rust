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
static void *make(void) { return &thing; }
static void drop(void *it) { (void)it; }
static int yes(void) { return 1; }

static int sevens(void *context, unsigned char *out, size_t *length, size_t size) {
    (void)context;
    if (out != NULL && size < 32)
        return 0;
    if (out != NULL)
        memset(out, 7, 32);
    *length = 32;
    return 1;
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
    {OSSL_FUNC_DIGEST_INIT, (function)yes},
    {OSSL_FUNC_DIGEST_UPDATE, (function)yes},
    {OSSL_FUNC_DIGEST_FINAL, (function)sevens},
    {OSSL_FUNC_DIGEST_GET_PARAMS, (function)size},
    {0, NULL},
};
#define MADE                                                                         \
    {OSSL_FUNC_KEYMGMT_NEW, (function)make}, {OSSL_FUNC_KEYMGMT_FREE, (function)drop}, \
        {OSSL_FUNC_KEYMGMT_HAS, (function)yes},                                      \
        {OSSL_FUNC_KEYMGMT_GEN_INIT, (function)make},                                \
        {OSSL_FUNC_KEYMGMT_GEN, (function)make},                                     \
        {OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (function)drop}
#define TAKEN                                      \
    {OSSL_FUNC_KEYMGMT_IMPORT, (function)yes}, {   \
        OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (function)types \
    }
static const OSSL_DISPATCH ONLY_MADE[] = {MADE, {0, NULL}};
static const OSSL_DISPATCH KEY[] = {MADE, TAKEN, {0, NULL}};
static const OSSL_DISPATCH KEY_OF_EC[] = {
    MADE, TAKEN, {OSSL_FUNC_KEYMGMT_QUERY_OPERATION_NAME, (function)ec_name}, {0, NULL}};
static const OSSL_DISPATCH SIGNATURE[] = {
    {OSSL_FUNC_SIGNATURE_NEWCTX, (function)make},
    {OSSL_FUNC_SIGNATURE_FREECTX, (function)drop},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT, (function)yes},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN, (function)sevens},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE, (function)yes},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL, (function)sevens},
    {OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT, (function)yes},
    {OSSL_FUNC_SIGNATURE_DIGEST_VERIFY, (function)yes},
    {0, NULL},
};
static const OSSL_DISPATCH EXCHANGE[] = {
    {OSSL_FUNC_KEYEXCH_NEWCTX, (function)make},
    {OSSL_FUNC_KEYEXCH_FREECTX, (function)drop},
    {OSSL_FUNC_KEYEXCH_INIT, (function)yes},
    {OSSL_FUNC_KEYEXCH_SET_PEER, (function)yes},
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
