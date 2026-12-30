/* Loaded into a process of ../module.rs, to do what a host must not do or what
 * the openssl crate has no call for. LOSE says what getppid() does:
 *   property   lets OpenSSL answer by name with algorithms that aren't approved
 *   method     (at the start) a random generator of the host's, which gives 'A's
 *   generator  says a number that grows each time this thread's private generator
 *              is asked, or 0 when that generator is the module's */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

static int is(const char *what) {
    const char *asked = getenv("LOSE");
    return asked != NULL && strcmp(asked, what) == 0;
}

static int fill(unsigned char *out, int length) {
    memset(out, 'A', (size_t)length);
    return 1;
}

static int ready(void) { return 1; }

static const RAND_METHOD method = {NULL, fill, NULL, NULL, fill, ready};

__attribute__((constructor)) static void begin(void) {
    if (is("method"))
        RAND_set_rand_method(&method);
}

static pid_t asked(void) {
    EVP_RAND_CTX *private = RAND_get0_private(NULL);
    /* It takes a new seed for each request, and counts the seeds. */
    unsigned count = 0, each = 1;
    OSSL_PARAM often[] = {OSSL_PARAM_uint("reseed_requests", &each), OSSL_PARAM_END};
    OSSL_PARAM wanted[] = {OSSL_PARAM_uint("reseed_counter", &count), OSSL_PARAM_END};
    const OSSL_PROVIDER *from = EVP_RAND_get0_provider(EVP_RAND_CTX_get0_rand(private));
    if (strcmp(OSSL_PROVIDER_get0_name(from), "fips") == 0)
        return 0;
    return EVP_RAND_CTX_set_params(private, often) &&
                   EVP_RAND_CTX_get_params(private, wanted) ? (pid_t)count : 0;
}

pid_t getppid(void) {
    if (is("generator"))
        return asked();
    if (is("property"))
        EVP_default_properties_enable_fips(NULL, 0);
    return (pid_t)syscall(SYS_getppid);
}
