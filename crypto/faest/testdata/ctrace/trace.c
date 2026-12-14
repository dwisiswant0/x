/*
 * trace.c: golden test-vector generator for a pure-Go FAEST port.
 *
 * Upstream: https://github.com/jedisct1/libfaest at
 * 2bb864ca7e60be832a1958c8c52a2c227cd4cd22 (MIT, FAEST 3.0).
 *
 * Build it as src/test/test.c is built: copy this file to src/test/trace.c in
 * a libfaest checkout at the pinned commit, so that "../faest/sign.h" and
 * "vectors.h" resolve. Prints one JSON document on stdout; stdout is valid
 * only if the exit status is 0. Diagnostics go to stderr. See README.md.
 *
 * With "--full FILE" it also writes FILE: the full bytes of the intermediates
 * that stdout lists only as SHA-256 digests, for FAEST-128f and FAEST-EM-128f.
 * Stdout is the same with or without the option.
 *
 * Every value is produced by calling libfaest. The signature trace calls the
 * vtable of faest_soft_implementation step by step, in the order of
 * faest_generic_sign and faest_generic_verify (src/faest/sign.c at the pinned
 * commit), then checks the result against the real functions.
 *
 * Copied from upstream, so keep them in sync with it:
 *  - sha256, unhex, all_params, params_by_name: src/test/test.c.
 *  - faest_generic_open:  src/faest/sign.c lines 57-122.
 *  - message_digest:      src/faest/sign.c lines 124-129.
 *  - hash_iv:             src/faest/sign.c lines 131-136.
 *  - hash_chall_1:        src/faest/sign.c lines 138-147.
 *  - hash_chall_2:        src/faest/sign.c lines 149-158.
 *  - sign_work:           src/faest/sign.c lines 160-163.
 *  - work_alloc:          src/faest/sign.c lines 165-179.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../faest/sign.h"
#include "../faest/soft_aes.h"
#include "vectors.h"

#define LIBFAEST_SHA "2bb864ca7e60be832a1958c8c52a2c227cd4cd22"

#define FAIL(...)                                                \
    do {                                                         \
        fprintf(stderr, "trace: self-check failed (%s:%d): ",    \
                __FILE__, __LINE__);                             \
        fprintf(stderr, __VA_ARGS__);                            \
        fprintf(stderr, "\n");                                   \
        exit(1);                                                 \
    } while (0)

/* ---- test.c: hex decoding, SHA-256, parameter lookup ---- */

static size_t
unhex(uint8_t *out, const char *hex)
{
    size_t n = strlen(hex) / 2, i;

    for (i = 0; i < n; i++) {
        unsigned v;

        if (sscanf(hex + 2 * i, "%2x", &v) != 1) {
            FAIL("bad hex");
        }
        out[i] = (uint8_t) v;
    }
    return n;
}

typedef struct sha256 {
    uint32_t h[8];
    uint8_t  buf[64];
    uint64_t len;
} sha256;

static uint32_t
ror32(uint32_t x, int n)
{
    return (x >> n) | (x << (32 - n));
}

static void
sha256_block(sha256 *s, const uint8_t *p)
{
    static const uint32_t k[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    };
    uint32_t w[64], a, b, c, d, e, f, g, h;
    int      i;

    for (i = 0; i < 16; i++) {
        w[i] = (uint32_t) p[4 * i] << 24 | (uint32_t) p[4 * i + 1] << 16 |
               (uint32_t) p[4 * i + 2] << 8 | p[4 * i + 3];
    }
    for (i = 16; i < 64; i++) {
        const uint32_t s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        const uint32_t s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);

        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = s->h[0], b = s->h[1], c = s->h[2], d = s->h[3], e = s->h[4], f = s->h[5], g = s->h[6],
    h = s->h[7];
    for (i = 0; i < 64; i++) {
        const uint32_t t1 =
            h + (ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25)) + ((e & f) ^ (~e & g)) + k[i] + w[i];
        const uint32_t t2 =
            (ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));

        h = g, g = f, f = e, e = d + t1, d = c, c = b, b = a, a = t1 + t2;
    }
    s->h[0] += a, s->h[1] += b, s->h[2] += c, s->h[3] += d, s->h[4] += e, s->h[5] += f,
        s->h[6] += g, s->h[7] += h;
}

static void
sha256_init(sha256 *s)
{
    static const uint32_t iv[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };

    memcpy(s->h, iv, sizeof iv);
    s->len = 0;
}

static void
sha256_update(sha256 *s, const uint8_t *in, size_t n)
{
    while (n > 0) {
        s->buf[s->len % 64] = *in++;
        s->len++;
        n--;
        if (s->len % 64 == 0) {
            sha256_block(s, s->buf);
        }
    }
}

static void
sha256_final(sha256 *s, uint8_t out[32])
{
    const uint64_t bits = s->len * 8;
    uint8_t        pad  = 0x80, len[8];
    int            i;

    sha256_update(s, &pad, 1);
    pad = 0;
    while (s->len % 64 != 56) {
        sha256_update(s, &pad, 1);
    }
    for (i = 0; i < 8; i++) {
        len[i] = (uint8_t) (bits >> (56 - 8 * i));
    }
    sha256_update(s, len, 8);
    for (i = 0; i < 8; i++) {
        out[4 * i] = (uint8_t) (s->h[i] >> 24), out[4 * i + 1] = (uint8_t) (s->h[i] >> 16);
        out[4 * i + 2] = (uint8_t) (s->h[i] >> 8), out[4 * i + 3] = (uint8_t) s->h[i];
    }
}

static void
sha256_of(uint8_t out[32], const uint8_t *in, size_t n)
{
    sha256 s;

    sha256_init(&s);
    sha256_update(&s, in, n);
    sha256_final(&s, out);
}

static const faest_params *const all_params[] = {
    &faest_params_128s,    &faest_params_128f,    &faest_params_192s,    &faest_params_192f,
    &faest_params_256s,    &faest_params_256f,    &faest_params_em_128s, &faest_params_em_128f,
    &faest_params_em_192s, &faest_params_em_192f, &faest_params_em_256s, &faest_params_em_256f,
};

#define N_PARAMS (sizeof all_params / sizeof all_params[0])

static const faest_params *
params_by_name(const char *name)
{
    unsigned i;

    for (i = 0; i < N_PARAMS; i++) {
        if (strcmp(all_params[i]->name, name) == 0) {
            return all_params[i];
        }
    }
    FAIL("unknown parameter set %s", name);
    return NULL;
}

/* ---- JSON output ---- */

static int json_first = 1;

static void
sep(void)
{
    if (!json_first) {
        putchar(',');
    }
    json_first = 0;
}

static void
obj_open(void)
{
    putchar('{');
    json_first = 1;
}

static void
obj_close(void)
{
    putchar('}');
    json_first = 0;
}

static void
arr_open(const char *key)
{
    sep();
    printf("\"%s\":[", key);
    json_first = 1;
}

static void
arr_close(void)
{
    putchar(']');
    json_first = 0;
}

static void
put_hex(const uint8_t *b, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++) {
        printf("%02x", b[i]);
    }
}

static void
fld_str(const char *key, const char *s)
{
    sep();
    printf("\"%s\":\"%s\"", key, s);
}

static void
fld_u32(const char *key, uint32_t v)
{
    sep();
    printf("\"%s\":%u", key, (unsigned) v);
}

static void
fld_bool(const char *key, int v)
{
    sep();
    printf("\"%s\":%s", key, v ? "true" : "false");
}

static void
fld_hex(const char *key, const uint8_t *b, size_t n)
{
    sep();
    printf("\"%s\":\"", key);
    put_hex(b, n);
    putchar('"');
}

/* ---- full values for --full ---- */

/* A copy of one value, and the digest that stdout lists for it. */
typedef struct blob {
    uint8_t *p;
    size_t   n;
    uint8_t  sha[32];
} blob;

typedef struct full_set {
    const char *name;
    blob        c, u, v, witness, d, decom, signature, q, q_after_d;
} full_set;

/* The two sets --full records. */
static const char *const full_names[2] = { "FAEST-128f", "FAEST-EM-128f" };
static full_set          g_full[2];
static unsigned          g_nfull;
static int               g_want_full;
/* The set being traced, or NULL when its values aren't recorded. */
static full_set *g_cap;

#define CAP(field) (g_cap != NULL ? &g_cap->field : NULL)

static void
blob_keep(blob *k, const uint8_t *b, size_t n)
{
    if (k == NULL) {
        return;
    }
    if ((k->p = malloc(n)) == NULL) {
        FAIL("out of memory");
    }
    memcpy(k->p, b, n);
    k->n = n;
}

/* SHA-256 of b[0..n), for values too large to list. If k is not NULL, also keep a
 * copy of the value, with the digest printed, for --full. */
static void
fld_sha(const char *key, const uint8_t *b, size_t n, blob *k)
{
    uint8_t d[32];

    sha256_of(d, b, n);
    fld_hex(key, d, 32);
    if (k != NULL) {
        blob_keep(k, b, n);
        memcpy(k->sha, d, 32);
    }
}

/* Rows of lb bytes, concatenated. */
static void
fld_rows(const char *key, uint8_t rows[][FAEST_MAX_LAMBDA_BYTES], unsigned n, unsigned lb)
{
    unsigned i;

    sep();
    printf("\"%s\":\"", key);
    for (i = 0; i < n; i++) {
        put_hex(rows[i], lb);
    }
    putchar('"');
}

/* ---- sign.c copies ---- */

static void
faest_generic_open(const faest_params *p, const faest_implementation *impl, const uint8_t *root,
                   const uint8_t iv[16], const uint8_t *leaf_hash_key, const uint16_t *hidden,
                   uint8_t *out)
{
    faest_paths    paths;
    uint8_t        keys[FAEST_MAX_MARKED][32];
    uint8_t        children[FAEST_MAX_TAU][128];
    const uint8_t *kp[FAEST_MAX_MARKED];
    uint32_t       tw[FAEST_MAX_MARKED];
    uint8_t       *revealed = out + p->tau * p->com_length;
    unsigned       lb = p->lambda_bytes, idx, i, side, level, first = 0, child = 1, reveal_at;

    faest_paths_init(p, hidden, &paths);
    memset(out, 0, p->opening_length);
    memcpy(keys[0], root, lb);
    reveal_at = paths.parents_count;
    for (level = 0; first < paths.marked_count; level++) {
        const uint32_t end_node = (2u << level) - 1;
        unsigned       last = first, n = 0;

        while (last < paths.marked_count && paths.marked[last] < end_node) {
            if (paths.marked[last] < p->first_leaf) {
                kp[n] = keys[last];
                tw[n] = paths.marked[last];
                n++;
            }
            last++;
        }
        impl->prg_many(p->lambda, kp, tw, n, iv, &children[0][0], 128, 2 * lb);
        for (idx = first, n = 0; idx < last; idx++) {
            const uint32_t node = paths.marked[idx];

            if (node >= p->first_leaf) {
                continue;
            }
            for (side = 0; side < 2; side++) {
                if (child < paths.marked_count && paths.marked[child] == 2 * node + 1 + side) {
                    memcpy(keys[child++], children[n] + side * lb, lb);
                } else {
                    memcpy(revealed + (size_t) --reveal_at * lb, children[n] + side * lb, lb);
                }
            }
            n++;
        }
        first = last;
    }
    for (idx = paths.marked_count - p->tau; idx < paths.marked_count; idx++) {
        i     = faest_vector_of(p, paths.marked[idx] - p->first_leaf);
        kp[i] = keys[idx];
        tw[i] = faest_leaf_tweak(p, i);
    }
    impl->prg_many(p->lambda, kp, tw, p->tau, iv, &children[0][0], 128,
                   p->em ? p->com_length : 4 * lb);
    for (i = 0; i < p->tau; i++) {
        uint8_t *com = out + i * p->com_length;

        if (p->em) {
            memcpy(com, children[i], p->com_length);
        } else {
            impl->leaf_hash(p->lambda, leaf_hash_key, children[i], com);
        }
    }
    faest_memzero(keys, paths.marked_count * sizeof keys[0]);
    faest_memzero(children, sizeof children);
}

static void
message_digest(const faest_params *p, faest_hash_state *h, uint8_t *mu)
{
    faest_hash_final(h, FAEST_H2_0);
    faest_hash_squeeze(h, mu, 2 * p->lambda_bytes);
}

static void
hash_iv(const faest_params *p, uint8_t iv[16], const uint8_t *mu, const uint8_t *sig)
{
    faest_hash(p->lambda, FAEST_H4, iv, 16, sig + p->off_iv_pre, FAEST_IV_LENGTH, mu,
               2 * p->lambda_bytes, NULL, 0, NULL, 0, NULL, 0);
}

static void
hash_chall_1(const faest_params *p, uint8_t *chall_1, const uint8_t *mu, const uint8_t *hcom,
             const uint8_t *sig)
{
    const unsigned lb = p->lambda_bytes;

    faest_hash(p->lambda, FAEST_H2_1, chall_1, 8 * lb + 8, mu, 2 * lb, hcom, 2 * lb, sig + p->off_c,
               (size_t) (p->tau - 1) * p->ell_bytes, sig + p->off_c_mult,
               (size_t) FAEST_N_MASK * p->n_mult_bytes, sig + p->off_iv_pre, FAEST_IV_LENGTH);
}

static void
hash_chall_2(const faest_params *p, uint8_t *chall_2, const uint8_t *chall_1,
             const uint8_t *v_tilde, const uint8_t *sig)
{
    const unsigned lb = p->lambda_bytes;

    faest_hash(p->lambda, FAEST_H2_2, chall_2, 3 * lb + 8, chall_1, 8 * lb + 8,
               sig + p->off_u_tilde, 4 * lb, v_tilde, 4 * lb, sig + p->off_d, p->ell_bytes, NULL,
               0);
}

typedef struct sign_work {
    faest_commitment com;
    uint8_t          witness[FAEST_MAX_ELL_BYTES];
} sign_work;

/* Free *base, not the returned pointer. */
static uint8_t *
work_alloc(const faest_implementation *impl, const faest_params *p, size_t own, void **base)
{
    uint8_t *b = malloc(ROUND64(own) + impl->work_bytes(p) + 63);

    *base = b;
    if (b == NULL) {
        return NULL;
    }
    return b + ((64 - ((uintptr_t) b & 63)) & 63);
}

static void
blob_check(const char *set, const char *what, const blob *k, size_t want_len)
{
    uint8_t d[32];

    if (k->p == NULL || k->n != want_len) {
        FAIL("%s: --full %s: %zu bytes, want %zu", set, what, k->n, want_len);
    }
    sha256_of(d, k->p, k->n);
    if (memcmp(d, k->sha, 32) != 0) {
        FAIL("%s: --full %s: SHA-256 differs from the digest in the main output", set, what);
    }
}

/* Every full value must hash to the digest that stdout lists for it. */
static void
full_check(const full_set *f)
{
    const faest_params *p  = params_by_name(f->name);
    const size_t        lb = p->lambda_bytes;

    blob_check(f->name, "c", &f->c, (size_t) (p->tau - 1) * p->ell_bytes);
    blob_check(f->name, "u", &f->u, p->ell_bytes);
    blob_check(f->name, "v", &f->v, (size_t) p->ell * lb);
    blob_check(f->name, "witness", &f->witness, p->ell_bytes);
    blob_check(f->name, "d", &f->d, p->ell_bytes);
    blob_check(f->name, "decom", &f->decom, p->opening_length);
    blob_check(f->name, "signature", &f->signature, p->sig_length);
    blob_check(f->name, "q", &f->q, (size_t) p->ell * lb);
    blob_check(f->name, "q_after_d", &f->q_after_d, (size_t) p->ell * lb);
}

static void
full_hex(FILE *out, const char *key, const blob *k, const char *tail)
{
    size_t i;

    fprintf(out, "\"%s\":\"", key);
    for (i = 0; i < k->n; i++) {
        fprintf(out, "%02x", k->p[i]);
    }
    fprintf(out, "\"%s", tail);
}

/* One JSON document: {"libfaest": sha, "sets": [{name, c, ..., verify: {q, q_after_d}}]}. */
static void
full_write(const char *path)
{
    FILE    *out;
    unsigned i;

    if (g_nfull != 2) {
        FAIL("--full: recorded %u sets, want 2", g_nfull);
    }
    if ((out = fopen(path, "wb")) == NULL) {
        FAIL("--full: cannot create %s", path);
    }
    fprintf(out, "{\"libfaest\":\"%s\",\"sets\":[", LIBFAEST_SHA);
    for (i = 0; i < 2; i++) {
        const full_set *f = &g_full[i];

        fprintf(out, "%s{\"name\":\"%s\",", i == 0 ? "" : ",", f->name);
        full_hex(out, "c", &f->c, ",");
        full_hex(out, "u", &f->u, ",");
        full_hex(out, "v", &f->v, ",");
        full_hex(out, "witness", &f->witness, ",");
        full_hex(out, "d", &f->d, ",");
        full_hex(out, "decom", &f->decom, ",");
        full_hex(out, "signature", &f->signature, ",");
        fprintf(out, "\"verify\":{");
        full_hex(out, "q", &f->q, ",");
        full_hex(out, "q_after_d", &f->q_after_d, "}}");
    }
    fprintf(out, "]}\n");
    if (fclose(out) != 0) {
        FAIL("--full: cannot write %s", path);
    }
}

/* ---- signature trace ---- */

static void
start_hash(const faest_params *p, faest_hash_state *h, const uint8_t *pk, const uint8_t *msg,
           size_t mlen)
{
    faest_hash_init(h, p->lambda);
    faest_hash_update(h, pk, p->pk_length);
    faest_hash_update(h, msg, mlen);
}

/* Values the verify trace compares with the signer's. */
static uint8_t g_hcom[64], g_v_tilde[128], g_chall_2[3 * 32 + 8];

/*
 * faest_generic_sign (sign.c lines 181-266) over faest_soft_implementation,
 * printing each intermediate. Fills sig; leaves the JSON object open.
 */
static void
trace_sign(const faest_params *p, uint8_t *sig, const uint8_t *sk, const uint8_t *pk,
           const uint8_t *msg, size_t mlen, const uint8_t *rho, size_t rho_len)
{
    const faest_implementation *impl    = &faest_soft_implementation;
    const size_t                own     = ROUND64(sizeof(sign_work)) + FAEST_ROWS_BYTES(p);
    sign_work                  *wk;
    uint8_t                    *mem, *bwork;
    void                       *base;
    const uint8_t              *key   = sk + p->owf_input_length;
    const uint8_t              *input = pk, *output = pk + p->owf_input_length;
    unsigned                    lb = p->lambda_bytes, i;
    uint8_t  mu[64], root[32], iv[16], chall_1[8 * 32 + 8], chall_2[3 * 32 + 8];
    uint8_t  v_tilde[4 * 32], a[FAEST_D_ZK][FAEST_MAX_LAMBDA_BYTES];
    uint8_t  prefix[3 * 32 + 8 + FAEST_D_ZK * 32], chall_3[32];
    uint8_t *iv_pre = sig + p->off_iv_pre, *c = sig + p->off_c;
    uint8_t *c_mult = sig + p->off_c_mult, *u_tilde = sig + p->off_u_tilde;
    uint8_t *d = sig + p->off_d;
    uint16_t hidden[FAEST_MAX_TAU];
    faest_hash_state h, hr;
    uint32_t ctr;
    const size_t c_len = (size_t) (p->tau - 1) * p->ell_bytes;
    const size_t c_mult_len = (size_t) FAEST_N_MASK * p->n_mult_bytes;

    if (!((key[0] & 3) != 3)) {
        FAIL("%s: invalid key", p->name);
    }
    if ((mem = work_alloc(impl, p, own, &base)) == NULL) {
        FAIL("%s: out of memory", p->name);
    }
    memset(sig, 0, p->sig_length);
    wk        = (sign_work *) (void *) mem;
    wk->com.v = mem + ROUND64(sizeof(sign_work));
    bwork     = mem + ROUND64(own);

    start_hash(p, &h, pk, msg, mlen);
    message_digest(p, &h, mu);
    fld_hex("mu", mu, 2 * lb);

    faest_hash_init(&hr, p->lambda);
    faest_hash_update(&hr, key, lb);
    faest_hash_update(&hr, mu, 2 * lb);
    faest_hash_update(&hr, rho, rho_len);
    faest_hash_final(&hr, FAEST_H3);
    faest_hash_squeeze(&hr, root, lb);
    faest_hash_squeeze(&hr, iv_pre, FAEST_IV_LENGTH);
    fld_hex("root", root, lb);
    fld_hex("iv_pre", iv_pre, FAEST_IV_LENGTH);
    hash_iv(p, iv, mu, sig);
    fld_hex("iv", iv, 16);

    impl->commit(p, root, iv, c, c_mult, &wk->com, bwork);
    fld_hex("hcom", wk->com.hcom, 2 * lb);
    memcpy(g_hcom, wk->com.hcom, 2 * lb);
    fld_sha("c_sha256", c, c_len, CAP(c));
    fld_hex("c_mult", c_mult, c_mult_len);

    hash_chall_1(p, chall_1, mu, wk->com.hcom, sig);
    fld_hex("chall_1", chall_1, 8 * lb + 8);

    impl->vole_hash(p, chall_1, wk->com.u, NULL, wk->com.u_bar, u_tilde);
    impl->vole_hash(p, chall_1, NULL, wk->com.v, wk->com.v_bar, v_tilde);
    memcpy(g_v_tilde, v_tilde, 4 * lb);
    fld_sha("u_sha256", wk->com.u, p->ell_bytes, CAP(u));
    fld_sha("v_sha256", wk->com.v, (size_t) p->ell * lb, CAP(v));
    fld_rows("u_bar", wk->com.u_bar, FAEST_N_MASK, lb);
    fld_rows("v_bar", wk->com.v_bar, FAEST_N_MASK, lb);

    impl->extend_witness(p, key, sk, wk->witness);
    fld_sha("witness_sha256", wk->witness, p->ell_bytes, CAP(witness));
    fld_hex("u_tilde", u_tilde, 4 * lb);
    fld_hex("v_tilde", v_tilde, 4 * lb);
    for (i = 0; i < p->ell_bytes; i++) {
        d[i] = wk->witness[i] ^ wk->com.u[i];
    }
    fld_sha("d_sha256", d, p->ell_bytes, CAP(d));
    hash_chall_2(p, chall_2, chall_1, v_tilde, sig);
    memcpy(g_chall_2, chall_2, 3 * lb + 8);
    fld_hex("chall_2", chall_2, 3 * lb + 8);

    impl->prove(p, wk->witness, &wk->com, input, output, chall_2, a, bwork);
    arr_open("a");
    for (i = 0; i < FAEST_D_ZK; i++) {
        sep();
        putchar('"');
        put_hex(a[i], lb);
        putchar('"');
    }
    arr_close();
    memcpy(prefix, chall_2, 3 * lb + 8);
    for (i = 0; i < FAEST_D_ZK; i++) {
        memcpy(prefix + 3 * lb + 8 + i * lb, a[i], lb);
    }
    for (i = 1; i < FAEST_D_ZK; i++) {
        memcpy(sig + p->off_a_tilde + (i - 1) * lb, a[i], lb);
    }

    ctr = impl->grind(p, prefix, 3 * lb + 8 + FAEST_D_ZK * lb, chall_3);
    memcpy(sig + p->off_chall_3, chall_3, lb);
    fld_hex("chall_3", chall_3, lb);
    fld_u32("ctr", ctr);
    faest_decode_challenge(p, chall_3, hidden);
    faest_generic_open(p, impl, root, iv, wk->com.leaf_hash_key, hidden, sig + p->off_decom);
    store32_le(sig + p->off_ctr, ctr);
    fld_sha("decom_sha256", sig + p->off_decom, p->opening_length, CAP(decom));

    faest_memzero(root, sizeof root);
    faest_memzero(mem, ROUND64(own) + impl->secret_work_bytes(p));
    free(base);
}

typedef struct verify_trace {
    uint8_t delta[32], q_tilde[128], d_tilde[128], a0[32], q_bar[FAEST_N_MASK][32];
    uint8_t q_sha[32], q_after_d_sha[32], chall_2[3 * 32 + 8];
} verify_trace;

/*
 * faest_generic_verify (sign.c lines 268-320) over faest_soft_implementation.
 * Returns 0 when the signature is accepted.
 */
static int
trace_verify(const faest_params *p, const uint8_t *sig, const uint8_t *pk, const uint8_t *msg,
             size_t mlen, verify_trace *vt)
{
    const faest_implementation *impl = &faest_soft_implementation;
    const size_t                own  = ROUND64(sizeof(faest_reconstruction)) + FAEST_ROWS_BYTES(p);
    faest_reconstruction       *rec;
    uint8_t                    *mem;
    void                       *base;
    int                         ret;
    unsigned                    lb = p->lambda_bytes, i;
    uint8_t                     mu[64], iv[16], chall_1[8 * 32 + 8], chall_2[3 * 32 + 8];
    uint8_t                     q_tilde[4 * 32], d_tilde[4 * 32], a0[32], expected[32];
    const uint8_t              *chall_3 = sig + p->off_chall_3;
    const uint8_t              *c = sig + p->off_c, *c_mult = sig + p->off_c_mult;
    const uint8_t              *u_tilde = sig + p->off_u_tilde, *d = sig + p->off_d;
    const uint8_t              *a_tilde = sig + p->off_a_tilde;
    uint16_t                    hidden[FAEST_MAX_TAU];
    faest_hash_state            h;

    start_hash(p, &h, pk, msg, mlen);
    message_digest(p, &h, mu);
    if (!faest_grinding_bits_zero(p, chall_3)) {
        return -1;
    }
    faest_decode_challenge(p, chall_3, hidden);
    if (!faest_opening_is_canonical(p, hidden, sig + p->off_decom)) {
        return -1;
    }
    if ((mem = work_alloc(impl, p, own, &base)) == NULL) {
        FAIL("%s: out of memory", p->name);
    }
    rec    = (faest_reconstruction *) (void *) mem;
    rec->q = mem + ROUND64(sizeof *rec);
    hash_iv(p, iv, mu, sig);
    impl->reconstruct(p, iv, chall_3, sig + p->off_decom, c, c_mult, rec, mem + ROUND64(own));
    hash_chall_1(p, chall_1, mu, rec->hcom, sig);
    impl->vole_hash(p, chall_1, NULL, rec->q, rec->q_bar, q_tilde);
    for (i = 0; i < 4; i++) {
        uint8_t  t[32];
        unsigned j;

        impl->field_mul(p->lambda, t, u_tilde + i * lb, rec->delta);
        for (j = 0; j < lb; j++) {
            d_tilde[i * lb + j] = q_tilde[i * lb + j] ^ t[j];
        }
    }
    hash_chall_2(p, chall_2, chall_1, d_tilde, sig);

    memset(vt, 0, sizeof *vt);
    memcpy(vt->delta, rec->delta, lb);
    memcpy(vt->q_tilde, q_tilde, 4 * lb);
    memcpy(vt->d_tilde, d_tilde, 4 * lb);
    memcpy(vt->q_bar, rec->q_bar, sizeof vt->q_bar);
    memcpy(vt->chall_2, chall_2, 3 * lb + 8);
    sha256_of(vt->q_sha, rec->q, (size_t) p->ell * lb);
    blob_keep(CAP(q), rec->q, (size_t) p->ell * lb);
    if (memcmp(rec->hcom, g_hcom, 2 * lb) != 0) {
        FAIL("%s: reconstructed hcom differs from the signer's", p->name);
    }

    impl->verify(p, d, rec, pk, pk + p->owf_input_length, chall_2, a_tilde, a0, mem + ROUND64(own));
    sha256_of(vt->q_after_d_sha, rec->q, (size_t) p->ell * lb);
    blob_keep(CAP(q_after_d), rec->q, (size_t) p->ell * lb);
    memcpy(vt->a0, a0, lb);
    faest_hash(p->lambda, FAEST_H2_3, expected, lb, chall_2, 3 * lb + 8, a0, lb, a_tilde,
               (size_t) (FAEST_D_ZK - 1) * lb, sig + p->off_ctr, 4, NULL, 0);
    ret = faest_verify_n(expected, chall_3, lb);
    free(base);
    return ret;
}

static uint8_t sig[32768], bad[32768];

static void
signature_vectors(void)
{
    static const char *const want_abc =
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    uint8_t  msg[256], rho[16], digest[32], want[64];
    size_t   mlen = unhex(msg, tv_message), rho_len = unhex(rho, tv_rho);
    unsigned i;

    sha256_of(digest, (const uint8_t *) "abc", 3);
    unhex(want, want_abc);
    if (memcmp(digest, want, 32) != 0) {
        FAIL("sha256(\"abc\") is wrong");
    }
    if (N_PARAMS != sizeof test_vectors / sizeof test_vectors[0]) {
        FAIL("vectors.h and the parameter list differ in length");
    }

    arr_open("signature_vectors");
    for (i = 0; i < sizeof test_vectors / sizeof test_vectors[0]; i++) {
        const faest_params *p = params_by_name(test_vectors[i].name);
        faest_hash_state    h;
        verify_trace        vt, vt_bad;
        uint8_t             sk[64], pk[64], got_pk[64];
        const faest_implementation *best = faest_current_implementation;
        int                 rc;

        if (p->sig_length > sizeof sig) {
            FAIL("%s: signature buffer too small", p->name);
        }
        fprintf(stderr, "trace: %s\n", p->name);
        unhex(sk, test_vectors[i].sk);
        unhex(pk, test_vectors[i].pk);
        if (strlen(test_vectors[i].sk) != 2 * (size_t) p->sk_length ||
            strlen(test_vectors[i].pk) != 2 * (size_t) p->pk_length) {
            FAIL("%s: key length", p->name);
        }
        memcpy(got_pk, sk, p->sk_length);
        if (faest_generic_pk(p, got_pk, got_pk) != 0 || memcmp(got_pk, pk, p->pk_length) != 0) {
            FAIL("%s: pk from sk differs from vectors.h", p->name);
        }

        g_cap = NULL;
        if (g_want_full) {
            unsigned f;

            for (f = 0; f < 2; f++) {
                if (strcmp(p->name, full_names[f]) == 0) {
                    g_cap       = &g_full[f];
                    g_cap->name = full_names[f];
                    g_nfull++;
                }
            }
        }

        sep();
        obj_open();
        fld_str("name", p->name);
        fld_hex("sk", sk, p->sk_length);
        fld_hex("pk", pk, p->pk_length);
        fld_hex("msg", msg, mlen);
        fld_hex("rho", rho, rho_len);
        trace_sign(p, sig, sk, pk, msg, mlen, rho, rho_len);
        fld_sha("signature_sha256", sig, p->sig_length, CAP(signature));

        /* The trace must equal the real faest_generic_sign, byte for byte. */
        {
            static uint8_t real[32768];

            memset(real, 0, p->sig_length);
            start_hash(p, &h, pk, msg, mlen);
            if (faest_generic_sign(p, real, &h, sk, pk, rho, rho_len) != 0) {
                FAIL("%s: faest_generic_sign failed", p->name);
            }
            if (memcmp(real, sig, p->sig_length) != 0) {
                FAIL("%s: traced signature differs from faest_generic_sign (%s)", p->name,
                     best->name);
            }
        }
        sha256_of(digest, sig, p->sig_length);
        unhex(want, test_vectors[i].signature_sha256);
        if (memcmp(digest, want, 32) != 0) {
            FAIL("%s: signature SHA-256 differs from vectors.h", p->name);
        }

        /* Verify: the trace accepts, the real function accepts. */
        rc = trace_verify(p, sig, pk, msg, mlen, &vt);
        if (rc != 0) {
            FAIL("%s: traced verification rejects the signature", p->name);
        }
        start_hash(p, &h, pk, msg, mlen);
        if (faest_generic_verify(p, sig, &h, pk) != 0) {
            FAIL("%s: faest_generic_verify rejects the signature", p->name);
        }
        if (memcmp(vt.d_tilde, g_v_tilde, 4 * p->lambda_bytes) != 0) {
            FAIL("%s: d_tilde differs from the signer's v_tilde", p->name);
        }
        if (memcmp(vt.chall_2, g_chall_2, 3 * p->lambda_bytes + 8) != 0) {
            FAIL("%s: verifier's chall_2 differs from the signer's", p->name);
        }

        if (g_cap != NULL) {
            /* These are the digests that stdout lists below. */
            memcpy(g_cap->q.sha, vt.q_sha, 32);
            memcpy(g_cap->q_after_d.sha, vt.q_after_d_sha, 32);
            full_check(g_cap);
            g_cap = NULL;
        }

        /* A flipped bit must be rejected by both, so that acceptance means something. */
        memcpy(bad, sig, p->sig_length);
        bad[p->off_d] ^= 1;
        if (trace_verify(p, bad, pk, msg, mlen, &vt_bad) == 0) {
            FAIL("%s: traced verification accepts a modified signature", p->name);
        }
        start_hash(p, &h, pk, msg, mlen);
        if (faest_generic_verify(p, bad, &h, pk) == 0) {
            FAIL("%s: faest_generic_verify accepts a modified signature", p->name);
        }

        sep();
        printf("\"verify\":");
        obj_open();
        fld_hex("delta", vt.delta, p->lambda_bytes);
        fld_hex("q_sha256", vt.q_sha, 32);
        fld_hex("q_tilde", vt.q_tilde, 4 * p->lambda_bytes);
        fld_hex("d_tilde", vt.d_tilde, 4 * p->lambda_bytes);
        fld_hex("a0", vt.a0, p->lambda_bytes);
        /* Extras: q after impl->verify applied d in place, and the masks. */
        fld_hex("q_after_d_sha256", vt.q_after_d_sha, 32);
        fld_rows("q_bar", vt.q_bar, FAEST_N_MASK, p->lambda_bytes);
        obj_close();
        obj_close();
    }
    arr_close();
}

/* ---- keygen ---- */

static void
keygen_vectors(void)
{
    unsigned i, s;

    arr_open("keygen");
    for (i = 0; i < N_PARAMS; i++) {
        const faest_params *p = all_params[i];

        for (s = 0; s < 2; s++) {
            uint8_t  seed[32], sk[64], pk[64], again[64];
            unsigned j;

            for (j = 0; j < 32; j++) {
                seed[j] = s == 0 ? (uint8_t) j : 0xa5;
            }
            if (faest_generic_keypair(p, pk, sk, seed) != 0) {
                FAIL("%s: faest_generic_keypair failed", p->name);
            }
            if (faest_generic_pk(p, again, sk) != 0 || memcmp(again, pk, p->pk_length) != 0) {
                FAIL("%s: keypair pk differs from faest_generic_pk", p->name);
            }
            sep();
            obj_open();
            fld_str("name", p->name);
            fld_hex("seed", seed, 32);
            fld_hex("sk", sk, p->sk_length);
            fld_hex("pk", pk, p->pk_length);
            obj_close();
        }
    }
    arr_close();
}

/* ---- prg ---- */

static void
prg_vectors(void)
{
    static const unsigned lambdas[3] = { 128, 192, 256 };
    static const uint32_t tweaks[5]  = { 0, 1, 0x80000000u, 0x7fffffffu, 0xffffffffu };
    const faest_implementation *soft = &faest_soft_implementation;
    unsigned                    l, t, k, j;

    arr_open("prg");
    for (l = 0; l < 3; l++) {
        const unsigned lambda = lambdas[l], lb = lambda / 8;
        const unsigned lens[4] = { 16, 2 * lb, 4 * lb, 128 };
        uint8_t        key[32], iv[16];

        for (j = 0; j < lb; j++) {
            key[j] = (uint8_t) j;
        }
        for (j = 0; j < 16; j++) {
            iv[j] = (uint8_t) (15 - j);
        }
        for (t = 0; t < 5; t++) {
            const uint8_t *kp[1] = { key };
            uint8_t        full[128];

            soft->prg_many(lambda, kp, &tweaks[t], 1, iv, full, 128, 128);
            for (k = 0; k < 4; k++) {
                uint8_t out[128];
                int     dup = 0;

                for (j = 0; j < k; j++) {
                    dup |= lens[j] == lens[k];
                }
                if (dup) {
                    continue;
                }
                memset(out, 0, sizeof out);
                soft->prg_many(lambda, kp, &tweaks[t], 1, iv, out, 128, lens[k]);
                if (memcmp(out, full, lens[k]) != 0) {
                    FAIL("prg lambda=%u: a short output is not a prefix of the long one", lambda);
                }
                sep();
                obj_open();
                fld_u32("lambda", lambda);
                fld_hex("key", key, lb);
                fld_hex("iv", iv, 16);
                fld_u32("tweak", tweaks[t]);
                fld_u32("len", lens[k]);
                fld_hex("out", out, lens[k]);
                obj_close();
            }
        }
    }
    arr_close();
}

/* ---- leaf_hash ---- */

static void
leaf_hash_vectors(void)
{
    static const unsigned lambdas[3] = { 128, 192, 256 };
    const faest_implementation *soft = &faest_soft_implementation;
    unsigned                    l, n, j;

    arr_open("leaf_hash");
    for (l = 0; l < 3; l++) {
        const unsigned lambda = lambdas[l], lb = lambda / 8;

        for (n = 0; n < 2; n++) {
            uint8_t uhash[3 * 32], x[4 * 32], out[3 * 32];

            /* Pair 0: uhash = i, x = 37 i. Pair 1: uhash = 37 i, x = i. All mod 256. */
            for (j = 0; j < 3 * lb; j++) {
                uhash[j] = (uint8_t) (n == 0 ? j : 37 * j);
            }
            for (j = 0; j < 4 * lb; j++) {
                x[j] = (uint8_t) (n == 0 ? 37 * j : j);
            }
            soft->leaf_hash(lambda, uhash, x, out);
            sep();
            obj_open();
            fld_u32("lambda", lambda);
            fld_hex("uhash", uhash, 3 * lb);
            fld_hex("x", x, 4 * lb);
            fld_hex("out", out, 3 * lb);
            obj_close();
        }
    }
    arr_close();
}

/* ---- field_mul ---- */

static void
field_mul_vectors(void)
{
    static const unsigned lambdas[3] = { 128, 192, 256 };
    const faest_implementation *soft = &faest_soft_implementation;
    unsigned                    l, n, j;

    arr_open("field_mul");
    for (l = 0; l < 3; l++) {
        const unsigned lambda = lambdas[l], lb = lambda / 8;

        for (n = 0; n < 4; n++) {
            uint8_t a[32], b[32], out[32], swapped[32];

            /* 0 * 37 i; 1 * 37 i; all ones * all ones; i * 37 i. All mod 256. */
            for (j = 0; j < lb; j++) {
                a[j] = n == 0 ? 0 : n == 1 ? (uint8_t) (j == 0) : n == 2 ? 0xff : (uint8_t) j;
                b[j] = n == 2 ? 0xff : (uint8_t) (37 * j);
            }
            soft->field_mul(lambda, out, a, b);
            soft->field_mul(lambda, swapped, b, a);
            if (memcmp(out, swapped, lb) != 0) {
                FAIL("field_mul lambda=%u: not commutative", lambda);
            }
            if (n == 0) {
                for (j = 0; j < lb; j++) {
                    if (out[j] != 0) {
                        FAIL("field_mul lambda=%u: 0 * b is not 0", lambda);
                    }
                }
            }
            if (n == 1 && memcmp(out, b, lb) != 0) {
                FAIL("field_mul lambda=%u: 1 * b is not b", lambda);
            }
            sep();
            obj_open();
            fld_u32("lambda", lambda);
            fld_hex("a", a, lb);
            fld_hex("b", b, lb);
            fld_hex("out", out, lb);
            obj_close();
        }
    }
    arr_close();
}

/* ---- rijndael ---- */

static void
rijndael_vectors(void)
{
    static const struct {
        unsigned nk, nb;
    } cfgs[5] = { { 4, 4 }, { 6, 4 }, { 8, 4 }, { 6, 6 }, { 8, 8 } };
    /* FIPS 197 appendix C.1-C.3: key 00..(4nk-1), plaintext 00 11 22 .. ff. */
    static const char *const fips[9] = { "", "", "", "", "69c4e0d86a7b0430d8cdb78070b4c55a",
                                         "", "dda97ca4864cdfe06eaf70a0ec0d7191", "",
                                         "8ea2b7ca516745bfeafc49904b496089" };
    unsigned c, pat, j;

    arr_open("rijndael");
    for (c = 0; c < 5; c++) {
        const unsigned nk = cfgs[c].nk, nb = cfgs[c].nb;

        for (pat = 0; pat < 2; pat++) {
            uint32_t w[120], w2[120];
            uint8_t  key[32], in[32], out[32], out_vt[32], want[32];
            unsigned rounds = rijndael_rounds(nk, nb);

            /* Pattern 0: key = i, in = 17 i. Pattern 1: key = 37 i, in = 255 - i. Mod 256. */
            for (j = 0; j < 4 * nk; j++) {
                key[j] = (uint8_t) (pat == 0 ? j : 37 * j);
            }
            for (j = 0; j < 4 * nb; j++) {
                in[j] = (uint8_t) (pat == 0 ? 17 * j : 255 - j);
            }
            soft_expand_key(w, key, nk, nb, 0);
            memcpy(out, in, 4 * nb);
            soft_rijndael_encrypt(w, nk, nb, out);
            if (pat == 0 && nb == 4) {
                unhex(want, fips[nk]);
                if (memcmp(out, want, 16) != 0) {
                    FAIL("rijndael nk=%u nb=4 differs from FIPS 197", nk);
                }
            }
            sep();
            obj_open();
            fld_u32("nk", nk);
            fld_u32("nb", nb);
            fld_bool("vartime", 0);
            fld_hex("key", key, 4 * nk);
            fld_hex("in", in, 4 * nb);
            fld_hex("out", out, 4 * nb);
            obj_close();

            if (nb == 4) {
                SoftAesBlock rk[15];
                unsigned     r;

                soft_expand_key(w2, key, nk, nb, 1);
                if (memcmp(w, w2, 4 * nb * (rounds + 1)) != 0) {
                    FAIL("rijndael nk=%u: vartime key schedule differs", nk);
                }
                for (r = 0; r <= rounds; r++) {
                    rk[r].w0 = w2[4 * r], rk[r].w1 = w2[4 * r + 1], rk[r].w2 = w2[4 * r + 2],
                    rk[r].w3 = w2[4 * r + 3];
                }
                softaes_block_store(out_vt, softaes_encrypt_vartime(softaes_block_load(in), rk, rounds));
                if (memcmp(out, out_vt, 16) != 0) {
                    FAIL("rijndael nk=%u: vartime encryption differs", nk);
                }
                sep();
                obj_open();
                fld_u32("nk", nk);
                fld_u32("nb", nb);
                fld_bool("vartime", 1);
                fld_hex("key", key, 4 * nk);
                fld_hex("in", in, 4 * nb);
                fld_hex("out", out_vt, 4 * nb);
                obj_close();
            }
        }
    }
    arr_close();
}

int
main(int argc, char **argv)
{
    const char *full_path = NULL;

    if (argc == 3 && strcmp(argv[1], "--full") == 0) {
        full_path   = argv[2];
        g_want_full = 1;
    } else if (argc != 1) {
        fprintf(stderr, "usage: trace [--full FILE]\n");
        return 2;
    }
    fprintf(stderr, "trace: default implementation: %s\n", faest_current_implementation->name);
    obj_open();
    fld_str("libfaest", LIBFAEST_SHA);
    signature_vectors();
    keygen_vectors();
    prg_vectors();
    leaf_hash_vectors();
    field_mul_vectors();
    rijndael_vectors();
    obj_close();
    putchar('\n');
    if (full_path != NULL) {
        full_write(full_path);
    }
    fprintf(stderr, "trace: all self-checks passed\n");
    return 0;
}
