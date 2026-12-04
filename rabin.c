#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#elif defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
#define _BSD_SOURCE
#define _DEFAULT_SOURCE
#else
#define _POSIX_C_SOURCE 200809L
#endif

#include "rabin.h"
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#include <io.h>
#include <sys/stat.h>
#pragma comment(lib, "bcrypt.lib")
#else
#include <sys/stat.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/random.h>
#endif
#endif

typedef struct {
    int64_t r1;
    int64_t r2;
    int64_t r3;
    int64_t r4;
} RabinRoots;

typedef int (*StreamEncryptFn)(FILE *, FILE *, int64_t);
typedef int (*StreamDecryptFn)(FILE *, FILE *, PrivKey);

#define PAD_BITS 24
#define PAD_MASK ((1LL << PAD_BITS) - 1)
#define DATA_BITS 32
#define LEN_BITS 3
#define PAYLOAD_BITS (DATA_BITS + LEN_BITS)
#define PAYLOAD_MASK ((1LL << PAYLOAD_BITS) - 1)
#define BLOCK_BYTES 4

static int64_t mod_norm(int64_t x, const int64_t mod) {
    x %= mod;
    return (x < 0) ? (x + mod) : x;
}

static int64_t mod_mul(const int64_t a, const int64_t b, const int64_t mod) {
    __int128 res = (__int128)mod_norm(a, mod) * mod_norm(b, mod);
    return (int64_t)(res % mod);
}

static int64_t mod_pow(int64_t a, int64_t e, const int64_t m) {
    int64_t res = 1;
    a = mod_norm(a, m);
    while (e > 0) {
        if (e & 1) {
            res = mod_mul(res, a, m);
        }
        a = mod_mul(a, a, m);
        e >>= 1;
    }
    return res;
}

static int64_t mod_inv(int64_t q, int64_t p) {
    int64_t m0 = p;
    int64_t y = 0;
    int64_t x = 1;
    if (p == 1) {
        return 0;
    }
    q = mod_norm(q, p);
    while (q > 1) {
        int64_t q_div = q / p;
        int64_t t = p;
        p = q % p;
        q = t;
        t = y;
        y = x - q_div * y;
        x = t;
    }
    return mod_norm(x, m0);
}

static int miller_rabin_witness(int64_t a, const int64_t d, const int s, const int64_t n) {
    a %= n;
    if (a == 0) {
        return 1;
    }
    int64_t x = mod_pow(a, d, n);
    if (x == 1 || x == n - 1) {
        return 1;
    }
    for (int r = 1; r < s; r++) {
        x = mod_mul(x, x, n);
        if (x == n - 1) {
            return 1;
        }
    }
    return 0;
}

static int is_prime(const int64_t n) {
    if (n < 2) {
        return 0;
    }

    const int64_t small_primes[] = {2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37};
    for (size_t i = 0; i < sizeof(small_primes) / sizeof(small_primes[0]); i++) {
        if (n == small_primes[i]) {
            return 1;
        }
        if (n % small_primes[i] == 0) {
            return 0;
        }
    }

    int64_t d = n - 1;
    int s = 0;
    while ((d & 1) == 0) {
        d >>= 1;
        s++;
    }

    const int64_t witnesses[] = {2, 325, 9375, 28178, 450775, 9780504, 1795265022};
    for (size_t i = 0; i < sizeof(witnesses) / sizeof(witnesses[0]); i++) {
        if (!miller_rabin_witness(witnesses[i], d, s, n)) {
            return 0;
        }
    }
    return 1;
}

static uint64_t csprng_u64(void) {
    uint64_t r = 0;
#ifdef _WIN32
    if (BCryptGenRandom(NULL, (PUCHAR)&r, sizeof(r), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        fprintf(stderr, "CSPRNG error\n");
        exit(EXIT_FAILURE);
    }
#elif defined(__linux__)
    size_t done = 0;
    while (done < sizeof(r)) {
        ssize_t res = getrandom((unsigned char *)&r + done, sizeof(r) - done, 0);
        if (res < 0) {
            if (errno == EINTR) {
                continue;
            }
            perror("getrandom");
            exit(EXIT_FAILURE);
        }
        done += (size_t)res;
    }
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
    arc4random_buf(&r, sizeof(r));
#else
    FILE *urandom = fopen("/dev/urandom", "rb");
    if (!urandom) {
        perror("fopen /dev/urandom");
        exit(EXIT_FAILURE);
    }
    if (fread(&r, sizeof(r), 1, urandom) != 1) {
        fclose(urandom);
        fprintf(stderr, "CSPRNG read error\n");
        exit(EXIT_FAILURE);
    }
    fclose(urandom);
#endif
    return r;
}

int64_t generate_prime(int bits) {
    if (bits < 31) {
        bits = 31;
    }
    if (bits > 31) {
        bits = 31;
    }

    const int64_t mask = (1LL << bits) - 1;
    const int64_t msb = (1LL << (bits - 1));
    int64_t candidate = ((int64_t)(csprng_u64() & 0x7FFFFFFFFFFFFFFFULL) & mask) | msb | 3LL;

    while (!is_prime(candidate)) {
        candidate += 4;
        if (candidate >= (1LL << bits)) {
            candidate = ((int64_t)(csprng_u64() & 0x7FFFFFFFFFFFFFFFULL) & mask) | msb | 3LL;
        }
    }
    return candidate;
}

static int64_t find_modular_root(const int64_t ciphertext, const int64_t prime) {
    return mod_pow(ciphertext, (prime + 1) / 4, prime);
}

PrivKey generate_keypair(const int64_t p, const int64_t q) {
    const int64_t n = p * q;
    const int64_t y_q = mod_inv(q, p);
    const int64_t y_p = (int64_t)((1 - (__int128)y_q * q) / p);

    const PrivKey key = {
        .p = p,
        .q = q,
        .n = n,
        .a = mod_mul(y_p, p, n),
        .b = mod_mul(y_q, q, n)
    };
    return key;
}

static void write_be64_buf(unsigned char out[8], uint64_t val) {
    for (int i = 7; i >= 0; i--) {
        out[i] = (unsigned char)(val & 0xFFU);
        val >>= 8;
    }
}

static uint64_t read_be64_buf(const unsigned char in[8]) {
    uint64_t val = 0;
    for (int i = 0; i < 8; i++) {
        val = (val << 8) | (uint64_t)in[i];
    }
    return val;
}

static int write_be64_file(FILE *f, uint64_t val) {
    unsigned char buf[8];
    write_be64_buf(buf, val);
    return fwrite(buf, 1, 8, f) == 8;
}

static int read_be64_file(FILE *f, uint64_t *out_val) {
    unsigned char buf[8];
    if (fread(buf, 1, 8, f) != 8) {
        return 0;
    }
    *out_val = read_be64_buf(buf);
    return 1;
}

static int validate_public_key(int64_t n) {
    return n >= (1LL << 60);
}

static int validate_private_key(const PrivKey *key) {
    if (!key) {
        return 0;
    }
    if (key->p < (1LL << 30) || key->q < (1LL << 30)) {
        return 0;
    }
    if (key->p == key->q) {
        return 0;
    }
    if ((key->p & 3) != 3 || (key->q & 3) != 3) {
        return 0;
    }
    if ((__int128)key->p * key->q != (__int128)key->n) {
        return 0;
    }
    if (!validate_public_key(key->n)) {
        return 0;
    }
    if (!is_prime(key->p) || !is_prime(key->q)) {
        return 0;
    }
    if (key->a < 0 || key->a >= key->n || key->b < 0 || key->b >= key->n) {
        return 0;
    }
    if (key->a % key->p != 0 || key->a % key->q != 1) {
        return 0;
    }
    if (key->b % key->q != 0 || key->b % key->p != 1) {
        return 0;
    }
    return 1;
}

int write_public_key(const char *path, const int64_t pub_key) {
    if (!path || !validate_public_key(pub_key)) {
        return 0;
    }
    FILE *f = fopen(path, "wb");
    if (!f) {
        return 0;
    }
    int ok = write_be64_file(f, (uint64_t)pub_key);
    if (fclose(f) != 0) {
        ok = 0;
    }
    return ok;
}

int read_public_key(const char *path, int64_t *out_pub) {
    if (!path || !out_pub) {
        return 0;
    }
    FILE *f = fopen(path, "rb");
    if (!f) {
        return 0;
    }
    uint64_t raw = 0;
    int ok = read_be64_file(f, &raw);
    if (fclose(f) != 0) {
        ok = 0;
    }
    if (!ok || raw > INT64_MAX || !validate_public_key((int64_t)raw)) {
        return 0;
    }
    *out_pub = (int64_t)raw;
    return 1;
}

int write_private_key(const char *path, const PrivKey key) {
    if (!path || !validate_private_key(&key)) {
        return 0;
    }
    FILE *f = NULL;
#ifdef _WIN32
    f = fopen(path, "wb");
    if (!f) {
        return 0;
    }
#else
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        return 0;
    }
    f = fdopen(fd, "wb");
    if (!f) {
        close(fd);
        return 0;
    }
#endif
    int ok = write_be64_file(f, (uint64_t)key.p) &&
             write_be64_file(f, (uint64_t)key.q) &&
             write_be64_file(f, (uint64_t)key.n) &&
             write_be64_file(f, (uint64_t)key.a) &&
             write_be64_file(f, (uint64_t)key.b);
    if (fclose(f) != 0) {
        ok = 0;
    }
    if (!ok) {
        remove(path);
    }
    return ok;
}

int read_private_key(const char *path, PrivKey *out_key) {
    if (!path || !out_key) {
        return 0;
    }
    FILE *f = fopen(path, "rb");
    if (!f) {
        return 0;
    }
    uint64_t vals[5];
    int ok = 1;
    for (int i = 0; i < 5; i++) {
        if (!read_be64_file(f, &vals[i]) || vals[i] > INT64_MAX) {
            ok = 0;
            break;
        }
    }
    if (fclose(f) != 0) {
        ok = 0;
    }
    if (!ok) {
        return 0;
    }
    PrivKey candidate = {
        .p = (int64_t)vals[0],
        .q = (int64_t)vals[1],
        .n = (int64_t)vals[2],
        .a = (int64_t)vals[3],
        .b = (int64_t)vals[4]
    };
    if (!validate_private_key(&candidate)) {
        return 0;
    }
    *out_key = candidate;
    return 1;
}

static int64_t add_padding(const int64_t payload) {
    return (payload << PAD_BITS) | (payload & PAD_MASK);
}

static int check_padding(const int64_t root) {
    if (root < 0 || root >= (1LL << (PAYLOAD_BITS + PAD_BITS))) {
        return 0;
    }
    const int64_t orig_tail = (root >> PAD_BITS) & PAD_MASK;
    const int64_t pad_tail = root & PAD_MASK;
    return orig_tail == pad_tail;
}

static int extract_root(const RabinRoots roots, int64_t *out_payload) {
    const int64_t candidates[4] = {roots.r1, roots.r2, roots.r3, roots.r4};
    int found = 0;
    int64_t result = 0;

    for (int i = 0; i < 4; i++) {
        if (check_padding(candidates[i])) {
            result = candidates[i] >> PAD_BITS;
            found++;
        }
    }
    if (found != 1) {
        return 0;
    }
    *out_payload = result;
    return 1;
}

static RabinRoots rabin_roots(const int64_t ciphertext, const PrivKey key) {
    const int64_t m_p = find_modular_root(ciphertext, key.p);
    const int64_t m_q = find_modular_root(ciphertext, key.q);
    const int64_t am_q = mod_mul(key.a, m_q, key.n);
    const int64_t bm_p = mod_mul(key.b, m_p, key.n);
    const int64_t r1 = (int64_t)(((__int128)am_q + bm_p) % key.n);
    const int64_t r2 = mod_norm(key.n - r1, key.n);
    const int64_t r3 = mod_norm(am_q - bm_p, key.n);
    const int64_t r4 = mod_norm(key.n - r3, key.n);
    const RabinRoots rs = {.r1 = r1, .r2 = r2, .r3 = r3, .r4 = r4};
    return rs;
}

int rabin_encrypt_block(const int64_t payload, const int64_t pub_key, int64_t *out_cipher) {
    if (!out_cipher || !validate_public_key(pub_key)) {
        return 0;
    }
    if (payload < 0 || payload > PAYLOAD_MASK) {
        return 0;
    }
    const int64_t padded = add_padding(payload);
    if (padded >= pub_key) {
        return 0;
    }
    *out_cipher = mod_mul(padded, padded, pub_key);
    return 1;
}

int rabin_decrypt_block(const int64_t ciphertext, const PrivKey key, int64_t *out_payload) {
    if (!out_payload || !validate_private_key(&key)) {
        return 0;
    }
    if (ciphertext < 0 || ciphertext >= key.n) {
        return 0;
    }
    const RabinRoots roots = rabin_roots(ciphertext, key);
    return extract_root(roots, out_payload);
}

static uint32_t pack_bytes32(const unsigned char *buf, const size_t len) {
    uint32_t val = 0;
    for (size_t i = 0; i < len; i++) {
        val = (val << 8) | (uint32_t)buf[i];
    }
    val <<= (8 * (BLOCK_BYTES - len));
    return val;
}

static void unpack_bytes32(uint32_t val, unsigned char *buf, const size_t len) {
    val >>= (8 * (BLOCK_BYTES - len));
    for (size_t i = len; i > 0; i--) {
        buf[i - 1] = (unsigned char)(val & 0xFFU);
        val >>= 8;
    }
}

static uint64_t mix64(uint64_t x) {
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
}

static uint32_t keystream32(uint64_t iv, uint64_t counter) {
    return (uint32_t)(mix64(iv ^ (counter * 0x9e3779b97f4a7c15ULL)) >> 32);
}

static uint64_t fnv1a_init(void) {
    return 14695981039346656037ULL;
}

static uint64_t fnv1a_update(uint64_t hash, const unsigned char *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        hash ^= (uint64_t)data[i];
        hash *= 1099511628211ULL;
    }
    return hash;
}

static int64_t make_mac_payload(uint64_t hash, uint64_t total_bytes) {
    uint64_t final_hash = mix64(hash ^ total_bytes);
    return (int64_t)(final_hash & (uint64_t)PAYLOAD_MASK);
}

static int hex_val(int c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static int hex_read_u64(FILE *fin, uint64_t *out_val) {
    uint64_t val = 0;
    int digits = 0;
    int c = 0;
    while ((c = fgetc(fin)) != EOF) {
        if (c == ' ' || c == '\n' || c == '\r' || c == '\t') {
            continue;
        }
        int hv = hex_val(c);
        if (hv < 0) {
            return 0;
        }
        val = (val << 4) | (uint64_t)hv;
        digits++;
        if (digits == 16) {
            *out_val = val;
            return 1;
        }
    }
    return 0;
}

static int stream_encrypt_impl(FILE *fin, FILE *fout, const int64_t pub_key, int is_hex) {
    if (!fin || !fout || !validate_public_key(pub_key)) {
        return 0;
    }
    uint64_t iv = csprng_u64();
    unsigned char iv_bytes[8];
    write_be64_buf(iv_bytes, iv);
    uint64_t hash = fnv1a_init();
    hash = fnv1a_update(hash, iv_bytes, 8);
    if (is_hex) {
        if (fprintf(fout, "%016" PRIx64, iv) < 0) {
            return 0;
        }
    } else {
        if (fwrite(iv_bytes, 1, 8, fout) != 8) {
            return 0;
        }
    }
    unsigned char buf[BLOCK_BYTES];
    size_t read_len = 0;
    uint64_t counter = 0;
    uint64_t total_bytes = 0;
    while ((read_len = fread(buf, 1, BLOCK_BYTES, fin)) > 0) {
        hash = fnv1a_update(hash, buf, read_len);
        total_bytes += (uint64_t)read_len;
        uint32_t data_word = pack_bytes32(buf, read_len) ^ keystream32(iv, counter++);
        int64_t payload = (((int64_t)read_len & 0x7LL) << DATA_BITS) | (int64_t)data_word;
        int64_t cipher = 0;
        if (!rabin_encrypt_block(payload, pub_key, &cipher)) {
            return 0;
        }
        if (is_hex) {
            if (fprintf(fout, "%016" PRIx64, (uint64_t)cipher) < 0) {
                return 0;
            }
        } else {
            if (!write_be64_file(fout, (uint64_t)cipher)) {
                return 0;
            }
        }
    }
    if (ferror(fin)) {
        return 0;
    }
    uint32_t eof_noise = keystream32(iv, counter);
    int64_t eof_payload = (int64_t)eof_noise;
    int64_t eof_cipher = 0;
    int64_t mac_payload = make_mac_payload(hash, total_bytes);
    int64_t mac_cipher = 0;
    if (!rabin_encrypt_block(eof_payload, pub_key, &eof_cipher) ||
        !rabin_encrypt_block(mac_payload, pub_key, &mac_cipher)) {
        return 0;
    }
    if (is_hex) {
        if (fprintf(fout, "%016" PRIx64 "%016" PRIx64 "\n",
                    (uint64_t)eof_cipher, (uint64_t)mac_cipher) < 0) {
            return 0;
        }
    } else {
        if (!write_be64_file(fout, (uint64_t)eof_cipher) ||
            !write_be64_file(fout, (uint64_t)mac_cipher)) {
            return 0;
        }
    }
    return !ferror(fout);
}

static int stream_decrypt_impl(FILE *fin, FILE *fout, const PrivKey key, int is_hex) {
    if (!fin || !fout || !validate_private_key(&key)) {
        return 0;
    }
    uint64_t iv = 0;
    if (is_hex) {
        if (!hex_read_u64(fin, &iv)) {
            return 0;
        }
    } else {
        if (!read_be64_file(fin, &iv)) {
            return 0;
        }
    }
    unsigned char iv_bytes[8];
    write_be64_buf(iv_bytes, iv);
    uint64_t hash = fnv1a_init();
    hash = fnv1a_update(hash, iv_bytes, 8);
    unsigned char buf[BLOCK_BYTES];
    uint64_t counter = 0;
    uint64_t total_bytes = 0;
    while (1) {
        uint64_t raw_cipher = 0;
        if (is_hex) {
            if (!hex_read_u64(fin, &raw_cipher)) {
                return 0;
            }
        } else {
            if (!read_be64_file(fin, &raw_cipher)) {
                return 0;
            }
        }
        if (raw_cipher > INT64_MAX) {
            return 0;
        }
        int64_t payload = 0;
        if (!rabin_decrypt_block((int64_t)raw_cipher, key, &payload)) {
            return 0;
        }
        size_t chunk_len = (size_t)((payload >> DATA_BITS) & 0x7LL);
        uint32_t masked_word = (uint32_t)(payload & 0xFFFFFFFFLL);
        uint32_t data_word = masked_word ^ keystream32(iv, counter++);
        if (chunk_len == 0) {
            if (data_word != 0) {
                return 0;
            }
            break;
        }
        if (chunk_len > BLOCK_BYTES) {
            return 0;
        }
        unpack_bytes32(data_word, buf, chunk_len);
        hash = fnv1a_update(hash, buf, chunk_len);
        total_bytes += (uint64_t)chunk_len;
        if (fwrite(buf, 1, chunk_len, fout) != chunk_len) {
            return 0;
        }
    }
    uint64_t raw_mac_cipher = 0;
    if (is_hex) {
        if (!hex_read_u64(fin, &raw_mac_cipher)) {
            return 0;
        }
        int c = 0;
        while ((c = fgetc(fin)) != EOF) {
            if (c != ' ' && c != '\n' && c != '\r' && c != '\t') {
                return 0;
            }
        }
    } else {
        if (!read_be64_file(fin, &raw_mac_cipher)) {
            return 0;
        }
        if (fgetc(fin) != EOF) {
            return 0;
        }
    }
    if (raw_mac_cipher > INT64_MAX) {
        return 0;
    }
    int64_t decrypted_mac = 0;
    if (!rabin_decrypt_block((int64_t)raw_mac_cipher, key, &decrypted_mac)) {
        return 0;
    }
    if (decrypted_mac != make_mac_payload(hash, total_bytes)) {
        return 0;
    }
    return !ferror(fin) && !ferror(fout);
}

int stream_encrypt_bin(FILE *fin, FILE *fout, const int64_t pub_key) {
    return stream_encrypt_impl(fin, fout, pub_key, 0);
}

int stream_decrypt_bin(FILE *fin, FILE *fout, const PrivKey key) {
    return stream_decrypt_impl(fin, fout, key, 0);
}

int stream_encrypt_hex(FILE *fin, FILE *fout, const int64_t pub_key) {
    return stream_encrypt_impl(fin, fout, pub_key, 1);
}

int stream_decrypt_hex(FILE *fin, FILE *fout, const PrivKey key) {
    return stream_decrypt_impl(fin, fout, key, 1);
}

static int paths_refer_same_file(const char *p1, const char *p2) {
    if (strcmp(p1, "-") == 0 || strcmp(p2, "-") == 0) {
        return 0;
    }
    if (strcmp(p1, p2) == 0) {
        return 1;
    }
#ifndef _WIN32
    struct stat s1, s2;
    if (stat(p1, &s1) == 0 && stat(p2, &s2) == 0) {
        return (s1.st_dev == s2.st_dev) && (s1.st_ino == s2.st_ino);
    }
#endif
    return 0;
}

static FILE *open_temp_output(const char *dst_path, char **out_tmp_path) {
    size_t len = strlen(dst_path);
    char *tmp = malloc(len + 32);
    if (!tmp) {
        return NULL;
    }
    uint64_t rnd = csprng_u64();
    snprintf(tmp, len + 32, "%s.tmp.%016" PRIx64, dst_path, rnd);
    FILE *f = fopen(tmp, "wb");
    if (!f) {
        free(tmp);
        return NULL;
    }
    *out_tmp_path = tmp;
    return f;
}

static int run_file_pipeline(const char *src_path, const char *dst_path,
                             int (*fn)(FILE *, FILE *, void *), void *ctx) {
    if (!src_path || !dst_path || !fn) {
        return 0;
    }
    if (paths_refer_same_file(src_path, dst_path)) {
        return 0;
    }
    const int use_stdin = (strcmp(src_path, "-") == 0);
    const int use_stdout = (strcmp(dst_path, "-") == 0);
    FILE *fin = use_stdin ? stdin : fopen(src_path, "rb");
    if (!fin) {
        return 0;
    }
    char *tmp_path = NULL;
    FILE *fout = use_stdout ? stdout : open_temp_output(dst_path, &tmp_path);
    if (!fout) {
        if (!use_stdin) {
            fclose(fin);
        }
        return 0;
    }
    int ok = fn(fin, fout, ctx);
    if (!use_stdin) {
        fclose(fin);
    }
    if (use_stdout) {
        if (fflush(stdout) != 0) {
            ok = 0;
        }
    } else {
        if (fflush(fout) != 0) {
            ok = 0;
        }
        if (fclose(fout) != 0) {
            ok = 0;
        }
        if (ok) {
#ifdef _WIN32
            remove(dst_path);
#endif
            if (rename(tmp_path, dst_path) != 0) {
                ok = 0;
            }
        }
        if (!ok) {
            remove(tmp_path);
        }
        free(tmp_path);
    }
    return ok;
}
static int wrap_encrypt_bin(FILE *fin, FILE *fout, void *ctx) {
    return stream_encrypt_bin(fin, fout, *(const int64_t *)ctx);
}
static int wrap_decrypt_bin(FILE *fin, FILE *fout, void *ctx) {
    return stream_decrypt_bin(fin, fout, *(const PrivKey *)ctx);
}
static int wrap_encrypt_hex(FILE *fin, FILE *fout, void *ctx) {
    return stream_encrypt_hex(fin, fout, *(const int64_t *)ctx);
}
static int wrap_decrypt_hex(FILE *fin, FILE *fout, void *ctx) {
    return stream_decrypt_hex(fin, fout, *(const PrivKey *)ctx);
}
int file_encrypt_bin(const char *src_path, const char *dst_path, const int64_t pub_key) {
    return run_file_pipeline(src_path, dst_path, wrap_encrypt_bin, (void *)&pub_key);
}
int file_decrypt_bin(const char *src_path, const char *dst_path, const PrivKey key) {
    return run_file_pipeline(src_path, dst_path, wrap_decrypt_bin, (void *)&key);
}
int file_encrypt_hex(const char *src_path, const char *dst_path, const int64_t pub_key) {
    return run_file_pipeline(src_path, dst_path, wrap_encrypt_hex, (void *)&pub_key);
}
int file_decrypt_hex(const char *src_path, const char *dst_path, const PrivKey key) {
    return run_file_pipeline(src_path, dst_path, wrap_decrypt_hex, (void *)&key);
}