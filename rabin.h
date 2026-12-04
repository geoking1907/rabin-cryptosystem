#ifndef RABIN_H
#define RABIN_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

typedef struct {
    int64_t p;
    int64_t q;
    int64_t n;
    int64_t a;
    int64_t b;
} PrivKey;

int64_t generate_prime(int bits);
PrivKey generate_keypair(int64_t p, int64_t q);

int write_public_key(const char *path, int64_t pub_key);
int read_public_key(const char *path, int64_t *out_pub);
int write_private_key(const char *path, PrivKey key);
int read_private_key(const char *path, PrivKey *out_key);

int rabin_encrypt_block(int64_t payload, int64_t pub_key, int64_t *out_cipher);
int rabin_decrypt_block(int64_t ciphertext, PrivKey key, int64_t *out_payload);

int stream_encrypt_bin(FILE *fin, FILE *fout, int64_t pub_key);
int stream_decrypt_bin(FILE *fin, FILE *fout, PrivKey key);

int stream_encrypt_hex(FILE *fin, FILE *fout, int64_t pub_key);
int stream_decrypt_hex(FILE *fin, FILE *fout, PrivKey key);

int file_encrypt_bin(const char *src_path, const char *dst_path, int64_t pub_key);
int file_decrypt_bin(const char *src_path, const char *dst_path, PrivKey key);

int file_encrypt_hex(const char *src_path, const char *dst_path, int64_t pub_key);
int file_decrypt_hex(const char *src_path, const char *dst_path, PrivKey key);

#endif
