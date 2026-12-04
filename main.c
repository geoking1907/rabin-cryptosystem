#include "rabin.h"
#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

static void usage(FILE *out, const char *prog) {
    fprintf(out,
        "Rabin Cryptosystem CLI\n\n"
        "Usage:\n"
        "  %s genkey <pub.key> <priv.key>\n"
        "  %s enc <pub.key> [input] [output.bin]\n"
        "  %s dec <priv.key> [input.bin] [output]\n"
        "  %s hexenc <pub.key> [input] [output.txt]\n"
        "  %s hexdec <priv.key> [input.txt] [output]\n"
        "  %s -h | --help\n\n"
        "Commands:\n"
        "  genkey    Generate public and private key pair\n"
        "  enc       Encrypt data into binary format\n"
        "  dec       Decrypt data from binary format\n"
        "  hexenc    Encrypt data into hex string\n"
        "  hexdec    Decrypt data from hex string\n\n"
        "Options:\n"
        "  [input]   Input file path or '-' for stdin (default: stdin)\n"
        "  [output]  Output file path or '-' for stdout (default: stdout)\n"
        "  -h        Show this help message and exit\n",
        prog, prog, prog, prog, prog, prog);
}

int main(int argc, char *argv[]) {
#ifdef _WIN32
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
#endif

    if (argc < 2) {
        usage(stderr, argv[0]);
        return 1;
    }

    if (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) {
        usage(stdout, argv[0]);
        return 0;
    }

    if (strcmp(argv[1], "genkey") == 0) {
        if (argc != 4) {
            usage(stderr, argv[0]);
            return 1;
        }
        const int64_t p = generate_prime(31);
        int64_t q = generate_prime(31);
        while (p == q) {
            q = generate_prime(31);
        }
        const PrivKey priv = generate_keypair(p, q);
        if (!write_public_key(argv[2], priv.n) || !write_private_key(argv[3], priv)) {
            fprintf(stderr, "Failed to write keys.\n");
            return 1;
        }
        printf("Keys generated: %s, %s\n", argv[2], argv[3]);
        return 0;
    }

    if (strcmp(argv[1], "enc") == 0 || strcmp(argv[1], "hexenc") == 0) {
        if (argc < 3 || argc > 5) {
            usage(stderr, argv[0]);
            return 1;
        }
        const char *in_path = (argc >= 4) ? argv[3] : "-";
        const char *out_path = (argc == 5) ? argv[4] : "-";
        const int is_hex = (strcmp(argv[1], "hexenc") == 0);

        int64_t pub = 0;
        if (!read_public_key(argv[2], &pub)) {
            fprintf(stderr, "Failed to read public key: %s\n", argv[2]);
            return 1;
        }
        int ok = is_hex ? file_encrypt_hex(in_path, out_path, pub)
                        : file_encrypt_bin(in_path, out_path, pub);
        if (!ok) {
            fprintf(stderr, "Encryption failed.\n");
            return 1;
        }
        if (strcmp(out_path, "-") != 0) {
            printf("Encrypted: %s -> %s\n", in_path, out_path);
        }
        return 0;
    }

    if (strcmp(argv[1], "dec") == 0 || strcmp(argv[1], "hexdec") == 0) {
        if (argc < 3 || argc > 5) {
            usage(stderr, argv[0]);
            return 1;
        }
        const char *in_path = (argc >= 4) ? argv[3] : "-";
        const char *out_path = (argc == 5) ? argv[4] : "-";
        const int is_hex = (strcmp(argv[1], "hexdec") == 0);

        PrivKey priv = {0};
        if (!read_private_key(argv[2], &priv)) {
            fprintf(stderr, "Failed to read private key: %s\n", argv[2]);
            return 1;
        }
        int ok = is_hex ? file_decrypt_hex(in_path, out_path, priv)
                        : file_decrypt_bin(in_path, out_path, priv);
        if (!ok) {
            fprintf(stderr, "Decryption failed.\n");
            return 1;
        }
        if (strcmp(out_path, "-") != 0) {
            printf("Decrypted: %s -> %s\n", in_path, out_path);
        }
        return 0;
    }

    usage(stderr, argv[0]);
    return 1;
}