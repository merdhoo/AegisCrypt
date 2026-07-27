/**
 * ============================================================================
 *  AegisCrypt - AES-256-GCM File Encryption CLI
 * ============================================================================
 *
 *  A minimal, dependency-light command-line tool that encrypts and decrypts
 *  files using AES-256 in Galois/Counter Mode (GCM), an authenticated
 *  encryption cipher that guarantees both confidentiality and integrity.
 *
 *  Container format written by this tool:
 *
 *      +--------------+------------------+-------------------+----------------+
 *      |  MAGIC (4B)  |  SALT (16B)      |  IV / Nonce (12B) |  TAG (16B)     |
 *      +--------------+------------------+-------------------+----------------+
 *      |                        CIPHERTEXT (variable length)                  |
 *      +------------------------------------------------------------------------+
 *
 *  The encryption key is never stored: it is derived at runtime from the
 *  user-supplied passphrase and the random SALT using PBKDF2-HMAC-SHA256.
 *
 *  Author: (portfolio project)
 *  License: MIT
 * ============================================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/err.h>

/* -------------------------------------------------------------------------
 *  Format constants
 * ---------------------------------------------------------------------- */
#define AEGIS_MAGIC        "AEG1"      /* 4-byte file format identifier   */
#define MAGIC_LEN          4
#define SALT_LEN           16          /* bytes, for PBKDF2                */
#define IV_LEN             12          /* bytes, recommended for GCM       */
#define TAG_LEN            16          /* bytes, GCM authentication tag    */
#define KEY_LEN            32          /* bytes -> AES-256                 */
#define PBKDF2_ITERATIONS  200000      /* OWASP-recommended minimum order  */
#define CHUNK_SIZE         (1 << 16)   /* 64 KiB streaming buffer          */

/* -------------------------------------------------------------------------
 *  print_openssl_errors - dumps the OpenSSL error stack to stderr.
 * ---------------------------------------------------------------------- */
static void print_openssl_errors(void)
{
    unsigned long err;
    while ((err = ERR_get_error()) != 0) {
        char buf[256];
        ERR_error_string_n(err, buf, sizeof(buf));
        fprintf(stderr, "OpenSSL error: %s\n", buf);
    }
}

/* -------------------------------------------------------------------------
 *  derive_key - turns a passphrase + salt into a 256-bit AES key using
 *  PBKDF2-HMAC-SHA256. Using a slow, iterated KDF makes brute-force
 *  password guessing computationally expensive for an attacker.
 * ---------------------------------------------------------------------- */
static int derive_key(const char *passphrase, const unsigned char *salt,
                       unsigned char *out_key)
{
    int ok = PKCS5_PBKDF2_HMAC(passphrase, (int)strlen(passphrase),
                                salt, SALT_LEN,
                                PBKDF2_ITERATIONS,
                                EVP_sha256(),
                                KEY_LEN, out_key);
    return ok == 1 ? 0 : -1;
}

/* -------------------------------------------------------------------------
 *  read_whole_file - loads a file fully into a heap buffer.
 *  Returns 0 on success and sets *out_buf / *out_len, or -1 on failure.
 *  (Files this tool targets are expected to be small-to-medium; for very
 *  large files a true streaming cipher loop would be preferable.)
 * ---------------------------------------------------------------------- */
static int read_whole_file(const char *path, unsigned char **out_buf, long *out_len)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        perror("fopen");
        return -1;
    }

    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return -1; }
    long size = ftell(fp);
    if (size < 0) { fclose(fp); return -1; }
    rewind(fp);

    unsigned char *buf = malloc((size_t)size > 0 ? (size_t)size : 1);
    if (!buf) { fclose(fp); return -1; }

    if (size > 0 && fread(buf, 1, (size_t)size, fp) != (size_t)size) {
        free(buf);
        fclose(fp);
        return -1;
    }

    fclose(fp);
    *out_buf = buf;
    *out_len = size;
    return 0;
}

/* -------------------------------------------------------------------------
 *  encrypt_file - encrypts in_path -> out_path using AES-256-GCM.
 * ---------------------------------------------------------------------- */
static int encrypt_file(const char *in_path, const char *out_path, const char *passphrase)
{
    unsigned char *plaintext = NULL;
    long plaintext_len = 0;
    int ret = -1;

    if (read_whole_file(in_path, &plaintext, &plaintext_len) != 0) {
        fprintf(stderr, "Failed to read input file '%s'\n", in_path);
        return -1;
    }

    unsigned char salt[SALT_LEN];
    unsigned char iv[IV_LEN];
    unsigned char key[KEY_LEN];
    unsigned char tag[TAG_LEN];

    if (RAND_bytes(salt, SALT_LEN) != 1 || RAND_bytes(iv, IV_LEN) != 1) {
        fprintf(stderr, "Failed to generate secure random values.\n");
        print_openssl_errors();
        free(plaintext);
        return -1;
    }

    if (derive_key(passphrase, salt, key) != 0) {
        fprintf(stderr, "Key derivation failed.\n");
        free(plaintext);
        return -1;
    }

    unsigned char *ciphertext = malloc((size_t)plaintext_len > 0 ? (size_t)plaintext_len : 1);
    if (!ciphertext) {
        fprintf(stderr, "Out of memory.\n");
        free(plaintext);
        return -1;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        fprintf(stderr, "Failed to allocate cipher context.\n");
        free(plaintext);
        free(ciphertext);
        return -1;
    }

    int len = 0, ciphertext_len = 0;

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) goto cleanup;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, IV_LEN, NULL) != 1) goto cleanup;
    if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) != 1) goto cleanup;

    if (EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, (int)plaintext_len) != 1) goto cleanup;
    ciphertext_len = len;

    if (EVP_EncryptFinal_ex(ctx, ciphertext + ciphertext_len, &len) != 1) goto cleanup;
    ciphertext_len += len;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_LEN, tag) != 1) goto cleanup;

    {
        FILE *out = fopen(out_path, "wb");
        if (!out) {
            perror("fopen");
            goto cleanup;
        }
        fwrite(AEGIS_MAGIC, 1, MAGIC_LEN, out);
        fwrite(salt, 1, SALT_LEN, out);
        fwrite(iv, 1, IV_LEN, out);
        fwrite(tag, 1, TAG_LEN, out);
        fwrite(ciphertext, 1, (size_t)ciphertext_len, out);
        fclose(out);
    }

    printf("Encrypted '%s' -> '%s' (%ld bytes -> %d bytes ciphertext)\n",
           in_path, out_path, plaintext_len, ciphertext_len);
    ret = 0;

cleanup:
    if (ret != 0) {
        fprintf(stderr, "Encryption failed.\n");
        print_openssl_errors();
    }
    EVP_CIPHER_CTX_free(ctx);
    free(plaintext);
    free(ciphertext);
    return ret;
}

/* -------------------------------------------------------------------------
 *  decrypt_file - decrypts in_path -> out_path, verifying the GCM tag.
 * ---------------------------------------------------------------------- */
static int decrypt_file(const char *in_path, const char *out_path, const char *passphrase)
{
    unsigned char *filebuf = NULL;
    long filelen = 0;
    int ret = -1;

    if (read_whole_file(in_path, &filebuf, &filelen) != 0) {
        fprintf(stderr, "Failed to read input file '%s'\n", in_path);
        return -1;
    }

    long header_len = MAGIC_LEN + SALT_LEN + IV_LEN + TAG_LEN;
    if (filelen < header_len) {
        fprintf(stderr, "File is too small to be a valid AegisCrypt container.\n");
        free(filebuf);
        return -1;
    }

    if (memcmp(filebuf, AEGIS_MAGIC, MAGIC_LEN) != 0) {
        fprintf(stderr, "Invalid file format (bad magic header).\n");
        free(filebuf);
        return -1;
    }

    const unsigned char *salt = filebuf + MAGIC_LEN;
    const unsigned char *iv   = salt + SALT_LEN;
    const unsigned char *tag  = iv + IV_LEN;
    const unsigned char *ciphertext = tag + TAG_LEN;
    long ciphertext_len = filelen - header_len;

    unsigned char key[KEY_LEN];
    if (derive_key(passphrase, salt, key) != 0) {
        fprintf(stderr, "Key derivation failed.\n");
        free(filebuf);
        return -1;
    }

    unsigned char *plaintext = malloc((size_t)ciphertext_len > 0 ? (size_t)ciphertext_len : 1);
    if (!plaintext) {
        fprintf(stderr, "Out of memory.\n");
        free(filebuf);
        return -1;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        fprintf(stderr, "Failed to allocate cipher context.\n");
        free(filebuf);
        free(plaintext);
        return -1;
    }

    int len = 0, plaintext_len = 0;

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) goto cleanup;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, IV_LEN, NULL) != 1) goto cleanup;
    if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv) != 1) goto cleanup;

    if (EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, (int)ciphertext_len) != 1) goto cleanup;
    plaintext_len = len;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG_LEN, (void *)tag) != 1) goto cleanup;

    /* EVP_DecryptFinal_ex returns 0 (failure) if the authentication tag
     * does not match, i.e. the file was tampered with or the passphrase
     * is wrong. This is what makes GCM an *authenticated* cipher. */
    if (EVP_DecryptFinal_ex(ctx, plaintext + plaintext_len, &len) != 1) {
        fprintf(stderr, "Decryption failed: wrong passphrase or corrupted/tampered file.\n");
        goto cleanup;
    }
    plaintext_len += len;

    {
        FILE *out = fopen(out_path, "wb");
        if (!out) {
            perror("fopen");
            goto cleanup;
        }
        fwrite(plaintext, 1, (size_t)plaintext_len, out);
        fclose(out);
    }

    printf("Decrypted '%s' -> '%s' (%d bytes recovered, integrity verified)\n",
           in_path, out_path, plaintext_len);
    ret = 0;

cleanup:
    EVP_CIPHER_CTX_free(ctx);
    free(filebuf);
    free(plaintext);
    return ret;
}

/* -------------------------------------------------------------------------
 *  usage - prints CLI help text.
 * ---------------------------------------------------------------------- */
static void usage(const char *prog)
{
    fprintf(stderr,
        "AegisCrypt - AES-256-GCM file encryption tool\n\n"
        "Usage:\n"
        "  %s enc <input_file> <output_file> <passphrase>\n"
        "  %s dec <input_file> <output_file> <passphrase>\n\n"
        "Examples:\n"
        "  %s enc secret.txt secret.aeg \"correct horse battery staple\"\n"
        "  %s dec secret.aeg secret.txt \"correct horse battery staple\"\n",
        prog, prog, prog, prog);
}

int main(int argc, char *argv[])
{
    if (argc != 5) {
        usage(argv[0]);
        return EXIT_FAILURE;
    }

    const char *mode       = argv[1];
    const char *input_file = argv[2];
    const char *output_file = argv[3];
    const char *passphrase = argv[4];

    /* Modern OpenSSL (1.1.0+) initializes itself automatically, so no
     * explicit OpenSSL_add_all_algorithms() / ERR_load_crypto_strings()
     * calls are required here. */

    int result;
    if (strcmp(mode, "enc") == 0) {
        result = encrypt_file(input_file, output_file, passphrase);
    } else if (strcmp(mode, "dec") == 0) {
        result = decrypt_file(input_file, output_file, passphrase);
    } else {
        fprintf(stderr, "Unknown mode '%s'\n\n", mode);
        usage(argv[0]);
        return EXIT_FAILURE;
    }

    return (result == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
