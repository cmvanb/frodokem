#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CAT2(a, b) a##b
#define CAT(a, b) CAT2(a, b)

#ifdef EPHEMERAL
#define KEYPAIR_ENC CAT(crypto_kem_keypair_enc_eFrodo, LEVEL)
#define DEC CAT(crypto_kem_dec_eFrodo, LEVEL)
#else
#define KEYPAIR CAT(crypto_kem_keypair_Frodo, LEVEL)
#define ENC CAT(crypto_kem_enc_Frodo, LEVEL)
#define DEC CAT(crypto_kem_dec_Frodo, LEVEL)
#endif

void shake256(unsigned char *output, unsigned long long outlen, const unsigned char *input, unsigned long long inlen);

static unsigned char pool[512];
static size_t pool_len;
static size_t pool_pos;

int randombytes(unsigned char *out, unsigned long long len)
{
    if (pool_pos + len > pool_len) {
        fprintf(stderr, "randomness exhausted\n");
        exit(3);
    }
    memcpy(out, pool + pool_pos, len);
    pool_pos += len;
    return 0;
}

static void print_hex(const unsigned char *bytes, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        printf("%02x", bytes[i]);
    }
}

static void print_digest(const unsigned char *bytes, size_t len)
{
    unsigned char digest[32];
    shake256(digest, sizeof digest, bytes, len);
    print_hex(digest, sizeof digest);
    putchar(' ');
}

int main(void)
{
    static unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES], ct[CRYPTO_CIPHERTEXTBYTES];
    unsigned char ss[CRYPTO_BYTES], ss_valid[CRYPTO_BYTES], ss_tampered[CRYPTO_BYTES];
    char hex[2 * sizeof pool + 1];
    unsigned long position, flip;

    while (scanf("%1024s %lu %lu", hex, &position, &flip) == 3) {
        pool_len = strlen(hex) / 2;
        pool_pos = 0;
        for (size_t i = 0; i < pool_len; i++) {
            sscanf(hex + 2 * i, "%2hhx", &pool[i]);
        }
#ifdef EPHEMERAL
        KEYPAIR_ENC(ct, ss, pk, sk);
#else
        KEYPAIR(pk, sk);
        ENC(ct, ss, pk);
#endif
        if (pool_pos != pool_len) {
            fprintf(stderr, "randomness left over\n");
            return 4;
        }
        DEC(ss_valid, ct, sk);
        ct[position % CRYPTO_CIPHERTEXTBYTES] ^= (unsigned char)flip;
        DEC(ss_tampered, ct, sk);
        print_digest(pk, sizeof pk);
        print_digest(sk, sizeof sk);
        ct[position % CRYPTO_CIPHERTEXTBYTES] ^= (unsigned char)flip;
        print_digest(ct, sizeof ct);
        print_hex(ss, sizeof ss);
        putchar(' ');
        print_hex(ss_valid, sizeof ss_valid);
        putchar(' ');
        print_hex(ss_tampered, sizeof ss_tampered);
        putchar('\n');
    }
    return 0;
}
