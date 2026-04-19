#ifndef SECURITY_H
#define SECURITY_H

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <openssl/evp.h>

#define AES_KEY "1234567890ABCDEF"
#define USERS_FILE "users.txt"
#define BUFFER_SIZE 1024

int authenticate_user(const char *username, const char *password, char *role) {
    FILE *file = fopen(USERS_FILE, "r");
    if (!file) {
        perror("users.txt");
        return 0;
    }

    char file_user[100], file_pass[100], file_role[100];

    while (fscanf(file, "%99s %99s %99s", file_user, file_pass, file_role) == 3) {
        if (strcmp(username, file_user) == 0 && strcmp(password, file_pass) == 0) {
            strcpy(role, file_role);
            fclose(file);
            return 1;
        }
    }

    fclose(file);
    return 0;
}

int has_permission(const char *role, const char *cmd) {
    if (strcmp(cmd, "ls") == 0 || strcmp(cmd, "cat") == 0)
        return 1;

    if ((strcmp(cmd, "write") == 0 || strcmp(cmd, "copy") == 0) &&
        (strcmp(role, "medium") == 0 || strcmp(role, "top") == 0))
        return 1;

    if ((strcmp(cmd, "delete") == 0 || strcmp(cmd, "upload") == 0 || strcmp(cmd, "download") == 0) &&
        strcmp(role, "top") == 0)
        return 1;

    return 0;
}

int encrypt_buffer(const unsigned char *plaintext, int plaintext_len, unsigned char *ciphertext) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len, ciphertext_len;

    EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, (unsigned char *)AES_KEY, NULL);
    EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, plaintext_len);
    ciphertext_len = len;
    EVP_EncryptFinal_ex(ctx, ciphertext + len, &len);
    ciphertext_len += len;

    EVP_CIPHER_CTX_free(ctx);
    return ciphertext_len;
}

int decrypt_buffer(const unsigned char *ciphertext, int ciphertext_len, unsigned char *plaintext) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len, plaintext_len;

    EVP_DecryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, (unsigned char *)AES_KEY, NULL);
    EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, ciphertext_len);
    plaintext_len = len;
    EVP_DecryptFinal_ex(ctx, plaintext + len, &len);
    plaintext_len += len;

    EVP_CIPHER_CTX_free(ctx);
    return plaintext_len;
}

int send_encrypted(int sock, const char *message) {
    unsigned char encrypted[BUFFER_SIZE];
    int enc_len = encrypt_buffer((unsigned char *)message, strlen(message), encrypted);

    int net_len = htonl(enc_len);
    send(sock, &net_len, sizeof(net_len), 0);
    send(sock, encrypted, enc_len, 0);

    return enc_len;
}

int recv_encrypted(int sock, char *output) {
    int net_len;
    int recv_len = recv(sock, &net_len, sizeof(net_len), 0);
    if (recv_len <= 0) return -1;

    int enc_len = ntohl(net_len);
    unsigned char encrypted[BUFFER_SIZE];
    unsigned char decrypted[BUFFER_SIZE];

    recv_len = recv(sock, encrypted, enc_len, 0);
    if (recv_len <= 0) return -1;

    int dec_len = decrypt_buffer(encrypted, recv_len, decrypted);
    decrypted[dec_len] = '\0';
    strcpy(output, (char *)decrypted);

    return dec_len;
}

#endif