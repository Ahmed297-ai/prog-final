#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include "security.h"

#define PORT 8080

int main() {
    int sock;
    struct sockaddr_in server_address;
    char buffer[BUFFER_SIZE];
    char username[100], password[100], auth_data[200];

    sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        perror("Socket failed");
        return EXIT_FAILURE;
    }

    server_address.sin_family = AF_INET;
    server_address.sin_port = htons(PORT);
    inet_pton(AF_INET, "127.0.0.1", &server_address.sin_addr);

    if (connect(sock, (struct sockaddr *)&server_address, sizeof(server_address)) < 0) {
        perror("Connection failed");
        close(sock);
        return EXIT_FAILURE;
    }

    printf("Enter username: ");
    scanf("%99s", username);

    printf("Enter password: ");
    scanf("%99s", password);

    snprintf(auth_data, sizeof(auth_data), "%s:%s", username, password);
    send_encrypted(sock, auth_data);

    memset(buffer, 0, BUFFER_SIZE);
    if (recv_encrypted(sock, buffer) <= 0) {
        printf("Failed to receive auth response.\n");
        close(sock);
        return 1;
    }

    if (strncmp(buffer, "AUTH_OK:", 8) != 0) {
        printf("Authentication failed.\n");
        close(sock);
        return 0;
    }

    printf("Authentication successful. Role: %s\n", buffer + 8);

    getchar();

    while (1) {
        printf("Enter command: ");
        fgets(buffer, BUFFER_SIZE, stdin);
        buffer[strcspn(buffer, "\n")] = '\0';

        if (strcmp(buffer, "exit") == 0) {
            send_encrypted(sock, buffer);
            break;
        }

        send_encrypted(sock, buffer);

        memset(buffer, 0, BUFFER_SIZE);
        if (recv_encrypted(sock, buffer) <= 0) {
            printf("Server disconnected.\n");
            break;
        }

        printf("Server: %s\n", buffer);
    }

    close(sock);
    return 0;
}