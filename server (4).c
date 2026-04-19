#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <arpa/inet.h>
#include "security.h"

#define PORT 8080

void execute_command(const char *msg, const char *role, char *reply) {
    char cmd[50], a1[100], a2[100], text[700];
    FILE *fp, *f1, *f2;
    char line[256];

    memset(reply, 0, BUFFER_SIZE);
    sscanf(msg, "%49s", cmd);

    if (!has_permission(role, cmd)) {
        strcpy(reply, "ACCESS DENIED");
        return;
    }

    if (strcmp(cmd, "ls") == 0) {
        fp = popen("ls", "r");
        if (!fp) {
            strcpy(reply, "ls failed");
            return;
        }
        while (fgets(line, sizeof(line), fp))
            strcat(reply, line);
        pclose(fp);
    }

    else if (strcmp(cmd, "cat") == 0) {
        if (sscanf(msg, "cat %99s", a1) != 1) {
            strcpy(reply, "Usage: cat <file>");
            return;
        }
        f1 = fopen(a1, "r");
        if (!f1) {
            strcpy(reply, "Cannot open file");
            return;
        }
        while (fgets(line, sizeof(line), f1))
            strcat(reply, line);
        fclose(f1);
    }

    else if (strcmp(cmd, "write") == 0) {
        if (sscanf(msg, "write %99s %[^\n]", a1, text) < 2) {
            strcpy(reply, "Usage: write <file> <text>");
            return;
        }
        f1 = fopen(a1, "w");
        if (!f1) {
            strcpy(reply, "Cannot write file");
            return;
        }
        fprintf(f1, "%s\n", text);
        fclose(f1);
        strcpy(reply, "Write done");
    }

    else if (strcmp(cmd, "copy") == 0) {
        if (sscanf(msg, "copy %99s %99s", a1, a2) != 2) {
            strcpy(reply, "Usage: copy <src> <dst>");
            return;
        }
        f1 = fopen(a1, "r");
        f2 = fopen(a2, "w");
        if (!f1 || !f2) {
            strcpy(reply, "Copy failed");
            if (f1) fclose(f1);
            if (f2) fclose(f2);
            return;
        }
        while (fgets(line, sizeof(line), f1))
            fputs(line, f2);
        fclose(f1);
        fclose(f2);
        strcpy(reply, "Copy done");
    }

    else if (strcmp(cmd, "delete") == 0) {
        if (sscanf(msg, "delete %99s", a1) != 1) {
            strcpy(reply, "Usage: delete <file>");
            return;
        }
        if (remove(a1) == 0)
            strcpy(reply, "Delete done");
        else
            strcpy(reply, "Delete failed");
    }

    else if (strcmp(cmd, "upload") == 0) {
        if (sscanf(msg, "upload %99s %[^\n]", a1, text) < 2) {
            strcpy(reply, "Usage: upload <file> <text>");
            return;
        }
        f1 = fopen(a1, "w");
        if (!f1) {
            strcpy(reply, "Upload failed");
            return;
        }
        fprintf(f1, "%s\n", text);
        fclose(f1);
        strcpy(reply, "Upload done");
    }

    else if (strcmp(cmd, "download") == 0) {
        if (sscanf(msg, "download %99s", a1) != 1) {
            strcpy(reply, "Usage: download <file>");
            return;
        }
        f1 = fopen(a1, "r");
        if (!f1) {
            strcpy(reply, "Download failed");
            return;
        }
        while (fgets(line, sizeof(line), f1))
            strcat(reply, line);
        fclose(f1);
    }

    else {
        strcpy(reply, "Unknown command");
    }
}

void *handle_client(void *arg) {
    int client_fd = *(int *)arg;
    free(arg);

    char buffer[BUFFER_SIZE] = {0};
    char username[100], password[100], role[50] = {0};

    int recv_len = recv_encrypted(client_fd, buffer);
    if (recv_len <= 0) {
        close(client_fd);
        return NULL;
    }

    sscanf(buffer, "%99[^:]:%99s", username, password);

    if (!authenticate_user(username, password, role)) {
        send_encrypted(client_fd, "AUTH_FAIL");
        close(client_fd);
        return NULL;
    }

    char auth_msg[100];
    sprintf(auth_msg, "AUTH_OK:%s", role);
    send_encrypted(client_fd, auth_msg);

    printf("Client %s logged in as %s\n", username, role);

    while (1) {
        memset(buffer, 0, BUFFER_SIZE);
        recv_len = recv_encrypted(client_fd, buffer);
        if (recv_len <= 0) break;

        if (strcmp(buffer, "exit") == 0) break;

        char reply[BUFFER_SIZE] = {0};
        execute_command(buffer, role, reply);
        send_encrypted(client_fd, reply);
    }

    printf("Client %s disconnected.\n", username);
    close(client_fd);
    return NULL;
}

int main() {
    int server_fd;
    struct sockaddr_in address;
    socklen_t addrlen = sizeof(address);

    server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) {
        perror("Socket failed");
        return EXIT_FAILURE;
    }

    address.sin_family = AF_INET;
    address.sin_addr.s_addr = INADDR_ANY;
    address.sin_port = htons(PORT);

    if (bind(server_fd, (struct sockaddr *)&address, sizeof(address)) < 0) {
        perror("Bind failed");
        close(server_fd);
        return EXIT_FAILURE;
    }

    if (listen(server_fd, 10) < 0) {
        perror("Listen failed");
        close(server_fd);
        return EXIT_FAILURE;
    }

    printf("Server listening on port %d...\n", PORT);

    while (1) {
        int *client_fd = malloc(sizeof(int));
        *client_fd = accept(server_fd, (struct sockaddr *)&address, &addrlen);

        if (*client_fd < 0) {
            perror("Accept failed");
            free(client_fd);
            continue;
        }

        pthread_t tid;
        pthread_create(&tid, NULL, handle_client, client_fd);
        pthread_detach(tid);
    }

    close(server_fd);
    return 0;
}