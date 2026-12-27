// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

#define GUARD_CONFINEMENT_IMPLEMENTATION
#include "../scripts/guard-confinement.h"
#include <sys/socket.h>

int main(void)
{
    int fd = open("/etc/passwd", O_RDONLY);
    if (fd < 3 || confine(NULL))
        return 1;
    char c;
    if (open("/etc/passwd", O_RDONLY) != -1 || errno != EPERM ||
        read(fd, &c, 1) != -1 || errno != EPERM ||
        write(STDERR_FILENO, "", 0) != -1 || errno != EPERM ||
        mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0) != MAP_FAILED || errno != EPERM ||
        mmap(NULL, 4096, PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) != MAP_FAILED || errno != EPERM ||
        socket(AF_UNIX, SOCK_STREAM, 0) != -1 || errno != EPERM ||
        socket(AF_INET, SOCK_STREAM, 0) != -1 || errno != EPERM ||
        syscall(SYS_execve, "/bin/false", NULL, NULL) != -1 || errno != EPERM)
        return 1;
    return 0;
}
