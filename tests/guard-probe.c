// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Test-only parent for shell-free images. Keep a readable descriptor open in
// this process while the production launcher confines the child.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void)
{
    const char *path = "/secrets/runtime";
    int descriptor = open(path, O_RDONLY | O_CLOEXEC);
    char byte, foreign[80];
    if (getuid() != 1654 || descriptor < 0 || read(descriptor, &byte, 1) != 1)
        return 1;
    snprintf(foreign, sizeof foreign, "/proc/%ld/fd/%d", (long)getpid(), descriptor);
    pid_t child = fork();
    if (child == 0) {
        if (access(foreign, R_OK) || access(path, R_OK))
            _exit(1);
        execl("/app/guard-validator", "guard-validator", "probe", path, foreign, (char *)NULL);
        _exit(1);
    }
    int status;
    return child < 0 || waitpid(child, &status, 0) != child ||
        !WIFEXITED(status) || WEXITSTATUS(status) != 0;
}
