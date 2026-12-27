// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

#define _GNU_SOURCE
#include "guard-confinement.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

static int stage_original(void)
{
    int fd = memfd_create("guard-original", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd < 0)
        return -1;
    char buffer[8192];
    size_t total = 0;
    ssize_t size;
    while ((size = read(STDIN_FILENO, buffer, sizeof(buffer))) > 0) {
        total += size;
        if (total > 4 * 1024 * 1024 || write(fd, buffer, size) != size) {
            close(fd);
            return -1;
        }
    }
    int failed = size < 0 || !total || lseek(fd, 0, SEEK_SET) < 0 ||
        fcntl(fd, F_ADD_SEALS, F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE) < 0 ||
        dup2(fd, STDIN_FILENO) < 0;
    close(fd);
    return failed ? -1 : 0;
}

static int probe(const char *private_file, const char *foreign_fd)
{
    char first;
    char executable[PATH_MAX];
    if (readlink("/proc/self/exe", executable, sizeof(executable)) <= 0)
        return 1;
    int input = open(ORIGINAL, O_RDONLY);
    if (input < 0 || read(input, &first, 1) != 1)
        return 1;
    close(input);
    if (open(private_file, O_RDONLY) >= 0 || errno != EACCES ||
        open(foreign_fd, O_RDONLY) >= 0 || errno != EACCES)
        return 1;
    return socket(AF_INET, SOCK_STREAM, 0) == -1 && errno == EPERM &&
        socket(AF_INET6, SOCK_DGRAM, 0) == -1 && errno == EPERM &&
        socket(AF_UNIX, SOCK_STREAM, 0) == -1 && errno == EPERM ? 0 : 1;
}

int main(int argc, char **argv)
{
    const int diagnostic = argc == 4 && !strcmp(argv[1], "probe");
    if (argc != 2 && !diagnostic)
        return UNAVAILABLE;
    const int jpeg = !strcmp(argv[1], "jpeg");
    const int encryption = !strcmp(argv[1], "pdf-encryption");
    if (!diagnostic && !jpeg && !encryption && strcmp(argv[1], "pdf-check"))
        return UNAVAILABLE;
    if (close_inherited(3) || stage_original())
        return UNAVAILABLE;
    if (jpeg) {
        int sink = open("/dev/null", O_WRONLY | O_CLOEXEC);
        if (sink < 0 || dup2(sink, STDOUT_FILENO) < 0)
            return UNAVAILABLE;
        close(sink);
    }
    const char *program = jpeg ? DJPEG : QPDF;
    if (confine(program))
        return UNAVAILABLE;
    if (diagnostic)
        return probe(argv[2], argv[3]);
    char *environment[] = { "LC_ALL=C", NULL };
    char *jpeg_args[] = { DJPEG, "-strict", "-maxscans", "32", ORIGINAL, NULL };
    char *encryption_args[] = { QPDF, "--is-encrypted", ORIGINAL, NULL };
    char *pdf_args[] = { QPDF, "--suppress-recovery", "--check", ORIGINAL, NULL };
    execve(program, jpeg ? jpeg_args : encryption ? encryption_args : pdf_args, environment);
    return UNAVAILABLE;
}
