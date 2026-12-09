// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#if defined(__x86_64__) && !defined(__ILP32__)
#define VALIDATOR_ARCH AUDIT_ARCH_X86_64
#define LOADER "/lib64/ld-linux-x86-64.so.2"
#elif defined(__aarch64__)
#define VALIDATOR_ARCH AUDIT_ARCH_AARCH64
#define LOADER "/lib/ld-linux-aarch64.so.1"
#else
#error Unsupported guard validator architecture
#endif

#define QPDF "/opt/secpal/qpdf/bin/qpdf"
#define DJPEG "/usr/bin/djpeg"
#define ORIGINAL "/proc/self/fd/0"
#define UNAVAILABLE 125

static int restrict_path(int ruleset, const char *path, __u64 access, int optional)
{
    int fd = open(path, O_PATH | O_CLOEXEC);
    if (fd < 0)
        return optional && errno == ENOENT ? 0 : -1;
    struct landlock_path_beneath_attr rule = { .allowed_access = access, .parent_fd = fd };
    int result = syscall(SYS_landlock_add_rule, ruleset, LANDLOCK_RULE_PATH_BENEATH, &rule, 0);
    close(fd);
    return result;
}

static int restrict_files(const char *program)
{
    if (syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION) < 3)
        return -1;
    const __u64 read_file = LANDLOCK_ACCESS_FS_READ_FILE;
    const __u64 execute = read_file | LANDLOCK_ACCESS_FS_EXECUTE;
    const struct landlock_ruleset_attr policy = {
        .handled_access_fs = (LANDLOCK_ACCESS_FS_TRUNCATE << 1) - 1
    };
    // Use the ABI 3 structure prefix for compatibility with the kernel and OCI profile.
    int ruleset = syscall(SYS_landlock_create_ruleset, &policy, sizeof(policy.handled_access_fs), 0);
    if (ruleset < 0)
        return -1;
    int failed = restrict_path(ruleset, program, execute, 0) ||
        restrict_path(ruleset, LOADER, execute, 0) ||
        restrict_path(ruleset, "/usr/lib", read_file, 0) ||
        restrict_path(ruleset, "/usr/lib64", read_file, 1) ||
        restrict_path(ruleset, "/etc/ld.so.cache", read_file, 1) ||
        (!strcmp(program, QPDF) && restrict_path(ruleset, "/opt/secpal/qpdf/lib", read_file, 0)) ||
        syscall(SYS_landlock_restrict_self, ruleset, 0);
    close(ruleset);
    return failed ? -1 : 0;
}

#define PERMIT(name) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_##name, 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
#define LOAD(field) BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, field))
#define DENY BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM)

static int restrict_syscalls(void)
{
    struct sock_filter filter[] = {
        LOAD(arch),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, VALIDATOR_ARCH, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        LOAD(nr),
        // Parser, libc and ELF-loader operations. Landlock governs all file opens and exec.
        PERMIT(execve), PERMIT(openat), PERMIT(close), PERMIT(read), PERMIT(pread64),
        PERMIT(readv), PERMIT(write), PERMIT(writev), PERMIT(lseek), PERMIT(fstat),
        PERMIT(newfstatat), PERMIT(statx), PERMIT(faccessat), PERMIT(faccessat2),
        // The ELF loader resolves /proc/self/exe for QPDF's $ORIGIN. Landlock
        // still checks the subsequent library and other file opens.
        PERMIT(readlinkat),
#ifdef SYS_readlink
        PERMIT(readlink),
#endif
        PERMIT(fcntl), PERMIT(mmap), PERMIT(mprotect), PERMIT(munmap), PERMIT(mremap),
        PERMIT(madvise), PERMIT(brk), PERMIT(getrandom), PERMIT(clock_gettime),
        PERMIT(futex), PERMIT(set_tid_address), PERMIT(set_robust_list), PERMIT(rseq),
        PERMIT(rt_sigaction), PERMIT(rt_sigprocmask), PERMIT(rt_sigreturn),
        PERMIT(getpid), PERMIT(getuid), PERMIT(geteuid), PERMIT(getgid), PERMIT(getegid),
        PERMIT(exit), PERMIT(exit_group),
#ifdef SYS_arch_prctl
        PERMIT(arch_prctl),
#endif
        // The glibc loader queries its own limits. It cannot change anyone's limits.
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_prlimit64, 0, 7),
        LOAD(args[0]),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 5),
        LOAD(args[2]),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2]) + 4),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        DENY
    };
    struct sock_fprog program = { .len = sizeof(filter) / sizeof(*filter), .filter = filter };
    return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program, 0, 0);
}

static int limit(int resource, rlim_t maximum)
{
    const struct rlimit value = { maximum, maximum };
    return setrlimit(resource, &value);
}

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
    if (syscall(SYS_close_range, 3U, UINT_MAX, 0) || stage_original())
        return UNAVAILABLE;
    if (jpeg) {
        int sink = open("/dev/null", O_WRONLY | O_CLOEXEC);
        if (sink < 0 || dup2(sink, STDOUT_FILENO) < 0)
            return UNAVAILABLE;
        close(sink);
    }
    const char *program = jpeg ? DJPEG : QPDF;
    if (limit(RLIMIT_AS, 256 * 1024 * 1024) || limit(RLIMIT_CPU, 3) ||
        limit(RLIMIT_CORE, 0) || limit(RLIMIT_FSIZE, 0) || limit(RLIMIT_NOFILE, 32) ||
        chdir("/") || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || restrict_files(program) || restrict_syscalls())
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
