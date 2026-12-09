// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;

namespace SecPal.GuardLog;

internal sealed class GuardAttachmentStorage(IConfiguration configuration)
{
    private const UnixFileMode PrivateDirectory = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
    private const UnixFileMode PrivateFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private readonly string? root = configuration["SECPAL_GUARD_ATTACHMENT_DIRECTORY"];

    internal bool Available => OperatingSystem.IsLinux() && root is not null && Path.IsPathFullyQualified(root) && IsPrivateDirectory(root);

    private static bool IsPrivateDirectory(string path) => !OperatingSystem.IsWindows()
        && new DirectoryInfo(path) is { Exists: true, LinkTarget: null } && File.GetUnixFileMode(path) == PrivateDirectory;

    internal string TenantDirectory(Guid tenant)
    {
        if (!Available)
        {
            throw new IOException("Protected guard attachment storage is unavailable");
        }
        var path = Path.Combine(root!, tenant.ToString("N"));
        if (Directory.Exists(path) && !IsPrivateDirectory(path))
        {
            throw new IOException("Guard attachment directory is unprotected");
        }
        return path;
    }

    internal async Task<byte[]> PutAsync(Guid tenant, Guid id, byte[] ciphertext, CancellationToken cancellationToken)
    {
        if (!OperatingSystem.IsLinux())
        {
            throw new IOException("Protected guard attachment storage requires Linux");
        }
        var directory = TenantDirectory(tenant);
        Directory.CreateDirectory(directory, PrivateDirectory);
        using (var file = new FileStream(ObjectPath(directory, id), new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.ReadWrite,
            Share = FileShare.None,
            UnixCreateMode = PrivateFile
        }))
        {
            await file.WriteAsync(ciphertext, cancellationToken);
            file.Flush(flushToDisk: true);
            file.Position = 0;
            var digest = await SHA256.HashDataAsync(file, cancellationToken);
            if (!CryptographicOperations.FixedTimeEquals(digest, SHA256.HashData(ciphertext)))
            {
                throw new IOException("Guard attachment storage did not preserve the object");
            }
            SealDirectory(directory);
            SealDirectory(root!);
            return digest;
        }
    }

    internal async Task<byte[]> ReadAsync(Guid tenant, Guid id, int length, byte[] digest, CancellationToken cancellationToken)
    {
        if (length is <= GuardAttachmentProtection.Overhead or > GuardAttachmentLimits.FileBytes + GuardAttachmentProtection.Overhead)
        {
            throw new IOException("Guard attachment object length is invalid");
        }
        var path = ObjectPath(TenantDirectory(tenant), id);
        if (!OperatingSystem.IsLinux() || new FileInfo(path) is not { Exists: true, LinkTarget: null }
            || File.GetUnixFileMode(path) != PrivateFile)
        {
            throw new IOException("Guard attachment object is unavailable");
        }
        await using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (file.Length != length)
        {
            throw new IOException("Guard attachment object length has changed");
        }
        var ciphertext = new byte[length];
        await file.ReadExactlyAsync(ciphertext, cancellationToken);
        if (!CryptographicOperations.FixedTimeEquals(digest, SHA256.HashData(ciphertext)))
        {
            throw new IOException("Guard attachment storage digest mismatch");
        }
        return ciphertext;
    }

    private static string ObjectPath(string directory, Guid id) => Path.Combine(directory, id.ToString("N") + ".bin");

    [DllImport("libc", EntryPoint = "open", CharSet = CharSet.Ansi)]
    private static extern int OpenDirectory(string path, int flags);

    [DllImport("libc", EntryPoint = "fsync")]
    private static extern int SyncDirectory(SafeFileHandle fd);

    internal static void SealDirectory(string path)
    {
        const int closeOnExec = 0x80000;
        var fd = OpenDirectory(path, closeOnExec);
        using var directory = new SafeFileHandle(fd, ownsHandle: true);
        if (fd < 0 || SyncDirectory(directory) != 0)
        {
            throw new IOException("Could not durably save the guard attachment directory");
        }
    }
}
