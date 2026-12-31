// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Runtime.InteropServices;
using System.Security.Cryptography;
using SecPal.Identity;

namespace SecPal.Documents;

// Validate the installation before opening the lease or replaying any erasures.
// Local storage and a single trusted writer are required throughout operation.
internal static class DocumentVault
{
    internal static InvalidOperationException InvalidConfiguration() =>
        new("Invalid personal document configuration. Check USER identity, private storage and wrapping key.");

    internal static DocumentStorage Open(string directory, string keyPath, string webRoot,
        IdentitySettings identity, string? guard)
    {
        var key = new byte[32];
        try
        {
            if (!OperatingSystem.IsLinux() || !Canonical(directory) || !Canonical(keyPath) ||
                Overlap(directory, keyPath))
                throw InvalidConfiguration();
            foreach (var other in new[] { webRoot, identity.KeyDirectory, identity.KeyCertificate, identity.KeyPasswordFile, guard })
            {
                if (!string.IsNullOrEmpty(other) && (Overlap(other, directory) || Overlap(other, keyPath)))
                    throw InvalidConfiguration();
            }

            // A static alias into a private path would bypass USER authorization.
            if (!string.IsNullOrEmpty(webRoot))
            {
                var files = new DirectoryInfo(webRoot);
                for (var parent = files; parent is not null; parent = parent.Parent)
                    if (parent.LinkTarget is not null) throw InvalidConfiguration();
                if (files.Exists && files.EnumerateFileSystemInfos("*", SearchOption.AllDirectories)
                    .Any(item => (item.Attributes & FileAttributes.ReparsePoint) != 0))
                    throw InvalidConfiguration();
            }

            var owner = GetEffectiveUser();
            if (owner == 0) throw InvalidConfiguration();
            CheckParents(directory, owner);
            CheckParents(keyPath, owner);
            var control = Path.Combine(directory, "control");
            var content = Path.Combine(directory, "content");
            CheckDirectory(directory, owner);
            if (Directory.EnumerateFileSystemEntries(directory).Any(path => path != control && path != content))
                throw InvalidConfiguration();
            CheckTree(control, owner, 0);
            CheckTree(content, owner, 2);
            CheckFile(Path.Combine(control, ".lock"), owner, false);
            CheckFile(keyPath, owner, true);
            using var input = File.OpenRead(keyPath);
            input.ReadExactly(key);
            if (input.ReadByte() != -1 || !key.AsSpan().ContainsAnyExcept(key[0]))
                throw InvalidConfiguration();
            return new DocumentStorage(control, content, key);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or InvalidDataException)
        {
            throw InvalidConfiguration();
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    private static bool Canonical(string path) => Path.IsPathFullyQualified(path) &&
        Path.TrimEndingDirectorySeparator(Path.GetFullPath(path)) == path && path != "/";

    private static bool Overlap(string a, string b)
    {
        a = Path.TrimEndingDirectorySeparator(Path.GetFullPath(a));
        return a == "/" || a == b || a.StartsWith(b + "/", StringComparison.Ordinal) || b.StartsWith(a + "/", StringComparison.Ordinal);
    }

    private static void CheckParents(string path, uint owner)
    {
        for (var parent = Directory.GetParent(path); parent is not null; parent = parent.Parent)
        {
            var info = Inspect(parent.FullName);
            if ((info.Mode & Type) != Folder || (info.User != 0 && info.User != owner) ||
                ((info.Mode & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0 && (info.Mode & UnixFileMode.StickyBit) == 0))
                throw InvalidConfiguration();
        }
    }

    private static void CheckTree(string path, uint owner, int depth)
    {
        CheckDirectory(path, owner);
        foreach (var child in Directory.EnumerateFileSystemEntries(path))
        {
            if (depth > 0 && (Inspect(child).Mode & Type) == Folder)
                CheckTree(child, owner, depth - 1);
            else
                CheckFile(child, owner, false);
        }
    }

    private static void CheckDirectory(string path, uint owner)
    {
        const int write = 2;
        var info = Inspect(path);
        if (info.User != owner || info.Mode != (Folder | PrivateDirectory) || Access(path, write) != 0)
            throw InvalidConfiguration();
    }

    private static void CheckFile(string path, uint owner, bool key)
    {
        var info = Inspect(path);
        if (info.User != owner || info.Links != 1 || (info.Mode != (Regular | PrivateFile) &&
            !(key && info.Mode == (Regular | UnixFileMode.UserRead))))
            throw InvalidConfiguration();
    }

    internal const UnixFileMode PrivateFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    internal const UnixFileMode PrivateDirectory = PrivateFile | UnixFileMode.UserExecute;

    // Linux statx, AT_SYMLINK_NOFOLLOW. GetUnixFileMode alone cannot distinguish
    // a FIFO/device from a regular key file, or detect hard-linked erasure state.
    private const UnixFileMode Type = (UnixFileMode)0xf000, Folder = (UnixFileMode)0x4000, Regular = (UnixFileMode)0x8000;
    [StructLayout(LayoutKind.Explicit, Size = 256)]
    private struct Stat
    {
        [FieldOffset(0)] internal uint Mask;
        [FieldOffset(16)] internal uint Links;
        [FieldOffset(20)] internal uint User;
        [FieldOffset(28)] internal ushort RawMode;
        internal readonly UnixFileMode Mode => (UnixFileMode)RawMode;
    }

    private static Stat Inspect(string path)
    {
        const uint fields = 0xf; // TYPE | MODE | NLINK | UID
        if (Statx(-100, path, 0x100, fields, out var info) != 0 || (info.Mask & fields) != fields)
            throw InvalidConfiguration();
        return info;
    }

    [DllImport("libc", EntryPoint = "statx")]
    private static extern int Statx(int directory, string path, int flags, uint mask, out Stat info);
    [DllImport("libc", EntryPoint = "geteuid")]
    private static extern uint GetEffectiveUser();
    [DllImport("libc", EntryPoint = "access")]
    private static extern int Access(string path, int mode);
}
