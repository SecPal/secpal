// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace SecPal.GuardLog;

internal static class GuardIntegrity
{
    internal const string Format = "secpal-guard-evidence-v1";
    internal const string AttachmentFormat = "secpal-guard-evidence-v2";
    internal const string OfflineFormat = "secpal-guard-evidence-v3";
    internal const string OfflineAttachmentFormat = "secpal-guard-evidence-v4";
    internal const string Algorithm = "sha256-rfc9162";
    internal static readonly byte[] Genesis = new byte[32];
    private static readonly UTF8Encoding Utf8 = new(false, true);

    internal static byte[] Leaf(JsonElement document, byte[] nonce)
    {
        using var buffer = new MemoryStream();
        buffer.WriteByte(0);
        buffer.Write(document[0].GetString() switch
        {
            Format when document.GetArrayLength() == 24 => "SecPal guard evidence v1\0"u8,
            AttachmentFormat when document.GetArrayLength() == 25 => "SecPal guard evidence v2\0"u8,
            OfflineFormat when document.GetArrayLength() == 25 => "SecPal guard evidence v3\0"u8,
            OfflineAttachmentFormat when document.GetArrayLength() == 26 => "SecPal guard evidence v4\0"u8,
            _ => throw new JsonException("Unknown guard evidence format")
        });
        buffer.Write(nonce);
        Write(buffer, document);
        return SHA256.HashData(buffer.GetBuffer().AsSpan(0, (int)buffer.Length));
    }

    internal static byte[] RequestFingerprint(JsonElement request, byte[] nonce)
    {
        using var buffer = new MemoryStream();
        buffer.Write("SecPal guard request v1\0"u8);
        buffer.Write(nonce);
        Write(buffer, request);
        return SHA256.HashData(buffer.GetBuffer().AsSpan(0, (int)buffer.Length));
    }

    internal static byte[] Checkpoint(Guid entry, long size, byte[] root, byte[] previous)
    {
        using var buffer = new MemoryStream();
        buffer.Write("SecPal guard checkpoint v1\0"u8);
        buffer.Write(entry.ToByteArray(bigEndian: true));
        Span<byte> sizeBytes = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(sizeBytes, size);
        buffer.Write(sizeBytes);
        buffer.Write(root);
        buffer.Write(previous);
        return SHA256.HashData(buffer.GetBuffer().AsSpan(0, (int)buffer.Length));
    }

    internal static byte[] Root(ReadOnlySpan<byte[]> leaves)
    {
        if (leaves.Length == 0)
        {
            return SHA256.HashData([]);
        }

        if (leaves.Length == 1)
        {
            return leaves[0];
        }

        var split = Split(leaves.Length);
        return Node(Root(leaves[..split]), Root(leaves[split..]));
    }

    internal static byte[][] Inclusion(ReadOnlySpan<byte[]> leaves, int index)
    {
        if (index < 0 || index >= leaves.Length)
        {
            throw new ArgumentOutOfRangeException(nameof(index));
        }

        if (leaves.Length == 1)
        {
            return [];
        }

        var split = Split(leaves.Length);
        return index < split
            ? [.. Inclusion(leaves[..split], index), Root(leaves[split..])]
            : [.. Inclusion(leaves[split..], index - split), Root(leaves[..split])];
    }

    private static int Split(int size) => 1 << BitOperations.Log2((uint)(size - 1));

    private static byte[] Node(byte[] left, byte[] right)
    {
        Span<byte> input = stackalloc byte[65];
        input[0] = 1;
        left.CopyTo(input[1..33]);
        right.CopyTo(input[33..]);
        return SHA256.HashData(input);
    }

    private static void Write(Stream buffer, JsonElement value)
    {
        switch (value.ValueKind)
        {
            case JsonValueKind.Null:
                buffer.WriteByte(0);
                break;
            case JsonValueKind.False:
                buffer.WriteByte(1);
                break;
            case JsonValueKind.True:
                buffer.WriteByte(2);
                break;
            case JsonValueKind.String:
                WriteString(buffer, value.GetString()!);
                break;
            case JsonValueKind.Array:
                buffer.WriteByte(4);
                WriteLength(buffer, value.GetArrayLength());
                foreach (var item in value.EnumerateArray())
                {
                    Write(buffer, item);
                }
                break;
            case JsonValueKind.Object:
                var properties = value.EnumerateObject().OrderBy(property => property.Name, StringComparer.Ordinal).ToArray();
                buffer.WriteByte(5);
                WriteLength(buffer, properties.Length);
                foreach (var property in properties)
                {
                    WriteString(buffer, property.Name);
                    Write(buffer, property.Value);
                }
                break;
            default:
                throw new JsonException("Unsupported evidence value");
        }
    }

    private static void WriteString(Stream buffer, string value)
    {
        var bytes = Utf8.GetBytes(value);
        buffer.WriteByte(3);
        WriteLength(buffer, bytes.Length);
        buffer.Write(bytes);
    }

    private static void WriteLength(Stream buffer, int length)
    {
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteInt32BigEndian(bytes, length);
        buffer.Write(bytes);
    }
}
