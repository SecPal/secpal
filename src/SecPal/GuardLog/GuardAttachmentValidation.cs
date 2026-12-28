// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.Security.Cryptography;

namespace SecPal.GuardLog;

internal enum GuardVerdict { Unavailable, Busy, Invalid, Accepted }

internal static class GuardAttachmentValidation
{
    internal const string Png = "image/png";
    private const string Pdf = "application/pdf";
    private const string Jpeg = "image/jpeg";
    private const string PdfTool = "/opt/secpal/qpdf/bin/qpdf";
    private const string JpegTool = "/usr/bin/djpeg";
    // SHA-256 of Chromium's single APP2 segment for an sRGB canvas, including ICC_PROFILE and its sequence bytes.
    private static readonly byte[] CanvasSrgbProfile =
        Convert.FromHexString("c3bb12de30d7357252ec3a5ec781bd2f8a6dd8c69dd7d3de97bbac262d9e1fd4");
    private static readonly string Launcher = Path.Combine(AppContext.BaseDirectory, "guard-validator");

    // One process budget across online, offline, duty photos and page requests.
    internal static readonly SemaphoreSlim WorkerSlots = new(2, 2);

    internal readonly record struct Formats(bool JpegReady, bool PdfReady, bool PngReady)
    {
        internal bool OfflineBundle => JpegReady && PdfReady;
        internal bool Supports(string type) => type switch
        {
            Jpeg => JpegReady,
            Pdf => PdfReady,
            Png => PngReady,
            _ => false
        };
        internal string[] Online => new[] { Jpeg, Pdf, Png }.Where(Supports).ToArray();
    }

    // Advisory only. The actual confined process must still succeed.
    internal static Formats Available
    {
        get
        {
            var validator = Executable(Launcher);
            return new(validator && Executable(JpegTool), validator && Executable(PdfTool),
                Executable(GuardPageProcessor.Launcher));
        }
    }

    private static bool Executable(string path)
    {
        try
        {
            return OperatingSystem.IsLinux() && File.Exists(path) &&
                (File.GetUnixFileMode(path) & (UnixFileMode.UserExecute | UnixFileMode.GroupExecute | UnixFileMode.OtherExecute)) != 0;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    internal static string? MediaType(ReadOnlySpan<byte> bytes, bool captured)
    {
        if (bytes.StartsWith("%PDF-"u8) && !captured)
        {
            return Pdf;
        }
        if (!captured && bytes.StartsWith(new byte[] { 0x89, (byte)'P', (byte)'N', (byte)'G', 13, 10, 26, 10 }))
        {
            return Png;
        }
        return IsBoundedJpeg(bytes, captured) ? Jpeg : null;
    }

    internal static bool AllowsOffline(OfflineGuardOriginal original, bool pngAttachments) =>
        original.Type is Jpeg or Pdf || pngAttachments && original is { Type: Png, Source: "imported", CapturedAt: null };

    private static bool IsBoundedJpeg(ReadOnlySpan<byte> bytes, bool captured)
    {
        if (bytes.Length < 8 || !bytes.StartsWith(new byte[] { 0xff, 0xd8 }) || !bytes.EndsWith(new byte[] { 0xff, 0xd9 }))
        {
            return false;
        }

        // Check dimensions and capture metadata before the decoder checks the compressed image.
        var index = 2;
        var frame = false;
        var profile = false;
        while (index + 4 <= bytes.Length && bytes[index++] == 0xff)
        {
            var marker = bytes[index++];
            if (marker == 0xff)
            {
                index--;
                continue;
            }
            var length = BinaryPrimitives.ReadUInt16BigEndian(bytes[index..]);
            if (length < 2 || length > bytes.Length - index)
            {
                return false;
            }
            var segment = bytes.Slice(index + 2, length - 2);
            if (captured)
            {
                if (marker == 0xe2)
                {
                    if (profile || segment.Length != 470 || !SHA256.HashData(segment).AsSpan().SequenceEqual(CanvasSrgbProfile))
                    {
                        return false;
                    }
                    profile = true;
                }
                else if (marker is >= 0xe1 and <= 0xef or 0xfe || marker == 0xe0 &&
                    (segment.Length != 14 || !segment.StartsWith("JFIF\0"u8) || segment[12] != 0 || segment[13] != 0))
                {
                    return false;
                }
            }
            if (marker == 0xda)
            {
                // Chromium produces single-scan sequential JPEGs. Captures
                // may contain escaped bytes and restarts, then must end at EOI.
                return frame && (!captured || CaptureScanEndsAtEoi(bytes[(index + length)..]));
            }
            if (marker is 0xc0 or 0xc1 or 0xc2)
            {
                if (frame || segment.Length < 6 || (captured && marker != 0xc0))
                {
                    return false;
                }
                var height = BinaryPrimitives.ReadUInt16BigEndian(segment[1..]);
                var width = BinaryPrimitives.ReadUInt16BigEndian(segment[3..]);
                frame = width > 0 && height > 0 && (long)width * height <= 25_000_000;
            }
            index += length;
        }
        return false;
    }

    private static bool CaptureScanEndsAtEoi(ReadOnlySpan<byte> scan)
    {
        for (var index = 0; index + 1 < scan.Length; index++)
        {
            if (scan[index] != 0xff)
            {
                continue;
            }
            var marker = scan[++index];
            if (marker is not (0 or >= 0xd0 and <= 0xd7))
            {
                return marker == 0xd9 && index == scan.Length - 1;
            }
        }
        return false;
    }

    internal static async Task<GuardVerdict> CheckAsync(string type, byte[] bytes, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (type == Png)
        {
            var outcome = await GuardPageProcessor.ProcessAsync(type, bytes, 1, validateOnly: true, token);
            return outcome.Success ? GuardVerdict.Accepted : outcome.Invalid ? GuardVerdict.Invalid
                : outcome.Busy ? GuardVerdict.Busy : GuardVerdict.Unavailable;
        }
        if (type is not (Jpeg or Pdf)) return GuardVerdict.Invalid;
        if (!await WorkerSlots.WaitAsync(0, token)) return GuardVerdict.Busy;
        try
        {
            if (type == Jpeg)
            {
                return await RunAsync("jpeg", bytes, token) switch
                {
                    0 => GuardVerdict.Accepted,
                    1 or 2 => GuardVerdict.Invalid,
                    _ => GuardVerdict.Unavailable
                };
            }
            var encrypted = await RunAsync("pdf-encryption", bytes, token);
            if (encrypted == 0) return GuardVerdict.Invalid;
            if (encrypted != 2) return GuardVerdict.Unavailable;
            return await RunAsync("pdf-check", bytes, token) switch
            {
                0 => GuardVerdict.Accepted,
                2 or 3 => GuardVerdict.Invalid,
                _ => GuardVerdict.Unavailable
            };
        }
        catch (Exception error) when (error is IOException or Win32Exception or UnauthorizedAccessException or OperationCanceledException)
        {
            token.ThrowIfCancellationRequested();
            return GuardVerdict.Unavailable;
        }
        finally
        {
            WorkerSlots.Release();
        }
    }

    private static async Task<int> RunAsync(string mode, byte[] bytes, CancellationToken cancellationToken)
    {
        var start = new ProcessStartInfo(Launcher)
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        start.Environment.Clear();
        start.ArgumentList.Add(mode);
        cancellationToken.ThrowIfCancellationRequested();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        using var process = Process.Start(start) ?? throw new IOException();
        // The launcher execs the decoder. Kill even on a blocked pipe and reap
        // before releasing the slot. Neither a short write nor a timeout passes.
        using var stop = timeout.Token.Register(() =>
        {
            try { process.Kill(); }
            catch (Exception error) when (error is InvalidOperationException or Win32Exception) { }
        });
        await Task.WhenAll(SendAsync(process, bytes, timeout.Token),
            process.StandardOutput.BaseStream.CopyToAsync(Stream.Null, timeout.Token),
            process.StandardError.BaseStream.CopyToAsync(Stream.Null, timeout.Token), process.WaitForExitAsync(CancellationToken.None));
        timeout.Token.ThrowIfCancellationRequested();
        return process.ExitCode;
    }

    private static async Task SendAsync(Process process, byte[] bytes, CancellationToken cancellationToken)
    {
        await using var input = process.StandardInput.BaseStream;
        await input.WriteAsync(bytes, cancellationToken);
    }
}
