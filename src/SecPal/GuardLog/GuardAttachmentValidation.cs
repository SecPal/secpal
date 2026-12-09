// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Buffers.Binary;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace SecPal.GuardLog;

internal static class GuardAttachmentValidation
{
    private const string Pdf = "application/pdf";
    private const string Jpeg = "image/jpeg";
    private const string PdfTool = "/opt/secpal/qpdf/bin/qpdf";
    private const string JpegTool = "/usr/bin/djpeg";
    private const string Limits = "/usr/bin/prlimit";

    internal static bool Available => OperatingSystem.IsLinux() && File.Exists(PdfTool) && File.Exists(JpegTool) && File.Exists(Limits);

    internal static string? MediaType(ReadOnlySpan<byte> bytes, bool captured)
    {
        if (bytes.StartsWith("%PDF-"u8) && !captured)
        {
            return Pdf;
        }
        return IsBoundedJpeg(bytes, captured) ? Jpeg : null;
    }

    private static bool IsBoundedJpeg(ReadOnlySpan<byte> bytes, bool captured)
    {
        if (bytes.Length < 8 || !bytes.StartsWith(new byte[] { 0xff, 0xd8 }) || !bytes.EndsWith(new byte[] { 0xff, 0xd9 }))
        {
            return false;
        }

        // Check dimensions before decoding. A capture accepts only JFIF metadata
        // from the encoder (APP0). The decoder checks compressed image data.
        var index = 2;
        var frame = false;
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
            if (captured && ((marker is >= 0xe1 and <= 0xef or 0xfe)
                || marker == 0xe0 && (segment.Length != 14 || !segment.StartsWith("JFIF\0"u8)
                    || segment[12] != 0 || segment[13] != 0)))
            {
                return false;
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

    [DllImport("libc", EntryPoint = "memfd_create", SetLastError = true, CharSet = CharSet.Ansi)]
    private static extern int CreateMemoryFile(string name, uint flags);

    internal static async Task<bool> IsValidAsync(string type, byte[] bytes, CancellationToken cancellationToken)
    {
        const uint closeOnExec = 1;
        var fd = CreateMemoryFile("secpal-guard-validation", closeOnExec);
        if (fd < 0)
        {
            throw new IOException("Attachment validation memory is unavailable");
        }
        using var handle = new SafeFileHandle(fd, ownsHandle: true);
        await using var memory = new FileStream(handle, FileAccess.ReadWrite);
        await memory.WriteAsync(bytes, cancellationToken);
        await memory.FlushAsync(cancellationToken);
        var input = $"/proc/{Environment.ProcessId}/fd/{fd}";
        if (type == Jpeg)
        {
            return await RunAsync([JpegTool, "-strict", "-maxscans", "32", "-outfile", "/dev/null", input], cancellationToken) == 0;
        }
        return await RunAsync([PdfTool, "--is-encrypted", input], cancellationToken) == 2
            && await RunAsync([PdfTool, "--suppress-recovery", "--check", input], cancellationToken) == 0;
    }

    private static async Task<int> RunAsync(string[] arguments, CancellationToken cancellationToken)
    {
        var start = new ProcessStartInfo(Limits)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        start.Environment.Clear();
        start.Environment["LC_ALL"] = "C";
        start.Environment["TMPDIR"] = "/dev/shm";
        foreach (var argument in (string[])["--as=268435456", "--cpu=3", "--fsize=0", "--core=0", "--", .. arguments])
        {
            start.ArgumentList.Add(argument);
        }
        using var process = Process.Start(start) ?? throw new IOException("Attachment validator could not start");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            await Task.WhenAll(process.StandardOutput.BaseStream.CopyToAsync(Stream.Null, timeout.Token),
                process.StandardError.BaseStream.CopyToAsync(Stream.Null, timeout.Token), process.WaitForExitAsync(timeout.Token));
            return process.ExitCode;
        }
        catch (OperationCanceledException)
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
            await process.WaitForExitAsync(CancellationToken.None);
            cancellationToken.ThrowIfCancellationRequested();
            return -1;
        }
    }
}
