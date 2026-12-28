// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Buffers;
using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;

namespace SecPal.GuardLog;

internal static class GuardPageProcessor
{
    internal const int MaxPages = 100;
    private const int MaxEdge = 1600;
    internal static readonly string Launcher = Path.Combine(AppContext.BaseDirectory, "guard-page");

    internal readonly record struct Outcome(bool Success, bool Invalid, GuardAttachmentPage? Page, bool Busy = false);

    // Exercise the sandbox and the PNG decoder before offering offline capture.
    // Merely finding an executable does not imply that isolation is available.
    internal static async Task<bool> PngAvailableAsync(CancellationToken token)
    {
        var blackPixel = Convert.FromBase64String("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGNgYGAAAAAEAAH2FzhVAAAAAElFTkSuQmCC");
        return (await ProcessAsync(GuardAttachmentValidation.Png, blackPixel, 1, validateOnly: true, token)).Success;
    }

    internal static async Task<Outcome> ProcessAsync(string type, byte[] original, int page, bool validateOnly, CancellationToken token)
    {
        var format = type switch
        {
            "application/pdf" => "pdf",
            "image/jpeg" => "jpeg",
            GuardAttachmentValidation.Png => "png",
            _ => null
        };
        if (format is null || original.Length is 0 or > GuardAttachmentLimits.FileBytes
            || page is < 1 or > MaxPages || format != "pdf" && page != 1)
            return new(false, true, null);
        if (!OperatingSystem.IsLinux()) return default;
        if (!await GuardAttachmentValidation.WorkerSlots.WaitAsync(0, token)) return new(false, false, null, Busy: true);
        try
        {
            var start = new ProcessStartInfo(Launcher)
            {
                UseShellExecute = false,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            start.Environment.Clear();
            start.ArgumentList.Add(format);
            start.ArgumentList.Add(page.ToString(CultureInfo.InvariantCulture));
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(10));
            using var process = Process.Start(start) ?? throw new IOException();
            // Kill on cancellation even if a pipe is blocked. The isolated
            // launcher cannot spawn children. Always reap before releasing a slot.
            using var stop = timeout.Token.Register(() =>
            {
                try { process.Kill(); }
                catch (Exception error) when (error is InvalidOperationException or Win32Exception) { }
            });
            const int limit = 8 + MaxEdge * MaxEdge * 3 + 1;
            var output = ArrayPool<byte>.Shared.Rent(limit);
            try
            {
                var send = SendAsync(process.StandardInput.BaseStream, original, timeout.Token);
                var receive = process.StandardOutput.BaseStream.ReadAtLeastAsync(output.AsMemory(0, limit), limit,
                    throwOnEndOfStream: false, timeout.Token).AsTask();
                var diagnostics = process.StandardError.BaseStream.CopyToAsync(Stream.Null, timeout.Token);
                await Task.WhenAll(send, receive, diagnostics, process.WaitForExitAsync(CancellationToken.None));
                timeout.Token.ThrowIfCancellationRequested();
                if (process.ExitCode == 2) return new(false, true, null);
                if (process.ExitCode != 0 || !await send) return default;
                return Decode(output.AsSpan(0, await receive), page, format == "pdf", validateOnly);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(output, clearArray: true);
            }
        }
        catch (Exception error) when (error is IOException or Win32Exception or UnauthorizedAccessException or OperationCanceledException)
        {
            token.ThrowIfCancellationRequested();
            return default;
        }
        finally
        {
            GuardAttachmentValidation.WorkerSlots.Release();
        }
    }

    private static async Task<bool> SendAsync(Stream input, byte[] original, CancellationToken token)
    {
        await using (input)
        {
            try
            {
                await input.WriteAsync(original, token);
                return true;
            }
            catch (IOException)
            {
                // An early rejection may close stdin. Never accept a short write.
                return false;
            }
        }
    }

    private static Outcome Decode(ReadOnlySpan<byte> output, int page, bool pdf, bool validateOnly)
    {
        if (output.Length < 8 || output[0] != 1 || output[1] != page || output[2] < page
            || output[2] > MaxPages || !pdf && output[2] != 1 || output[3] != 3) return default;
        var width = BinaryPrimitives.ReadUInt16BigEndian(output[4..]);
        var height = BinaryPrimitives.ReadUInt16BigEndian(output[6..]);
        if (width is 0 or > MaxEdge || height is 0 or > MaxEdge || output.Length != 8 + width * height * 3) return default;
        if (validateOnly) return new(true, false, null);

        using var buffer = new MemoryStream();
        try
        {
            using (var zlib = new ZLibStream(buffer, CompressionLevel.Fastest, leaveOpen: true))
                zlib.Write(output[8..]);
            var size = output.Length - 8;
            // zlib compressBound, also enforced before the client inflates.
            if (buffer.Length > size + (size >> 12) + (size >> 14) + (size >> 25) + 13) return default;
            return new(true, false, new(page, output[2], width, height, buffer.ToArray()));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer.GetBuffer());
        }
    }
}
