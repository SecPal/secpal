// SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Buffers;
using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;

namespace SecPal.Documents;

internal enum DocumentConversionStatus { Pending, Rejected, Success, LegibilityUnclear }
internal sealed record DocumentPage(int Page, int PageCount, int Width, int Height, byte[] Bytes);
internal sealed record DocumentConversion(DocumentConversionStatus Status, string? ContentType, IReadOnlyList<DocumentPage> Pages,
    bool RecognitionUncertain = true, bool SourceUseVerified = false);

internal interface IDocumentConverter
{
    // The caller owns the unchanged input and, on success, the returned zlib RGB8 buffers.
    Task<DocumentConversion> ConvertAsync(byte[] original, CancellationToken token);
}

internal sealed class DocumentConverter : IDocumentConverter
{
    internal const string CaptureType = "application/vnd.secpal.capture";
    private enum Frames { Malformed, Incomplete, Unusable, Uncertain, Complete }
    private static readonly SemaphoreSlim Slot = new(1, 1);
    private static readonly DocumentConversion Pending = new(DocumentConversionStatus.Pending, null, []);
    private static readonly DocumentConversion Rejected = new(DocumentConversionStatus.Rejected, null, []);

    public async Task<DocumentConversion> ConvertAsync(byte[] original, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (original.Length is 0 or > DocumentLimits.OriginalBytes) return Rejected;
        var format = original.AsSpan().StartsWith("%PDF-"u8) ? "pdf"
            : original is [0xff, 0xd8, 0xff, ..] ? "jpeg"
            : original is [137, 80, 78, 71, 13, 10, 26, 10, ..] ? "png"
            : original.AsSpan().StartsWith("SPCAP001"u8) ? "capture" : null;
        if (format is null) return Rejected;
        // The worker must return exactly the number of framed originals,
        // not an arbitrary (internally consistent) prefix of the submission.
        var captures = format == "capture" ? CaptureCount(original) : 0;
        if (format == "capture" && captures == 0) return Rejected;
        if (!OperatingSystem.IsLinux() || !await Slot.WaitAsync(0, token)) return Pending;

        List<DocumentPage> pages = [];
        var accepted = false;
        try
        {
            var start = new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, "guard-page"))
            {
                UseShellExecute = false,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                ArgumentList = { "convert", format }
            };
            start.Environment.Clear();
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(10));
            using var process = Process.Start(start) ?? throw new IOException();
            // Confinement forbids children. Interrupt blocked pipes as well as rendering;
            // always join the process and all pipe users before returning the slot.
            using var stop = timeout.Token.Register(() =>
            {
                try { process.Kill(); }
                catch (Exception error) when (error is InvalidOperationException or Win32Exception) { }
            });
            var send = SendAsync(process.StandardInput.BaseStream, original, timeout.Token);
            var read = ReadAsync(process.StandardOutput.BaseStream, format == "pdf", captures, pages, timeout.Token);
            var diagnostics = process.StandardError.BaseStream.ReadAsync(new byte[1], timeout.Token).AsTask();
            await Task.WhenAll(send, read, diagnostics, process.WaitForExitAsync(CancellationToken.None));
            timeout.Token.ThrowIfCancellationRequested();
            // A legacy viewer also exits 2 for unknown commands. It cannot reject a document.
            var frames = await read;
            if (await diagnostics != 0 || !await send || frames == Frames.Malformed) return Pending;
            if (process.ExitCode == 2 || (process.ExitCode == 0 && frames == Frames.Unusable)) return Rejected;
            if (process.ExitCode != 0 || frames is not (Frames.Complete or Frames.Uncertain)) return Pending;
            accepted = true;
            var type = format switch
            {
                "pdf" => "application/pdf",
                "capture" => CaptureType,
                _ => $"image/{format}"
            };
            // The raster worker cannot attest to text. Even sharp edges may
            // belong to a ruling rather than the writing. Do not start OCR
            // or assume its eventual, always uncertain, result is reliable.
            // The confined worker accepts only unrestricted PDFs (permitted)
            // or decoded images. Seal that independent technical check; a
            // personnel decision cannot supply missing converter evidence.
            return new(frames == Frames.Uncertain ? DocumentConversionStatus.LegibilityUnclear
                : DocumentConversionStatus.Success, type, pages, RecognitionUncertain: true, SourceUseVerified: true);
        }
        catch (Exception error) when (error is IOException or Win32Exception or UnauthorizedAccessException or OperationCanceledException)
        {
            token.ThrowIfCancellationRequested();
            return Pending;
        }
        finally
        {
            if (!accepted)
                foreach (var page in pages) CryptographicOperations.ZeroMemory(page.Bytes);
            Slot.Release();
        }
    }

    // Framing only. Never parse image metadata or trust a claimed media type
    // here. Each complete JPEG stream must pass the isolated decoder.
    private static int CaptureCount(ReadOnlySpan<byte> original)
    {
        if (original.Length < 9 || original[8] is 0 or > DocumentLimits.Pages) return 0;
        var count = original[8];
        var rest = original[9..];
        for (var i = 0; i < count; i++)
        {
            if (rest.Length < 5 || rest[0] > 3 || (count == 1 && rest[0] == 0)) return 0;
            var size = BinaryPrimitives.ReadUInt32BigEndian(rest[1..]);
            rest = rest[5..];
            if (size > rest.Length || rest[..(int)size] is not [0xff, 0xd8, 0xff, .., 0xff, 0xd9]) return 0;
            rest = rest[(int)size..];
        }
        return rest.IsEmpty ? count : 0;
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
            catch (IOException) { return false; }
        }
    }

    private static async Task<Frames> ReadAsync(Stream output, bool pdf, int captures, List<DocumentPage> pages, CancellationToken token)
    {
        // Never inflate or parse an image supplied by the worker. Validate exact RGB8
        // frames first; only the trusted side encodes the passive page representation.
        var version = new byte[4];
        if (await output.ReadAtLeastAsync(version, version.Length, false, token) != version.Length
            || !version.AsSpan().SequenceEqual(captures > 0 ? "SPJ1"u8 : "SPC1"u8)) return Frames.Malformed;
        var header = new byte[8];
        var rgb = ArrayPool<byte>.Shared.Rent(DocumentLimits.Edge * DocumentLimits.Edge * 3);
        try
        {
            int count = captures > 0 ? captures : 1, remaining = DocumentLimits.RgbBytes;
            var frames = Frames.Complete;
            for (var number = 1; number <= count; number++)
            {
                var length = await output.ReadAtLeastAsync(header, header.Length, false, token);
                // Only EOF between frames can accompany an explicit late rejection.
                if (length == 0) return Frames.Incomplete;
                if (length != header.Length) return Frames.Malformed;
                if (number == 1 && pdf) count = header[2];
                if (count is < 1 or > DocumentLimits.Pages || header[0] != 1 || header[1] != number || header[2] != count || header[3] != 3)
                    return Frames.Malformed;
                var width = BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(4));
                var height = BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(6));
                if (width is 0 or > DocumentLimits.Edge || height is 0 or > DocumentLimits.Edge) return Frames.Malformed;
                var size = width * height * 3;
                if (size > remaining || await output.ReadAtLeastAsync(rgb.AsMemory(0, size), size, false, token) != size)
                    return Frames.Malformed;
                remaining -= size;
                // Still drain and validate the entire response. A partial frame,
                // trailing data or worker failure must not trigger erasure.
                if (frames == Frames.Unusable) continue;
                var pixels = rgb.AsSpan(0, size);
                if (!ConvertedPages.HasVisibleDetail(width, height, pixels))
                    frames = Frames.Unusable;
                else if (frames == Frames.Complete && !ConvertedPages.HasResolvedStrokes(width, height, pixels))
                    frames = Frames.Uncertain;
                if (frames == Frames.Unusable) continue;
                var bound = DocumentLimits.PackedBound(size);
                using var buffer = new MemoryStream(bound);
                try
                {
                    using (var zlib = new ZLibStream(buffer, CompressionLevel.Fastest, leaveOpen: true))
                        zlib.Write(rgb, 0, size);
                    if (buffer.Length > bound) return Frames.Malformed;
                    pages.Add(new(number, count, width, height, buffer.ToArray()));
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(buffer.GetBuffer());
                }
            }
            if (await output.ReadAsync(header, token) != 0) return Frames.Malformed;
            return frames;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rgb, clearArray: true);
        }
    }
}
