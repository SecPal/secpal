// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Buffers.Binary;
using System.Diagnostics;
using System.Text;

namespace SecPal.Documents;

internal static class DocumentOcr
{
    private static readonly SemaphoreSlim Slot = new(1, 1);
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private const int MaxBytes = 256 * 1024;

    // No queue here: leave a busy page pending for the owning job to retry.
    internal static async Task<VisibleWord[]?> TryReadAsync(int width, int height,
        ReadOnlyMemory<byte> rgb, CancellationToken token)
    {
        if (!await Slot.WaitAsync(0, token)) return null;
        try
        {
            var start = new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, "document-ocr"))
            {
                UseShellExecute = false,
                WorkingDirectory = AppContext.BaseDirectory,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            start.Environment.Clear();
            start.Environment["OMP_THREAD_LIMIT"] = "1";
            start.Environment["OMP_NUM_THREADS"] = "1";
            using var worker = Process.Start(start) ?? throw new IOException();
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(8));
            using var stop = timeout.Token.Register(() =>
            {
                try { worker.Kill(); }
                catch (InvalidOperationException) { }
            });
            var buffer = new byte[MaxBytes + 1];
            try
            {
                var send = SendAsync(worker.StandardInput.BaseStream, width, height, rgb, timeout.Token);
                var read = worker.StandardOutput.BaseStream.ReadAtLeastAsync(buffer, buffer.Length,
                    throwOnEndOfStream: false, timeout.Token).AsTask();
                var discard = worker.StandardError.BaseStream.CopyToAsync(Stream.Null, timeout.Token);
                await Task.WhenAll(send, read, discard, worker.WaitForExitAsync());
                timeout.Token.ThrowIfCancellationRequested();
                if (worker.ExitCode != 0) throw new InvalidDataException();
                return Decode(buffer.AsSpan(0, await read), width, height);
            }
            finally
            {
                Array.Clear(buffer);
            }
        }
        finally
        {
            Slot.Release();
        }
    }

    private static async Task SendAsync(Stream input, int width, int height, ReadOnlyMemory<byte> rgb,
        CancellationToken token)
    {
        await using (input)
        {
            byte[] header = [(byte)width, (byte)(width >> 8), (byte)height, (byte)(height >> 8)];
            await input.WriteAsync(header, token);
            await input.WriteAsync(rgb, token);
        }
    }

    // Little-endian u16 fields. Require exact framing, matching dimensions and
    // a final word count even for blank pages. Invalid output is never partial text.
    internal static VisibleWord[] Decode(ReadOnlySpan<byte> data, int width, int height)
    {
        static int Number(ref ReadOnlySpan<byte> bytes)
        {
            if (bytes.Length < 2) throw new InvalidDataException();
            int value = BinaryPrimitives.ReadUInt16LittleEndian(bytes);
            bytes = bytes[2..];
            return value;
        }

        if (data.Length > MaxBytes || Number(ref data) != width || Number(ref data) != height)
            throw new InvalidDataException();
        List<VisibleWord> words = [];
        for (int length = Number(ref data); length != 0; length = Number(ref data))
        {
            var box = new PixelBox(Number(ref data), Number(ref data), Number(ref data), Number(ref data));
            box.Validate(width, height);
            if (words.Count >= 4096 || length > 1024 || length > data.Length) throw new InvalidDataException();
            try { words.Add(new(StrictUtf8.GetString(data[..length]), box)); }
            catch (DecoderFallbackException) { throw new InvalidDataException(); }
            data = data[length..];
        }
        if (Number(ref data) != words.Count || !data.IsEmpty) throw new InvalidDataException();
        return words.ToArray();
    }
}
