// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Runtime.InteropServices;

namespace SecPal.Work;

// This policy is for the isolated Linux/Android qualification only. The
// kernel's error estimate is necessary, not proof of an authentic upstream.
internal sealed record OfflineTiming(long RoundTripMillis, long ProofAgeMillis, long CaptureAgeMillis)
{
    internal const long Day = 86_400_000;

    internal bool Matches(long issued, long expires, long proofStart, long proofEnd, long captureStart, long captureEnd)
    {
        if (issued <= 0 || expires <= issued || expires - issued > Day
            || RoundTripMillis is < 0 or > 30_000 || ProofAgeMillis < RoundTripMillis
            || CaptureAgeMillis < ProofAgeMillis || CaptureAgeMillis >= Day)
            return false;

        bool MatchesInterval(long age, long lower, long upper)
        {
            // One second for server error, millisecond rounding and a
            // conservative allowance for oscillator drift, including sleep.
            var allowance = 1001 + (age + 999) / 1000;
            return lower == issued + age - RoundTripMillis - allowance && upper == issued + age + allowance
                && lower > issued && upper < expires;
        }

        return MatchesInterval(ProofAgeMillis, proofStart, proofEnd)
            && MatchesInterval(CaptureAgeMillis, captureStart, captureEnd);
    }

    internal static bool WithinBudget(int status, long maxErrorMicros, long estimatedErrorMicros, long databaseOffsetMillis) =>
        status == 0 && maxErrorMicros is >= 0 and <= 750_000 && estimatedErrorMicros is >= 0 and <= 750_000
        && databaseOffsetMillis is >= 0 and < 250;

    // Linux LP64 struct timex. ntp_gettimex copies the time but omits
    // STA_NANO. Read the unit, time and error estimates in one kernel sample.
    [StructLayout(LayoutKind.Explicit, Size = 208)]
    internal struct KernelTime
    {
        [FieldOffset(0)] public uint Modes;
        [FieldOffset(24)] public long MaximumError;
        [FieldOffset(32)] public long EstimatedError;
        [FieldOffset(40)] public int Flags;
        [FieldOffset(72)] public long Seconds;
        [FieldOffset(80)] public long Fraction;

        internal readonly bool Nanoseconds => (Flags & 0x2000) != 0; // STA_NANO

        internal readonly long? OffsetMillis(DateTime databaseUtc)
        {
            var perMillis = Nanoseconds ? 1_000_000 : 1000;
            if (Fraction < 0 || Fraction >= perMillis * 1000 || databaseUtc.Kind != DateTimeKind.Utc
                || Seconds < DateTimeOffset.MinValue.ToUnixTimeSeconds() || Seconds > DateTimeOffset.MaxValue.ToUnixTimeSeconds())
                return null;
            return Seconds * 1000 + Fraction / perMillis - new DateTimeOffset(databaseUtc).ToUnixTimeMilliseconds();
        }
    }

    [DllImport("libc", EntryPoint = "clock_adjtime")]
    private static extern int ReadClock(int clockId, ref KernelTime sample);

    internal static bool Reliable(DateTime databaseUtc)
    {
        if (!OperatingSystem.IsLinux() || !Environment.Is64BitProcess || databaseUtc.Kind != DateTimeKind.Utc)
            return false;
        try
        {
            // CLOCK_REALTIME, modes = 0 queries only. Never request an adjustment.
            var clock = new KernelTime { Modes = 0 };
            var status = ReadClock(0, ref clock);
            var offset = clock.OffsetMillis(databaseUtc);
            // maxerror and esterror stay in microseconds in both modes.
            var reliable = offset is long age && WithinBudget(status, clock.MaximumError, clock.EstimatedError, age);
#if SECPAL_SYNTHETIC_WORK_INTEGRATION
            if (!reliable)
            {
                var cause = status != 0 ? "kernel-status"
                    : clock.MaximumError is < 0 or > 750_000 ? "kernel-maximum-error"
                    : clock.EstimatedError is < 0 or > 750_000 ? "kernel-estimated-error"
                    : offset == null ? "kernel-time"
                    : offset < 0 ? "database-ahead" : "database-sample-age";
                var unit = clock.Nanoseconds ? "ns" : "us";
                Console.Error.WriteLine($"::notice::Rejected synthetic WORK time sample ({cause}) unit={unit} offset-ms={offset}");
            }
#endif
            return reliable;
        }
        catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException)
        {
            return false;
        }
    }
}
