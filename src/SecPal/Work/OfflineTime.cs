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

    // glibc ntptimeval on 64-bit Linux. Reserve space for TAI and padding.
    [StructLayout(LayoutKind.Sequential, Size = 128)]
    private struct KernelTime
    {
        public long Seconds, Microseconds, MaximumError, EstimatedError;
    }

    [DllImport("libc", EntryPoint = "ntp_gettimex")]
    private static extern int ReadClock(out KernelTime sample);

    internal static bool Reliable(DateTime databaseUtc)
    {
        if (!OperatingSystem.IsLinux() || !Environment.Is64BitProcess || databaseUtc.Kind != DateTimeKind.Utc)
            return false;
        try
        {
            var status = ReadClock(out var clock);
            var offset = clock.Seconds * 1000 + clock.Microseconds / 1000
                - new DateTimeOffset(databaseUtc).ToUnixTimeMilliseconds();
            var reliable = WithinBudget(status, clock.MaximumError, clock.EstimatedError, offset);
#if SECPAL_SYNTHETIC_WORK_INTEGRATION
            if (!reliable)
            {
                var cause = status != 0 ? "kernel-status"
                    : clock.MaximumError is < 0 or > 750_000 ? "kernel-maximum-error"
                    : clock.EstimatedError is < 0 or > 750_000 ? "kernel-estimated-error"
                    : offset < 0 ? "database-ahead" : "database-sample-age";
                Console.Error.WriteLine($"::notice::Rejected synthetic WORK time sample ({cause})");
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
