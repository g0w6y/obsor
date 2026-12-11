using System;
using System.Diagnostics;

namespace Obsor.Pro;

public static class Guard
{
    public static void Check(double timeBudgetSeconds = 0.05)
    {
        if (Debugger.IsAttached) Environment.Exit(1);

        var sw = Stopwatch.StartNew();
        long x = 0;
        for (int i = 0; i < 1_000_000; i++) x += i;
        sw.Stop();
        if (sw.Elapsed.TotalSeconds > timeBudgetSeconds) Environment.Exit(1);
    }
}
