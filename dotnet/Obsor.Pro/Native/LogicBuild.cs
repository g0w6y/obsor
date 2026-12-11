using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace Obsor.Pro.Native;

public static class LogicBuild
{
    private static readonly Regex LibNamePattern = new("^[A-Za-z0-9_.-]+$", RegexOptions.Compiled);

    public static void BuildNativeLogic(string payloadSource, string nativeCSource, string libName,
        string outPath, string keyMode = "pass", string? passphrase = null, bool guard = false)
    {
        if (string.IsNullOrEmpty(libName) || !LibNamePattern.IsMatch(libName))
            throw new ArgumentException($"invalid libName: {libName!}");

        var outDir = Path.GetDirectoryName(Path.GetFullPath(outPath))!;
        Directory.CreateDirectory(outDir);

        var workdir = Path.Combine(Path.GetTempPath(), "obsor_native_" + Guid.NewGuid().ToString("N")[..8]);
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            Directory.CreateDirectory(workdir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        else
            Directory.CreateDirectory(workdir);
        var cPath = Path.Combine(workdir, "logic.c");
        File.WriteAllText(cPath, nativeCSource);

        string ext = RuntimeInformation.IsOSPlatform(OSPlatform.OSX) ? ".dylib"
            : RuntimeInformation.IsOSPlatform(OSPlatform.Windows) ? ".dll" : ".so";
        string libFileName = (RuntimeInformation.IsOSPlatform(OSPlatform.Windows) ? "" : "lib") + libName + ext;
        var libOutPath = Path.Combine(outDir, libFileName);

        var psi = new ProcessStartInfo("clang")
        {
            RedirectStandardError = true,
            RedirectStandardOutput = true,
            UseShellExecute = false,
        };
        psi.ArgumentList.Add("-shared");
        psi.ArgumentList.Add("-O2");
        psi.ArgumentList.Add("-fPIC");
        psi.ArgumentList.Add("-o");
        psi.ArgumentList.Add(libOutPath);
        psi.ArgumentList.Add(cPath);
        using var proc = Process.Start(psi)!;
        var stderrBuf = new System.Text.StringBuilder();
        proc.ErrorDataReceived += (_, e) => { if (e.Data != null) stderrBuf.AppendLine(e.Data); };
        proc.OutputDataReceived += (_, e) => { };
        proc.BeginErrorReadLine();
        proc.BeginOutputReadLine();
        proc.WaitForExit();
        if (proc.ExitCode != 0)
            throw new InvalidOperationException("native compile failed:\n" + stderrBuf.ToString());

        Engine.ProtectFile(WriteTemp(workdir, payloadSource), outPath, keyMode, passphrase, guard);
    }

    private static string WriteTemp(string workdir, string source)
    {
        var path = Path.Combine(workdir, "payload.cs");
        File.WriteAllText(path, source);
        return path;
    }
}
