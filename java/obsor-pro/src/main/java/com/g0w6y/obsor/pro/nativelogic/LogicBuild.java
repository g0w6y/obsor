package com.g0w6y.obsor.pro.nativelogic;

import com.g0w6y.obsor.pro.Engine;

import java.io.IOException;
import java.nio.file.*;
import java.util.regex.Pattern;

public final class LogicBuild {
    private LogicBuild() {}

    private static final Pattern IDENT = Pattern.compile("^[A-Za-z_][A-Za-z0-9_]*$");
    private static final Pattern FQCN = Pattern.compile("^[A-Za-z_][A-Za-z0-9_]*(\\.[A-Za-z_][A-Za-z0-9_]*)*$");
    private static final Pattern LIBNAME = Pattern.compile("^[A-Za-z0-9_.-]+$");

    private static void checkIdent(String name, String what) {
        if (name == null || !IDENT.matcher(name).matches())
            throw new IllegalArgumentException("invalid " + what + ": " + name);
    }

    public static void buildNativeLogic(String payloadSource, String logicC, String javaFqcn,
                                         String javaNativeMethod, String cFunctionName, String libName,
                                         String outPath, String keyMode, String passphrase) throws Exception {
        if (javaFqcn == null || !FQCN.matcher(javaFqcn).matches())
            throw new IllegalArgumentException("invalid javaFqcn: " + javaFqcn);
        checkIdent(javaNativeMethod, "javaNativeMethod");
        checkIdent(cFunctionName, "cFunctionName");
        if (libName == null || libName.isEmpty() || !LIBNAME.matcher(libName).matches())
            throw new IllegalArgumentException("invalid libName: " + libName);

        Path workDir = Files.createTempDirectory("obsor_native_logic_");
        try {
            String javaHome = System.getProperty("java.home");
            Path includeDir = Path.of(javaHome, "include");
            Path platformIncludeDir = includeDir.resolve(platformIncludeSubdir());

            String mangledClass = mangle(javaFqcn);
            String jniFuncName = "Java_" + mangledClass + "_" + mangle(javaNativeMethod);

            String wrapperC = """
            #include <jni.h>
            #include <stdint.h>
            extern int64_t %s(int64_t x);
            JNIEXPORT jlong JNICALL %s(JNIEnv *env, jclass cls, jlong x) {
                return (jlong) %s((int64_t) x);
            }
            """.formatted(cFunctionName, jniFuncName, cFunctionName);

            Path logicCPath = workDir.resolve("logic.c");
            Path wrapperCPath = workDir.resolve("wrapper.c");
            Files.writeString(logicCPath, logicC);
            Files.writeString(wrapperCPath, wrapperC);

            Path outDir = Path.of(outPath).getParent() == null ? Path.of(".") : Path.of(outPath).getParent();
            Files.createDirectories(outDir);
            String ext = osExt();
            String libFileName = (osIsWindows() ? "" : "lib") + libName + ext;
            Path libOutPath = outDir.resolve(libFileName);

            ProcessBuilder pb = new ProcessBuilder("clang", "-shared", "-O2", "-fPIC",
                    "-I", includeDir.toString(), "-I", platformIncludeDir.toString(),
                    "-o", libOutPath.toString(), logicCPath.toString(), wrapperCPath.toString());
            pb.redirectErrorStream(true);
            Process proc = pb.start();
            String out = new String(proc.getInputStream().readAllBytes());
            int rc = proc.waitFor();
            if (rc != 0) throw new IllegalStateException("native compile failed:\n" + out);

            Engine.protectFile(writeTemp(workDir, payloadSource), outPath, keyMode, passphrase, false, libFileName);
        } finally {
            deleteRecursive(workDir);
        }
    }

    private static void deleteRecursive(Path root) {
        if (!Files.exists(root)) return;
        try (var stream = Files.walk(root)) {
            stream.sorted(java.util.Comparator.reverseOrder()).forEach(p -> {
                try { Files.deleteIfExists(p); } catch (IOException ignored) {}
            });
        } catch (IOException ignored) {}
    }

    private static String mangle(String s) {
        return s.replace("_", "_1").replace(".", "_");
    }

    private static String writeTemp(Path workDir, String source) throws IOException {
        Path p = workDir.resolve("payload.java");
        Files.writeString(p, source);
        return p.toString();
    }

    private static String platformIncludeSubdir() {
        String os = System.getProperty("os.name").toLowerCase();
        if (os.contains("mac")) return "darwin";
        if (os.contains("win")) return "win32";
        return "linux";
    }

    private static String osExt() {
        String os = System.getProperty("os.name").toLowerCase();
        if (os.contains("mac")) return ".dylib";
        if (os.contains("win")) return ".dll";
        return ".so";
    }

    private static boolean osIsWindows() {
        return System.getProperty("os.name").toLowerCase().contains("win");
    }
}
