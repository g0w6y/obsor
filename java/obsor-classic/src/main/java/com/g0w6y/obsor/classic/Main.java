package com.g0w6y.obsor.classic;

import com.g0w6y.obsor.runtime.StrDec;
import org.objectweb.asm.*;
import org.objectweb.asm.tree.*;

import javax.tools.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.SecureRandom;
import java.util.*;

public class Main {
    private static final List<String> ALL_METHODS = List.of("rename", "strenc");
    private static final SecureRandom RNG = new SecureRandom();

    public static void main(String[] args) throws Exception {
        String input = null, output = null, methodsArg = null, keyArg = null;
        boolean listMethods = false, test = false;

        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "-i": case "--input": input = args[++i]; break;
                case "-o": case "--output": output = args[++i]; break;
                case "-m": case "--methods": methodsArg = args[++i]; break;
                case "-k": case "--key": keyArg = args[++i]; break;
                case "--list-methods": listMethods = true; break;
                case "--test": test = true; break;
                default:
                    System.err.println("[!] Unknown argument: " + args[i]);
                    System.exit(1);
            }
        }

        if (listMethods) {
            System.out.println("Available methods:");
            System.out.println("  rename  - randomizes private field/method names (updates all in-class call sites)");
            System.out.println("  strenc  - XOR-encrypts String constants, replaces each with a call to ObsorRuntime.StrDec.decrypt");
            System.out.println();
            System.out.println("Two protections, not 20+ -- same reasoning as the .NET port: bytecode");
            System.out.println("members/constants are the unit of obfuscation here, not swappable text transforms.");
            return;
        }

        if (input == null || output == null) {
            System.err.println("Usage: obsor-classic -i INPUT(.java|.class) -o OUTPUT_DIR [-m rename,strenc] [-k 0xNN] [--test]");
            System.exit(1);
            return;
        }

        List<String> methods = methodsArg == null
                ? List.of("rename", "strenc")
                : Arrays.stream(methodsArg.split(",")).map(String::trim).toList();
        for (String m : methods) {
            if (!ALL_METHODS.contains(m)) {
                System.err.println("[!] Unknown method: " + m);
                System.exit(1);
            }
        }

        int key;
        if (keyArg == null) {
            key = 1 + RNG.nextInt(255);
            System.out.println("[!] Generated random XOR key: 0x" + Integer.toHexString(key).toUpperCase());
        } else {
            try {
                key = keyArg.startsWith("0x") ? Integer.parseInt(keyArg.substring(2), 16) : Integer.parseInt(keyArg);
            } catch (NumberFormatException e) {
                System.err.println("[!] Invalid -k value: " + keyArg + " (expected a decimal or 0x-hex byte, 0-255)");
                System.exit(1);
                return;
            }
            if (key < 0 || key > 255) {
                System.err.println("[!] -k value out of range: " + keyArg + " (must be 0-255)");
                System.exit(1);
                return;
            }
        }

        byte[] classBytes;
        Map<Path, byte[]> companionClasses = Map.of();
        if (input.endsWith(".java")) {
            if (!Files.exists(Path.of(input))) {
                System.err.println("[!] Input file not found: " + input);
                System.exit(1);
                return;
            }
            System.out.println("[*] Compiling " + input + " via javax.tools.JavaCompiler...");
            JavaCompileResult compiled = compileJava(Path.of(input));
            classBytes = compiled.classFiles.get(compiled.primaryRelPath);
            companionClasses = new LinkedHashMap<>(compiled.classFiles);
            companionClasses.remove(compiled.primaryRelPath);
        } else {
            if (!Files.exists(Path.of(input))) {
                System.err.println("[!] Input file not found: " + input);
                System.exit(1);
                return;
            }
            classBytes = Files.readAllBytes(Path.of(input));
        }

        ClassReader reader = new ClassReader(classBytes);
        ClassNode cn = new ClassNode();
        reader.accept(cn, 0);

        int renamed = 0, stringsEnc = 0;
        String origClassName = cn.name;

        if (methods.contains("rename")) {
            RenameResult rr = applyRename(cn);
            renamed = rr.count();

            for (var entry : companionClasses.entrySet()) {
                ClassReader cReader = new ClassReader(entry.getValue());
                ClassNode companionCn = new ClassNode();
                cReader.accept(companionCn, 0);
                boolean changed = patchCallSites(companionCn, origClassName, rr.fieldRenames(), rr.methodRenames());
                if (changed) {
                    ClassWriter cWriter = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
                    companionCn.accept(cWriter);
                    entry.setValue(cWriter.toByteArray());
                }
            }
        }
        if (methods.contains("strenc")) {
            stringsEnc = applyStrEnc(cn, key);
        }

        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        cn.accept(writer);
        byte[] outBytes = writer.toByteArray();

        Path outDir = Path.of(output).toAbsolutePath().normalize();
        Path classPath = resolveWithinOutDir(outDir, cn.name + ".class");
        if (Files.exists(classPath) && Files.isSameFile(classPath, Path.of(input).toAbsolutePath().normalize())) {
            System.err.println("[!] Refusing to overwrite input file: " + classPath);
            System.exit(1);
            return;
        }
        Files.createDirectories(classPath.getParent());
        Files.write(classPath, outBytes);

        for (var entry : companionClasses.entrySet()) {
            Path dest = resolveWithinOutDir(outDir, entry.getKey().toString());
            Files.createDirectories(dest.getParent());
            Files.write(dest, entry.getValue());
        }

        if (methods.contains("strenc")) {
            Path runtimeJar = findRuntimeJar();
            if (runtimeJar != null) {
                Files.copy(runtimeJar, outDir.resolve(runtimeJar.getFileName()), StandardCopyOption.REPLACE_EXISTING);
            } else {
                System.err.println("[!] Warning: obsor-runtime jar not found next to obsor-classic; " +
                        "the protected class will fail at runtime with NoClassDefFoundError unless you " +
                        "put obsor-runtime on the classpath yourself.");
            }
        }

        System.out.println("[+] Saved to " + classPath);
        System.out.println("    renamed " + renamed + " members, encrypted " + stringsEnc + " string constants");

        if (test) {
            System.out.println("\n[test] Testing obfuscated class: " + classPath);
            if (!runTest(outDir, cn.name.replace('/', '.'))) {
                System.exit(1);
            }
        }
    }

    private static Path resolveWithinOutDir(Path outDir, String relName) {
        Path resolved = outDir.resolve(relName).normalize();
        if (!resolved.startsWith(outDir))
            throw new IllegalArgumentException("refusing to write outside output directory: " + relName);
        return resolved;
    }

    private static Path findRuntimeJar() {
        Path jarDir = Path.of(Main.class.getProtectionDomain().getCodeSource().getLocation().getPath()).getParent();
        if (jarDir == null) return null;
        try (var stream = Files.list(jarDir)) {
            return stream.filter(p -> p.getFileName().toString().startsWith("obsor-runtime")
                            && p.getFileName().toString().endsWith(".jar"))
                    .findFirst().orElse(null);
        } catch (IOException e) {
            return null;
        }
    }

    private record JavaCompileResult(Map<Path, byte[]> classFiles, Path primaryRelPath) {}

    private static JavaCompileResult compileJava(Path javaFile) throws IOException {
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) throw new IllegalStateException("No system Java compiler available (need a JDK, not just a JRE)");
        Path workDir = Files.createTempDirectory("obsor_classic_");
        try {
            return compileJavaInto(compiler, javaFile, workDir);
        } finally {
            deleteRecursive(workDir);
        }
    }

    private static JavaCompileResult compileJavaInto(JavaCompiler compiler, Path javaFile, Path workDir) throws IOException {
        int rc = compiler.run(null, null, null, javaFile.toString(), "-d", workDir.toString());
        if (rc != 0) throw new IllegalStateException("javac compilation failed (exit " + rc + ")");

        String expectedSimpleName = javaFile.getFileName().toString();
        if (expectedSimpleName.endsWith(".java")) expectedSimpleName = expectedSimpleName.substring(0, expectedSimpleName.length() - 5);

        Map<Path, byte[]> classFiles = new LinkedHashMap<>();
        Path primaryRelPath = null;
        try (var stream = Files.walk(workDir)) {
            List<Path> all = stream.filter(p -> p.toString().endsWith(".class")).sorted().toList();
            if (all.isEmpty()) throw new IllegalStateException("javac produced no .class files");
            for (Path p : all) {
                Path rel = workDir.relativize(p);
                classFiles.put(rel, Files.readAllBytes(p));
                String simple = rel.getFileName().toString();
                simple = simple.substring(0, simple.length() - ".class".length());
                if (!simple.contains("$") && simple.equals(expectedSimpleName)) {
                    primaryRelPath = rel;
                }
            }
        }
        if (primaryRelPath == null) {
            primaryRelPath = classFiles.keySet().stream()
                    .filter(rel -> !rel.getFileName().toString().contains("$"))
                    .findFirst()
                    .orElseThrow(() -> new IllegalStateException("javac produced no top-level .class file"));
        }
        return new JavaCompileResult(classFiles, primaryRelPath);
    }

    private record RenameResult(int count, Map<String, String> fieldRenames, Map<String, String> methodRenames) {}

    private static RenameResult applyRename(ClassNode cn) {
        Map<String, String> fieldRenames = new HashMap<>();
        Map<String, String> methodRenames = new HashMap<>();
        int count = 0;

        for (FieldNode f : cn.fields) {
            boolean isPrivate = (f.access & Opcodes.ACC_PRIVATE) != 0;
            boolean isSynthetic = (f.access & Opcodes.ACC_SYNTHETIC) != 0;
            if (isPrivate && !isSynthetic) {
                String newName = "f_" + randHex(8);
                fieldRenames.put(f.name, newName);
                f.name = newName;
                count++;
            }
        }
        for (MethodNode m : cn.methods) {
            boolean isPrivate = (m.access & Opcodes.ACC_PRIVATE) != 0;
            boolean isCtorOrClinit = m.name.equals("<init>") || m.name.equals("<clinit>");
            boolean isSynthetic = (m.access & Opcodes.ACC_SYNTHETIC) != 0 || (m.access & Opcodes.ACC_BRIDGE) != 0;
            boolean isMain = m.name.equals("main") && m.desc.equals("([Ljava/lang/String;)V");
            if (isPrivate && !isCtorOrClinit && !isSynthetic && !isMain) {
                String newName = "m_" + randHex(8);
                methodRenames.put(m.name + " " + m.desc, newName);
                m.name = newName;
                count++;
            }
        }

        patchCallSites(cn, cn.name, fieldRenames, methodRenames);
        return new RenameResult(count, fieldRenames, methodRenames);
    }

    private static boolean patchCallSites(ClassNode target, String ownerInternalName,
                                            Map<String, String> fieldRenames, Map<String, String> methodRenames) {
        boolean[] changed = {false};
        for (MethodNode m : target.methods) {
            for (AbstractInsnNode insn : m.instructions) {
                if (insn instanceof FieldInsnNode fin && fin.owner.equals(ownerInternalName)) {
                    String newName = fieldRenames.get(fin.name);
                    if (newName != null) { fin.name = newName; changed[0] = true; }
                } else if (insn instanceof MethodInsnNode min && min.owner.equals(ownerInternalName)) {
                    String newName = methodRenames.get(min.name + " " + min.desc);
                    if (newName != null) { min.name = newName; changed[0] = true; }
                }
            }
        }
        return changed[0];
    }

    private static int applyStrEnc(ClassNode cn, int key) {
        String decryptOwner = Type.getInternalName(StrDec.class);
        String decryptDesc = "(Ljava/lang/String;I)Ljava/lang/String;";
        int count = 0;

        for (MethodNode m : cn.methods) {
            InsnList insns = m.instructions;
            for (AbstractInsnNode insn : insns.toArray()) {
                if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof String s) {
                    byte[] utf8 = s.getBytes(StandardCharsets.UTF_8);
                    char[] obfChars = new char[utf8.length];
                    for (int i = 0; i < utf8.length; i++) {
                        obfChars[i] = (char) ((utf8[i] ^ key) & 0xFF);
                    }
                    ldc.cst = new String(obfChars);

                    InsnList extra = new InsnList();
                    extra.add(intPush(key));
                    extra.add(new MethodInsnNode(Opcodes.INVOKESTATIC, decryptOwner, "decrypt", decryptDesc, false));
                    insns.insert(ldc, extra);
                    count++;
                }
            }
        }
        return count;
    }

    private static AbstractInsnNode intPush(int value) {
        if (value >= -1 && value <= 5) return new InsnNode(Opcodes.ICONST_0 + value);
        if (value >= Byte.MIN_VALUE && value <= Byte.MAX_VALUE) return new IntInsnNode(Opcodes.BIPUSH, value);
        if (value >= Short.MIN_VALUE && value <= Short.MAX_VALUE) return new IntInsnNode(Opcodes.SIPUSH, value);
        return new LdcInsnNode(value);
    }

    private static void deleteRecursive(Path root) {
        if (!Files.exists(root)) return;
        try (var stream = Files.walk(root)) {
            stream.sorted(Comparator.reverseOrder()).forEach(p -> {
                try { Files.deleteIfExists(p); } catch (IOException ignored) {}
            });
        } catch (IOException ignored) {}
    }

    private static String randHex(int n) {
        byte[] b = new byte[n / 2];
        RNG.nextBytes(b);
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x));
        return sb.toString();
    }

    private static boolean runTest(Path classpathRoot, String fqcn) throws Exception {
        String javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        Path runtimeJar = findRuntimeJar();
        String cp = runtimeJar != null ? classpathRoot + File.pathSeparator + classpathRoot.resolve(runtimeJar.getFileName())
                : classpathRoot.toString();
        ProcessBuilder pb = new ProcessBuilder(javaBin, "-cp", cp, fqcn);
        pb.redirectErrorStream(false);
        Process p = pb.start();
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        String err = new String(p.getErrorStream().readAllBytes(), StandardCharsets.UTF_8);
        int rc = p.waitFor();
        if (rc == 0) {
            System.out.println("[ok] Test passed: class executed successfully");
            if (!out.isBlank()) System.out.println("Output:\n" + out);
            return true;
        } else {
            System.out.println("[!] Test failed with exit code " + rc);
            if (!err.isBlank()) System.out.println("Error:\n" + err);
            return false;
        }
    }
}
