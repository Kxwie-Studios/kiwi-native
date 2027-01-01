package dev.kxwie.studios.kiwinative.pipeline;

import dev.kxwie.studios.kiwinative.util.Platform;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

public final class NativeCompiler {
    private static final String PORTABLE_JNI_MD_H = "#ifndef _JAVASOFT_JNI_MD_H_\n"
            + "#define _JAVASOFT_JNI_MD_H_\n"
            + "#include <stdint.h>\n"
            + "#if defined(_WIN32) || defined(__CYGWIN__)\n"
            + "  #define JNIEXPORT __declspec(dllexport)\n"
            + "  #define JNIIMPORT __declspec(dllimport)\n"
            + "  #define JNICALL __stdcall\n"
            + "#else\n"
            + "  #if (defined(__GNUC__) && ((__GNUC__ > 4) || (__GNUC__ == 4 && __GNUC_MINOR__ > 2))) || defined(__clang__)\n"
            + "    #define JNIEXPORT __attribute__((visibility(\"default\")))\n"
            + "    #define JNIIMPORT __attribute__((visibility(\"default\")))\n"
            + "  #else\n"
            + "    #define JNIEXPORT\n"
            + "    #define JNIIMPORT\n"
            + "  #endif\n"
            + "  #define JNICALL\n"
            + "#endif\n"
            + "typedef int32_t jint;\n"
            + "typedef int64_t jlong;\n"
            + "typedef signed char jbyte;\n"
            + "#endif\n";

    public enum Kind {
        ZIG,
        MSVC_VCVARS,
        MSVC_CL,
        CLANG,
        GCC
    }

    private final Kind kind;
    private final Path executable;

    public NativeCompiler(Kind kind, Path executable) {
        this.kind = kind;
        this.executable = executable;
    }

    public Kind kind() {
        return this.kind;
    }

    public Path executable() {
        return this.executable;
    }

    public boolean supportsCrossCompile() {
        return this.kind == Kind.ZIG;
    }

    @Override
    public String toString() {
        return this.kind + " (" + this.executable + ")";
    }

    public static NativeCompiler detect(Path explicitCompiler) {
        return detect(explicitCompiler, false);
    }

    public static NativeCompiler detect(Path explicitCompiler, boolean preferLlvm) {
        if (explicitCompiler != null && Files.isRegularFile(explicitCompiler)) {
            return fromPath(explicitCompiler.toAbsolutePath().normalize());
        }

        String env = System.getenv("KIWI_NATIVE_COMPILER");
        if (env != null && !env.isBlank()) {
            Path candidate = Paths.get(env).toAbsolutePath().normalize();
            if (Files.isRegularFile(candidate)) {
                return fromPath(candidate);
            }
        }

        boolean windows = isWindows();
        if (preferLlvm) {
            Path clang = findOnPath(windows ? "clang.exe" : "clang");
            if (clang != null) {
                return new NativeCompiler(Kind.CLANG, clang);
            }
            Path zig = findOnPath(windows ? "zig.exe" : "zig");
            if (zig != null) {
                return new NativeCompiler(Kind.ZIG, zig);
            }
        }

        Path zig = findOnPath(windows ? "zig.exe" : "zig");
        if (zig != null) {
            return new NativeCompiler(Kind.ZIG, zig);
        }

        if (windows) {
            Path vcvars = findMsvcVcvars();
            if (vcvars != null) {
                return new NativeCompiler(Kind.MSVC_VCVARS, vcvars);
            }
        }

        Path clang = findOnPath(windows ? "clang.exe" : "clang");
        if (clang != null) {
            return new NativeCompiler(Kind.CLANG, clang);
        }

        Path gcc = findOnPath(windows ? "gcc.exe" : "gcc");
        if (gcc != null) {
            return new NativeCompiler(Kind.GCC, gcc);
        }

        return null;
    }

    private static NativeCompiler fromPath(Path path) {
        String name = path.getFileName().toString().toLowerCase(Locale.ROOT);
        if (name.contains("zig")) {
            return new NativeCompiler(Kind.ZIG, path);
        }
        if (name.contains("vcvars")) {
            return new NativeCompiler(Kind.MSVC_VCVARS, path);
        }
        if (name.equals("cl.exe") || name.equals("cl")) {
            return new NativeCompiler(Kind.MSVC_CL, path);
        }
        if (name.contains("clang")) {
            return new NativeCompiler(Kind.CLANG, path);
        }
        return new NativeCompiler(Kind.GCC, path);
    }

    public byte[] compile(Path cFile, Path workDir, Platform target, Options options)
            throws IOException, InterruptedException {
        return compileUnits(List.of(cFile), workDir, target, options);
    }

    public byte[] compileUnits(List<Path> cFiles, Path workDir, Platform target, Options options)
            throws IOException, InterruptedException {
        validateLlvmCompatibility(options);
        Platform host = Platform.currentHost();
        if (!supportsCrossCompile() && target != host) {
            throw new IllegalStateException(
                    "Compiler " + this.kind + " only targets host platform " + host
                            + "; install zig to cross-compile for " + target);
        }

        Path outputLib = workDir.resolve(target.name().toLowerCase(Locale.ROOT) + target.extension());
        List<Path> includes = prepareIncludes(workDir, target != host);
        if (includes.isEmpty()) {
            throw new IOException("Could not locate JDK JNI headers (jni.h) under JAVA_HOME or java.home");
        }

        if (this.kind == Kind.MSVC_VCVARS || this.kind == Kind.MSVC_CL) {
            List<String> command = buildMsvcCommand(cFiles, outputLib, workDir, options, includes);
            runCommand(command, workDir, target, options);
        } else if (cFiles.size() <= 1) {
            Path cFile = cFiles.get(0);
            List<String> command = (this.kind == Kind.ZIG)
                    ? buildZigCommand(List.of(cFile), outputLib, target, options, includes)
                    : buildGccClangCommand(List.of(cFile), outputLib, target, options, includes);
            runCommand(command, workDir, target, options);
        } else {
            Path objDir = workDir.resolve("obj_" + target.name().toLowerCase(Locale.ROOT));
            Files.createDirectories(objDir);
            List<Path> objFiles = compileObjectsParallel(cFiles, objDir, workDir, target, options, includes);
            List<String> linkCmd = (this.kind == Kind.ZIG)
                    ? buildZigCommand(objFiles, outputLib, target, options, List.of())
                    : buildGccClangCommand(objFiles, outputLib, target, options, List.of());
            runCommand(linkCmd, workDir, target, options);
        }

        if (!Files.isRegularFile(outputLib)) {
            throw new IOException(this.kind + " produced no output library for " + target);
        }
        return Files.readAllBytes(outputLib);
    }

    private void validateLlvmCompatibility(Options options) {
        if (options != null && options.llvmPlugin() != null && this.kind != Kind.CLANG && this.kind != Kind.ZIG) {
            throw new IllegalStateException(
                    "--llvm-plugin requires clang or zig cc (selected compiler is " + this.kind
                            + "; pass --compiler=<path-to-clang-or-zig> or remove --llvm-plugin)");
        }
    }

    private List<Path> compileObjectsParallel(
            List<Path> cFiles, Path objDir, Path workDir, Platform target, Options options, List<Path> includes
    ) throws IOException, InterruptedException {
        int threads = Math.min(cFiles.size(), Math.max(1, Runtime.getRuntime().availableProcessors()));
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        try {
            long totalUserBytes = 0L;
            for (Path src : cFiles) {
                if (!"kn_runtime.c".equals(src.getFileName().toString())) {
                    totalUserBytes += Files.size(src);
                }
            }
            boolean isLargeProject = totalUserBytes > 327680L;
            List<Path> objs = new ArrayList<>(cFiles.size());
            List<Future<?>> futures = new ArrayList<>(cFiles.size());
            for (int i = 0; i < cFiles.size(); i++) {
                Path src = cFiles.get(i);
                Path obj = objDir.resolve("tu_" + i + ".o");
                objs.add(obj);
                List<String> cmd = buildCompileObjCommand(src, obj, target, options, includes);
                boolean isRuntime = "kn_runtime.c".equals(src.getFileName().toString());
                boolean isLargeUnit = !isRuntime && (isLargeProject || Files.size(src) > 196608L);
                String presetOverride = (isRuntime || isLargeUnit) ? "light" : null;
                futures.add(pool.submit(() -> {
                    runCommand(cmd, workDir, target, options, presetOverride);
                    return null;
                }));
            }
            for (Future<?> f : futures) {
                try {
                    f.get();
                } catch (ExecutionException e) {
                    Throwable cause = e.getCause();
                    if (cause instanceof IOException io) throw io;
                    if (cause instanceof InterruptedException ie) throw ie;
                    throw new IOException("Parallel C compilation failed: " + cause, cause);
                }
            }
            return objs;
        } finally {
            pool.shutdownNow();
        }
    }

    private List<String> buildCompileObjCommand(
            Path cFile, Path objFile, Platform target, Options options, List<Path> includes
    ) {
        boolean win = target == Platform.WINDOWS_X86_64 || target == Platform.WINDOWS_AARCH64;
        List<String> cmd = new ArrayList<>();
        cmd.add(this.executable.toString());
        if (this.kind == Kind.ZIG) {
            cmd.add("cc");
        }
        cmd.add("-std=c11");
        cmd.add("-c");
        cmd.add("-fvisibility=hidden");
        if (this.kind == Kind.ZIG) {
            cmd.add("-target");
            cmd.add(target.zigTriple());
            cmd.add(options.isFastCompileEnabled() ? "-Oz" : "-O2");
        } else {
            cmd.add(options.isFastCompileEnabled() ? "-O1" : "-O2");
        }
        appendLlvmPluginFlags(cmd, options);
        if (!win) {
            cmd.add("-fPIC");
        }
        for (Path inc : includes) {
            cmd.add("-I");
            cmd.add(inc.toString());
        }
        cmd.add(cFile.toString());
        cmd.add("-o");
        cmd.add(objFile.toString());
        return cmd;
    }

    private void runCommand(List<String> command, Path workDir, Platform target, Options options)
            throws IOException, InterruptedException {
        runCommand(command, workDir, target, options, null);
    }

    private void runCommand(
            List<String> command, Path workDir, Platform target, Options options, String presetOverride
    ) throws IOException, InterruptedException {
        ProcessBuilder pb = new ProcessBuilder(command)
                .directory(workDir.toFile())
                .redirectErrorStream(true);
        if (options != null && options.llvmPlugin() != null) {
            Map<String, String> env = pb.environment();
            env.put("KIWI_LLVM_MODE", "annotated");
            String effectivePreset = presetOverride != null ? presetOverride : options.llvmPreset();
            if (effectivePreset != null) {
                env.put("KIWI_LLVM_PRESET", effectivePreset);
            }
            if (options.llvmPasses() != null) {
                env.put("KIWI_LLVM_PASSES", options.llvmPasses());
            }
            if (options.llvmSeed() != null) {
                env.put("KIWI_LLVM_SEED", options.llvmSeed());
            }
        }
        Process process = pb.start();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        int exit = process.waitFor();
        if (exit != 0) {
            throw new IOException(this.kind + " compilation failed (exit=" + exit + ") for " + target + ":\n" + output);
        }
    }

    private List<Path> prepareIncludes(Path workDir, boolean crossCompile) throws IOException {
        List<Path> base = jniIncludes();
        if (base.isEmpty()) {
            return List.of();
        }
        Path shimDir = workDir.resolve("kn_inc");
        Files.createDirectories(shimDir);
        Files.writeString(shimDir.resolve("jni_md.h"), PORTABLE_JNI_MD_H, StandardCharsets.UTF_8);

        List<Path> result = new ArrayList<>();
        result.add(shimDir.toAbsolutePath().normalize());
        result.add(base.get(0));
        if (!crossCompile) {
            for (int i = 1; i < base.size(); i++) {
                result.add(base.get(i));
            }
        }
        return result;
    }

    private List<String> buildZigCommand(
            List<Path> inputs, Path outputLib, Platform target, Options options, List<Path> includes
    ) {
        boolean win = target == Platform.WINDOWS_X86_64 || target == Platform.WINDOWS_AARCH64;
        boolean mac = target == Platform.MACOS_X86_64 || target == Platform.MACOS_AARCH64;
        List<String> cmd = new ArrayList<>();
        cmd.add(this.executable.toString());
        cmd.add("cc");
        cmd.add("-std=c11");
        cmd.add("-shared");
        cmd.add("-fvisibility=hidden");
        cmd.add("-target");
        cmd.add(target.zigTriple());
        cmd.add(options.isFastCompileEnabled() ? "-Oz" : "-O2");
        if (!includes.isEmpty()) {
            appendLlvmPluginFlags(cmd, options);
        }
        if (!win) {
            cmd.add("-fPIC");
        }
        if (mac) {
            cmd.add("-Wl,-x");
        } else {
            cmd.add("-Wl,-s");
        }
        for (Path inc : includes) {
            cmd.add("-I");
            cmd.add(inc.toString());
        }
        for (Path in : inputs) {
            cmd.add(in.toString());
        }
        if (!win && !mac) {
            cmd.add("-lm");
        }
        cmd.add("-o");
        cmd.add(outputLib.toString());
        return cmd;
    }

    private List<String> buildGccClangCommand(
            List<Path> inputs, Path outputLib, Platform target, Options options, List<Path> includes
    ) {
        boolean win = target == Platform.WINDOWS_X86_64 || target == Platform.WINDOWS_AARCH64;
        boolean mac = target == Platform.MACOS_X86_64 || target == Platform.MACOS_AARCH64;
        List<String> cmd = new ArrayList<>();
        cmd.add(this.executable.toString());
        cmd.add("-std=c11");
        cmd.add("-shared");
        cmd.add("-fvisibility=hidden");
        cmd.add(options.isFastCompileEnabled() ? "-O1" : "-O2");
        if (!includes.isEmpty()) {
            appendLlvmPluginFlags(cmd, options);
        }
        if (!win) {
            cmd.add("-fPIC");
        }
        if (mac) {
            cmd.add("-Wl,-x");
        } else {
            cmd.add("-Wl,-s");
        }
        for (Path inc : includes) {
            cmd.add("-I");
            cmd.add(inc.toString());
        }
        for (Path in : inputs) {
            cmd.add(in.toString());
        }
        if (!win && !mac) {
            cmd.add("-lm");
        }
        cmd.add("-o");
        cmd.add(outputLib.toString());
        return cmd;
    }

    private void appendLlvmPluginFlags(List<String> cmd, Options options) {
        if (options == null || options.llvmPlugin() == null) {
            return;
        }
        validateLlvmCompatibility(options);
        cmd.add("-fpass-plugin=" + options.llvmPlugin().toAbsolutePath().normalize());
    }

    public Map<String, String> previewCompileEnv(Options options) {
        Map<String, String> env = new java.util.LinkedHashMap<>();
        if (options != null && options.llvmPlugin() != null) {
            if (options.llvmPreset() != null) {
                env.put("KIWI_LLVM_PRESET", options.llvmPreset());
            }
            if (options.llvmPasses() != null) {
                env.put("KIWI_LLVM_PASSES", options.llvmPasses());
            }
            if (options.llvmSeed() != null) {
                env.put("KIWI_LLVM_SEED", options.llvmSeed());
            }
        }
        return env;
    }

    public List<String> previewCompileCommand(
            Path cFile, Path outputLib, Platform target, Options options, List<Path> includes
    ) {
        validateLlvmCompatibility(options);
        if (this.kind == Kind.ZIG) {
            return buildZigCommand(List.of(cFile), outputLib, target, options, includes);
        }
        return buildGccClangCommand(List.of(cFile), outputLib, target, options, includes);
    }

    private List<String> buildMsvcCommand(
            List<Path> cFiles, Path outputLib, Path workDir, Options options, List<Path> includes
    ) throws IOException {
        validateLlvmCompatibility(options);
        Path script = workDir.resolve("build_msvc.cmd");
        StringBuilder cl = new StringBuilder();
        String clExe = this.kind == Kind.MSVC_CL
                ? "\"" + escapeBatchPath(this.executable.toString()) + "\""
                : "cl.exe";
        cl.append(clExe).append(" /nologo /utf-8 /std:c11 /LD /MT ");
        if (cFiles.size() > 1) {
            cl.append("/MP ");
        }
        cl.append(options.isFastCompileEnabled() ? "/O1 " : "/O2 ");
        cl.append("/W2 ");
        for (Path inc : includes) {
            cl.append("/I\"").append(escapeBatchPath(inc.toString())).append("\" ");
        }
        for (Path cFile : cFiles) {
            cl.append("\"").append(escapeBatchPath(cFile.toString())).append("\" ");
        }
        cl.append("/Fe:\"").append(escapeBatchPath(outputLib.toString())).append("\" ");
        cl.append("/link /OPT:REF /OPT:ICF");

        StringBuilder batch = new StringBuilder();
        batch.append("@echo off\r\n");
        if (this.kind == Kind.MSVC_VCVARS) {
            batch.append("call \"").append(escapeBatchPath(this.executable.toString())).append("\" >nul\r\n");
            batch.append("if errorlevel 1 exit /b 1\r\n");
        } else {
            String incEnv = System.getenv("INCLUDE");
            if (incEnv == null || incEnv.isBlank()) {
                Path vcvars = findMsvcVcvars();
                if (vcvars != null) {
                    batch.append("call \"").append(escapeBatchPath(vcvars.toString())).append("\" >nul\r\n");
                    batch.append("if errorlevel 1 exit /b 1\r\n");
                }
            }
        }
        batch.append(cl).append("\r\n");
        Files.writeString(script, batch.toString(), StandardCharsets.UTF_8);

        return List.of("cmd.exe", "/c", script.toString());
    }

    private static String escapeBatchPath(String path) {
        return path.replace("%", "%%");
    }

    public static List<Path> jniIncludes() {
        List<Path> candidates = new ArrayList<>();
        String envHome = System.getenv("JAVA_HOME");
        if (envHome != null && !envHome.isBlank()) {
            candidates.add(Paths.get(envHome));
        }
        String propHome = System.getProperty("java.home");
        if (propHome != null && !propHome.isBlank()) {
            Path p = Paths.get(propHome);
            candidates.add(p);
            if (p.getParent() != null) {
                candidates.add(p.getParent());
            }
        }

        for (Path home : candidates) {
            Path inc = home.resolve("include");
            if (Files.isRegularFile(inc.resolve("jni.h"))) {
                List<Path> result = new ArrayList<>();
                result.add(inc.toAbsolutePath().normalize());
                for (String sub : new String[]{"win32", "linux", "darwin"}) {
                    Path subDir = inc.resolve(sub);
                    if (Files.isDirectory(subDir)) {
                        result.add(subDir.toAbsolutePath().normalize());
                    }
                }
                return result;
            }
        }
        return List.of();
    }

    private static Path findOnPath(String binaryName) {
        String path = System.getenv("PATH");
        if (path == null) {
            return null;
        }
        for (String item : path.split(File.pathSeparator)) {
            if (item.isBlank()) {
                continue;
            }
            Path candidate = Paths.get(item.trim()).resolve(binaryName);
            if (Files.isRegularFile(candidate)) {
                return candidate.toAbsolutePath().normalize();
            }
        }
        return null;
    }

    private static Path findMsvcVcvars() {
        boolean isArm64 = Platform.currentHost() == Platform.WINDOWS_AARCH64;
        String scriptName = isArm64 ? "vcvarsarm64.bat" : "vcvars64.bat";
        String[] components = isArm64
                ? new String[]{"Microsoft.VisualStudio.Component.VC.Tools.ARM64", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64"}
                : new String[]{"Microsoft.VisualStudio.Component.VC.Tools.x86.x64"};
        Path vswhere = Paths.get(
                System.getenv("ProgramFiles(x86)") != null ? System.getenv("ProgramFiles(x86)") : "C:\\Program Files (x86)",
                "Microsoft Visual Studio", "Installer", "vswhere.exe"
        );
        if (Files.isRegularFile(vswhere)) {
            for (String component : components) {
                try {
                    Process p = new ProcessBuilder(
                            vswhere.toString(),
                            "-latest",
                            "-products", "*",
                            "-requires", component,
                            "-property", "installationPath"
                    ).redirectErrorStream(true).start();
                    String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8).trim();
                    if (p.waitFor() == 0 && !out.isEmpty()) {
                        Path vcvars = Paths.get(out.split("\\R")[0].trim(), "VC", "Auxiliary", "Build", scriptName);
                        if (Files.isRegularFile(vcvars)) {
                            return vcvars.toAbsolutePath().normalize();
                        }
                    }
                } catch (Exception ignored) {
                }
            }
        }

        for (String base : new String[]{
                "C:\\Program Files (x86)\\Microsoft Visual Studio\\2022\\BuildTools",
                "C:\\Program Files\\Microsoft Visual Studio\\2022\\Community",
                "C:\\Program Files\\Microsoft Visual Studio\\2022\\Professional",
                "C:\\Program Files\\Microsoft Visual Studio\\2022\\Enterprise"
        }) {
            Path vcvars = Paths.get(base, "VC", "Auxiliary", "Build", scriptName);
            if (Files.isRegularFile(vcvars)) {
                return vcvars.toAbsolutePath().normalize();
            }
        }
        return null;
    }

    private static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
    }
}
