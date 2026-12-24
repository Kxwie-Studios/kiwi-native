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

public final class NativeCompiler {
    public enum Kind {
        ZIG,
        MSVC_VCVARS,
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
        Path zig = findOnPath(windows ? "zig.exe" : "zig");
        if (zig != null) {
            return new NativeCompiler(Kind.ZIG, zig);
        }

        if (windows) {
            Path vcvars = findMsvcVcvars64();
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
        if (name.contains("clang")) {
            return new NativeCompiler(Kind.CLANG, path);
        }
        return new NativeCompiler(Kind.GCC, path);
    }

    public byte[] compile(Path cFile, Path workDir, Platform target, Options options)
            throws IOException, InterruptedException {
        Platform host = Platform.currentHost();
        if (!supportsCrossCompile() && target != host) {
            throw new IllegalStateException(
                    "Compiler " + this.kind + " only targets host platform " + host
                            + "; install zig to cross-compile for " + target);
        }

        Path outputLib = workDir.resolve(target.name().toLowerCase(Locale.ROOT) + target.extension());
        List<Path> includes = jniIncludes();
        if (includes.isEmpty()) {
            throw new IOException("Could not locate JDK JNI headers (jni.h) under JAVA_HOME or java.home");
        }

        List<String> command;
        switch (this.kind) {
            case ZIG:
                command = buildZigCommand(cFile, outputLib, target, options, includes);
                break;
            case MSVC_VCVARS:
                command = buildMsvcCommand(cFile, outputLib, workDir, options, includes);
                break;
            case CLANG:
            case GCC:
                command = buildGccClangCommand(cFile, outputLib, target, options, includes);
                break;
            default:
                throw new IllegalStateException("Unsupported compiler kind: " + this.kind);
        }

        Process process = new ProcessBuilder(command)
                .directory(workDir.toFile())
                .redirectErrorStream(true)
                .start();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        int exit = process.waitFor();
        if (exit != 0 || !Files.isRegularFile(outputLib)) {
            throw new IOException(this.kind + " compilation failed (exit=" + exit + ") for " + target + ":\n" + output);
        }
        return Files.readAllBytes(outputLib);
    }

    private List<String> buildZigCommand(
            Path cFile, Path outputLib, Platform target, Options options, List<Path> includes
    ) {
        List<String> cmd = new ArrayList<>();
        cmd.add(this.executable.toString());
        cmd.add("cc");
        cmd.add("-std=c11");
        cmd.add("-shared");
        cmd.add("-fvisibility=hidden");
        cmd.add("-target");
        cmd.add(target.zigTriple());
        cmd.add(options.isFastCompileEnabled() ? "-Oz" : "-O2");
        cmd.add("-Wl,-s");
        cmd.add("-fPIC");
        for (Path inc : includes) {
            cmd.add("-I");
            cmd.add(inc.toString());
        }
        cmd.add(cFile.toString());
        cmd.add("-o");
        cmd.add(outputLib.toString());
        return cmd;
    }

    private List<String> buildGccClangCommand(
            Path cFile, Path outputLib, Platform target, Options options, List<Path> includes
    ) {
        List<String> cmd = new ArrayList<>();
        cmd.add(this.executable.toString());
        cmd.add("-std=c11");
        cmd.add("-shared");
        cmd.add("-fvisibility=hidden");
        cmd.add(options.isFastCompileEnabled() ? "-O1" : "-O2");
        if (target != Platform.WINDOWS_X86_64 && target != Platform.WINDOWS_AARCH64) {
            cmd.add("-fPIC");
        }
        if (target == Platform.LINUX_X86_64 || target == Platform.LINUX_AARCH64) {
            cmd.add("-Wl,-s");
        }
        for (Path inc : includes) {
            cmd.add("-I");
            cmd.add(inc.toString());
        }
        cmd.add(cFile.toString());
        if (target == Platform.LINUX_X86_64 || target == Platform.LINUX_AARCH64) {
            cmd.add("-lm");
        }
        cmd.add("-o");
        cmd.add(outputLib.toString());
        return cmd;
    }

    private List<String> buildMsvcCommand(
            Path cFile, Path outputLib, Path workDir, Options options, List<Path> includes
    ) throws IOException {
        Path script = workDir.resolve("build_msvc.cmd");
        StringBuilder cl = new StringBuilder();
        cl.append("cl.exe /nologo /std:c11 /LD /MD ");
        cl.append(options.isFastCompileEnabled() ? "/O1 " : "/O2 ");
        cl.append("/W2 ");
        for (Path inc : includes) {
            cl.append("/I\"").append(inc).append("\" ");
        }
        cl.append("\"").append(cFile).append("\" ");
        cl.append("/Fe:\"").append(outputLib).append("\" ");
        cl.append("/link /OPT:REF /OPT:ICF");

        String batch = "@echo off\r\n"
                + "call \"" + this.executable + "\" >nul\r\n"
                + "if errorlevel 1 exit /b 1\r\n"
                + cl + "\r\n";
        Files.writeString(script, batch, StandardCharsets.UTF_8);

        return List.of("cmd.exe", "/c", script.toString());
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

    private static Path findMsvcVcvars64() {
        Path vswhere = Paths.get(
                System.getenv("ProgramFiles(x86)") != null ? System.getenv("ProgramFiles(x86)") : "C:\\Program Files (x86)",
                "Microsoft Visual Studio", "Installer", "vswhere.exe"
        );
        if (Files.isRegularFile(vswhere)) {
            try {
                Process p = new ProcessBuilder(
                        vswhere.toString(),
                        "-latest",
                        "-products", "*",
                        "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
                        "-property", "installationPath"
                ).redirectErrorStream(true).start();
                String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8).trim();
                if (p.waitFor() == 0 && !out.isEmpty()) {
                    Path vcvars = Paths.get(out.split("\\R")[0].trim(), "VC", "Auxiliary", "Build", "vcvars64.bat");
                    if (Files.isRegularFile(vcvars)) {
                        return vcvars.toAbsolutePath().normalize();
                    }
                }
            } catch (Exception ignored) {
            }
        }

        for (String base : new String[]{
                "C:\\Program Files (x86)\\Microsoft Visual Studio\\2022\\BuildTools",
                "C:\\Program Files\\Microsoft Visual Studio\\2022\\Community",
                "C:\\Program Files\\Microsoft Visual Studio\\2022\\Professional",
                "C:\\Program Files\\Microsoft Visual Studio\\2022\\Enterprise"
        }) {
            Path vcvars = Paths.get(base, "VC", "Auxiliary", "Build", "vcvars64.bat");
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
