package dev.kxwie.studios.kiwinative.util;

import java.util.Locale;

public enum Platform {
    WINDOWS_X86_64("x86_64-windows-gnu", ".dll"),
    WINDOWS_AARCH64("aarch64-windows-gnu", ".dll"),
    MACOS_X86_64("x86_64-macos", ".dylib"),
    MACOS_AARCH64("aarch64-macos", ".dylib"),
    LINUX_X86_64("x86_64-linux-gnu.2.17", ".so"),
    LINUX_AARCH64("aarch64-linux-gnu.2.17", ".so");

    private final String zigTriple;
    private final String extension;

    Platform(String zigTriple, String extension) {
        this.zigTriple = zigTriple;
        this.extension = extension;
    }

    public String zigTriple() {
        return this.zigTriple;
    }

    public String extension() {
        return this.extension;
    }

    public static Platform parse(String raw) {
        try {
            return Platform.valueOf(raw.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Unsupported target platform: " + raw);
        }
    }

    public static Platform currentHost() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        String arch = System.getProperty("os.arch", "").toLowerCase(Locale.ROOT);
        boolean arm = arch.contains("aarch64") || arch.contains("arm64");
        if (os.contains("win")) {
            return arm ? WINDOWS_AARCH64 : WINDOWS_X86_64;
        }
        if (os.contains("mac") || os.contains("darwin")) {
            return arm ? MACOS_AARCH64 : MACOS_X86_64;
        }
        return arm ? LINUX_AARCH64 : LINUX_X86_64;
    }
}
