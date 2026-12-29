package dev.kxwie.studios.kiwinative.pipeline;

import java.nio.file.Path;

public final class Options {
    private boolean stringObf = true;
    private boolean flowObf = true;
    private boolean nativeIntegrity = true;
    private boolean antiDebug = true;
    private boolean fastCompile = false;
    private Path llvmPlugin = null;

    public Options() {
    }

    public Options(boolean stringObf, boolean flowObf, boolean nativeIntegrity, boolean antiDebug, boolean fastCompile) {
        this.stringObf = stringObf;
        this.flowObf = flowObf;
        this.nativeIntegrity = nativeIntegrity;
        this.antiDebug = antiDebug;
        this.fastCompile = fastCompile;
    }

    public boolean isStringObfuscationEnabled() {
        return this.stringObf;
    }

    public boolean isFlowObfuscationEnabled() {
        return this.flowObf;
    }

    public boolean isNativeIntegrityEnabled() {
        return this.nativeIntegrity;
    }

    public boolean isAntiDebugEnabled() {
        return this.antiDebug;
    }

    public boolean isFastCompileEnabled() {
        return this.fastCompile;
    }

    public Path llvmPlugin() {
        return this.llvmPlugin;
    }

    public void setStringObfuscationEnabled(boolean value) {
        this.stringObf = value;
    }

    public void setFlowObfuscationEnabled(boolean value) {
        this.flowObf = value;
    }

    public void setNativeIntegrityEnabled(boolean value) {
        this.nativeIntegrity = value;
    }

    public void setAntiDebugEnabled(boolean value) {
        this.antiDebug = value;
    }

    public void setFastCompileEnabled(boolean value) {
        this.fastCompile = value;
    }

    public void setLlvmPlugin(Path pluginPath) {
        this.llvmPlugin = pluginPath;
    }
}
