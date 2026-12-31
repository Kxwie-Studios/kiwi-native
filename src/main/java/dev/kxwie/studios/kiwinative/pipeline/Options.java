package dev.kxwie.studios.kiwinative.pipeline;

import java.nio.file.Path;

public final class Options {
    private boolean stringObf = true;
    private boolean flowObf = true;
    private boolean constObf = true;
    private boolean mbaObf = true;
    private boolean hoistArrays = true;
    private boolean vmObf = false;
    private boolean nativeIntegrity = true;
    private boolean antiDebug = true;
    private boolean fastCompile = false;
    private Path llvmPlugin = null;
    private String llvmPreset = null;
    private String llvmPasses = null;
    private String llvmSeed = null;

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

    public boolean isConstObfuscationEnabled() {
        return this.constObf;
    }

    public boolean isMbaObfuscationEnabled() {
        return this.mbaObf;
    }

    public boolean isHoistArraysEnabled() {
        return this.hoistArrays;
    }

    public boolean isVmObfuscationEnabled() {
        return this.vmObf;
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

    public String llvmPreset() {
        return this.llvmPreset;
    }

    public String llvmPasses() {
        return this.llvmPasses;
    }

    public String llvmSeed() {
        return this.llvmSeed;
    }

    public void setStringObfuscationEnabled(boolean value) {
        this.stringObf = value;
    }

    public void setFlowObfuscationEnabled(boolean value) {
        this.flowObf = value;
    }

    public void setConstObfuscationEnabled(boolean value) {
        this.constObf = value;
    }

    public void setMbaObfuscationEnabled(boolean value) {
        this.mbaObf = value;
    }

    public void setHoistArraysEnabled(boolean value) {
        this.hoistArrays = value;
    }

    public void setVmObfuscationEnabled(boolean value) {
        this.vmObf = value;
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

    public void setLlvmPreset(String preset) {
        this.llvmPreset = blankToNull(preset);
    }

    public void setLlvmPasses(String passes) {
        this.llvmPasses = blankToNull(passes);
    }

    public void setLlvmSeed(String seed) {
        this.llvmSeed = blankToNull(seed);
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }
}
