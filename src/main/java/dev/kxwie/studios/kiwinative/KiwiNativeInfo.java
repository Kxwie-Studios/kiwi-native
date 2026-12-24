package dev.kxwie.studios.kiwinative;

public final class KiwiNativeInfo {
    public static final String NAME = "Kiwi Native";
    public static final String VERSION = "1.1.0";

    private KiwiNativeInfo() {
    }

    public static String banner() {
        return NAME + " v" + VERSION;
    }
}
