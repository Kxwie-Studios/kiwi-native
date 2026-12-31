package dev.kxwie.studios.kiwinative;

import java.io.InputStream;
import java.util.Properties;

public final class KiwiNativeInfo {
    public static final String NAME = "Kiwi Native";
    private static final String FALLBACK_VERSION = "2.1.0";
    public static final String VERSION = resolveVersion();

    private KiwiNativeInfo() {
    }

    private static String resolveVersion() {
        Package pkg = KiwiNativeInfo.class.getPackage();
        if (pkg != null) {
            String impl = pkg.getImplementationVersion();
            if (impl != null && !impl.isBlank() && !impl.contains("${")) {
                return impl.trim();
            }
        }
        try (InputStream is = KiwiNativeInfo.class.getResourceAsStream("/kiwinative-version.properties")) {
            if (is != null) {
                Properties props = new Properties();
                props.load(is);
                String prop = props.getProperty("version");
                if (prop != null && !prop.isBlank() && !prop.contains("${")) {
                    return prop.trim();
                }
            }
        } catch (Exception ignored) {
        }
        return FALLBACK_VERSION;
    }

    public static String banner() {
        return NAME + " v" + VERSION;
    }
}
