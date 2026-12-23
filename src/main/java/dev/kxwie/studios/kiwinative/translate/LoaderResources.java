package dev.kxwie.studios.kiwinative.translate;

import java.io.IOException;
import java.io.InputStream;
import java.util.LinkedHashMap;
import java.util.Map;

public final class LoaderResources {
    private static final String PREFIX = "dev/kxwie/studios/kiwinative/loader/";

    private static final String[] CLASSES = {
        "BitTreeDecoder",
        "ByteBufferRangeSource",
        "DistanceDecoder",
        "DistanceParams",
        "KiwiNativeLoader",
        "LengthDecoder",
        "LengthModel",
        "LiteralModel",
        "LzDictionary",
        "LzmaDecoder",
        "LzmaState",
        "LzmaStateBox",
        "RangeDecoder"
    };

    private LoaderResources() {
    }

    public static Map<String, byte[]> load() throws IOException {
        Map<String, byte[]> resources = new LinkedHashMap<>();
        for (String simple : CLASSES) {
            String path = PREFIX + simple + ".class";
            try (InputStream in = LoaderResources.class.getResourceAsStream("/" + path)) {
                if (in == null) {
                    throw new IOException("Loader class not found on classpath: " + path);
                }
                resources.put(path, in.readAllBytes());
            }
        }
        return resources;
    }
}
