package dev.kxwie.studios.kiwinative.pipeline;

import dev.kxwie.studios.kiwinative.translate.CType;
import dev.kxwie.studios.kiwinative.translate.ClassNativizer;
import dev.kxwie.studios.kiwinative.translate.LoaderResources;
import dev.kxwie.studios.kiwinative.util.Log;
import dev.kxwie.studios.kiwinative.util.Platform;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;
import java.util.jar.Manifest;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import org.tukaani.xz.ArrayCache;
import org.tukaani.xz.FinishableOutputStream;
import org.tukaani.xz.FinishableWrapperOutputStream;
import org.tukaani.xz.LZMA2Options;

public final class Rewriter {
    public static final String PAYLOAD_PATH = "dev/kxwie/studios/kiwinative/lib/payload.lzma2";
    public static final String LAYOUT_PATH = "dev/kxwie/studios/kiwinative/lib/layout.txt";
    public static final String FLAGS_PATH = "dev/kxwie/studios/kiwinative/lib/flags.txt";
    private static final String MANIFEST_PATH = "META-INF/MANIFEST.MF";

    public static final class RewriteSummary {
        public final int nativizedClasses;
        public final int nativizedMethods;
        public final int rawPayloadBytes;
        public final int compressedPayloadBytes;

        RewriteSummary(int nativizedClasses, int nativizedMethods, int rawPayloadBytes, int compressedPayloadBytes) {
            this.nativizedClasses = nativizedClasses;
            this.nativizedMethods = nativizedMethods;
            this.rawPayloadBytes = rawPayloadBytes;
            this.compressedPayloadBytes = compressedPayloadBytes;
        }
    }

    private Rewriter() {
    }

    public static RewriteSummary rewrite(Path input, Path output, Config config, NativeCompiler compiler)
            throws IOException, InterruptedException {
        Path workDir = Files.createTempDirectory("kiwi-native-build-");
        try {
            return rewriteInDir(input, output, config, compiler, workDir);
        } finally {
            if (!Log.isDebugEnabled()) {
                deleteQuietly(workDir);
            } else {
                Log.debug("Retained temporary C sources in " + workDir);
            }
        }
    }

    private static RewriteSummary rewriteInDir(
            Path input, Path output, Config config, NativeCompiler compiler, Path workDir
    ) throws IOException, InterruptedException {
        Manifest manifest;
        Map<String, byte[]> entries = new LinkedHashMap<>();
        List<ClassUnit> units = new ArrayList<>();
        int classIndex = 0;
        int totalMethods = 0;

        try (JarFile jar = new JarFile(input.toFile())) {
            manifest = jar.getManifest();
            for (JarEntry entry : Collections.list(jar.entries())) {
                String name = entry.getName();
                if (entry.isDirectory() || MANIFEST_PATH.equalsIgnoreCase(name) || isSignatureFile(name)) {
                    continue;
                }
                byte[] bytes = readAll(jar.getInputStream(entry));
                if (name.endsWith(".class")) {
                    ClassNativizer.Result result = ClassNativizer.nativize(name, bytes, classIndex++, config);
                    entries.put(name, result.bytes);
                    if (result.nativized() && result.internalName != null) {
                        Log.debug("Nativized <" + result.internalName + "> (" + result.registrations.size() + " method(s))");
                        units.add(new ClassUnit(result.internalName, result.registrations));
                        totalMethods += result.registrations.size();
                    }
                    continue;
                }
                entries.put(name, bytes);
            }
        }

        if (units.isEmpty()) {
            Log.warn("No eligible methods matched configuration; copying input JAR without native payload.");
            repackage(output, entries, null, null, null, manifest);
            return new RewriteSummary(0, 0, 0, 0);
        }

        entries.putAll(LoaderResources.load());

        String cSource = emitSource(units);
        Path cFile = workDir.resolve("kiwi_native.c");
        Files.writeString(cFile, cSource, StandardCharsets.UTF_8);
        Log.info("Generated C source (" + kib(cSource.length()) + ") for "
                + totalMethods + " method(s) across " + units.size() + " class(es)");

        List<byte[]> libraries = new ArrayList<>();
        StringBuilder layout = new StringBuilder();
        long offset = 0L;
        for (Platform target : config.targets()) {
            Log.info("Compiling native library for " + target + " using " + compiler.kind());
            byte[] lib = compiler.compile(cFile, workDir, target, config.options());
            String digest = sha256Hex(lib);
            layout.append(target.name()).append(' ')
                    .append(offset).append(' ')
                    .append(offset + lib.length).append(' ')
                    .append(digest).append('\n');
            offset += lib.length;
            libraries.add(lib);
        }

        byte[] rawConcat = concat(libraries);
        byte[] compressed = compress(rawConcat);
        Log.info(String.format(Locale.US, "Compressed native payload: %s -> %s (%.1f%%)",
                kib(rawConcat.length), kib(compressed.length),
                (100.0 * compressed.length) / Math.max(1, rawConcat.length)));

        String flags = "antiDebug=" + config.options().isAntiDebugEnabled() + "\n"
                + "nativeIntegrity=" + config.options().isNativeIntegrityEnabled() + "\n";

        repackage(output, entries, compressed, layout.toString(), flags, manifest);
        return new RewriteSummary(units.size(), totalMethods, rawConcat.length, compressed.length);
    }

    public static String emitSource(List<ClassUnit> units) {
        StringBuilder out = new StringBuilder(65536);
        out.append("#include <jni.h>\n")
                .append("#include <stdint.h>\n")
                .append("#include <stdlib.h>\n")
                .append("#include <string.h>\n")
                .append("#include <math.h>\n")
                .append("#include <limits.h>\n\n")
                .append("static jfloat kn_f(uint32_t bits) { jfloat v; memcpy(&v, &bits, sizeof(v)); return v; }\n")
                .append("static jdouble kn_d(uint64_t bits) { jdouble v; memcpy(&v, &bits, sizeof(v)); return v; }\n")
                .append("static jint kn_f2i(jfloat v) {\n")
                .append("    if (isnan(v)) return 0;\n")
                .append("    if (v >= 2147483648.0f) return INT32_MAX;\n")
                .append("    if (v <= -2147483648.0f) return INT32_MIN;\n")
                .append("    return (jint)v;\n")
                .append("}\n")
                .append("static jlong kn_f2l(jfloat v) {\n")
                .append("    if (isnan(v)) return 0LL;\n")
                .append("    if (v >= 9223372036854775808.0f) return INT64_MAX;\n")
                .append("    if (v <= -9223372036854775808.0f) return INT64_MIN;\n")
                .append("    return (jlong)v;\n")
                .append("}\n")
                .append("static jint kn_d2i(jdouble v) {\n")
                .append("    if (isnan(v)) return 0;\n")
                .append("    if (v >= 2147483647.0) return INT32_MAX;\n")
                .append("    if (v <= -2147483648.0) return INT32_MIN;\n")
                .append("    return (jint)v;\n")
                .append("}\n")
                .append("static jlong kn_d2l(jdouble v) {\n")
                .append("    if (isnan(v)) return 0LL;\n")
                .append("    if (v >= 9223372036854775808.0) return INT64_MAX;\n")
                .append("    if (v <= -9223372036854775808.0) return INT64_MIN;\n")
                .append("    return (jlong)v;\n")
                .append("}\n")
                .append("static jint kn_baload(JNIEnv *env, jobject arr, jint idx) {\n")
                .append("    jclass zcls = (*env)->FindClass(env, \"[Z\");\n")
                .append("    jboolean is_bool = (zcls != NULL && (*env)->IsInstanceOf(env, arr, zcls)) ? JNI_TRUE : JNI_FALSE;\n")
                .append("    if (zcls != NULL) (*env)->DeleteLocalRef(env, zcls);\n")
                .append("    if (is_bool) {\n")
                .append("        jboolean bv = 0;\n")
                .append("        (*env)->GetBooleanArrayRegion(env, (jbooleanArray)arr, idx, 1, &bv);\n")
                .append("        return bv ? 1 : 0;\n")
                .append("    }\n")
                .append("    jbyte v = 0;\n")
                .append("    (*env)->GetByteArrayRegion(env, (jbyteArray)arr, idx, 1, &v);\n")
                .append("    return (jint)v;\n")
                .append("}\n")
                .append("static void kn_bastore(JNIEnv *env, jobject arr, jint idx, jint val) {\n")
                .append("    jclass zcls = (*env)->FindClass(env, \"[Z\");\n")
                .append("    jboolean is_bool = (zcls != NULL && (*env)->IsInstanceOf(env, arr, zcls)) ? JNI_TRUE : JNI_FALSE;\n")
                .append("    if (zcls != NULL) (*env)->DeleteLocalRef(env, zcls);\n")
                .append("    if (is_bool) {\n")
                .append("        jboolean bv = (jboolean)(val & 1);\n")
                .append("        (*env)->SetBooleanArrayRegion(env, (jbooleanArray)arr, idx, 1, &bv);\n")
                .append("        return;\n")
                .append("    }\n")
                .append("    jbyte v = (jbyte)val;\n")
                .append("    (*env)->SetByteArrayRegion(env, (jbyteArray)arr, idx, 1, &v);\n")
                .append("}\n")
                .append("static jstring kn_str_dec(JNIEnv *env, const jchar *enc, jsize len, uint32_t seed, uint32_t mult) {\n")
                .append("    jchar stack_buf[512];\n")
                .append("    jchar *buf = (len <= 512) ? stack_buf : (jchar *)malloc((size_t)len * sizeof(jchar));\n")
                .append("    if (buf == NULL) return NULL;\n")
                .append("    for (jsize i = 0; i < len; i++) {\n")
                .append("        buf[i] = (jchar)(enc[i] ^ ((seed + (uint32_t)i * mult) & 0xFFFFu));\n")
                .append("    }\n")
                .append("    jstring res = (*env)->NewString(env, buf, len);\n")
                .append("    volatile jchar *wipe = (volatile jchar *)buf;\n")
                .append("    for (jsize i = 0; i < len; i++) wipe[i] = 0;\n")
                .append("    if (buf != stack_buf) free(buf);\n")
                .append("    return res;\n")
                .append("}\n")
                .append("static jobject kn_multianewarray(JNIEnv *env, const char *desc, const jint *dims, int count) {\n")
                .append("    jint len = dims[0];\n")
                .append("    if (len < 0) {\n")
                .append("        jclass nase = (*env)->FindClass(env, \"java/lang/NegativeArraySizeException\");\n")
                .append("        if (nase != NULL) { (*env)->ThrowNew(env, nase, \"\"); (*env)->DeleteLocalRef(env, nase); }\n")
                .append("        return NULL;\n")
                .append("    }\n")
                .append("    const char *elem = desc + 1;\n")
                .append("    if (count == 1) {\n")
                .append("        switch (elem[0]) {\n")
                .append("            case 'Z': return (jobject)(*env)->NewBooleanArray(env, len);\n")
                .append("            case 'B': return (jobject)(*env)->NewByteArray(env, len);\n")
                .append("            case 'C': return (jobject)(*env)->NewCharArray(env, len);\n")
                .append("            case 'S': return (jobject)(*env)->NewShortArray(env, len);\n")
                .append("            case 'I': return (jobject)(*env)->NewIntArray(env, len);\n")
                .append("            case 'J': return (jobject)(*env)->NewLongArray(env, len);\n")
                .append("            case 'F': return (jobject)(*env)->NewFloatArray(env, len);\n")
                .append("            case 'D': return (jobject)(*env)->NewDoubleArray(env, len);\n")
                .append("            case '[': {\n")
                .append("                jclass c = (*env)->FindClass(env, elem);\n")
                .append("                if (c == NULL) return NULL;\n")
                .append("                jobject arr = (jobject)(*env)->NewObjectArray(env, len, c, NULL);\n")
                .append("                (*env)->DeleteLocalRef(env, c);\n")
                .append("                return arr;\n")
                .append("            }\n")
                .append("            case 'L': {\n")
                .append("                size_t n = strlen(elem);\n")
                .append("                if (n < 2) return NULL;\n")
                .append("                char name_buf[512];\n")
                .append("                size_t copy_len = n - 2;\n")
                .append("                if (copy_len >= sizeof(name_buf)) copy_len = sizeof(name_buf) - 1;\n")
                .append("                memcpy(name_buf, elem + 1, copy_len);\n")
                .append("                name_buf[copy_len] = '\\0';\n")
                .append("                jclass c = (*env)->FindClass(env, name_buf);\n")
                .append("                if (c == NULL) return NULL;\n")
                .append("                jobject arr = (jobject)(*env)->NewObjectArray(env, len, c, NULL);\n")
                .append("                (*env)->DeleteLocalRef(env, c);\n")
                .append("                return arr;\n")
                .append("            }\n")
                .append("            default: return NULL;\n")
                .append("        }\n")
                .append("    }\n")
                .append("    jclass c = (*env)->FindClass(env, elem);\n")
                .append("    if (c == NULL) return NULL;\n")
                .append("    jobjectArray arr = (*env)->NewObjectArray(env, len, c, NULL);\n")
                .append("    (*env)->DeleteLocalRef(env, c);\n")
                .append("    if (arr == NULL) return NULL;\n")
                .append("    for (jint i = 0; i < len; i++) {\n")
                .append("        jobject sub = kn_multianewarray(env, elem, dims + 1, count - 1);\n")
                .append("        if ((*env)->ExceptionCheck(env)) { (*env)->DeleteLocalRef(env, arr); return NULL; }\n")
                .append("        (*env)->SetObjectArrayElement(env, arr, i, sub);\n")
                .append("        if (sub != NULL) (*env)->DeleteLocalRef(env, sub);\n")
                .append("    }\n")
                .append("    return (jobject)arr;\n")
                .append("}\n\n");

        for (ClassUnit unit : units) {
            for (ClassNativizer.Registration reg : unit.registrations) {
                out.append(reg.cSource).append('\n');
            }
        }

        for (ClassUnit unit : units) {
            out.append("JNIEXPORT void JNICALL ")
                    .append(CType.loaderSymbol(unit.internalName))
                    .append("(JNIEnv *env, jclass clazz) {\n")
                    .append("    static JNINativeMethod table[] = {\n");
            for (ClassNativizer.Registration reg : unit.registrations) {
                out.append("        {\"")
                        .append(escape(reg.name))
                        .append("\", \"")
                        .append(escape(reg.descriptor))
                        .append("\", (void *) &")
                        .append(reg.functionName)
                        .append("},\n");
            }
            out.append("    };\n")
                    .append("    (*env)->RegisterNatives(env, clazz, table, ")
                    .append(unit.registrations.size())
                    .append(");\n")
                    .append("}\n\n");
        }
        return out.toString();
    }

    private static boolean isSignatureFile(String name) {
        String upper = name.toUpperCase(Locale.ROOT);
        return upper.startsWith("META-INF/")
                && (upper.endsWith(".SF") || upper.endsWith(".RSA") || upper.endsWith(".DSA") || upper.endsWith(".EC"));
    }

    private static String escape(String value) {
        return value.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    private static String kib(long bytes) {
        return String.format(Locale.US, "%.1f KiB", (double) bytes / 1024.0);
    }

    private static byte[] concat(List<byte[]> parts) {
        int total = 0;
        for (byte[] part : parts) {
            total += part.length;
        }
        byte[] out = new byte[total];
        int cursor = 0;
        for (byte[] part : parts) {
            System.arraycopy(part, 0, out, cursor, part.length);
            cursor += part.length;
        }
        return out;
    }

    private static byte[] compress(byte[] raw) throws IOException {
        ByteArrayOutputStream sink = new ByteArrayOutputStream(raw.length / 2 + 64);
        LZMA2Options options = new LZMA2Options(6);
        FinishableOutputStream out = options.getOutputStream(
                new FinishableWrapperOutputStream(sink),
                ArrayCache.getDefaultCache());
        out.write(raw);
        out.finish();
        return sink.toByteArray();
    }

    private static String sha256Hex(byte[] data) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
            char[] lut = "0123456789abcdef".toCharArray();
            char[] out = new char[digest.length * 2];
            for (int i = 0; i < digest.length; i++) {
                int b = digest[i] & 0xFF;
                out[i * 2] = lut[b >>> 4];
                out[i * 2 + 1] = lut[b & 0x0F];
            }
            return new String(out);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static void repackage(
            Path output,
            Map<String, byte[]> entries,
            byte[] payload,
            String layout,
            String flags,
            Manifest manifest
    ) throws IOException {
        Path parent = output.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        try (OutputStream file = Files.newOutputStream(output);
             JarOutputStream jar = manifest != null ? new JarOutputStream(file, manifest) : new JarOutputStream(file)) {
            for (Map.Entry<String, byte[]> entry : entries.entrySet()) {
                String k = entry.getKey();
                if (k.equals(PAYLOAD_PATH) || k.equals(LAYOUT_PATH) || k.equals(FLAGS_PATH)) {
                    continue;
                }
                writeEntry(jar, k, entry.getValue());
            }
            if (payload != null) {
                writeEntry(jar, PAYLOAD_PATH, payload);
            }
            if (layout != null) {
                writeEntry(jar, LAYOUT_PATH, layout.getBytes(StandardCharsets.UTF_8));
            }
            if (flags != null) {
                writeEntry(jar, FLAGS_PATH, flags.getBytes(StandardCharsets.UTF_8));
            }
        }
    }

    private static void writeEntry(JarOutputStream jar, String name, byte[] bytes) throws IOException {
        jar.putNextEntry(new ZipEntry(name));
        jar.write(bytes);
        jar.closeEntry();
    }

    private static byte[] readAll(InputStream in) throws IOException {
        try (InputStream stream = in) {
            return stream.readAllBytes();
        }
    }

    private static void deleteQuietly(Path dir) {
        try (Stream<Path> walk = Files.walk(dir)) {
            List<Path> paths = walk.sorted(Collections.reverseOrder()).toList();
            for (Path p : paths) {
                Files.deleteIfExists(p);
            }
        } catch (IOException ignored) {
        }
    }

    public static final class ClassUnit {
        final String internalName;
        final List<ClassNativizer.Registration> registrations;

        ClassUnit(String internalName, List<ClassNativizer.Registration> registrations) {
            this.internalName = internalName;
            this.registrations = registrations;
        }
    }
}
