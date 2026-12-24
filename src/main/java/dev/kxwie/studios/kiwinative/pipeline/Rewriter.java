package dev.kxwie.studios.kiwinative.pipeline;

import dev.kxwie.studios.kiwinative.translate.CType;
import dev.kxwie.studios.kiwinative.translate.ClassNativizer;
import dev.kxwie.studios.kiwinative.translate.LoaderResources;
import dev.kxwie.studios.kiwinative.translate.NativeMetaPool;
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
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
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
    private static final String MANIFEST_PATH = "META-INF/MANIFEST.MF";

    public static final class RewriteSummary {
        public final int nativizedClasses;
        public final int nativizedMethods;
        public final int rawPayloadBytes;
        public final int compressedPayloadBytes;
        public final String payloadEntryPath;
        public final String loaderMethodName;

        RewriteSummary(
                int nativizedClasses,
                int nativizedMethods,
                int rawPayloadBytes,
                int compressedPayloadBytes,
                String payloadEntryPath,
                String loaderMethodName
        ) {
            this.nativizedClasses = nativizedClasses;
            this.nativizedMethods = nativizedMethods;
            this.rawPayloadBytes = rawPayloadBytes;
            this.compressedPayloadBytes = compressedPayloadBytes;
            this.payloadEntryPath = payloadEntryPath;
            this.loaderMethodName = loaderMethodName;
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
        Set<String> seenInternalNames = new HashSet<>();
        NativeMetaPool meta = new NativeMetaPool();
        String randomTag = String.format(Locale.ROOT, "%08x", meta.nextInt());
        String loaderMethodName = "$kn_" + randomTag;
        String payloadEntryPath = "META-INF/.kn_" + randomTag + ".bin";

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
                if (name.endsWith(".class") && !name.startsWith("META-INF/versions/")) {
                    ClassNativizer.Result result = ClassNativizer.nativize(
                            name, bytes, classIndex++, config, meta, loaderMethodName);
                    if (result.nativized() && result.internalName != null && seenInternalNames.add(result.internalName)) {
                        entries.put(name, result.bytes);
                        Log.debug("Nativized <" + result.internalName + "> (" + result.registrations.size() + " method(s))");
                        units.add(new ClassUnit(result.internalName, result.registrations));
                        totalMethods += result.registrations.size();
                    } else {
                        entries.put(name, bytes);
                    }
                    continue;
                }
                entries.put(name, bytes);
            }
        }

        if (units.isEmpty()) {
            Log.warn("No eligible methods matched configuration; copying input JAR without native payload.");
            repackage(output, entries, null, null, manifest);
            return new RewriteSummary(0, 0, 0, 0, null, loaderMethodName);
        }

        String cSource = emitSource(units, meta, loaderMethodName, config.options());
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

        int embeddedFlags = (config.options().isAntiDebugEnabled() ? 1 : 0)
                | (config.options().isNativeIntegrityEnabled() ? 2 : 0);
        entries.putAll(LoaderResources.load(layout.toString(), embeddedFlags, payloadEntryPath));

        repackage(output, entries, payloadEntryPath, compressed, manifest);
        return new RewriteSummary(units.size(), totalMethods, rawConcat.length, compressed.length,
                payloadEntryPath, loaderMethodName);
    }

    public static String emitSource(
            List<ClassUnit> units, NativeMetaPool meta, String loaderMethodName, Options options
    ) {
        int boolArrSlot = meta.classSlot("[Z");
        int boolArrNameId = meta.internString("[Z");
        int oomSlot = meta.classSlot("java/lang/OutOfMemoryError");
        int oomNameId = meta.internString("java/lang/OutOfMemoryError");
        int naseSlot = meta.classSlot("java/lang/NegativeArraySizeException");
        int naseNameId = meta.internString("java/lang/NegativeArraySizeException");

        List<int[]> regMetaIds = new ArrayList<>();
        for (ClassUnit unit : units) {
            for (ClassNativizer.Registration reg : unit.registrations) {
                regMetaIds.add(new int[]{meta.internString(reg.name), meta.internString(reg.descriptor)});
            }
        }

        StringBuilder out = new StringBuilder(65536);
        out.append("#ifdef _WIN32\n")
                .append("#define WIN32_LEAN_AND_MEAN\n")
                .append("#include <windows.h>\n")
                .append("#elif defined(__APPLE__)\n")
                .append("#include <sys/types.h>\n")
                .append("#include <sys/sysctl.h>\n")
                .append("#include <unistd.h>\n")
                .append("#elif defined(__linux__)\n")
                .append("#include <stdio.h>\n")
                .append("#endif\n")
                .append("#include <jni.h>\n")
                .append("#include <stdint.h>\n")
                .append("#include <stdlib.h>\n")
                .append("#include <string.h>\n")
                .append("#include <math.h>\n")
                .append("#include <limits.h>\n\n")
                .append("#define KN_ANTI_DEBUG ").append(options != null && options.isAntiDebugEnabled() ? "1\n\n" : "0\n\n");

        out.append(meta.emitC());

        out.append("static jfloat kn_f(uint32_t bits) { jfloat v; memcpy(&v, &bits, sizeof(v)); return v; }\n")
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
                .append("    jclass zcls = kn_cls(env, ").append(boolArrSlot).append("u, ").append(boolArrNameId).append("u);\n")
                .append("    if ((*env)->ExceptionCheck(env)) return 0;\n")
                .append("    if (zcls != NULL && (*env)->IsInstanceOf(env, arr, zcls)) {\n")
                .append("        jboolean bv = 0;\n")
                .append("        (*env)->GetBooleanArrayRegion(env, (jbooleanArray)arr, idx, 1, &bv);\n")
                .append("        return bv ? 1 : 0;\n")
                .append("    }\n")
                .append("    jbyte v = 0;\n")
                .append("    (*env)->GetByteArrayRegion(env, (jbyteArray)arr, idx, 1, &v);\n")
                .append("    return (jint)v;\n")
                .append("}\n")
                .append("static void kn_bastore(JNIEnv *env, jobject arr, jint idx, jint val) {\n")
                .append("    jclass zcls = kn_cls(env, ").append(boolArrSlot).append("u, ").append(boolArrNameId).append("u);\n")
                .append("    if ((*env)->ExceptionCheck(env)) return;\n")
                .append("    if (zcls != NULL && (*env)->IsInstanceOf(env, arr, zcls)) {\n")
                .append("        jboolean bv = (jboolean)(val & 1);\n")
                .append("        (*env)->SetBooleanArrayRegion(env, (jbooleanArray)arr, idx, 1, &bv);\n")
                .append("        return;\n")
                .append("    }\n")
                .append("    jbyte v = (jbyte)val;\n")
                .append("    (*env)->SetByteArrayRegion(env, (jbyteArray)arr, idx, 1, &v);\n")
                .append("}\n")
                .append("static jstring kn_str_dec(JNIEnv *env, const jchar *enc, jsize len, uint64_t key) {\n")
                .append("    jchar stack_buf[512];\n")
                .append("    jchar *buf = (len <= 512) ? stack_buf : (jchar *)malloc((size_t)len * sizeof(jchar));\n")
                .append("    if (buf == NULL) {\n")
                .append("        kn_throw(env, ").append(oomSlot).append("u, ").append(oomNameId).append("u, \"\");\n")
                .append("        return NULL;\n")
                .append("    }\n")
                .append("    for (jsize i = 0; i < len; i++) {\n")
                .append("        uint16_t m = (uint16_t)(kn_sm64(key ^ (uint64_t)i) & 0xFFFFu);\n")
                .append("        buf[i] = (jchar)(enc[i] ^ m);\n")
                .append("    }\n")
                .append("    jstring res = (*env)->NewString(env, buf, len);\n")
                .append("    kn_wipe(buf, (size_t)len * sizeof(jchar));\n")
                .append("    if (buf != stack_buf) free(buf);\n")
                .append("    return res;\n")
                .append("}\n")
                .append("static jobject kn_multianewarray(JNIEnv *env, const char *desc, const jint *dims, int count) {\n")
                .append("    jint len = dims[0];\n")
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
                .append("                size_t copy_len = n - 2;\n")
                .append("                char sbuf[512];\n")
                .append("                char *nbuf = (copy_len + 1u <= sizeof(sbuf)) ? sbuf : (char *)malloc(copy_len + 1u);\n")
                .append("                if (nbuf == NULL) { kn_throw(env, ").append(oomSlot).append("u, ").append(oomNameId).append("u, \"\"); return NULL; }\n")
                .append("                memcpy(nbuf, elem + 1, copy_len);\n")
                .append("                nbuf[copy_len] = '\\0';\n")
                .append("                jclass c = (*env)->FindClass(env, nbuf);\n")
                .append("                kn_meta_free(nbuf, sbuf, copy_len);\n")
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
                .append("}\n")
                .append("static jobject kn_multianewarray_entry(JNIEnv *env, const char *desc, const jint *dims, int count) {\n")
                .append("    for (int i = 0; i < count; i++) {\n")
                .append("        if (dims[i] < 0) {\n")
                .append("            kn_throw(env, ").append(naseSlot).append("u, ").append(naseNameId).append("u, \"\");\n")
                .append("            return NULL;\n")
                .append("        }\n")
                .append("    }\n")
                .append("    return kn_multianewarray(env, desc, dims, count);\n")
                .append("}\n\n")
                .append("static int kn_native_debugger_present(void) {\n")
                .append("#if KN_ANTI_DEBUG\n")
                .append("#ifdef _WIN32\n")
                .append("    if (IsDebuggerPresent()) return 1;\n")
                .append("    BOOL remote = FALSE;\n")
                .append("    if (CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote) && remote) return 1;\n")
                .append("#elif defined(__linux__)\n")
                .append("    FILE *f = fopen(\"/proc/self/status\", \"r\");\n")
                .append("    if (f != NULL) {\n")
                .append("        char line[256];\n")
                .append("        while (fgets(line, sizeof(line), f) != NULL) {\n")
                .append("            if (strncmp(line, \"TracerPid:\", 10) == 0) {\n")
                .append("                int pid = atoi(line + 10);\n")
                .append("                fclose(f);\n")
                .append("                return pid > 0 ? 1 : 0;\n")
                .append("            }\n")
                .append("        }\n")
                .append("        fclose(f);\n")
                .append("    }\n")
                .append("#elif defined(__APPLE__)\n")
                .append("    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid() };\n")
                .append("    struct kinfo_proc info;\n")
                .append("    size_t sz = sizeof(info);\n")
                .append("    memset(&info, 0, sizeof(info));\n")
                .append("    if (sysctl(mib, 4, &info, &sz, NULL, 0) == 0 && (info.kp_proc.p_flag & P_TRACED) != 0) return 1;\n")
                .append("#endif\n")
                .append("#endif\n")
                .append("    return 0;\n")
                .append("}\n\n")
                .append("JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {\n")
                .append("    (void)vm; (void)reserved;\n")
                .append("    if (kn_native_debugger_present()) return JNI_ERR;\n")
                .append("    return JNI_VERSION_1_8;\n")
                .append("}\n\n")
                .append("static int kn_reg(JNIEnv *env, jclass clazz, uint32_t name_id, uint32_t desc_id, void *fn) {\n")
                .append("    char nb[192], db[256]; size_t nl = 0, dl = 0;\n")
                .append("    char *ns = kn_meta_dec(name_id, nb, sizeof(nb), &nl);\n")
                .append("    char *ds = kn_meta_dec(desc_id, db, sizeof(db), &dl);\n")
                .append("    int ok = 0;\n")
                .append("    if (ns != NULL && ds != NULL) {\n")
                .append("        JNINativeMethod m;\n")
                .append("        m.name = ns; m.signature = ds; m.fnPtr = fn;\n")
                .append("        ok = ((*env)->RegisterNatives(env, clazz, &m, 1) == 0);\n")
                .append("    }\n")
                .append("    kn_meta_free(ns, nb, nl);\n")
                .append("    kn_meta_free(ds, db, dl);\n")
                .append("    return ok;\n")
                .append("}\n\n");

        for (ClassUnit unit : units) {
            for (ClassNativizer.Registration reg : unit.registrations) {
                out.append(reg.cSource).append('\n');
            }
        }

        int regCursor = 0;
        for (ClassUnit unit : units) {
            out.append("JNIEXPORT void JNICALL ")
                    .append(CType.loaderSymbol(unit.internalName, loaderMethodName))
                    .append("(JNIEnv *env, jclass clazz) {\n");
            for (ClassNativizer.Registration reg : unit.registrations) {
                int[] ids = regMetaIds.get(regCursor++);
                out.append("    if (!kn_reg(env, clazz, ").append(ids[0]).append("u, ").append(ids[1])
                        .append("u, (void *) &").append(reg.functionName).append(")) return;\n");
            }
            out.append("}\n\n");
        }
        return out.toString();
    }

    private static boolean isSignatureFile(String name) {
        String upper = name.toUpperCase(Locale.ROOT);
        return upper.startsWith("META-INF/")
                && (upper.endsWith(".SF") || upper.endsWith(".RSA") || upper.endsWith(".DSA") || upper.endsWith(".EC"));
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
            String payloadEntryPath,
            byte[] payload,
            Manifest manifest
    ) throws IOException {
        Path parent = output.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        try (OutputStream file = Files.newOutputStream(output);
             JarOutputStream jar = manifest != null ? new JarOutputStream(file, manifest) : new JarOutputStream(file)) {
            for (Map.Entry<String, byte[]> entry : entries.entrySet()) {
                if (payloadEntryPath != null && payloadEntryPath.equals(entry.getKey())) {
                    continue;
                }
                writeEntry(jar, entry.getKey(), entry.getValue());
            }
            if (payloadEntryPath != null && payload != null) {
                writeEntry(jar, payloadEntryPath, payload);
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
