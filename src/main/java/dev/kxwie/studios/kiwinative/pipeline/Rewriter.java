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
    private static final int MULTI_TU_METHOD_THRESHOLD = 12;

    public static final class RewriteSummary {
        public final int nativizedClasses;
        public final int nativizedMethods;
        public final int rawPayloadBytes;
        public final int compressedPayloadBytes;
        public final String payloadEntryPath;
        public final String loaderMethodName;
        public final String loaderClassPath;

        RewriteSummary(
                int nativizedClasses,
                int nativizedMethods,
                int rawPayloadBytes,
                int compressedPayloadBytes,
                String payloadEntryPath,
                String loaderMethodName,
                String loaderClassPath
        ) {
            this.nativizedClasses = nativizedClasses;
            this.nativizedMethods = nativizedMethods;
            this.rawPayloadBytes = rawPayloadBytes;
            this.compressedPayloadBytes = compressedPayloadBytes;
            this.payloadEntryPath = payloadEntryPath;
            this.loaderMethodName = loaderMethodName;
            this.loaderClassPath = loaderClassPath;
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
        String loaderPackagePrefix = "dev/kxwie/studios/kiwinative/rt_" + randomTag + "/";
        String loaderInternalName = loaderPackagePrefix + "KiwiNativeLoader";
        String loaderClassPath = loaderInternalName + ".class";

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
                            name, bytes, classIndex++, config, meta, loaderMethodName, loaderInternalName);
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
            return new RewriteSummary(0, 0, 0, 0, null, loaderMethodName, null);
        }

        List<Path> cFiles = writeCompilationUnits(workDir, units, meta, loaderMethodName, config.options(), totalMethods);
        long totalCBytes = 0L;
        for (Path cf : cFiles) {
            totalCBytes += Files.size(cf);
        }
        Log.info("Generated " + cFiles.size() + " C translation unit(s) (" + kib(totalCBytes) + ") for "
                + totalMethods + " method(s) across " + units.size() + " class(es)");

        List<byte[]> libraries = new ArrayList<>();
        StringBuilder layout = new StringBuilder();
        long offset = 0L;
        for (Platform target : config.targets()) {
            Log.info("Compiling native library for " + target + " using " + compiler.kind());
            byte[] lib = compiler.compileUnits(cFiles, workDir, target, config.options());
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
        entries.putAll(LoaderResources.load(layout.toString(), embeddedFlags, payloadEntryPath, loaderPackagePrefix));

        repackage(output, entries, payloadEntryPath, compressed, manifest);
        return new RewriteSummary(units.size(), totalMethods, rawConcat.length, compressed.length,
                payloadEntryPath, loaderMethodName, loaderClassPath);
    }

    private static List<Path> writeCompilationUnits(
            Path workDir,
            List<ClassUnit> units,
            NativeMetaPool meta,
            String loaderMethodName,
            Options options,
            int totalMethods
    ) throws IOException {
        if (units.size() <= 1 || totalMethods <= MULTI_TU_METHOD_THRESHOLD) {
            String single = emitSource(units, meta, loaderMethodName, options);
            Path cFile = workDir.resolve("kiwi_native.c");
            Files.writeString(cFile, single, StandardCharsets.UTF_8);
            return List.of(cFile);
        }

        RuntimeSlots slots = reserveRuntimeSlots(meta, units);
        Path header = workDir.resolve("kn_runtime.h");
        Files.writeString(header, emitRuntimeHeader(options), StandardCharsets.UTF_8);

        Path runtimeC = workDir.resolve("kn_runtime.c");
        Files.writeString(runtimeC, emitRuntimeSource(meta, slots, false), StandardCharsets.UTF_8);

        int maxTUs = Math.min(Math.max(2, Runtime.getRuntime().availableProcessors()), units.size());
        int perTu = (units.size() + maxTUs - 1) / maxTUs;
        List<Path> cFiles = new ArrayList<>();
        cFiles.add(runtimeC);

        int regCursor = 0;
        int tuIndex = 0;
        for (int start = 0; start < units.size(); start += perTu) {
            int end = Math.min(start + perTu, units.size());
            StringBuilder sb = new StringBuilder(16384);
            sb.append("#include \"kn_runtime.h\"\n\n");
            for (int u = start; u < end; u++) {
                ClassUnit unit = units.get(u);
                for (ClassNativizer.Registration reg : unit.registrations) {
                    sb.append(reg.cSource).append('\n');
                }
            }
            for (int u = start; u < end; u++) {
                ClassUnit unit = units.get(u);
                emitBatchedLoader(sb, unit, loaderMethodName, slots.regMetaIds, regCursor);
                regCursor += unit.registrations.size();
            }
            Path tuFile = workDir.resolve("kn_unit_" + (tuIndex++) + ".c");
            Files.writeString(tuFile, sb.toString(), StandardCharsets.UTF_8);
            cFiles.add(tuFile);
        }
        return cFiles;
    }

    private static final class RuntimeSlots {
        final int boolArrSlot;
        final int boolArrNameId;
        final int oomSlot;
        final int oomNameId;
        final int naseSlot;
        final int naseNameId;
        final int objSlot;
        final int objNameId;
        final int strSlot;
        final int strNameId;
        final int internMidSlot;
        final int internNameId;
        final int internDescId;
        final List<int[]> regMetaIds;

        RuntimeSlots(
                int boolArrSlot, int boolArrNameId,
                int oomSlot, int oomNameId,
                int naseSlot, int naseNameId,
                int objSlot, int objNameId,
                int strSlot, int strNameId,
                int internMidSlot, int internNameId, int internDescId,
                List<int[]> regMetaIds
        ) {
            this.boolArrSlot = boolArrSlot;
            this.boolArrNameId = boolArrNameId;
            this.oomSlot = oomSlot;
            this.oomNameId = oomNameId;
            this.naseSlot = naseSlot;
            this.naseNameId = naseNameId;
            this.objSlot = objSlot;
            this.objNameId = objNameId;
            this.strSlot = strSlot;
            this.strNameId = strNameId;
            this.internMidSlot = internMidSlot;
            this.internNameId = internNameId;
            this.internDescId = internDescId;
            this.regMetaIds = regMetaIds;
        }
    }

    private static RuntimeSlots reserveRuntimeSlots(NativeMetaPool meta, List<ClassUnit> units) {
        int boolArrSlot = meta.classSlot("[Z");
        int boolArrNameId = meta.internString("[Z");
        int oomSlot = meta.classSlot("java/lang/OutOfMemoryError");
        int oomNameId = meta.internString("java/lang/OutOfMemoryError");
        int naseSlot = meta.classSlot("java/lang/NegativeArraySizeException");
        int naseNameId = meta.internString("java/lang/NegativeArraySizeException");
        int objSlot = meta.classSlot("java/lang/Object");
        int objNameId = meta.internString("java/lang/Object");
        int strSlot = meta.classSlot("java/lang/String");
        int strNameId = meta.internString("java/lang/String");
        int internMidSlot = meta.methodSlot("java/lang/String", "intern", "()Ljava/lang/String;", false);
        int internNameId = meta.internString("intern");
        int internDescId = meta.internString("()Ljava/lang/String;");

        List<int[]> regMetaIds = new ArrayList<>();
        for (ClassUnit unit : units) {
            for (ClassNativizer.Registration reg : unit.registrations) {
                regMetaIds.add(new int[]{meta.internString(reg.name), meta.internString(reg.descriptor)});
            }
        }
        return new RuntimeSlots(
                boolArrSlot, boolArrNameId,
                oomSlot, oomNameId,
                naseSlot, naseNameId,
                objSlot, objNameId,
                strSlot, strNameId,
                internMidSlot, internNameId, internDescId,
                regMetaIds
        );
    }

    private static String emitIncludes(Options options) {
        return "#ifdef _WIN32\n"
                + "#define WIN32_LEAN_AND_MEAN\n"
                + "#include <windows.h>\n"
                + "#elif defined(__APPLE__)\n"
                + "#include <sys/types.h>\n"
                + "#include <sys/sysctl.h>\n"
                + "#include <unistd.h>\n"
                + "#elif defined(__linux__)\n"
                + "#include <stdio.h>\n"
                + "#endif\n"
                + "#include <jni.h>\n"
                + "#include <stdint.h>\n"
                + "#include <stdlib.h>\n"
                + "#include <string.h>\n"
                + "#include <math.h>\n"
                + "#include <limits.h>\n\n"
                + "#define KN_ANTI_DEBUG " + (options != null && options.isAntiDebugEnabled() ? "1\n\n" : "0\n\n");
    }

    private static String emitRuntimeHeader(Options options) {
        return "#ifndef KN_RUNTIME_H\n#define KN_RUNTIME_H\n"
                + emitIncludes(options)
                + "extern volatile uint32_t kn_flow_mask;\n"
                + "extern uint64_t kn_rt_load(void);\n"
                + "extern uint64_t kn_sm64(uint64_t x);\n"
                + "extern void kn_wipe(void *ptr, size_t n);\n"
                + "extern char *kn_meta_dec(uint32_t id, char *sbuf, size_t scap, size_t *out_len);\n"
                + "extern void kn_meta_free(char *p, char *sbuf, size_t len);\n"
                + "extern jclass kn_cls(JNIEnv *env, uint32_t slot, uint32_t name_id);\n"
                + "extern jobject kn_pop_ret(JNIEnv *env, jobject ref);\n"
                + "extern void kn_cls_rel(JNIEnv *env, uint32_t slot, jclass cls);\n"
                + "extern jmethodID kn_mid(JNIEnv *env, uint32_t slot, jclass cls, uint32_t name_id, uint32_t desc_id, int is_static);\n"
                + "extern jfieldID kn_fid(JNIEnv *env, uint32_t slot, jclass cls, uint32_t name_id, uint32_t desc_id, int is_static);\n"
                + "extern void kn_throw(JNIEnv *env, uint32_t cls_slot, uint32_t cls_name_id, const char *msg);\n"
                + "extern jfloat kn_f(uint32_t bits);\n"
                + "extern jdouble kn_d(uint64_t bits);\n"
                + "extern jint kn_f2i(jfloat v);\n"
                + "extern jlong kn_f2l(jfloat v);\n"
                + "extern jint kn_d2i(jdouble v);\n"
                + "extern jlong kn_d2l(jdouble v);\n"
                + "extern jint kn_baload(JNIEnv *env, jobject arr, jint idx);\n"
                + "extern void kn_bastore(JNIEnv *env, jobject arr, jint idx, jint val);\n"
                + "extern jstring kn_intern(JNIEnv *env, jstring s);\n"
                + "extern jstring kn_str_dec(JNIEnv *env, const jchar *enc, jsize len, uint64_t key, int intern_str);\n"
                + "extern jobject kn_multianewarray_entry(JNIEnv *env, const char *desc, const jint *dims, int count);\n"
                + "extern void kn_compact_frame(JNIEnv *env, jvalue *locals, const uint8_t *lref, int lcount, jvalue *stk, uint64_t smask, int scount);\n"
                + "extern int kn_reg_batch(JNIEnv *env, jclass clazz, const uint32_t *name_ids, const uint32_t *desc_ids, void *const *fns, int count);\n"
                + "#endif\n";
    }

    private static String emitRuntimeSource(NativeMetaPool meta, RuntimeSlots s, boolean singleTu) {
        String lk = singleTu ? "static " : "";
        StringBuilder out = new StringBuilder(16384);
        if (!singleTu) {
            out.append("#include \"kn_runtime.h\"\n\n");
        }
        out.append(meta.emitC(singleTu));

        out.append(lk).append("jfloat kn_f(uint32_t bits) { jfloat v; memcpy(&v, &bits, sizeof(v)); return v; }\n")
                .append(lk).append("jdouble kn_d(uint64_t bits) { jdouble v; memcpy(&v, &bits, sizeof(v)); return v; }\n")
                .append(lk).append("jint kn_f2i(jfloat v) {\n")
                .append("    if (isnan(v)) return 0;\n")
                .append("    if (v >= 2147483648.0f) return INT32_MAX;\n")
                .append("    if (v <= -2147483648.0f) return INT32_MIN;\n")
                .append("    return (jint)v;\n")
                .append("}\n")
                .append(lk).append("jlong kn_f2l(jfloat v) {\n")
                .append("    if (isnan(v)) return 0LL;\n")
                .append("    if (v >= 9223372036854775808.0f) return INT64_MAX;\n")
                .append("    if (v <= -9223372036854775808.0f) return INT64_MIN;\n")
                .append("    return (jlong)v;\n")
                .append("}\n")
                .append(lk).append("jint kn_d2i(jdouble v) {\n")
                .append("    if (isnan(v)) return 0;\n")
                .append("    if (v >= 2147483647.0) return INT32_MAX;\n")
                .append("    if (v <= -2147483648.0) return INT32_MIN;\n")
                .append("    return (jint)v;\n")
                .append("}\n")
                .append(lk).append("jlong kn_d2l(jdouble v) {\n")
                .append("    if (isnan(v)) return 0LL;\n")
                .append("    if (v >= 9223372036854775808.0) return INT64_MAX;\n")
                .append("    if (v <= -9223372036854775808.0) return INT64_MIN;\n")
                .append("    return (jlong)v;\n")
                .append("}\n")
                .append(lk).append("jint kn_baload(JNIEnv *env, jobject arr, jint idx) {\n")
                .append("    jclass zcls = kn_cls(env, ").append(s.boolArrSlot).append("u, ").append(s.boolArrNameId).append("u);\n")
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
                .append(lk).append("void kn_bastore(JNIEnv *env, jobject arr, jint idx, jint val) {\n")
                .append("    jclass zcls = kn_cls(env, ").append(s.boolArrSlot).append("u, ").append(s.boolArrNameId).append("u);\n")
                .append("    if ((*env)->ExceptionCheck(env)) return;\n")
                .append("    if (zcls != NULL && (*env)->IsInstanceOf(env, arr, zcls)) {\n")
                .append("        jboolean bv = (jboolean)(val & 1);\n")
                .append("        (*env)->SetBooleanArrayRegion(env, (jbooleanArray)arr, idx, 1, &bv);\n")
                .append("        return;\n")
                .append("    }\n")
                .append("    jbyte v = (jbyte)val;\n")
                .append("    (*env)->SetByteArrayRegion(env, (jbyteArray)arr, idx, 1, &v);\n")
                .append("}\n")
                .append(lk).append("jstring kn_intern(JNIEnv *env, jstring str) {\n")
                .append("    if (str == NULL) return NULL;\n")
                .append("    jclass sc = kn_cls(env, ").append(s.strSlot).append("u, ").append(s.strNameId).append("u);\n")
                .append("    if (sc == NULL) return str;\n")
                .append("    jmethodID im = kn_mid(env, ").append(s.internMidSlot).append("u, sc, ")
                .append(s.internNameId).append("u, ").append(s.internDescId).append("u, 0);\n")
                .append("    if (im == NULL) return str;\n")
                .append("    jstring interned = (jstring)(*env)->CallObjectMethod(env, str, im);\n")
                .append("    if ((*env)->ExceptionCheck(env)) { (*env)->DeleteLocalRef(env, str); return NULL; }\n")
                .append("    (*env)->DeleteLocalRef(env, str);\n")
                .append("    return interned;\n")
                .append("}\n")
                .append(lk).append("jstring kn_str_dec(JNIEnv *env, const jchar *enc, jsize len, uint64_t key, int intern_str) {\n")
                .append("    jchar stack_buf[512];\n")
                .append("    jchar *buf = (len <= 512) ? stack_buf : (jchar *)malloc((size_t)len * sizeof(jchar));\n")
                .append("    if (buf == NULL) {\n")
                .append("        kn_throw(env, ").append(s.oomSlot).append("u, ").append(s.oomNameId).append("u, \"\");\n")
                .append("        return NULL;\n")
                .append("    }\n")
                .append("    uint64_t eff_key = key ^ kn_rt_load();\n")
                .append("    for (jsize i = 0; i < len; i++) {\n")
                .append("        uint16_t m = (uint16_t)(kn_sm64(eff_key ^ (uint64_t)i) & 0xFFFFu);\n")
                .append("        buf[i] = (jchar)(enc[i] ^ m);\n")
                .append("    }\n")
                .append("    jstring res = (*env)->NewString(env, buf, len);\n")
                .append("    kn_wipe(buf, (size_t)len * sizeof(jchar));\n")
                .append("    if (buf != stack_buf) free(buf);\n")
                .append("    return (intern_str && res != NULL) ? kn_intern(env, res) : res;\n")
                .append("}\n")
                .append(lk).append("void kn_compact_frame(JNIEnv *env, jvalue *locals, const uint8_t *lref, int lcount, jvalue *stk, uint64_t smask, int scount) {\n")
                .append("    int live = 0;\n")
                .append("    for (int i = 0; i < lcount; i++) if (lref[i] && locals[i].l != NULL) live++;\n")
                .append("    for (int j = 0; j < scount; j++) if (((smask >> j) & 1ULL) && stk[j].l != NULL) live++;\n")
                .append("    if (live == 0) {\n")
                .append("        (*env)->PopLocalFrame(env, NULL);\n")
                .append("        if ((*env)->PushLocalFrame(env, 128) < 0) {\n")
                .append("            (*env)->ExceptionClear(env);\n")
                .append("            (*env)->PushLocalFrame(env, 16);\n")
                .append("            kn_throw(env, ").append(s.oomSlot).append("u, ").append(s.oomNameId).append("u, \"\");\n")
                .append("        }\n")
                .append("        return;\n")
                .append("    }\n")
                .append("    jclass oc = kn_cls(env, ").append(s.objSlot).append("u, ").append(s.objNameId).append("u);\n")
                .append("    if (oc == NULL || (*env)->ExceptionCheck(env)) return;\n")
                .append("    jobjectArray snap = (*env)->NewObjectArray(env, (jsize)live, oc, NULL);\n")
                .append("    if (snap == NULL || (*env)->ExceptionCheck(env)) return;\n")
                .append("    int idx = 0;\n")
                .append("    for (int i = 0; i < lcount; i++) if (lref[i] && locals[i].l != NULL) (*env)->SetObjectArrayElement(env, snap, idx++, locals[i].l);\n")
                .append("    for (int j = 0; j < scount; j++) if (((smask >> j) & 1ULL) && stk[j].l != NULL) (*env)->SetObjectArrayElement(env, snap, idx++, stk[j].l);\n")
                .append("    if ((*env)->ExceptionCheck(env)) { (*env)->DeleteLocalRef(env, snap); return; }\n")
                .append("    jobjectArray gsnap = (jobjectArray)(*env)->NewGlobalRef(env, snap);\n")
                .append("    (*env)->DeleteLocalRef(env, snap);\n")
                .append("    if (gsnap == NULL) return;\n")
                .append("    jint cap = (jint)(live + 128);\n")
                .append("    (*env)->PopLocalFrame(env, NULL);\n")
                .append("    if ((*env)->PushLocalFrame(env, cap) < 0) {\n")
                .append("        (*env)->ExceptionClear(env);\n")
                .append("        (*env)->PushLocalFrame(env, 16);\n")
                .append("        (*env)->DeleteGlobalRef(env, gsnap);\n")
                .append("        kn_throw(env, ").append(s.oomSlot).append("u, ").append(s.oomNameId).append("u, \"\");\n")
                .append("        return;\n")
                .append("    }\n")
                .append("    idx = 0;\n")
                .append("    for (int i = 0; i < lcount; i++) if (lref[i] && locals[i].l != NULL) locals[i].l = (*env)->GetObjectArrayElement(env, gsnap, idx++);\n")
                .append("    for (int j = 0; j < scount; j++) if (((smask >> j) & 1ULL) && stk[j].l != NULL) stk[j].l = (*env)->GetObjectArrayElement(env, gsnap, idx++);\n")
                .append("    (*env)->DeleteGlobalRef(env, gsnap);\n")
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
                .append("                if (nbuf == NULL) { kn_throw(env, ").append(s.oomSlot).append("u, ").append(s.oomNameId).append("u, \"\"); return NULL; }\n")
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
                .append(lk).append("jobject kn_multianewarray_entry(JNIEnv *env, const char *desc, const jint *dims, int count) {\n")
                .append("    for (int i = 0; i < count; i++) {\n")
                .append("        if (dims[i] < 0) {\n")
                .append("            kn_throw(env, ").append(s.naseSlot).append("u, ").append(s.naseNameId).append("u, \"\");\n")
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
                .append("    volatile int dbg = kn_native_debugger_present();\n")
                .append(emitSplitKeySetup(meta))
                .append("    uint64_t rt = _rt_acc ^ ((uint64_t)(uint32_t)dbg * 0x9E3779B97F4A7C15ULL);\n")
                .append("    kn_u64_store(&kn_rt_key, rt);\n")
                .append("    kn_flow_mask = _fm_acc ^ (uint32_t)dbg;\n")
                .append("    return dbg ? JNI_ERR : JNI_VERSION_1_8;\n")
                .append("}\n\n")
                .append("JNIEXPORT void JNICALL JNI_OnUnload(JavaVM *vm, void *reserved) {\n")
                .append("    (void)reserved;\n")
                .append("    JNIEnv *env = NULL;\n")
                .append("    if (vm != NULL && (*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_8) == JNI_OK) {\n")
                .append("        kn_meta_unload(env);\n")
                .append("    }\n")
                .append("}\n\n")
                .append(lk).append("int kn_reg_batch(JNIEnv *env, jclass clazz, const uint32_t *name_ids, const uint32_t *desc_ids, void *const *fns, int count) {\n")
                .append("    if (count <= 0) return 1;\n")
                .append("    JNINativeMethod *ms = (JNINativeMethod *)calloc((size_t)count, sizeof(JNINativeMethod));\n")
                .append("    size_t *nlens = (size_t *)calloc((size_t)count, sizeof(size_t));\n")
                .append("    size_t *dlens = (size_t *)calloc((size_t)count, sizeof(size_t));\n")
                .append("    if (ms == NULL || nlens == NULL || dlens == NULL) { free(ms); free(nlens); free(dlens); return 0; }\n")
                .append("    int decoded = 0;\n")
                .append("    for (int i = 0; i < count; i++) {\n")
                .append("        ms[i].name = kn_meta_dec(name_ids[i], NULL, 0, &nlens[i]);\n")
                .append("        ms[i].signature = kn_meta_dec(desc_ids[i], NULL, 0, &dlens[i]);\n")
                .append("        ms[i].fnPtr = fns[i];\n")
                .append("        if (ms[i].name == NULL || ms[i].signature == NULL) break;\n")
                .append("        decoded++;\n")
                .append("    }\n")
                .append("    int ok = (decoded == count) && ((*env)->RegisterNatives(env, clazz, ms, count) == 0);\n")
                .append("    for (int i = 0; i < count; i++) {\n")
                .append("        if (ms[i].name != NULL) kn_meta_free(ms[i].name, NULL, nlens[i]);\n")
                .append("        if (ms[i].signature != NULL) kn_meta_free(ms[i].signature, NULL, dlens[i]);\n")
                .append("    }\n")
                .append("    free(ms); free(nlens); free(dlens);\n")
                .append("    return ok;\n")
                .append("}\n\n");
        return out.toString();
    }

    private static String emitSplitKeySetup(NativeMetaPool meta) {
        long rtTarget = meta.runtimeXor();
        long s1 = meta.nextKey();
        long s2 = meta.nextKey();
        long mixed = NativeMetaPool.splitMix64(s1 ^ s2);
        long s3 = (rtTarget ^ mixed) - s1;

        int fmTarget = meta.flowMask();
        int f1 = meta.nextInt();
        int f2 = meta.nextInt();
        int f3 = (fmTarget ^ (f1 + f2)) - f1;

        return "    volatile uint64_t _r1 = 0x" + Long.toHexString(s1) + "ULL;\n"
                + "    volatile uint64_t _r2 = 0x" + Long.toHexString(s2) + "ULL;\n"
                + "    volatile uint64_t _r3 = 0x" + Long.toHexString(s3) + "ULL;\n"
                + "    uint64_t _rt_acc = (_r3 + _r1) ^ kn_sm64(_r1 ^ _r2);\n"
                + "    volatile uint32_t _f1 = " + Integer.toUnsignedString(f1) + "u;\n"
                + "    volatile uint32_t _f2 = " + Integer.toUnsignedString(f2) + "u;\n"
                + "    volatile uint32_t _f3 = " + Integer.toUnsignedString(f3) + "u;\n"
                + "    uint32_t _fm_acc = (_f3 + _f1) ^ (_f1 + _f2);\n";
    }

    private static void emitBatchedLoader(
            StringBuilder out,
            ClassUnit unit,
            String loaderMethodName,
            List<int[]> regMetaIds,
            int startCursor
    ) {
        int n = unit.registrations.size();
        out.append("JNIEXPORT void JNICALL ")
                .append(CType.loaderSymbol(unit.internalName, loaderMethodName))
                .append("(JNIEnv *env, jclass clazz) {\n");
        if (n > 0) {
            out.append("    static const uint32_t nids[").append(n).append("] = {");
            for (int i = 0; i < n; i++) {
                if (i > 0) out.append(',');
                out.append(regMetaIds.get(startCursor + i)[0]).append('u');
            }
            out.append("};\n    static const uint32_t dids[").append(n).append("] = {");
            for (int i = 0; i < n; i++) {
                if (i > 0) out.append(',');
                out.append(regMetaIds.get(startCursor + i)[1]).append('u');
            }
            out.append("};\n    void *fns[").append(n).append("] = {");
            for (int i = 0; i < n; i++) {
                if (i > 0) out.append(',');
                out.append("(void *)&").append(unit.registrations.get(i).functionName);
            }
            out.append("};\n    if (!kn_reg_batch(env, clazz, nids, dids, fns, ").append(n)
                    .append(") && !(*env)->ExceptionCheck(env)) {\n")
                    .append("        jclass ule = (*env)->FindClass(env, \"java/lang/UnsatisfiedLinkError\");\n")
                    .append("        if (ule != NULL) { (*env)->ThrowNew(env, ule, \"RegisterNatives failed\"); (*env)->DeleteLocalRef(env, ule); }\n")
                    .append("    }\n");
        }
        out.append("}\n\n");
    }

    public static String emitSource(
            List<ClassUnit> units, NativeMetaPool meta, String loaderMethodName, Options options
    ) {
        RuntimeSlots slots = reserveRuntimeSlots(meta, units);
        StringBuilder out = new StringBuilder(65536);
        out.append(emitIncludes(options));
        out.append(emitRuntimeSource(meta, slots, true));

        for (ClassUnit unit : units) {
            for (ClassNativizer.Registration reg : unit.registrations) {
                out.append(reg.cSource).append('\n');
            }
        }

        int regCursor = 0;
        for (ClassUnit unit : units) {
            emitBatchedLoader(out, unit, loaderMethodName, slots.regMetaIds, regCursor);
            regCursor += unit.registrations.size();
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
