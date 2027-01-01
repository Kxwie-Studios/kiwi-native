package dev.kxwie.studios.kiwinative.pipeline;

import dev.kxwie.studios.kiwinative.translate.CType;
import dev.kxwie.studios.kiwinative.translate.ClassNativizer;
import dev.kxwie.studios.kiwinative.translate.LoaderResources;
import dev.kxwie.studios.kiwinative.translate.NativeMetaPool;
import dev.kxwie.studios.kiwinative.translate.NativeVmTranslator;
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
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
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
        public final int vmMethods;
        public final int hoistedArrays;
        public final int rawPayloadBytes;
        public final int compressedPayloadBytes;
        public final String payloadEntryPath;
        public final String bootMethodName;
        public final String loaderClassPath;
        public final String bindMethodName;
        public final String flagsMethodName;
        public final byte[] rawNativeConcat;

        RewriteSummary(
                int nativizedClasses,
                int nativizedMethods,
                int vmMethods,
                int hoistedArrays,
                int rawPayloadBytes,
                int compressedPayloadBytes,
                String payloadEntryPath,
                String bootMethodName,
                String loaderClassPath,
                String bindMethodName,
                String flagsMethodName,
                byte[] rawNativeConcat
        ) {
            this.nativizedClasses = nativizedClasses;
            this.nativizedMethods = nativizedMethods;
            this.vmMethods = vmMethods;
            this.hoistedArrays = hoistedArrays;
            this.rawPayloadBytes = rawPayloadBytes;
            this.compressedPayloadBytes = compressedPayloadBytes;
            this.payloadEntryPath = payloadEntryPath;
            this.bootMethodName = bootMethodName;
            this.loaderClassPath = loaderClassPath;
            this.bindMethodName = bindMethodName;
            this.flagsMethodName = flagsMethodName;
            this.rawNativeConcat = rawNativeConcat;
        }
    }

    private static final class HandshakeParams {
        final String loaderInternalName;
        final String bootMethodName;
        final String gatePrimMethodName;
        final String gateGenMethodName;
        final long expectedRdataHash;
        final long expectedLoaderHash;
        final long bootToken;
        final long wbSalt0;
        final long wbSalt1;
        final long rtC0;
        final long rtC1;
        final long fmC0;
        final long fmC1;
        final long fnTblSalt;
        final long clsTokSalt;
        final long gwIdSalt;

        HandshakeParams(
                String loaderInternalName,
                String bootMethodName,
                String gatePrimMethodName,
                String gateGenMethodName,
                long expectedRdataHash,
                long expectedLoaderHash,
                long bootToken,
                long gwIdSalt,
                NativeMetaPool meta
        ) {
            this.loaderInternalName = loaderInternalName;
            this.bootMethodName = bootMethodName;
            this.gatePrimMethodName = gatePrimMethodName;
            this.gateGenMethodName = gateGenMethodName;
            this.expectedRdataHash = expectedRdataHash;
            this.expectedLoaderHash = expectedLoaderHash;
            this.bootToken = bootToken;
            this.wbSalt0 = meta.nextKey() | 1L;
            this.wbSalt1 = meta.nextKey() | 1L;
            long wMix = whiteboxMix(meta, expectedRdataHash, expectedLoaderHash, bootToken, this.wbSalt0, this.wbSalt1);
            this.rtC1 = meta.nextKey();
            this.rtC0 = (meta.runtimeXor() - this.rtC1) ^ wMix;
            this.fmC1 = meta.nextKey();
            this.fmC0 = (meta.flowMask() & 0xFFFFFFFFL) ^ (meta.mix64(wMix ^ this.fmC1) & 0xFFFFFFFFL);
            this.fnTblSalt = meta.nextKey() | 1L;
            this.clsTokSalt = meta.nextKey() | 1L;
            this.gwIdSalt = gwIdSalt;
        }
    }

    private Rewriter() {
    }

    public static long whiteboxMix(NativeMetaPool meta, long rdataHash, long loaderHash, long bootToken, long s0, long s1) {
        long a = meta.mix64(rdataHash ^ s0);
        long b = meta.mix64(loaderHash ^ s1);
        long c = meta.mix64(bootToken ^ a ^ b);
        long x = (a * (b | 1L)) ^ Long.rotateLeft(c, 19);
        return meta.mix64(x + (rdataHash ^ loaderHash));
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
        Map<String, byte[]> rawJarEntries = new LinkedHashMap<>();
        try (JarFile jar = new JarFile(input.toFile())) {
            manifest = jar.getManifest();
            for (JarEntry entry : Collections.list(jar.entries())) {
                String name = entry.getName();
                if (entry.isDirectory() || MANIFEST_PATH.equalsIgnoreCase(name) || isSignatureFile(name)) {
                    continue;
                }
                rawJarEntries.put(name, readAll(jar.getInputStream(entry)));
            }
        }

        Set<String> externallyReferencedFields = collectCrossClassFieldRefs(rawJarEntries);

        Map<String, byte[]> entries = new LinkedHashMap<>();
        List<ClassUnit> units = new ArrayList<>();
        Set<String> seenInternalNames = new HashSet<>();
        NativeMetaPool meta = new NativeMetaPool();
        NativeVmTranslator.VmContext vmCtx = new NativeVmTranslator.VmContext(meta);

        String randomTag = String.format(Locale.ROOT, "%08x", meta.nextInt());
        String bootMethodName = "b" + randomTag;
        String payloadEntryPath = "META-INF/." + randomTag + ".dat";
        String loaderPackagePrefix = "r" + randomTag + "/";
        LoaderResources.NamePlan namePlan = LoaderResources.createNamePlan(
                loaderPackagePrefix, bootMethodName, meta.nextKey());
        String loaderInternalName = namePlan.loaderInternalName;

        int classIndex = 0;
        int totalMethods = 0;
        int vmMethods = 0;
        int hoistedArrays = 0;
        long gwIdSalt = meta.nextKey() | 1L;
        int gwIdMask = (int) meta.mix64(meta.runtimeXor() ^ gwIdSalt);
        int[] nextGlobalSlot = new int[]{0};

        for (Map.Entry<String, byte[]> entry : rawJarEntries.entrySet()) {
            String name = entry.getKey();
            byte[] bytes = entry.getValue();
            if (name.endsWith(".class") && !name.startsWith("META-INF/versions/")) {
                ClassNativizer.Result result = ClassNativizer.nativize(
                        name, bytes, classIndex++, config, meta,
                        loaderInternalName, namePlan.bindMethodName,
                        namePlan.gatePrimMethodName, namePlan.gateGenMethodName,
                        nextGlobalSlot, gwIdMask,
                        vmCtx, externallyReferencedFields);
                if (result.nativized() && result.internalName != null && seenInternalNames.add(result.internalName)) {
                    entries.put(name, result.bytes);
                    Log.debug("Nativized <" + result.internalName + "> (" + result.registrations.size() + " method(s))");
                    units.add(new ClassUnit(result.internalName, result.bindToken, result.registrations));
                    totalMethods += result.registrations.size();
                    hoistedArrays += result.hoistedArrays;
                    for (ClassNativizer.Registration r : result.registrations) {
                        if (r.vmEncoded) vmMethods++;
                    }
                } else {
                    entries.put(name, bytes);
                }
                continue;
            }
            entries.put(name, bytes);
        }

        if (units.isEmpty()) {
            Log.warn("No eligible methods matched configuration; copying input JAR without native payload.");
            repackage(output, entries, null, null, manifest);
            return new RewriteSummary(0, 0, 0, 0, 0, 0, null, bootMethodName, null, namePlan.bindMethodName, namePlan.flagsMethodName, new byte[0]);
        }

        int embeddedFlags = (config.options().isAntiDebugEnabled() ? 1 : 0)
                | (config.options().isNativeIntegrityEnabled() ? 2 : 0);
        long payloadKey0 = meta.nextKey();
        long payloadKey1 = meta.nextKey();
        long payloadNonce = meta.nextKey();
        long layoutKey0 = meta.nextKey();
        long layoutKey1 = meta.nextKey();
        long bootToken = meta.nextKey() | 1L;
        long streamWeyl = meta.nextKey() | 1L;
        long streamMul1 = meta.nextKey() | 1L;
        long streamMul2 = meta.nextKey() | 1L;

        LoaderResources.PreparedCore preparedCore = LoaderResources.prepareCore(
                embeddedFlags,
                payloadEntryPath,
                namePlan,
                payloadKey0,
                payloadKey1,
                payloadNonce,
                layoutKey0,
                layoutKey1,
                bootToken,
                streamWeyl,
                streamMul1,
                streamMul2
        );
        long expectedLoaderHash = meta.hashBytesWithPool(preparedCore.loaderClassBytes);

        RuntimeSlots slots = reserveRuntimeSlots(meta, units, namePlan.gatePrimMethodName, namePlan.gateGenMethodName);
        meta.reserveInternalStrings();
        if (vmCtx.hasMethods()) {
            vmCtx.reserveRuntimeMeta();
        }
        long expectedRdataHash = meta.computeRdataHash(vmCtx.codeWordsArray());
        HandshakeParams handshake = new HandshakeParams(
                loaderInternalName,
                bootMethodName,
                namePlan.gatePrimMethodName,
                namePlan.gateGenMethodName,
                expectedRdataHash,
                expectedLoaderHash,
                bootToken,
                gwIdSalt,
                meta
        );

        List<Path> cFiles = writeCompilationUnits(workDir, units, meta, vmCtx, slots, handshake, config.options(), totalMethods);
        if (meta.computeRdataHash(vmCtx.codeWordsArray()) != expectedRdataHash) {
            throw new IllegalStateException("Metadata pool mutated after runtime hash derivation");
        }
        long totalCBytes = 0L;
        for (Path cf : cFiles) {
            totalCBytes += Files.size(cf);
        }
        Log.info("Generated " + cFiles.size() + " C translation unit(s) (" + kib(totalCBytes) + ") for "
                + totalMethods + " method(s) (" + vmMethods + " VM, " + hoistedArrays + " hoisted arrays) across "
                + units.size() + " class(es)");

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
        long nameTag = LoaderResources.computeNameTag(
                namePlan.loaderInternalName.replace('/', '.'),
                streamWeyl, streamMul1, streamMul2
        );
        long bindTag = nameTag ^ preparedCore.siblingTag;
        byte[] encryptedPayload = LoaderResources.encryptPayload(
                compressed, payloadKey0 ^ bindTag, payloadKey1, payloadNonce,
                streamWeyl, streamMul1, streamMul2
        );
        Log.info(String.format(Locale.US, "Compressed & encrypted native payload: %s -> %s (%.1f%%)",
                kib(rawConcat.length), kib(encryptedPayload.length),
                (100.0 * encryptedPayload.length) / Math.max(1, rawConcat.length)));

        entries.putAll(preparedCore.classes);
        entries.putAll(LoaderResources.buildLayout(
                layout.toString(), layoutKey0 ^ bindTag, layoutKey1, namePlan,
                streamWeyl, streamMul1, streamMul2
        ));

        repackage(output, entries, payloadEntryPath, encryptedPayload, manifest);
        return new RewriteSummary(
                units.size(),
                totalMethods,
                vmMethods,
                hoistedArrays,
                rawConcat.length,
                encryptedPayload.length,
                payloadEntryPath,
                bootMethodName,
                preparedCore.loaderClassPath,
                namePlan.bindMethodName,
                namePlan.flagsMethodName,
                rawConcat
        );
    }

    private static Set<String> collectCrossClassFieldRefs(Map<String, byte[]> jarEntries) {
        Set<String> external = new HashSet<>();
        for (Map.Entry<String, byte[]> entry : jarEntries.entrySet()) {
            String name = entry.getKey();
            if (!name.endsWith(".class") || name.startsWith("META-INF/versions/")) {
                continue;
            }
            try {
                ClassReader cr = new ClassReader(entry.getValue());
                String currentOwner = cr.getClassName();
                cr.accept(new ClassVisitor(Opcodes.ASM9) {
                    @Override
                    public MethodVisitor visitMethod(int access, String mName, String desc, String sig, String[] ex) {
                        return new MethodVisitor(Opcodes.ASM9) {
                            @Override
                            public void visitFieldInsn(int opcode, String owner, String fName, String fDesc) {
                                if (!currentOwner.equals(owner)) {
                                    external.add(owner + "." + fName + ":" + fDesc);
                                }
                            }
                        };
                    }
                }, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
            } catch (RuntimeException ignored) {
            }
        }
        return external;
    }

    private static List<Path> writeCompilationUnits(
            Path workDir,
            List<ClassUnit> units,
            NativeMetaPool meta,
            NativeVmTranslator.VmContext vmCtx,
            RuntimeSlots slots,
            HandshakeParams handshake,
            Options options,
            int totalMethods
    ) throws IOException {
        boolean forceMultiTu = options != null && options.llvmPlugin() != null && !units.isEmpty();
        if (!forceMultiTu && (units.size() <= 1 || totalMethods <= MULTI_TU_METHOD_THRESHOLD)) {
            String single = emitSingleTuSource(units, meta, vmCtx, slots, handshake, options);
            Path cFile = workDir.resolve("kiwi_native.c");
            Files.writeString(cFile, single, StandardCharsets.UTF_8);
            return List.of(cFile);
        }

        List<int[]> tuRanges = new ArrayList<>();
        if (forceMultiTu) {
            int maxBytesPerTu = 131072;
            int start = 0;
            long curBytes = 0L;
            for (int u = 0; u < units.size(); u++) {
                long uBytes = 0L;
                for (ClassNativizer.Registration reg : units.get(u).registrations) {
                    uBytes += reg.cSource.length();
                }
                if (u > start && (curBytes >= maxBytesPerTu || uBytes >= maxBytesPerTu)) {
                    tuRanges.add(new int[]{start, u});
                    start = u;
                    curBytes = 0L;
                }
                curBytes += uBytes;
            }
            if (start < units.size()) {
                tuRanges.add(new int[]{start, units.size()});
            }
        } else {
            int maxTUs = Math.min(Math.max(1, Runtime.getRuntime().availableProcessors()), units.size());
            int perTu = (units.size() + maxTUs - 1) / maxTUs;
            for (int start = 0; start < units.size(); start += perTu) {
                tuRanges.add(new int[]{start, Math.min(start + perTu, units.size())});
            }
        }

        Path header = workDir.resolve("kn_runtime.h");
        Files.writeString(header, emitRuntimeHeader(meta, vmCtx, options, tuRanges.size()), StandardCharsets.UTF_8);

        Path runtimeC = workDir.resolve("kn_runtime.c");
        Files.writeString(
                runtimeC,
                emitRuntimeSource(meta, vmCtx, slots, units, handshake, options, false, tuRanges.size()),
                StandardCharsets.UTF_8
        );

        List<Path> cFiles = new ArrayList<>();
        cFiles.add(runtimeC);

        int fnBase = 0;
        for (int tu = 0; tu < tuRanges.size(); tu++) {
            int start = tuRanges.get(tu)[0];
            int end = tuRanges.get(tu)[1];
            StringBuilder sb = new StringBuilder(16384);
            sb.append("#include \"kn_runtime.h\"\n\n");
            for (int u = start; u < end; u++) {
                for (ClassNativizer.Registration reg : units.get(u).registrations) {
                    sb.append(reg.cSource).append('\n');
                    sb.append(emitGatewayAdapterC(reg));
                }
            }
            sb.append("void kn_tu_init_").append(tu)
                    .append("(uintptr_t anchor, uint64_t rt, intptr_t *rel_table, uint64_t salt) {\n");
            int idx = fnBase;
            String idxMulHex = Long.toHexString(meta.idxMul());
            for (int u = start; u < end; u++) {
                for (ClassNativizer.Registration reg : units.get(u).registrations) {
                    sb.append("    rel_table[").append(idx).append("] = (intptr_t)((kn_fn_addr((kn_generic_fn)kn_gw_")
                            .append(reg.globalSlot).append(") - anchor) ^ (uintptr_t)kn_sm64(rt ^ (")
                            .append(idx).append("ULL * 0x").append(idxMulHex).append("ULL) ^ salt));\n");
                    idx++;
                }
            }
            sb.append("}\n");
            fnBase = idx;
            Path tuFile = workDir.resolve("kn_unit_" + tu + ".c");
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
        final int longClsSlot;
        final int longClsNameId;
        final int longValMidSlot;
        final int longValNameId;
        final int longValDescId;
        final int gatePrimNameId;
        final int gatePrimDescId;
        final int gateGenNameId;
        final int gateGenDescId;
        final int[] clsSlots;
        final int[] clsNameIds;

        RuntimeSlots(
                int boolArrSlot, int boolArrNameId,
                int oomSlot, int oomNameId,
                int naseSlot, int naseNameId,
                int objSlot, int objNameId,
                int strSlot, int strNameId,
                int internMidSlot, int internNameId, int internDescId,
                int longClsSlot, int longClsNameId,
                int longValMidSlot, int longValNameId, int longValDescId,
                int gatePrimNameId, int gatePrimDescId,
                int gateGenNameId, int gateGenDescId,
                int[] clsSlots, int[] clsNameIds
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
            this.longClsSlot = longClsSlot;
            this.longClsNameId = longClsNameId;
            this.longValMidSlot = longValMidSlot;
            this.longValNameId = longValNameId;
            this.longValDescId = longValDescId;
            this.gatePrimNameId = gatePrimNameId;
            this.gatePrimDescId = gatePrimDescId;
            this.gateGenNameId = gateGenNameId;
            this.gateGenDescId = gateGenDescId;
            this.clsSlots = clsSlots;
            this.clsNameIds = clsNameIds;
        }
    }

    private static RuntimeSlots reserveRuntimeSlots(
            NativeMetaPool meta, List<ClassUnit> units, String gatePrimName, String gateGenName
    ) {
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
        int longClsSlot = meta.classSlot("java/lang/Long");
        int longClsNameId = meta.internString("java/lang/Long");
        int longValMidSlot = meta.methodSlot("java/lang/Long", "valueOf", "(J)Ljava/lang/Long;", true);
        int longValNameId = meta.internString("valueOf");
        int longValDescId = meta.internString("(J)Ljava/lang/Long;");
        int gatePrimNameId = meta.internString(gatePrimName);
        int gatePrimDescId = meta.internString("(IJJ)J");
        int gateGenNameId = meta.internString(gateGenName);
        int gateGenDescId = meta.internString("(I[J[Ljava/lang/Object;)Ljava/lang/Object;");

        int[] clsSlots = new int[units.size()];
        int[] clsNameIds = new int[units.size()];
        for (int i = 0; i < units.size(); i++) {
            clsSlots[i] = meta.classSlot(units.get(i).internalName);
            clsNameIds[i] = meta.internString(units.get(i).internalName);
        }
        return new RuntimeSlots(
                boolArrSlot, boolArrNameId,
                oomSlot, oomNameId,
                naseSlot, naseNameId,
                objSlot, objNameId,
                strSlot, strNameId,
                internMidSlot, internNameId, internDescId,
                longClsSlot, longClsNameId,
                longValMidSlot, longValNameId, longValDescId,
                gatePrimNameId, gatePrimDescId,
                gateGenNameId, gateGenDescId,
                clsSlots, clsNameIds
        );
    }

    private static String emitIncludes(Options options) {
        boolean hasLlvm = options != null && options.llvmPlugin() != null;
        return "#ifdef _WIN32\n"
                + "#define WIN32_LEAN_AND_MEAN\n"
                + "#include <windows.h>\n"
                + "#elif defined(__APPLE__)\n"
                + "#include <sys/types.h>\n"
                + "#include <sys/sysctl.h>\n"
                + "#include <mach-o/dyld.h>\n"
                + "#include <unistd.h>\n"
                + "#elif defined(__linux__)\n"
                + "#include <stdio.h>\n"
                + "#endif\n"
                + "#include <jni.h>\n"
                + "#include <stddef.h>\n"
                + "#include <stdint.h>\n"
                + "#include <stdlib.h>\n"
                + "#include <string.h>\n"
                + "#include <math.h>\n"
                + "#include <limits.h>\n\n"
                + "#if defined(__clang__) || defined(__GNUC__)\n#define KN_NOINLINE __attribute__((noinline))\n#elif defined(_MSC_VER)\n#define KN_NOINLINE __declspec(noinline)\n#else\n#define KN_NOINLINE\n#endif\n"
                + "#define KN_ANTI_DEBUG " + (options != null && options.isAntiDebugEnabled() ? "1\n" : "0\n")
                + (hasLlvm
                        ? "#if defined(__clang__)\n#define KN_OBF_ATTR __attribute__((annotate(\"kiwi_obf\")))\n#else\n#define KN_OBF_ATTR\n#endif\n\n"
                        : "#define KN_OBF_ATTR\n\n");
    }

    private static String emitRuntimeHeader(
            NativeMetaPool meta, NativeVmTranslator.VmContext vmCtx, Options options, int tuCount
    ) {
        StringBuilder out = new StringBuilder(4096);
        out.append("#ifndef KN_RUNTIME_H\n#define KN_RUNTIME_H\n")
                .append(emitIncludes(options))
                .append("extern volatile uint64_t kn_rt_shares[64];\n")
                .append("extern volatile uint32_t kn_flow_mask;\n")
                .append("extern const uint8_t kn_wb_xor[256];\n")
                .append("extern const uint8_t kn_wb_and[256];\n")
                .append("extern const uint8_t kn_wb_or[256];\n")
                .append("extern const uint8_t kn_wb_add[512];\n")
                .append("extern const uint8_t kn_sbox_s0[256];\n")
                .append("extern const uint8_t kn_sbox_s1[256];\n")
                .append("extern uint64_t kn_rt_load(void);\n")
                .append("extern uint64_t kn_sm64(uint64_t x);\n")
                .append("extern void kn_wipe(void *ptr, size_t n);\n")
                .append("extern void kn_probe_checkpoint(void);\n")
                .append("extern char *kn_meta_dec(uint32_t id, char *sbuf, size_t scap, size_t *out_len);\n")
                .append("extern void kn_meta_free(char *p, char *sbuf, size_t len);\n")
                .append("extern jclass kn_cls(JNIEnv *env, uint32_t slot, uint32_t name_id);\n")
                .append("extern jobject kn_pop_ret(JNIEnv *env, jobject ref);\n")
                .append("extern void kn_cls_rel(JNIEnv *env, uint32_t slot, jclass cls);\n")
                .append("extern jmethodID kn_mid(JNIEnv *env, uint32_t slot, jclass cls, uint32_t name_id, uint32_t desc_id, int is_static);\n")
                .append("extern jfieldID kn_fid(JNIEnv *env, uint32_t slot, jclass cls, uint32_t name_id, uint32_t desc_id, int is_static);\n")
                .append("extern void kn_throw(JNIEnv *env, uint32_t cls_slot, uint32_t cls_name_id, const char *msg);\n")
                .append("extern void kn_throw_id(JNIEnv *env, uint32_t cls_slot, uint32_t cls_name_id, uint32_t msg_id);\n")
                .append("extern jint kn_hoist_len(uint32_t arr_id);\n")
                .append("extern jint kn_hoist_i32(JNIEnv *env, uint32_t arr_id, jint idx);\n")
                .append("extern jint kn_hoist_i8(JNIEnv *env, uint32_t arr_id, jint idx);\n")
                .append("extern jfloat kn_f(uint32_t bits);\n")
                .append("extern jdouble kn_d(uint64_t bits);\n")
                .append("extern jint kn_f2i(jfloat v);\n")
                .append("extern jlong kn_f2l(jfloat v);\n")
                .append("extern jint kn_d2i(jdouble v);\n")
                .append("extern jlong kn_d2l(jdouble v);\n")
                .append("extern jint kn_baload(JNIEnv *env, jobject arr, jint idx);\n")
                .append("extern void kn_bastore(JNIEnv *env, jobject arr, jint idx, jint val);\n")
                .append("extern jstring kn_intern(JNIEnv *env, jstring s);\n")
                .append("extern jobject kn_box_long(JNIEnv *env, jlong v);\n")
                .append("extern jstring kn_str_dec(JNIEnv *env, const jchar *enc, jsize len, uint64_t key, int intern_str);\n")
                .append("extern jobject kn_multianewarray_entry(JNIEnv *env, const char *desc, const jint *dims, int count);\n")
                .append("extern void kn_compact_frame(JNIEnv *env, jvalue *locals, const uint8_t *lref, int lcount, jvalue *stk, uint64_t smask, int scount);\n");
        if (vmCtx != null && vmCtx.hasMethods()) {
            out.append("extern jvalue kn_vm_run(JNIEnv *env, jvalue *regs, uint64_t *reg_k, uint8_t *is_ref, uint32_t reg_count, uint32_t local_count, uint32_t method_id);\n");
        }
        out.append(meta.emitInlineHelpers(false));
        for (int i = 0; i < tuCount; i++) {
            out.append("extern void kn_tu_init_").append(i)
                    .append("(uintptr_t anchor, uint64_t rt, intptr_t *rel_table, uint64_t salt);\n");
        }
        out.append("#endif\n");
        return out.toString();
    }

    private static String emitRuntimeSource(
            NativeMetaPool meta,
            NativeVmTranslator.VmContext vmCtx,
            RuntimeSlots s,
            List<ClassUnit> units,
            HandshakeParams hs,
            Options options,
            boolean singleTu,
            int tuCount
    ) {
        String lk = singleTu ? "static " : "";
        StringBuilder out = new StringBuilder(24576);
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
                .append(lk).append("jobject kn_box_long(JNIEnv *env, jlong v) {\n")
                .append("    if ((*env)->ExceptionCheck(env)) return NULL;\n")
                .append("    jclass lc = kn_cls(env, ").append(s.longClsSlot).append("u, ").append(s.longClsNameId).append("u);\n")
                .append("    if (lc == NULL) return NULL;\n")
                .append("    jmethodID lm = kn_mid(env, ").append(s.longValMidSlot).append("u, lc, ")
                .append(s.longValNameId).append("u, ").append(s.longValDescId).append("u, 1);\n")
                .append("    if (lm == NULL) return NULL;\n")
                .append("    return (*env)->CallStaticObjectMethod(env, lc, lm, v);\n")
                .append("}\n")
                .append(lk).append("jstring kn_str_dec(JNIEnv *env, const jchar *enc, jsize len, uint64_t key, int intern_str) {\n")
                .append("    jchar stack_buf[512];\n")
                .append("    jchar *buf = (len <= 512) ? stack_buf : (jchar *)malloc((size_t)len * sizeof(jchar));\n")
                .append("    if (buf == NULL) {\n")
                .append("        kn_throw_id(env, ").append(s.oomSlot).append("u, ").append(s.oomNameId).append("u, 0xFFFFFFFFu);\n")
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
                .append("            kn_throw_id(env, ").append(s.oomSlot).append("u, ").append(s.oomNameId).append("u, 0xFFFFFFFFu);\n")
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
                .append("        kn_throw_id(env, ").append(s.oomSlot).append("u, ").append(s.oomNameId).append("u, 0xFFFFFFFFu);\n")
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
                .append("                if (nbuf == NULL) { kn_throw_id(env, ").append(s.oomSlot).append("u, ").append(s.oomNameId).append("u, 0xFFFFFFFFu); return NULL; }\n")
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
                .append("            kn_throw_id(env, ").append(s.naseSlot).append("u, ").append(s.naseNameId).append("u, 0xFFFFFFFFu);\n")
                .append("            return NULL;\n")
                .append("        }\n")
                .append("    }\n")
                .append("    return kn_multianewarray(env, desc, dims, count);\n")
                .append("}\n\n");

        if (vmCtx != null) {
            out.append(vmCtx.emitVmRuntime(singleTu, options == null || options.isStringObfuscationEnabled()));
        } else {
            out.append("#define KN_VM_CODE_LEN 0u\n")
                    .append("static const uint32_t kn_vm_code[1] = {0u};\n")
                    .append("static void kn_vm_init(uint64_t rt) { (void)rt; }\n\n");
        }

        if (!singleTu) {
            emitBootstrapAndRegistry(out, meta, s, units, hs, false, tuCount);
        }
        return out.toString();
    }

    private static String emitGatewayAdapterC(ClassNativizer.Registration reg) {
        Type[] args = Type.getArgumentTypes(reg.descriptor);
        Type ret = Type.getReturnType(reg.descriptor);
        String retDesc = ret.getDescriptor();
        StringBuilder sb = new StringBuilder(384);
        if (reg.primGateway) {
            sb.append("static jlong JNICALL kn_gw_").append(reg.globalSlot)
                    .append("(JNIEnv *env, jclass ownerCls, jlong a0, jlong a1) {\n")
                    .append("    (void)a0; (void)a1;\n");
            StringBuilder call = new StringBuilder();
            call.append(reg.functionName).append("(env, ownerCls");
            for (int i = 0; i < args.length; i++) {
                String av = (i == 0) ? "a0" : "a1";
                char c = args[i].getDescriptor().charAt(0);
                call.append(", ");
                if (c == 'J') {
                    call.append(av);
                } else if (c == 'Z') {
                    call.append("(jboolean)((uint32_t)").append(av).append(" & 1u)");
                } else {
                    call.append('(').append(CType.declare(args[i].getDescriptor())).append(")(jint)(uint32_t)").append(av);
                }
            }
            call.append(')');
            char rc = retDesc.charAt(0);
            if (rc == 'V') {
                sb.append("    ").append(call).append(";\n    return 0LL;\n");
            } else if (rc == 'Z') {
                sb.append("    return (jlong)(").append(call).append(" ? 1 : 0);\n");
            } else {
                sb.append("    return (jlong)").append(call).append(";\n");
            }
            sb.append("}\n\n");
            return sb.toString();
        }

        sb.append("static jobject JNICALL kn_gw_").append(reg.globalSlot)
                .append("(JNIEnv *env, jclass ownerCls, jlongArray prims, jobjectArray refs) {\n")
                .append("    (void)ownerCls; (void)prims; (void)refs;\n")
                .append("    if ((*env)->PushLocalFrame(env, 32) < 0) return NULL;\n");
        int primCount = 0;
        for (Type a : args) {
            if (a.getSort() != Type.OBJECT && a.getSort() != Type.ARRAY) {
                primCount++;
            }
        }
        if (primCount > 0) {
            sb.append("    jlong _p[").append(primCount).append("];\n")
                    .append("    (*env)->GetLongArrayRegion(env, prims, 0, ").append(primCount).append(", _p);\n")
                    .append("    if ((*env)->ExceptionCheck(env)) { (*env)->PopLocalFrame(env, NULL); return NULL; }\n");
        }
        int rIdx = 0;
        if (!reg.isStatic) {
            sb.append("    jobject _self = (*env)->GetObjectArrayElement(env, refs, 0);\n");
            rIdx = 1;
        }
        int pIdx = 0;
        StringBuilder call = new StringBuilder();
        call.append(reg.functionName).append("(env, ").append(reg.isStatic ? "ownerCls" : "_self");
        for (int i = 0; i < args.length; i++) {
            String ad = args[i].getDescriptor();
            int s = args[i].getSort();
            call.append(", ");
            if (s == Type.OBJECT || s == Type.ARRAY) {
                sb.append("    jobject _r").append(i).append(" = (*env)->GetObjectArrayElement(env, refs, ").append(rIdx++).append(");\n");
                call.append('(').append(CType.declare(ad)).append(")_r").append(i);
            } else if (s == Type.LONG) {
                call.append("_p[").append(pIdx++).append(']');
            } else if (s == Type.FLOAT) {
                call.append("kn_f((uint32_t)(uint64_t)_p[").append(pIdx++).append("])");
            } else if (s == Type.DOUBLE) {
                call.append("kn_d((uint64_t)_p[").append(pIdx++).append("])");
            } else if (s == Type.BOOLEAN) {
                call.append("(jboolean)((uint32_t)_p[").append(pIdx++).append("] & 1u)");
            } else {
                call.append('(').append(CType.declare(ad)).append(")(jint)(uint32_t)_p[").append(pIdx++).append(']');
            }
        }
        call.append(')');

        int rs = ret.getSort();
        if (rs == Type.VOID) {
            sb.append("    ").append(call).append(";\n")
                    .append("    (*env)->PopLocalFrame(env, NULL);\n")
                    .append("    return NULL;\n");
        } else if (rs == Type.OBJECT || rs == Type.ARRAY) {
            sb.append("    jobject _rv = (jobject)").append(call).append(";\n")
                    .append("    if ((*env)->ExceptionCheck(env)) { (*env)->PopLocalFrame(env, NULL); return NULL; }\n")
                    .append("    return (*env)->PopLocalFrame(env, _rv);\n");
        } else {
            sb.append("    ").append(CType.declare(retDesc)).append(" _rv = ").append(call).append(";\n")
                    .append("    if ((*env)->ExceptionCheck(env)) { (*env)->PopLocalFrame(env, NULL); return NULL; }\n");
            if (rs == Type.FLOAT) {
                sb.append("    uint32_t _fb = 0u; memcpy(&_fb, &_rv, 4); jlong _lv = (jlong)(uint64_t)_fb;\n");
            } else if (rs == Type.DOUBLE) {
                sb.append("    uint64_t _db = 0ULL; memcpy(&_db, &_rv, 8); jlong _lv = (jlong)_db;\n");
            } else if (rs == Type.BOOLEAN) {
                sb.append("    jlong _lv = _rv ? 1LL : 0LL;\n");
            } else {
                sb.append("    jlong _lv = (jlong)_rv;\n");
            }
            sb.append("    jobject _bx = kn_box_long(env, _lv);\n")
                    .append("    return (*env)->PopLocalFrame(env, _bx);\n");
        }
        sb.append("}\n\n");
        return sb.toString();
    }

    private static void emitBootstrapAndRegistry(
            StringBuilder out,
            NativeMetaPool meta,
            RuntimeSlots s,
            List<ClassUnit> units,
            HandshakeParams hs,
            boolean singleTu,
            int tuCount
    ) {
        int totalFns = 0;
        for (ClassUnit unit : units) {
            totalFns += unit.registrations.size();
        }
        int clsCount = units.size();

        out.append("static void JNICALL kn_fn_anchor(void) { kn_rt_shares[0] ^= 0ULL; }\n")
                .append("#define KN_TOTAL_FNS ").append(totalFns).append("u\n")
                .append("static intptr_t kn_fn_rel[").append(Math.max(1, totalFns)).append("];\n")
                .append("static const uint32_t kn_fn_cls[").append(Math.max(1, totalFns)).append("] = {");
        if (totalFns == 0) {
            out.append("0u");
        } else {
            int k = 0;
            for (int c = 0; c < units.size(); c++) {
                for (int j = 0; j < units.get(c).registrations.size(); j++) {
                    if (k++ > 0) out.append(',');
                    out.append(c).append('u');
                }
            }
        }
        out.append("};\n")
                .append("static const uint8_t kn_fn_prim[").append(Math.max(1, totalFns)).append("] = {");
        if (totalFns == 0) {
            out.append("0u");
        } else {
            int k = 0;
            for (ClassUnit unit : units) {
                for (ClassNativizer.Registration reg : unit.registrations) {
                    if (k++ > 0) out.append(',');
                    out.append(reg.primGateway ? "1u" : "0u");
                }
            }
        }
        out.append("};\n")
                .append("static const uint32_t kn_gw_nids[2] = {").append(s.gatePrimNameId).append("u, ")
                .append(s.gateGenNameId).append("u};\n")
                .append("static const uint32_t kn_gw_dids[2] = {").append(s.gatePrimDescId).append("u, ")
                .append(s.gateGenDescId).append("u};\n")
                .append("typedef struct { uint64_t enc_token; uint32_t cls_slot; uint32_t cls_nid; } KnClsEntry;\n")
                .append("#define KN_CLS_COUNT ").append(clsCount).append("u\n")
                .append("static jclass kn_cls_refs[").append(Math.max(1, clsCount)).append("];\n")
                .append("static const KnClsEntry kn_cls_tbl[").append(Math.max(1, clsCount)).append("] = {\n");
        if (clsCount == 0) {
            out.append("    {0ULL, 0u, 0u}\n");
        } else {
            long tokMask = meta.mix64(meta.runtimeXor() ^ hs.clsTokSalt);
            for (int c = 0; c < units.size(); c++) {
                long encTok = units.get(c).bindToken ^ tokMask;
                out.append("    {0x").append(Long.toHexString(encTok)).append("ULL, ")
                        .append(s.clsSlots[c]).append("u, ").append(s.clsNameIds[c]).append("u},\n");
            }
        }
        out.append("};\n\n");

        String idxMulHex = Long.toHexString(meta.idxMul());
        out.append("static KN_NOINLINE void kn_fn_init(uint64_t rt) {\n")
                .append("    uintptr_t anchor = kn_fn_addr((kn_generic_fn)kn_fn_anchor);\n")
                .append("    const uint64_t salt = 0x").append(Long.toHexString(hs.fnTblSalt)).append("ULL;\n")
                .append("    (void)anchor; (void)rt; (void)salt;\n");
        if (singleTu) {
            int idx = 0;
            for (ClassUnit unit : units) {
                for (ClassNativizer.Registration reg : unit.registrations) {
                    out.append("    kn_fn_rel[").append(idx).append("] = (intptr_t)((kn_fn_addr((kn_generic_fn)kn_gw_")
                            .append(reg.globalSlot).append(") - anchor) ^ (uintptr_t)kn_sm64(rt ^ (")
                            .append(idx).append("ULL * 0x").append(idxMulHex).append("ULL) ^ salt));\n");
                    idx++;
                }
            }
        } else {
            for (int i = 0; i < tuCount; i++) {
                out.append("    kn_tu_init_").append(i).append("(anchor, rt, kn_fn_rel, salt);\n");
            }
        }
        out.append("}\n\n");

        out.append("static uint32_t kn_check_jni_table(JNIEnv *env) {\n")
                .append("#if KN_ANTI_DEBUG && defined(_WIN32)\n")
                .append("    if (env == NULL || *env == NULL) return 0x80u;\n")
                .append("    HMODULE m0 = NULL, m1 = NULL, m2 = NULL;\n")
                .append("    if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCSTR)(uintptr_t)(*env)->RegisterNatives, &m0)) return 0x80u;\n")
                .append("    if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCSTR)(uintptr_t)(*env)->FindClass, &m1)) return 0x80u;\n")
                .append("    if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCSTR)(uintptr_t)(*env)->GetMethodID, &m2)) return 0x80u;\n")
                .append("    if (m0 == NULL || m0 != m1 || m0 != m2) return 0x80u;\n")
                .append("#else\n")
                .append("    (void)env;\n")
                .append("#endif\n")
                .append("    return 0u;\n")
                .append("}\n\n");

        out.append("typedef jlong (JNICALL *kn_gwp_fn)(JNIEnv *, jclass, jlong, jlong);\n")
                .append("typedef jobject (JNICALL *kn_gwg_fn)(JNIEnv *, jclass, jlongArray, jobjectArray);\n")
                .append("static jlong JNICALL kn_gate_prim(JNIEnv *env, jclass loaderCls, jint encSlot, jlong a0, jlong a1) {\n")
                .append("    (void)loaderCls;\n")
                .append("    uint64_t rt = kn_rt_load();\n")
                .append("    uint32_t idx = (uint32_t)encSlot ^ (uint32_t)kn_sm64(rt ^ 0x")
                .append(Long.toHexString(hs.gwIdSalt)).append("ULL);\n")
                .append("    if (idx >= KN_TOTAL_FNS || kn_fn_prim[idx] != 1u) {\n")
                .append("        if (!(*env)->ExceptionCheck(env)) kn_throw_id(env, ")
                .append(meta.uleSlot()).append("u, ").append(meta.uleNameId()).append("u, ")
                .append(meta.regFailMsgId()).append("u);\n")
                .append("        return 0LL;\n")
                .append("    }\n")
                .append("    uint32_t ci = kn_fn_cls[idx];\n")
                .append("    jclass ownerCls = kn_cls_refs[ci];\n")
                .append("    if (ownerCls == NULL) ownerCls = kn_cls(env, kn_cls_tbl[ci].cls_slot, kn_cls_tbl[ci].cls_nid);\n")
                .append("    uintptr_t anchor = kn_fn_addr((kn_generic_fn)kn_fn_anchor);\n")
                .append("    uintptr_t mask = (uintptr_t)kn_sm64(rt ^ ((uint64_t)idx * 0x").append(idxMulHex)
                .append("ULL) ^ 0x").append(Long.toHexString(hs.fnTblSalt)).append("ULL);\n")
                .append("    uintptr_t faddr = anchor + (((uintptr_t)kn_fn_rel[idx]) ^ mask);\n")
                .append("    kn_gwp_fn fn = (kn_gwp_fn)kn_addr_ptr(faddr);\n")
                .append("    return fn(env, ownerCls, a0, a1);\n")
                .append("}\n\n")
                .append("static jobject JNICALL kn_gate_gen(JNIEnv *env, jclass loaderCls, jint encSlot, jlongArray prims, jobjectArray refs) {\n")
                .append("    (void)loaderCls;\n")
                .append("    uint64_t rt = kn_rt_load();\n")
                .append("    uint32_t idx = (uint32_t)encSlot ^ (uint32_t)kn_sm64(rt ^ 0x")
                .append(Long.toHexString(hs.gwIdSalt)).append("ULL);\n")
                .append("    if (idx >= KN_TOTAL_FNS || kn_fn_prim[idx] != 0u) {\n")
                .append("        if (!(*env)->ExceptionCheck(env)) kn_throw_id(env, ")
                .append(meta.uleSlot()).append("u, ").append(meta.uleNameId()).append("u, ")
                .append(meta.regFailMsgId()).append("u);\n")
                .append("        return NULL;\n")
                .append("    }\n")
                .append("    uint32_t ci = kn_fn_cls[idx];\n")
                .append("    jclass ownerCls = kn_cls_refs[ci];\n")
                .append("    if (ownerCls == NULL) ownerCls = kn_cls(env, kn_cls_tbl[ci].cls_slot, kn_cls_tbl[ci].cls_nid);\n")
                .append("    uintptr_t anchor = kn_fn_addr((kn_generic_fn)kn_fn_anchor);\n")
                .append("    uintptr_t mask = (uintptr_t)kn_sm64(rt ^ ((uint64_t)idx * 0x").append(idxMulHex)
                .append("ULL) ^ 0x").append(Long.toHexString(hs.fnTblSalt)).append("ULL);\n")
                .append("    uintptr_t faddr = anchor + (((uintptr_t)kn_fn_rel[idx]) ^ mask);\n")
                .append("    kn_gwg_fn fn = (kn_gwg_fn)kn_addr_ptr(faddr);\n")
                .append("    return fn(env, ownerCls, prims, refs);\n")
                .append("}\n\n");

        out.append("static uint64_t kn_rdata_hash(void) {\n")
                .append("    uint64_t h = 0x").append(Long.toHexString(meta.rdataInit())).append("ULL;\n")
                .append("    for (uint32_t i = 0; i < KN_MP_LEN; i++) {\n")
                .append("        h = kn_sm64(h ^ (uint64_t)kn_mp[i] ^ ((uint64_t)i << 8));\n")
                .append("    }\n")
                .append("    for (uint32_t i = 0; i < KN_VM_CODE_LEN; i++) {\n")
                .append("        h = kn_sm64(h ^ (uint64_t)kn_vm_code[i] ^ ((uint64_t)i << 16));\n")
                .append("    }\n")
                .append("    for (uint32_t i = 0; i < KN_HOIST_DATA_LEN; i++) {\n")
                .append("        h = kn_sm64(h ^ (uint64_t)kn_hoist_data[i] ^ ((uint64_t)i << 24));\n")
                .append("    }\n")
                .append("    for (uint32_t i = 0; i < 256u; i++) {\n")
                .append("        h = kn_sm64(h ^ (uint64_t)kn_wb_xor[i] ^ ((uint64_t)kn_wb_and[i] << 8) ^ ((uint64_t)kn_wb_or[i] << 16) ^ ((uint64_t)i << 32));\n")
                .append("    }\n")
                .append("    for (uint32_t i = 0; i < 512u; i++) {\n")
                .append("        h = kn_sm64(h ^ (uint64_t)kn_wb_add[i] ^ ((uint64_t)i << 40));\n")
                .append("    }\n")
                .append("    for (uint32_t i = 0; i < 256u; i++) {\n")
                .append("        h = kn_sm64(h ^ (uint64_t)kn_sbox_s0[i] ^ ((uint64_t)kn_sbox_s1[i] << 8) ^ ((uint64_t)i << 48));\n")
                .append("    }\n")
                .append("    return h;\n")
                .append("}\n")
                .append("static uint64_t kn_hash_jbytes(JNIEnv *env, jbyteArray arr) {\n")
                .append("    if (arr == NULL) return 0x").append(Long.toHexString(meta.loaderInit())).append("ULL;\n")
                .append("    jsize len = (*env)->GetArrayLength(env, arr);\n")
                .append("    uint64_t h = 0x").append(Long.toHexString(meta.loaderInit())).append("ULL ^ (uint64_t)(uint32_t)len;\n")
                .append("    if (len <= 0) return h;\n")
                .append("    jbyte *buf = (jbyte *)malloc((size_t)len);\n")
                .append("    if (buf == NULL) return h;\n")
                .append("    (*env)->GetByteArrayRegion(env, arr, 0, len, buf);\n")
                .append("    for (jsize i = 0; i < len; i++) {\n")
                .append("        h = kn_sm64(h ^ (uint64_t)(uint8_t)buf[i] ^ ((uint64_t)(uint32_t)i << 8));\n")
                .append("    }\n")
                .append("    kn_wipe(buf, (size_t)len);\n")
                .append("    free(buf);\n")
                .append("    return h;\n")
                .append("}\n")
                .append("static uint64_t kn_whitebox_mix(uint64_t rh, uint64_t lh, uint64_t tok) {\n")
                .append("    uint64_t a = kn_sm64(rh ^ 0x").append(Long.toHexString(hs.wbSalt0)).append("ULL);\n")
                .append("    uint64_t b = kn_sm64(lh ^ 0x").append(Long.toHexString(hs.wbSalt1)).append("ULL);\n")
                .append("    uint64_t c = kn_sm64(tok ^ a ^ b);\n")
                .append("    uint64_t rc = (c << 19) | (c >> 45);\n")
                .append("    uint64_t x = (a * (b | 1ULL)) ^ rc;\n")
                .append("    return kn_sm64(x + (rh ^ lh));\n")
                .append("}\n")
                .append("static volatile uint64_t kn_stage1_rdata = 0ULL;\n")
                .append("static volatile uint32_t kn_stage1_dbg = 0u;\n")
                .append("static volatile uint32_t kn_cls_n = KN_CLS_COUNT;\n\n")
                .append("static KN_NOINLINE int kn_reg_batch(JNIEnv *env, jclass clazz, const uint32_t *name_ids, const uint32_t *desc_ids, void *const *fns, int count) {\n")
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
                .append("        if (ms[i].name == NULL || ms[i].signature == NULL || !kn_valid_mutf8(ms[i].name, nlens[i]) || !kn_valid_mutf8(ms[i].signature, dlens[i])) break;\n")
                .append("        decoded++;\n")
                .append("    }\n")
                .append("    int ok = (decoded == count) && ((*env)->RegisterNatives(env, clazz, ms, count) == 0);\n")
                .append("    for (int i = 0; i < count; i++) {\n")
                .append("        if (ms[i].name != NULL) kn_meta_free(ms[i].name, NULL, nlens[i]);\n")
                .append("        if (ms[i].signature != NULL) kn_meta_free(ms[i].signature, NULL, dlens[i]);\n")
                .append("    }\n")
                .append("    free(ms); free(nlens); free(dlens);\n")
                .append("    return ok;\n")
                .append("}\n\n")
                .append("JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {\n")
                .append("    (void)vm; (void)reserved;\n")
                .append("    kn_stage1_dbg = kn_probe_early();\n")
                .append("    kn_u64_store(&kn_stage1_rdata, kn_rdata_hash());\n")
                .append("    return JNI_VERSION_1_8;\n")
                .append("}\n\n")
                .append("JNIEXPORT void JNICALL JNI_OnUnload(JavaVM *vm, void *reserved) {\n")
                .append("    (void)reserved;\n")
                .append("    JNIEnv *env = NULL;\n")
                .append("    if (vm != NULL && (*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_8) == JNI_OK) {\n")
                .append("        for (uint32_t c = 0; c < KN_CLS_COUNT; c++) {\n")
                .append("            if (kn_cls_refs[c] != NULL) {\n")
                .append("                (*env)->DeleteGlobalRef(env, kn_cls_refs[c]);\n")
                .append("                kn_cls_refs[c] = NULL;\n")
                .append("            }\n")
                .append("        }\n")
                .append("        kn_meta_unload(env);\n")
                .append("    }\n")
                .append("}\n\n")
                .append("JNIEXPORT void JNICALL ")
                .append(CType.loaderSymbol(hs.loaderInternalName, hs.bootMethodName))
                .append("(JNIEnv *env, jclass loaderCls, jclass targetCls, jlong token, jbyteArray selfImg) {\n")
                .append("    if (targetCls == NULL) {\n")
                .append("        uint64_t rh = kn_u64_load(&kn_stage1_rdata);\n")
                .append("        uint64_t lh = kn_hash_jbytes(env, selfImg);\n")
                .append("        uint64_t w = kn_whitebox_mix(rh, lh, (uint64_t)token);\n")
                .append("        volatile uint64_t c0 = 0x").append(Long.toHexString(hs.rtC0)).append("ULL;\n")
                .append("        volatile uint64_t c1 = 0x").append(Long.toHexString(hs.rtC1)).append("ULL;\n")
                .append("        uint64_t rt = (c0 ^ w) + c1;\n")
                .append("        volatile uint64_t fc0 = 0x").append(Long.toHexString(hs.fmC0)).append("ULL;\n")
                .append("        volatile uint64_t fc1 = 0x").append(Long.toHexString(hs.fmC1)).append("ULL;\n")
                .append("        uint32_t fm = (uint32_t)(fc0 ^ kn_sm64(w ^ fc1));\n")
                .append("        kn_u64_store(&kn_rt_key, rt);\n")
                .append("        kn_flow_mask = fm;\n")
                .append("        for (uint32_t i = 0; i < 64u; i++) {\n")
                .append("            kn_rt_shares[i] = kn_sm64(rt ^ kn_share_salt ^ ((uint64_t)i * 0x").append(idxMulHex).append("ULL));\n")
                .append("        }\n")
                .append("        kn_fn_init(rt);\n")
                .append("        kn_vm_init(rt);\n")
                .append("        void *gw_fns[2] = { kn_addr_ptr(kn_fn_addr((kn_generic_fn)kn_gate_prim)), kn_addr_ptr(kn_fn_addr((kn_generic_fn)kn_gate_gen)) };\n")
                .append("        int gw_ok = kn_reg_batch(env, loaderCls, kn_gw_nids, kn_gw_dids, gw_fns, 2);\n")
                .append("        if (!gw_ok && !(*env)->ExceptionCheck(env)) {\n")
                .append("            kn_throw_id(env, ").append(meta.uleSlot()).append("u, ")
                .append(meta.uleNameId()).append("u, ").append(meta.regFailMsgId()).append("u);\n")
                .append("            return;\n")
                .append("        }\n")
                .append("        uint32_t dbg = kn_stage1_dbg | kn_probe_full() | kn_check_jni_table(env);\n")
                .append("        if (dbg != 0u) kn_poison_apply(dbg);\n")
                .append("        return;\n")
                .append("    }\n")
                .append("    kn_probe_checkpoint();\n")
                .append("    uint64_t rt = kn_rt_load();\n")
                .append("    uint64_t expect = (uint64_t)token ^ kn_sm64(rt ^ 0x")
                .append(Long.toHexString(hs.clsTokSalt)).append("ULL);\n")
                .append("    uint32_t cls_n = kn_cls_n;\n")
                .append("    for (uint32_t c = 0; c < cls_n; c++) {\n")
                .append("        if (kn_cls_tbl[c].enc_token == expect) {\n")
                .append("            if (kn_cls_refs[c] == NULL) {\n")
                .append("                kn_cls_refs[c] = (jclass)(*env)->NewGlobalRef(env, targetCls);\n")
                .append("            }\n")
                .append("            return;\n")
                .append("        }\n")
                .append("    }\n")
                .append("    if (!(*env)->ExceptionCheck(env)) {\n")
                .append("        kn_throw_id(env, ").append(meta.uleSlot()).append("u, ")
                .append(meta.uleNameId()).append("u, ").append(meta.regFailMsgId()).append("u);\n")
                .append("    }\n")
                .append("}\n\n");
    }

    private static String emitSingleTuSource(
            List<ClassUnit> units,
            NativeMetaPool meta,
            NativeVmTranslator.VmContext vmCtx,
            RuntimeSlots slots,
            HandshakeParams hs,
            Options options
    ) {
        StringBuilder out = new StringBuilder(65536);
        out.append(emitIncludes(options));
        out.append(emitRuntimeSource(meta, vmCtx, slots, units, hs, options, true, 1));
        for (ClassUnit unit : units) {
            for (ClassNativizer.Registration reg : unit.registrations) {
                out.append(reg.cSource).append('\n');
                out.append(emitGatewayAdapterC(reg));
            }
        }
        emitBootstrapAndRegistry(out, meta, slots, units, hs, true, 1);
        return out.toString();
    }

    public static String emitSource(
            List<ClassUnit> units, NativeMetaPool meta, String bootMethodName, Options options
    ) {
        RuntimeSlots slots = reserveRuntimeSlots(meta, units, "__knGateP", "__knGateG");
        meta.reserveInternalStrings();
        long rdataHash = meta.computeRdataHash(null);
        HandshakeParams hs = new HandshakeParams(
                "dev/kxwie/studios/kiwinative/loader/KiwiNativeLoader",
                bootMethodName,
                "__knGateP",
                "__knGateG",
                rdataHash,
                0x1122334455667788L,
                meta.nextKey() | 1L,
                meta.nextKey() | 1L,
                meta
        );
        return emitSingleTuSource(units, meta, null, slots, hs, options);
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
        final long bindToken;
        final List<ClassNativizer.Registration> registrations;

        ClassUnit(String internalName, long bindToken, List<ClassNativizer.Registration> registrations) {
            this.internalName = internalName;
            this.bindToken = bindToken;
            this.registrations = registrations;
        }
    }
}
