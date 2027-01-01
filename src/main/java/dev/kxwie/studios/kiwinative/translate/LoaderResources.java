package dev.kxwie.studios.kiwinative.translate;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.commons.ClassRemapper;
import org.objectweb.asm.commons.SimpleRemapper;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LineNumberNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

public final class LoaderResources {
    private static final String PREFIX = "dev/kxwie/studios/kiwinative/loader/";
    private static final String LOADER_CLASS = PREFIX + "KiwiNativeLoader.class";
    private static final String STREAM_CLASS = PREFIX + "SplitMixStream.class";
    private static final String LAYOUT_CLASS = PREFIX + "KnLayout.class";
    private static final long DEFAULT_STREAM_WEYL = 0x6B43A9B5D27F1E3DL;
    private static final long DEFAULT_STREAM_MUL1 = 0xC49F3B27E15A8D63L;
    private static final long DEFAULT_STREAM_MUL2 = 0x8E71D4A92C6B5F17L;

    private static final String[] CORE_CLASSES = {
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
        "RangeDecoder",
        "SplitMixStream"
    };

    private static final String[] ALL_CLASSES = {
        "BitTreeDecoder",
        "ByteBufferRangeSource",
        "DistanceDecoder",
        "DistanceParams",
        "KiwiNativeLoader",
        "KnLayout",
        "LengthDecoder",
        "LengthModel",
        "LiteralModel",
        "LzDictionary",
        "LzmaDecoder",
        "LzmaState",
        "LzmaStateBox",
        "RangeDecoder",
        "SplitMixStream"
    };

    private static final String[][] LOADER_METHODS = {
        {"embeddedFlags", "()I"},
        {"payloadResource", "()Ljava/lang/String;"},
        {"k", "(I)J"},
        {"bind", "(Ljava/lang/Class;J)V"},
        {"init", "()V"},
        {"nameTag64", "()J"},
        {"siblingTag64", "()J"},
        {"decodeLayout", "()Ljava/lang/String;"},
        {"readClassBytes", "(Ljava/lang/Class;)[B"},
        {"platformKey", "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;"},
        {"extensionFor", "(Ljava/lang/String;)Ljava/lang/String;"},
        {"tagHash", "(Ljava/lang/String;I)I"},
        {"hasDebugAgent", "()Z"},
        {"toHex", "([B)Ljava/lang/String;"},
        {"restrictPosixPermissions", "(Ljava/io/File;)V"},
        {"__knGateP", "(IJJ)J"},
        {"__knGateG", "(I[J[Ljava/lang/Object;)Ljava/lang/Object;"},
        {"cleanupStaleDirs", "(Ljava/nio/file/Path;)V"},
        {"createExtractFile", "(Ljava/lang/String;Ljava/nio/file/Path;)Ljava/io/File;"},
        {"extractAndVerify", "(Ljava/io/InputStream;Ljava/io/File;JJLjava/lang/String;Z)V"},
        {"decodeChunkHeader", "()V"},
        {"decodeProps", "()V"},
        {"releaseResources", "()V"}
    };

    private static final String[][] STREAM_METHODS = {
        {"s", "(I)J"},
        {"mix64", "(J)J"},
        {"keyByte", "(J)I"}
    };

    private static final String[][] LAYOUT_METHODS = {
        {"embeddedLayoutData", "()Ljava/lang/String;"}
    };

    public static final class NamePlan {
        public final String packagePrefix;
        public final String loaderInternalName;
        public final String loaderClassPath;
        public final String layoutClassPath;
        public final String bindMethodName;
        public final String bootMethodName;
        public final String flagsMethodName;
        public final String gatePrimMethodName;
        public final String gateGenMethodName;
        public final Map<String, String> classNames;
        public final SimpleRemapper remapper;

        NamePlan(
                String packagePrefix,
                String loaderInternalName,
                String layoutInternalName,
                String bindMethodName,
                String bootMethodName,
                String flagsMethodName,
                String gatePrimMethodName,
                String gateGenMethodName,
                Map<String, String> classNames,
                SimpleRemapper remapper
        ) {
            this.packagePrefix = packagePrefix;
            this.loaderInternalName = loaderInternalName;
            this.loaderClassPath = loaderInternalName + ".class";
            this.layoutClassPath = layoutInternalName + ".class";
            this.bindMethodName = bindMethodName;
            this.bootMethodName = bootMethodName;
            this.flagsMethodName = flagsMethodName;
            this.gatePrimMethodName = gatePrimMethodName;
            this.gateGenMethodName = gateGenMethodName;
            this.classNames = classNames;
            this.remapper = remapper;
        }
    }

    public static final class PreparedCore {
        public final Map<String, byte[]> classes;
        public final byte[] loaderClassBytes;
        public final String loaderClassPath;
        public final String normalizedPrefix;
        public final long siblingTag;

        PreparedCore(
                Map<String, byte[]> classes,
                byte[] loaderClassBytes,
                String loaderClassPath,
                String normalizedPrefix,
                long siblingTag
        ) {
            this.classes = classes;
            this.loaderClassBytes = loaderClassBytes;
            this.loaderClassPath = loaderClassPath;
            this.normalizedPrefix = normalizedPrefix;
            this.siblingTag = siblingTag;
        }
    }

    private LoaderResources() {
    }

    public static NamePlan createNamePlan(String targetPrefix, String bootMethodName, long seed) {
        String normalizedPrefix = normalizePrefix(targetPrefix);
        Random rng = new Random(seed ^ 0x517CC1B727220A95L);
        Map<String, String> mapping = new LinkedHashMap<>();
        Map<String, String> classMap = new LinkedHashMap<>();
        Set<String> usedClass = new HashSet<>();

        for (String simple : ALL_CLASSES) {
            String obfSimple = nextIdent(rng, usedClass, 3, 5);
            String dstInternal = normalizedPrefix + obfSimple;
            mapping.put(PREFIX + simple, dstInternal);
            classMap.put(simple, dstInternal);
        }

        String loaderOrig = PREFIX + "KiwiNativeLoader";
        String streamOrig = PREFIX + "SplitMixStream";
        String layoutOrig = PREFIX + "KnLayout";

        Set<String> usedLoaderMethods = new HashSet<>();
        usedLoaderMethods.add(bootMethodName);
        String bindNew = null;
        String flagsNew = null;
        String gatePrimNew = null;
        String gateGenNew = null;
        for (String[] m : LOADER_METHODS) {
            String obf = nextIdent(rng, usedLoaderMethods, 2, 4);
            mapping.put(loaderOrig + "." + m[0] + m[1], obf);
            if ("bind".equals(m[0])) {
                bindNew = obf;
            } else if ("embeddedFlags".equals(m[0])) {
                flagsNew = obf;
            } else if ("__knGateP".equals(m[0])) {
                gatePrimNew = obf;
            } else if ("__knGateG".equals(m[0])) {
                gateGenNew = obf;
            }
        }
        mapping.put(loaderOrig + ".__knBoot(Ljava/lang/Class;J[B)V", bootMethodName);

        Set<String> usedStreamMethods = new HashSet<>();
        for (String[] m : STREAM_METHODS) {
            String obf = nextIdent(rng, usedStreamMethods, 2, 4);
            mapping.put(streamOrig + "." + m[0] + m[1], obf);
        }

        Set<String> usedLayoutMethods = new HashSet<>();
        for (String[] m : LAYOUT_METHODS) {
            String obf = nextIdent(rng, usedLayoutMethods, 2, 4);
            mapping.put(layoutOrig + "." + m[0] + m[1], obf);
        }

        SimpleRemapper remapper = new SimpleRemapper(Opcodes.ASM9, mapping);
        return new NamePlan(
                normalizedPrefix,
                classMap.get("KiwiNativeLoader"),
                classMap.get("KnLayout"),
                bindNew,
                bootMethodName,
                flagsNew,
                gatePrimNew,
                gateGenNew,
                classMap,
                remapper
        );
    }

    private static String nextIdent(Random rng, Set<String> used, int minLen, int maxLen) {
        final String first = "abcdefghijklmnopqrstuvwxyz";
        final String rest = "abcdefghijklmnopqrstuvwxyz0123456789";
        for (int attempt = 0; attempt < 1000; attempt++) {
            int len = minLen + rng.nextInt(maxLen - minLen + 1);
            StringBuilder sb = new StringBuilder(len);
            sb.append(first.charAt(rng.nextInt(first.length())));
            for (int i = 1; i < len; i++) {
                sb.append(rest.charAt(rng.nextInt(rest.length())));
            }
            String cand = sb.toString();
            if (!"read".equals(cand) && !"close".equals(cand) && !"skip".equals(cand)
                    && !"init".equals(cand) && !"bind".equals(cand) && used.add(cand)) {
                return cand;
            }
        }
        String fallback = "m" + used.size();
        used.add(fallback);
        return fallback;
    }

    public static PreparedCore prepareCore(
            int embeddedFlags,
            String payloadEntryPath,
            NamePlan plan,
            long payloadKey0,
            long payloadKey1,
            long payloadNonce,
            long layoutKey0,
            long layoutKey1,
            long bootToken,
            long streamWeyl,
            long streamMul1,
            long streamMul2
    ) throws IOException {
        Random rng = new Random(payloadKey0 ^ payloadKey1 ^ bootToken ^ streamWeyl);
        Map<String, byte[]> resources = new LinkedHashMap<>();
        String payloadResource = payloadEntryPath.startsWith("/") ? payloadEntryPath : "/" + payloadEntryPath;
        byte[] loaderBytes = null;

        byte[] lzmaRemapped = null;
        byte[] rangeRemapped = null;

        for (String simple : CORE_CLASSES) {
            String srcPath = PREFIX + simple + ".class";
            String dstPath = plan.classNames.get(simple) + ".class";
            byte[] raw = readResource(srcPath);
            if (LOADER_CLASS.equals(srcPath)) {
                raw = patchLoaderBytecode(
                        raw,
                        embeddedFlags,
                        payloadResource,
                        payloadKey0,
                        payloadKey1,
                        payloadNonce,
                        layoutKey0,
                        layoutKey1,
                        bootToken,
                        rng
                );
            } else if (STREAM_CLASS.equals(srcPath)) {
                raw = patchStreamBytecode(raw, streamWeyl, streamMul1, streamMul2, rng);
            } else {
                raw = stripDebugInfo(raw);
            }
            raw = remap(raw, plan.remapper);
            if (LOADER_CLASS.equals(srcPath)) {
                loaderBytes = raw;
            } else if ("LzmaDecoder".equals(simple)) {
                lzmaRemapped = raw;
            } else if ("RangeDecoder".equals(simple)) {
                rangeRemapped = raw;
            }
            resources.put(dstPath, raw);
        }
        long siblingTag = computeSiblingTag(lzmaRemapped, rangeRemapped, streamWeyl, streamMul1, streamMul2);
        return new PreparedCore(resources, loaderBytes, plan.loaderClassPath, plan.packagePrefix, siblingTag);
    }

    public static Map<String, byte[]> buildLayout(
            String plainLayout, long layoutKey0, long layoutKey1, NamePlan plan,
            long streamWeyl, long streamMul1, long streamMul2
    ) throws IOException {
        String encrypted = encryptLayout(plainLayout, layoutKey0, layoutKey1, streamWeyl, streamMul1, streamMul2);
        byte[] raw = patchLayoutBytecode(readResource(LAYOUT_CLASS), encrypted);
        raw = remap(raw, plan.remapper);
        Map<String, byte[]> out = new LinkedHashMap<>();
        out.put(plan.layoutClassPath, raw);
        return out;
    }

    public static PreparedCore prepareCore(
            int embeddedFlags,
            String payloadEntryPath,
            String targetPrefix,
            String bootMethodName,
            long payloadKey0,
            long payloadKey1,
            long payloadNonce,
            long layoutKey0,
            long layoutKey1,
            long bootToken
    ) throws IOException {
        return prepareCore(
                embeddedFlags, payloadEntryPath, targetPrefix, bootMethodName,
                payloadKey0, payloadKey1, payloadNonce, layoutKey0, layoutKey1, bootToken,
                DEFAULT_STREAM_WEYL, DEFAULT_STREAM_MUL1, DEFAULT_STREAM_MUL2
        );
    }

    public static PreparedCore prepareCore(
            int embeddedFlags,
            String payloadEntryPath,
            String targetPrefix,
            String bootMethodName,
            long payloadKey0,
            long payloadKey1,
            long payloadNonce,
            long layoutKey0,
            long layoutKey1,
            long bootToken,
            long streamWeyl,
            long streamMul1,
            long streamMul2
    ) throws IOException {
        NamePlan plan = createNamePlan(targetPrefix, bootMethodName, payloadKey0 ^ streamWeyl);
        return prepareCore(
                embeddedFlags, payloadEntryPath, plan,
                payloadKey0, payloadKey1, payloadNonce, layoutKey0, layoutKey1, bootToken,
                streamWeyl, streamMul1, streamMul2
        );
    }

    public static Map<String, byte[]> buildLayout(
            String plainLayout, long layoutKey0, long layoutKey1, String targetPrefix
    ) throws IOException {
        return buildLayout(
                plainLayout, layoutKey0, layoutKey1, targetPrefix,
                DEFAULT_STREAM_WEYL, DEFAULT_STREAM_MUL1, DEFAULT_STREAM_MUL2
        );
    }

    public static Map<String, byte[]> buildLayout(
            String plainLayout, long layoutKey0, long layoutKey1, String targetPrefix,
            long streamWeyl, long streamMul1, long streamMul2
    ) throws IOException {
        NamePlan plan = createNamePlan(targetPrefix, "__knBoot", layoutKey0 ^ streamWeyl);
        return buildLayout(plainLayout, layoutKey0, layoutKey1, plan, streamWeyl, streamMul1, streamMul2);
    }

    public static long computeSiblingTag(
            byte[] lzmaBytes, byte[] rangeBytes, long streamWeyl, long streamMul1, long streamMul2
    ) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            if (lzmaBytes != null) {
                md.update(lzmaBytes);
            }
            if (rangeBytes != null) {
                md.update(rangeBytes);
            }
            byte[] d = md.digest();
            long h = streamWeyl;
            for (int i = 0; i < d.length; i += 8) {
                long w = 0L;
                for (int j = 0; j < 8; j++) {
                    w = (w << 8) | (d[i + j] & 0xFFL);
                }
                h = loaderMix64(h ^ w ^ ((long) i << 24), streamWeyl, streamMul1, streamMul2);
            }
            return h;
        } catch (NoSuchAlgorithmException e) {
            return 0L;
        }
    }

    public static long computeNameTag(String dottedClassName, long streamWeyl, long streamMul1, long streamMul2) {
        long h = streamWeyl;
        for (int i = 0; i < dottedClassName.length(); i++) {
            h = loaderMix64(h ^ (dottedClassName.charAt(i) & 0xFFFFL) ^ ((long) i << 16), streamWeyl, streamMul1, streamMul2);
        }
        return h;
    }

    public static byte[] encryptPayload(byte[] compressed, long k0, long k1, long nonce) {
        return encryptPayload(
                compressed, k0, k1, nonce,
                DEFAULT_STREAM_WEYL, DEFAULT_STREAM_MUL1, DEFAULT_STREAM_MUL2
        );
    }

    public static byte[] encryptPayload(
            byte[] compressed, long k0, long k1, long nonce,
            long streamWeyl, long streamMul1, long streamMul2
    ) {
        byte[] out = new byte[compressed.length];
        long seed = (k0 ^ k1) + nonce;
        long cachedBlk = -1L;
        long cachedWord = 0L;
        for (int i = 0; i < compressed.length; i++) {
            long blk = ((long) i) >>> 3;
            if (blk != cachedBlk) {
                cachedBlk = blk;
                cachedWord = loaderMix64(seed + blk * streamWeyl, streamWeyl, streamMul1, streamMul2);
            }
            int kb = (int) ((cachedWord >>> ((i & 7) << 3)) & 0xFFL);
            out[i] = (byte) ((compressed[i] & 0xFF) ^ kb);
        }
        return out;
    }

    public static String encryptLayout(String plainLayout, long layoutKey0, long layoutKey1) {
        return encryptLayout(
                plainLayout, layoutKey0, layoutKey1,
                DEFAULT_STREAM_WEYL, DEFAULT_STREAM_MUL1, DEFAULT_STREAM_MUL2
        );
    }

    public static String encryptLayout(
            String plainLayout, long layoutKey0, long layoutKey1,
            long streamWeyl, long streamMul1, long streamMul2
    ) {
        byte[] raw = plainLayout.getBytes(StandardCharsets.UTF_8);
        long key = layoutKey0 ^ layoutKey1;
        char[] chars = new char[raw.length];
        for (int i = 0; i < raw.length; i++) {
            int mask = (int) (loaderMix64(key + (long) i * streamWeyl, streamWeyl, streamMul1, streamMul2) & 0xFFL);
            int enc = ((raw[i] & 0xFF) ^ mask) & 0xFF;
            chars[i] = (char) (0x0100 + enc);
        }
        return new String(chars);
    }

    private static long loaderMix64(long x, long weyl, long mul1, long mul2) {
        x += weyl;
        x = (x ^ (x >>> 30)) * mul1;
        x = (x ^ (x >>> 27)) * mul2;
        return x ^ (x >>> 31);
    }

    private static byte[] patchStreamBytecode(
            byte[] raw, long streamWeyl, long streamMul1, long streamMul2, Random rng
    ) {
        ClassNode cn = new ClassNode();
        new ClassReader(raw).accept(cn, 0);
        for (MethodNode mn : cn.methods) {
            if ("s".equals(mn.name) && "(I)J".equals(mn.desc)) {
                emitScrambledLongTableBody(mn, new long[]{streamWeyl, streamMul1, streamMul2}, rng);
            }
        }
        scrubClassDebug(cn);
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cn.accept(cw);
        return cw.toByteArray();
    }

    private static String normalizePrefix(String targetPrefix) {
        return (targetPrefix == null || targetPrefix.isBlank())
                ? PREFIX
                : (targetPrefix.endsWith("/") ? targetPrefix : targetPrefix + "/");
    }

    private static byte[] readResource(String srcPath) throws IOException {
        try (InputStream in = LoaderResources.class.getResourceAsStream("/" + srcPath)) {
            if (in == null) {
                throw new IOException("Loader class not found on classpath: " + srcPath);
            }
            return in.readAllBytes();
        }
    }

    private static byte[] stripDebugInfo(byte[] raw) {
        ClassNode cn = new ClassNode();
        new ClassReader(raw).accept(cn, 0);
        scrubClassDebug(cn);
        ClassWriter cw = new ClassWriter(0);
        cn.accept(cw);
        return cw.toByteArray();
    }

    private static void scrubClassDebug(ClassNode cn) {
        cn.sourceFile = null;
        cn.sourceDebug = null;
        if (cn.methods != null) {
            for (MethodNode mn : cn.methods) {
                mn.localVariables = null;
                mn.parameters = null;
                if (mn.instructions != null) {
                    for (AbstractInsnNode insn : mn.instructions.toArray()) {
                        if (insn instanceof LineNumberNode) {
                            mn.instructions.remove(insn);
                        }
                    }
                }
            }
        }
    }

    private static byte[] remap(byte[] raw, SimpleRemapper remapper) {
        ClassWriter cw = new ClassWriter(0);
        ClassRemapper cr = new ClassRemapper(cw, remapper);
        new ClassReader(raw).accept(cr, 0);
        return cw.toByteArray();
    }

    private static byte[] patchLoaderBytecode(
            byte[] raw,
            int embeddedFlags,
            String payloadResource,
            long payloadKey0,
            long payloadKey1,
            long payloadNonce,
            long layoutKey0,
            long layoutKey1,
            long bootToken,
            Random rng
    ) {
        ClassNode cn = new ClassNode();
        new ClassReader(raw).accept(cn, 0);

        for (MethodNode mn : cn.methods) {
            if ("embeddedFlags".equals(mn.name) && "()I".equals(mn.desc)) {
                emitScrambledIntBody(mn, embeddedFlags, rng);
            } else if ("payloadResource".equals(mn.name) && "()Ljava/lang/String;".equals(mn.desc)) {
                emitScrambledAsciiStringBody(mn, payloadResource, rng);
            } else if ("k".equals(mn.name) && "(I)J".equals(mn.desc)) {
                emitScrambledLongTableBody(
                        mn,
                        new long[]{payloadKey0, payloadKey1, payloadNonce, layoutKey0, layoutKey1, bootToken},
                        rng
                );
            }
        }
        scrubClassDebug(cn);

        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cn.accept(cw);
        return cw.toByteArray();
    }

    private static byte[] patchLayoutBytecode(byte[] raw, String encryptedLayout) {
        ClassNode cn = new ClassNode();
        new ClassReader(raw).accept(cn, 0);
        for (MethodNode mn : cn.methods) {
            if ("embeddedLayoutData".equals(mn.name) && "()Ljava/lang/String;".equals(mn.desc)) {
                InsnList body = new InsnList();
                body.add(new LdcInsnNode(encryptedLayout));
                body.add(new InsnNode(Opcodes.ARETURN));
                mn.instructions = body;
                mn.tryCatchBlocks.clear();
                mn.localVariables = null;
            }
        }
        scrubClassDebug(cn);
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cn.accept(cw);
        return cw.toByteArray();
    }

    private static void emitScrambledLongTableBody(MethodNode mn, long[] targets, Random rng) {
        long tMask = rng.nextLong() | 1L;
        long tMul = rng.nextLong() | 1L;
        if (tMul == 1L || tMul == -1L) {
            tMul = 0x5851F42D4C957F2DL;
        }
        long tAdd = rng.nextLong();
        int tSh = 13 + rng.nextInt(19);

        InsnList body = new InsnList();
        body.add(pushInt(targets.length));
        body.add(new IntInsnNode(Opcodes.NEWARRAY, Opcodes.T_LONG));
        body.add(new VarInsnNode(Opcodes.ASTORE, 1));

        for (int i = 0; i < targets.length; i++) {
            long s0 = rng.nextLong() | 1L;
            long mid = (s0 ^ (s0 >>> tSh)) * tMul + tAdd;
            long slotMask = tMask + ((long) i * tMul);
            long enc = (targets[i] ^ slotMask) ^ mid;

            body.add(new VarInsnNode(Opcodes.ALOAD, 1));
            body.add(pushInt(i));
            body.add(new LdcInsnNode(s0));
            body.add(new InsnNode(Opcodes.DUP2));
            body.add(pushInt(tSh));
            body.add(new InsnNode(Opcodes.LUSHR));
            body.add(new InsnNode(Opcodes.LXOR));
            body.add(new LdcInsnNode(tMul));
            body.add(new InsnNode(Opcodes.LMUL));
            body.add(new LdcInsnNode(tAdd));
            body.add(new InsnNode(Opcodes.LADD));
            body.add(new LdcInsnNode(enc));
            body.add(new InsnNode(Opcodes.LXOR));
            body.add(new InsnNode(Opcodes.LASTORE));
        }

        body.add(new VarInsnNode(Opcodes.ALOAD, 1));
        body.add(new VarInsnNode(Opcodes.ILOAD, 0));
        body.add(new InsnNode(Opcodes.LALOAD));
        body.add(new LdcInsnNode(tMask));
        body.add(new VarInsnNode(Opcodes.ILOAD, 0));
        body.add(new InsnNode(Opcodes.I2L));
        body.add(new LdcInsnNode(tMul));
        body.add(new InsnNode(Opcodes.LMUL));
        body.add(new InsnNode(Opcodes.LADD));
        body.add(new InsnNode(Opcodes.LXOR));
        body.add(new InsnNode(Opcodes.LRETURN));

        mn.instructions = body;
        mn.tryCatchBlocks.clear();
        mn.localVariables = null;
    }

    private static void emitScrambledIntBody(MethodNode mn, int target, Random rng) {
        int s0 = rng.nextInt() | 1;
        int m = rng.nextInt() | 1;
        if (m == 1 || m == -1) {
            m = 0x45D9F3B;
        }
        int s1 = rng.nextInt();
        int sh = 7 + rng.nextInt(11);
        int mid = (s0 ^ (s0 >>> sh)) * m + s1;
        int s2 = target ^ mid;

        InsnList body = new InsnList();
        body.add(new LdcInsnNode(s0));
        body.add(new InsnNode(Opcodes.DUP));
        body.add(pushInt(sh));
        body.add(new InsnNode(Opcodes.IUSHR));
        body.add(new InsnNode(Opcodes.IXOR));
        body.add(new LdcInsnNode(m));
        body.add(new InsnNode(Opcodes.IMUL));
        body.add(new LdcInsnNode(s1));
        body.add(new InsnNode(Opcodes.IADD));
        body.add(new LdcInsnNode(s2));
        body.add(new InsnNode(Opcodes.IXOR));
        body.add(new InsnNode(Opcodes.IRETURN));
        mn.instructions = body;
        mn.tryCatchBlocks.clear();
        mn.localVariables = null;
    }

    private static void emitScrambledAsciiStringBody(MethodNode mn, String target, Random rng) {
        int k0 = rng.nextInt() | 1;
        int k1 = rng.nextInt() | 1;
        char[] enc = new char[target.length()];
        for (int i = 0; i < target.length(); i++) {
            int mask = (k0 + i * k1) & 0x7F;
            enc[i] = (char) (0x0100 + ((target.charAt(i) ^ mask) & 0x7F));
        }
        String encStr = new String(enc);

        LabelNode loop = new LabelNode();
        LabelNode done = new LabelNode();
        InsnList body = new InsnList();
        body.add(new LdcInsnNode(encStr));
        body.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/String", "toCharArray", "()[C", false));
        body.add(new VarInsnNode(Opcodes.ASTORE, 0));
        body.add(new InsnNode(Opcodes.ICONST_0));
        body.add(new VarInsnNode(Opcodes.ISTORE, 1));
        body.add(loop);
        body.add(new VarInsnNode(Opcodes.ILOAD, 1));
        body.add(new VarInsnNode(Opcodes.ALOAD, 0));
        body.add(new InsnNode(Opcodes.ARRAYLENGTH));
        body.add(new JumpInsnNode(Opcodes.IF_ICMPGE, done));
        body.add(new VarInsnNode(Opcodes.ALOAD, 0));
        body.add(new VarInsnNode(Opcodes.ILOAD, 1));
        body.add(new VarInsnNode(Opcodes.ALOAD, 0));
        body.add(new VarInsnNode(Opcodes.ILOAD, 1));
        body.add(new InsnNode(Opcodes.CALOAD));
        body.add(new IntInsnNode(Opcodes.SIPUSH, 0x0100));
        body.add(new InsnNode(Opcodes.ISUB));
        body.add(new LdcInsnNode(k0));
        body.add(new VarInsnNode(Opcodes.ILOAD, 1));
        body.add(new LdcInsnNode(k1));
        body.add(new InsnNode(Opcodes.IMUL));
        body.add(new InsnNode(Opcodes.IADD));
        body.add(new IntInsnNode(Opcodes.BIPUSH, 0x7F));
        body.add(new InsnNode(Opcodes.IAND));
        body.add(new InsnNode(Opcodes.IXOR));
        body.add(new InsnNode(Opcodes.I2C));
        body.add(new InsnNode(Opcodes.CASTORE));
        body.add(new VarInsnNode(Opcodes.ILOAD, 1));
        body.add(new InsnNode(Opcodes.ICONST_1));
        body.add(new InsnNode(Opcodes.IADD));
        body.add(new VarInsnNode(Opcodes.ISTORE, 1));
        body.add(new JumpInsnNode(Opcodes.GOTO, loop));
        body.add(done);
        body.add(new TypeInsnNode(Opcodes.NEW, "java/lang/String"));
        body.add(new InsnNode(Opcodes.DUP));
        body.add(new VarInsnNode(Opcodes.ALOAD, 0));
        body.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, "java/lang/String", "<init>", "([C)V", false));
        body.add(new InsnNode(Opcodes.ARETURN));

        mn.instructions = body;
        mn.tryCatchBlocks.clear();
        mn.localVariables = null;
    }

    private static AbstractInsnNode pushInt(int value) {
        if (value >= -1 && value <= 5) {
            return new InsnNode(Opcodes.ICONST_0 + value);
        }
        return new IntInsnNode(Opcodes.BIPUSH, value);
    }
}
