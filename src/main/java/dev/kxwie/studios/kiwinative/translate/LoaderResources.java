package dev.kxwie.studios.kiwinative.translate;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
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
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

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

    public static final class PreparedCore {
        public final Map<String, byte[]> classes;
        public final byte[] loaderClassBytes;
        public final String loaderClassPath;
        public final String normalizedPrefix;

        PreparedCore(
                Map<String, byte[]> classes,
                byte[] loaderClassBytes,
                String loaderClassPath,
                String normalizedPrefix
        ) {
            this.classes = classes;
            this.loaderClassBytes = loaderClassBytes;
            this.loaderClassPath = loaderClassPath;
            this.normalizedPrefix = normalizedPrefix;
        }
    }

    private LoaderResources() {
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
        String normalizedPrefix = normalizePrefix(targetPrefix);
        SimpleRemapper remapper = createRemapper(normalizedPrefix);
        Map<String, byte[]> resources = new LinkedHashMap<>();
        String payloadResource = payloadEntryPath.startsWith("/") ? payloadEntryPath : "/" + payloadEntryPath;
        byte[] loaderBytes = null;
        String loaderPath = normalizedPrefix + "KiwiNativeLoader.class";

        for (String simple : CORE_CLASSES) {
            String srcPath = PREFIX + simple + ".class";
            String dstPath = normalizedPrefix + simple + ".class";
            byte[] raw = readResource(srcPath);
            if (LOADER_CLASS.equals(srcPath)) {
                raw = patchLoaderBytecode(
                        raw,
                        embeddedFlags,
                        payloadResource,
                        bootMethodName,
                        payloadKey0,
                        payloadKey1,
                        payloadNonce,
                        layoutKey0,
                        layoutKey1,
                        bootToken
                );
            } else if (STREAM_CLASS.equals(srcPath)) {
                raw = patchStreamBytecode(raw, streamWeyl, streamMul1, streamMul2);
            }
            if (remapper != null) {
                raw = remap(raw, remapper);
            }
            if (LOADER_CLASS.equals(srcPath)) {
                loaderBytes = raw;
            }
            resources.put(dstPath, raw);
        }
        return new PreparedCore(resources, loaderBytes, loaderPath, normalizedPrefix);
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
        String normalizedPrefix = normalizePrefix(targetPrefix);
        SimpleRemapper remapper = createRemapper(normalizedPrefix);
        String encrypted = encryptLayout(plainLayout, layoutKey0, layoutKey1, streamWeyl, streamMul1, streamMul2);
        byte[] raw = patchLayoutBytecode(readResource(LAYOUT_CLASS), encrypted);
        if (remapper != null) {
            raw = remap(raw, remapper);
        }
        Map<String, byte[]> out = new LinkedHashMap<>();
        out.put(normalizedPrefix + "KnLayout.class", raw);
        return out;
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

    private static byte[] patchStreamBytecode(byte[] raw, long streamWeyl, long streamMul1, long streamMul2) {
        ClassNode cn = new ClassNode();
        new ClassReader(raw).accept(cn, 0);
        for (MethodNode mn : cn.methods) {
            if ("streamWeyl".equals(mn.name) && "()J".equals(mn.desc)) {
                replaceBody(mn, new LdcInsnNode(streamWeyl), Opcodes.LRETURN);
            } else if ("streamMul1".equals(mn.name) && "()J".equals(mn.desc)) {
                replaceBody(mn, new LdcInsnNode(streamMul1), Opcodes.LRETURN);
            } else if ("streamMul2".equals(mn.name) && "()J".equals(mn.desc)) {
                replaceBody(mn, new LdcInsnNode(streamMul2), Opcodes.LRETURN);
            }
        }
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cn.accept(cw);
        return cw.toByteArray();
    }

    private static String normalizePrefix(String targetPrefix) {
        return (targetPrefix == null || targetPrefix.isBlank())
                ? PREFIX
                : (targetPrefix.endsWith("/") ? targetPrefix : targetPrefix + "/");
    }

    private static SimpleRemapper createRemapper(String normalizedPrefix) {
        if (PREFIX.equals(normalizedPrefix)) {
            return null;
        }
        Map<String, String> renameMap = new LinkedHashMap<>();
        for (String simple : ALL_CLASSES) {
            renameMap.put(PREFIX + simple, normalizedPrefix + simple);
        }
        return new SimpleRemapper(Opcodes.ASM9, renameMap);
    }

    private static byte[] readResource(String srcPath) throws IOException {
        try (InputStream in = LoaderResources.class.getResourceAsStream("/" + srcPath)) {
            if (in == null) {
                throw new IOException("Loader class not found on classpath: " + srcPath);
            }
            return in.readAllBytes();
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
            String bootMethodName,
            long payloadKey0,
            long payloadKey1,
            long payloadNonce,
            long layoutKey0,
            long layoutKey1,
            long bootToken
    ) {
        ClassNode cn = new ClassNode();
        new ClassReader(raw).accept(cn, 0);

        for (MethodNode mn : cn.methods) {
            if ("__knBoot".equals(mn.name) && "(Ljava/lang/Class;J[B)V".equals(mn.desc)) {
                mn.name = bootMethodName;
                continue;
            }
            if ("embeddedFlags".equals(mn.name) && "()I".equals(mn.desc)) {
                replaceBody(mn, pushInt(embeddedFlags), Opcodes.IRETURN);
            } else if ("payloadResource".equals(mn.name) && "()Ljava/lang/String;".equals(mn.desc)) {
                replaceBody(mn, new LdcInsnNode(payloadResource), Opcodes.ARETURN);
            } else if ("payloadKey0".equals(mn.name) && "()J".equals(mn.desc)) {
                replaceBody(mn, new LdcInsnNode(payloadKey0), Opcodes.LRETURN);
            } else if ("payloadKey1".equals(mn.name) && "()J".equals(mn.desc)) {
                replaceBody(mn, new LdcInsnNode(payloadKey1), Opcodes.LRETURN);
            } else if ("payloadNonce".equals(mn.name) && "()J".equals(mn.desc)) {
                replaceBody(mn, new LdcInsnNode(payloadNonce), Opcodes.LRETURN);
            } else if ("layoutKey0".equals(mn.name) && "()J".equals(mn.desc)) {
                replaceBody(mn, new LdcInsnNode(layoutKey0), Opcodes.LRETURN);
            } else if ("layoutKey1".equals(mn.name) && "()J".equals(mn.desc)) {
                replaceBody(mn, new LdcInsnNode(layoutKey1), Opcodes.LRETURN);
            } else if ("bootToken".equals(mn.name) && "()J".equals(mn.desc)) {
                replaceBody(mn, new LdcInsnNode(bootToken), Opcodes.LRETURN);
            } else if (mn.instructions != null) {
                for (AbstractInsnNode insn : mn.instructions) {
                    if (insn instanceof MethodInsnNode call
                            && "__knBoot".equals(call.name)
                            && "(Ljava/lang/Class;J[B)V".equals(call.desc)) {
                        call.name = bootMethodName;
                    }
                }
            }
        }

        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cn.accept(cw);
        return cw.toByteArray();
    }

    private static byte[] patchLayoutBytecode(byte[] raw, String encryptedLayout) {
        ClassNode cn = new ClassNode();
        new ClassReader(raw).accept(cn, 0);
        for (MethodNode mn : cn.methods) {
            if ("embeddedLayoutData".equals(mn.name) && "()Ljava/lang/String;".equals(mn.desc)) {
                replaceBody(mn, new LdcInsnNode(encryptedLayout), Opcodes.ARETURN);
            }
        }
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cn.accept(cw);
        return cw.toByteArray();
    }

    private static void replaceBody(MethodNode mn, AbstractInsnNode valueInsn, int returnOpcode) {
        InsnList body = new InsnList();
        body.add(valueInsn);
        body.add(new InsnNode(returnOpcode));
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
