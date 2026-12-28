package dev.kxwie.studios.kiwinative.translate;

import java.io.IOException;
import java.io.InputStream;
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
import org.objectweb.asm.tree.MethodNode;

public final class LoaderResources {
    private static final String PREFIX = "dev/kxwie/studios/kiwinative/loader/";
    private static final String LOADER_CLASS = PREFIX + "KiwiNativeLoader.class";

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

    public static Map<String, byte[]> load(String embeddedLayout, int embeddedFlags, String payloadEntryPath)
            throws IOException {
        return load(embeddedLayout, embeddedFlags, payloadEntryPath, PREFIX);
    }

    public static Map<String, byte[]> load(
            String embeddedLayout, int embeddedFlags, String payloadEntryPath, String targetPrefix
    ) throws IOException {
        String normalizedPrefix = (targetPrefix == null || targetPrefix.isBlank())
                ? PREFIX
                : (targetPrefix.endsWith("/") ? targetPrefix : targetPrefix + "/");
        boolean relocate = !PREFIX.equals(normalizedPrefix);
        Map<String, String> renameMap = new LinkedHashMap<>();
        if (relocate) {
            for (String simple : CLASSES) {
                renameMap.put(PREFIX + simple, normalizedPrefix + simple);
            }
        }
        SimpleRemapper remapper = relocate ? new SimpleRemapper(Opcodes.ASM9, renameMap) : null;

        Map<String, byte[]> resources = new LinkedHashMap<>();
        String payloadResource = payloadEntryPath.startsWith("/") ? payloadEntryPath : "/" + payloadEntryPath;
        for (String simple : CLASSES) {
            String srcPath = PREFIX + simple + ".class";
            String dstPath = normalizedPrefix + simple + ".class";
            try (InputStream in = LoaderResources.class.getResourceAsStream("/" + srcPath)) {
                if (in == null) {
                    throw new IOException("Loader class not found on classpath: " + srcPath);
                }
                byte[] raw = in.readAllBytes();
                if (LOADER_CLASS.equals(srcPath)) {
                    raw = patchLoaderBytecode(raw, embeddedLayout, embeddedFlags, payloadResource);
                }
                if (remapper != null) {
                    ClassWriter cw = new ClassWriter(0);
                    ClassRemapper cr = new ClassRemapper(cw, remapper);
                    new ClassReader(raw).accept(cr, 0);
                    raw = cw.toByteArray();
                }
                resources.put(dstPath, raw);
            }
        }
        return resources;
    }

    private static byte[] patchLoaderBytecode(
            byte[] raw, String embeddedLayout, int embeddedFlags, String payloadResource
    ) {
        ClassNode cn = new ClassNode();
        new ClassReader(raw).accept(cn, 0);

        for (MethodNode mn : cn.methods) {
            if ("embeddedLayout".equals(mn.name) && "()Ljava/lang/String;".equals(mn.desc)) {
                replaceBody(mn, new LdcInsnNode(embeddedLayout), Opcodes.ARETURN);
            } else if ("embeddedFlags".equals(mn.name) && "()I".equals(mn.desc)) {
                replaceBody(mn, pushInt(embeddedFlags), Opcodes.IRETURN);
            } else if ("payloadResource".equals(mn.name) && "()Ljava/lang/String;".equals(mn.desc)) {
                replaceBody(mn, new LdcInsnNode(payloadResource), Opcodes.ARETURN);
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
