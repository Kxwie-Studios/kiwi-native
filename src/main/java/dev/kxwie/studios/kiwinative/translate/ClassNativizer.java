package dev.kxwie.studios.kiwinative.translate;

import dev.kxwie.studios.kiwinative.pipeline.Config;
import java.util.ArrayList;
import java.util.List;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

public final class ClassNativizer {
    private static final String LOADER = "dev/kxwie/studios/kiwinative/loader/KiwiNativeLoader";
    private static final String LOADER_PREFIX = "dev/kxwie/studios/kiwinative/loader/";
    private static final String CLINIT = "<clinit>";

    public static final class Registration {
        public final String name;
        public final String descriptor;
        public final String functionName;
        public final boolean isStatic;
        public final String cSource;

        Registration(String name, String descriptor, String functionName, boolean isStatic, String cSource) {
            this.name = name;
            this.descriptor = descriptor;
            this.functionName = functionName;
            this.isStatic = isStatic;
            this.cSource = cSource;
        }
    }

    public static final class Result {
        public final byte[] bytes;
        public final String internalName;
        public final List<Registration> registrations;

        Result(byte[] bytes, String internalName, List<Registration> registrations) {
            this.bytes = bytes;
            this.internalName = internalName;
            this.registrations = registrations;
        }

        public boolean nativized() {
            return !this.registrations.isEmpty();
        }
    }

    private ClassNativizer() {
    }

    public static Result nativize(
            String entryName, byte[] bytes, int classIndex, Config config, NativeMetaPool meta, String loaderMethodName
    ) {
        if (entryName.startsWith(LOADER_PREFIX)
                || entryName.startsWith("META-INF/versions/")
                || entryName.endsWith("module-info.class")
                || entryName.endsWith("package-info.class")) {
            return new Result(bytes, null, List.of());
        }

        ClassNode node = new ClassNode();
        try {
            new ClassReader(bytes).accept(node, 0);
        } catch (RuntimeException malformed) {
            return new Result(bytes, null, List.of());
        }

        int skipFlags = Opcodes.ACC_INTERFACE | Opcodes.ACC_ANNOTATION | Opcodes.ACC_MODULE;
        if ((node.access & skipFlags) != 0 || node.name == null || node.name.startsWith(LOADER_PREFIX)) {
            return new Result(bytes, node.name, List.of());
        }

        List<Registration> registrations = new ArrayList<>();
        int sequence = 0;

        for (MethodNode method : node.methods) {
            if (!NativeMethodTranslator.canTranslate(method)) {
                continue;
            }
            if (config != null && !config.isIncluded(node, method)) {
                continue;
            }
            String functionName = "kn_" + classIndex + "_" + sequence;
            String cSource;
            try {
                cSource = NativeMethodTranslator.translate(
                        functionName, node.name, method, config != null ? config.options() : null, meta);
            } catch (RuntimeException unsupported) {
                continue;
            }
            sequence++;
            boolean isStatic = (method.access & Opcodes.ACC_STATIC) != 0;
            registrations.add(new Registration(method.name, method.desc, functionName, isStatic, cSource));

            method.access |= Opcodes.ACC_NATIVE;
            method.access &= ~(Opcodes.ACC_ABSTRACT | Opcodes.ACC_STRICT);
            method.instructions.clear();
            if (method.tryCatchBlocks != null) {
                method.tryCatchBlocks.clear();
            }
            method.localVariables = null;
            method.visibleLocalVariableAnnotations = null;
            method.invisibleLocalVariableAnnotations = null;
            method.maxStack = 0;
            method.maxLocals = 0;
        }

        if (registrations.isEmpty()) {
            return new Result(bytes, node.name, registrations);
        }

        boolean hasLoader = false;
        for (MethodNode method : node.methods) {
            if (loaderMethodName.equals(method.name) && "()V".equals(method.desc)) {
                hasLoader = true;
                break;
            }
        }
        if (!hasLoader) {
            node.methods.add(new MethodNode(
                    Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_NATIVE,
                    loaderMethodName,
                    "()V",
                    null,
                    null
            ));
        }

        MethodNode clinit = null;
        for (MethodNode method : node.methods) {
            if (CLINIT.equals(method.name) && "()V".equals(method.desc)) {
                clinit = method;
                break;
            }
        }
        if (clinit == null) {
            clinit = new MethodNode(Opcodes.ACC_STATIC, CLINIT, "()V", null, null);
            clinit.instructions.add(new InsnNode(Opcodes.RETURN));
            node.methods.add(clinit);
        }

        InsnList prefix = new InsnList();
        prefix.add(new MethodInsnNode(Opcodes.INVOKESTATIC, LOADER, "init", "()V", false));
        prefix.add(new MethodInsnNode(Opcodes.INVOKESTATIC, node.name, loaderMethodName, "()V", false));
        clinit.instructions.insert(prefix);

        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        node.accept(writer);
        return new Result(writer.toByteArray(), node.name, registrations);
    }
}
