package dev.kxwie.studios.kiwinative.translate;

import dev.kxwie.studios.kiwinative.pipeline.Config;
import dev.kxwie.studios.kiwinative.pipeline.Options;
import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.ConstantDynamic;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.VarInsnNode;

public final class ClassNativizer {
    private static final String LOADER = "dev/kxwie/studios/kiwinative/loader/KiwiNativeLoader";
    private static final String LOADER_PREFIX = "dev/kxwie/studios/kiwinative/loader/";
    private static final String CLINIT = "<clinit>";

    public static final class Registration {
        public final String name;
        public final String descriptor;
        public final String functionName;
        public final boolean isStatic;
        public final boolean vmEncoded;
        public final String cSource;

        Registration(String name, String descriptor, String functionName, boolean isStatic, boolean vmEncoded, String cSource) {
            this.name = name;
            this.descriptor = descriptor;
            this.functionName = functionName;
            this.isStatic = isStatic;
            this.vmEncoded = vmEncoded;
            this.cSource = cSource;
        }
    }

    public static final class Result {
        public final byte[] bytes;
        public final String internalName;
        public final long bindToken;
        public final int hoistedArrays;
        public final List<Registration> registrations;

        Result(byte[] bytes, String internalName, long bindToken, int hoistedArrays, List<Registration> registrations) {
            this.bytes = bytes;
            this.internalName = internalName;
            this.bindToken = bindToken;
            this.hoistedArrays = hoistedArrays;
            this.registrations = registrations;
        }

        public boolean nativized() {
            return !this.registrations.isEmpty();
        }
    }

    private ClassNativizer() {
    }

    public static Result nativize(
            String entryName,
            byte[] bytes,
            int classIndex,
            Config config,
            NativeMetaPool meta,
            String loaderInternalName,
            NativeVmTranslator.VmContext vmCtx,
            Set<String> externallyReferencedFields
    ) {
        return nativize(entryName, bytes, classIndex, config, meta, loaderInternalName, "bind", vmCtx, externallyReferencedFields);
    }

    public static Result nativize(
            String entryName,
            byte[] bytes,
            int classIndex,
            Config config,
            NativeMetaPool meta,
            String loaderInternalName,
            String bindMethodName,
            NativeVmTranslator.VmContext vmCtx,
            Set<String> externallyReferencedFields
    ) {
        String effectiveLoader = (loaderInternalName == null || loaderInternalName.isBlank()) ? LOADER : loaderInternalName;
        String effectiveBind = (bindMethodName == null || bindMethodName.isBlank()) ? "bind" : bindMethodName;
        if (entryName.startsWith(LOADER_PREFIX)
                || entryName.startsWith("dev/kxwie/studios/kiwinative/rt_")
                || entryName.startsWith("META-INF/versions/")
                || entryName.endsWith("module-info.class")
                || entryName.endsWith("package-info.class")) {
            return new Result(bytes, null, 0L, 0, List.of());
        }

        ClassNode node = new ClassNode();
        try {
            new ClassReader(bytes).accept(node, 0);
        } catch (RuntimeException malformed) {
            return new Result(bytes, null, 0L, 0, List.of());
        }

        int skipFlags = Opcodes.ACC_INTERFACE | Opcodes.ACC_ANNOTATION | Opcodes.ACC_MODULE;
        if ((node.access & skipFlags) != 0 || node.name == null || node.name.startsWith(LOADER_PREFIX)) {
            return new Result(bytes, node.name, 0L, 0, List.of());
        }

        Options opts = config != null ? config.options() : new Options();
        List<MethodNode> originalMethods = new ArrayList<>(node.methods);
        List<MethodNode> eligibleMethods = new ArrayList<>();
        for (MethodNode method : originalMethods) {
            if (!NativeMethodTranslator.canTranslate(method)) {
                continue;
            }
            if (config != null && !config.isIncluded(node, method)) {
                continue;
            }
            eligibleMethods.add(method);
        }
        if (eligibleMethods.isEmpty()) {
            return new Result(bytes, node.name, 0L, 0, List.of());
        }

        Map<MethodNode, StaticArrayHoister.MethodHoistMap> hoistMaps = Map.of();
        int hoistedCount = 0;
        if (opts.isHoistArraysEnabled()) {
            Set<MethodNode> natSet = Collections.newSetFromMap(new IdentityHashMap<>());
            natSet.addAll(eligibleMethods);
            StaticArrayHoister.ClassHoistResult hoist = StaticArrayHoister.analyzeAndHoist(
                    node, natSet, externallyReferencedFields, meta);
            hoistMaps = hoist.byMethod;
            hoistedCount = hoist.hoistedFieldCount;
        }

        List<MethodNode> generatedBridges = new ArrayList<>();
        List<Registration> registrations = new ArrayList<>();
        int[] bridgeSeq = new int[]{0};
        int sequence = 0;

        for (MethodNode method : eligibleMethods) {
            String functionName = "kn_" + classIndex + "_" + sequence;
            StaticArrayHoister.MethodHoistMap hm = hoistMaps.get(method);

            String cSource = null;
            boolean vmEncoded = false;
            boolean wantVm = vmCtx != null && config != null && config.isVmSelected(node, method);
            if (wantVm) {
                try {
                    cSource = NativeVmTranslator.translate(functionName, node.name, method, opts, meta, vmCtx, hm);
                    if (cSource != null) {
                        vmEncoded = true;
                    }
                } catch (RuntimeException ignored) {
                    cSource = null;
                }
            }

            List<MethodNode> methodBridges = new ArrayList<>();
            if (cSource == null) {
                NativeMethodTranslator.BridgeEmitter emitter = new NativeMethodTranslator.BridgeEmitter() {
                    @Override
                    public String bridgeInvokeDynamic(InvokeDynamicInsnNode indy) {
                        String bName = "$kn_id_" + (bridgeSeq[0]++);
                        MethodNode bridge = new MethodNode(
                                Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC,
                                bName,
                                indy.desc,
                                null,
                                null
                        );
                        int slot = 0;
                        for (Type arg : Type.getArgumentTypes(indy.desc)) {
                            bridge.instructions.add(new VarInsnNode(arg.getOpcode(Opcodes.ILOAD), slot));
                            slot += arg.getSize();
                        }
                        bridge.instructions.add(new InvokeDynamicInsnNode(indy.name, indy.desc, indy.bsm, indy.bsmArgs));
                        Type ret = Type.getReturnType(indy.desc);
                        bridge.instructions.add(new InsnNode(
                                ret.getSort() == Type.VOID ? Opcodes.RETURN : ret.getOpcode(Opcodes.IRETURN)));
                        methodBridges.add(bridge);
                        return bName;
                    }

                    @Override
                    public String bridgeConstantDynamic(ConstantDynamic condy) {
                        String bName = "$kn_cd_" + (bridgeSeq[0]++);
                        Type ret = Type.getType(condy.getDescriptor());
                        MethodNode bridge = new MethodNode(
                                Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC,
                                bName,
                                "()" + condy.getDescriptor(),
                                null,
                                null
                        );
                        bridge.instructions.add(new LdcInsnNode(condy));
                        bridge.instructions.add(new InsnNode(ret.getOpcode(Opcodes.IRETURN)));
                        methodBridges.add(bridge);
                        return bName;
                    }
                };
                try {
                    cSource = NativeMethodTranslator.translate(functionName, node.name, method, opts, meta, emitter, hm);
                } catch (RuntimeException unsupported) {
                    continue;
                }
            }

            generatedBridges.addAll(methodBridges);
            sequence++;
            boolean isStatic = (method.access & Opcodes.ACC_STATIC) != 0;
            registrations.add(new Registration(method.name, method.desc, functionName, isStatic, vmEncoded, cSource));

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
            return new Result(bytes, node.name, 0L, 0, registrations);
        }

        node.methods.addAll(generatedBridges);

        if (opts.isStringObfuscationEnabled() && node.fields != null && !node.fields.isEmpty()) {
            java.util.Set<String> readByRemaining = new java.util.HashSet<>();
            for (MethodNode mn : node.methods) {
                if ((mn.access & Opcodes.ACC_NATIVE) != 0 || mn.instructions == null) {
                    continue;
                }
                for (AbstractInsnNode insn : mn.instructions) {
                    if (insn instanceof FieldInsnNode fi && node.name.equals(fi.owner)) {
                        readByRemaining.add(fi.name + ":" + fi.desc);
                    }
                }
            }
            for (FieldNode fn : node.fields) {
                int req = Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL;
                if ((fn.access & req) == req
                        && "Ljava/lang/String;".equals(fn.desc)
                        && fn.value instanceof String) {
                    String fKey = fn.name + ":" + fn.desc;
                    String extKey = node.name + "." + fn.name + ":" + fn.desc;
                    boolean extRef = externallyReferencedFields != null
                            && externallyReferencedFields.contains(extKey);
                    if (!readByRemaining.contains(fKey) && !extRef) {
                        fn.value = null;
                    }
                }
            }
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

        long bindToken = meta.nextKey() | 1L;
        InsnList prefix = new InsnList();
        prefix.add(new LdcInsnNode(Type.getObjectType(node.name)));
        prefix.add(new LdcInsnNode(bindToken));
        prefix.add(new MethodInsnNode(
                Opcodes.INVOKESTATIC,
                effectiveLoader,
                effectiveBind,
                "(Ljava/lang/Class;J)V",
                false
        ));
        clinit.instructions.insert(prefix);
        node.sourceFile = null;
        node.sourceDebug = null;

        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        node.accept(writer);
        return new Result(writer.toByteArray(), node.name, bindToken, hoistedCount, registrations);
    }
}
