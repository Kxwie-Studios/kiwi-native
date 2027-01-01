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
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TypeInsnNode;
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
        public final boolean primGateway;
        public final int globalSlot;
        public final String cSource;

        Registration(
                String name,
                String descriptor,
                String functionName,
                boolean isStatic,
                boolean vmEncoded,
                boolean primGateway,
                int globalSlot,
                String cSource
        ) {
            this.name = name;
            this.descriptor = descriptor;
            this.functionName = functionName;
            this.isStatic = isStatic;
            this.vmEncoded = vmEncoded;
            this.primGateway = primGateway;
            this.globalSlot = globalSlot;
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
        return nativize(
                entryName, bytes, classIndex, config, meta,
                loaderInternalName, bindMethodName, "__knGateP", "__knGateG",
                new int[]{0}, 0, vmCtx, externallyReferencedFields
        );
    }

    public static Result nativize(
            String entryName,
            byte[] bytes,
            int classIndex,
            Config config,
            NativeMetaPool meta,
            String loaderInternalName,
            String bindMethodName,
            String gatePrimMethodName,
            String gateGenMethodName,
            int[] nextGlobalSlot,
            int gwIdMask,
            NativeVmTranslator.VmContext vmCtx,
            Set<String> externallyReferencedFields
    ) {
        String effectiveLoader = (loaderInternalName == null || loaderInternalName.isBlank()) ? LOADER : loaderInternalName;
        String effectiveBind = (bindMethodName == null || bindMethodName.isBlank()) ? "bind" : bindMethodName;
        String effectiveGateP = (gatePrimMethodName == null || gatePrimMethodName.isBlank()) ? "__knGateP" : gatePrimMethodName;
        String effectiveGateG = (gateGenMethodName == null || gateGenMethodName.isBlank()) ? "__knGateG" : gateGenMethodName;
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
        Set<MethodNode> nativizedMethods = Collections.newSetFromMap(new IdentityHashMap<>());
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
            boolean primGate = canUsePrimGateway(isStatic, method.desc);
            int globalSlot = nextGlobalSlot[0]++;
            int encSlot = globalSlot ^ gwIdMask;
            registrations.add(new Registration(
                    method.name, method.desc, functionName, isStatic, vmEncoded, primGate, globalSlot, cSource
            ));
            nativizedMethods.add(method);

            method.access &= ~(Opcodes.ACC_NATIVE | Opcodes.ACC_ABSTRACT | Opcodes.ACC_STRICT);
            method.instructions.clear();
            if (method.tryCatchBlocks != null) {
                method.tryCatchBlocks.clear();
            }
            method.localVariables = null;
            method.visibleLocalVariableAnnotations = null;
            method.invisibleLocalVariableAnnotations = null;
            if (primGate) {
                emitPrimGatewayBody(method, effectiveLoader, effectiveGateP, encSlot);
            } else {
                emitGenGatewayBody(method, isStatic, effectiveLoader, effectiveGateG, encSlot);
            }
        }

        if (registrations.isEmpty()) {
            return new Result(bytes, node.name, 0L, 0, registrations);
        }

        node.methods.addAll(generatedBridges);

        if (opts.isStringObfuscationEnabled() && node.fields != null && !node.fields.isEmpty()) {
            java.util.Set<String> readByRemaining = new java.util.HashSet<>();
            for (MethodNode mn : node.methods) {
                if (nativizedMethods.contains(mn) || (mn.access & Opcodes.ACC_NATIVE) != 0 || mn.instructions == null) {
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

    private static boolean canUsePrimGateway(boolean isStatic, String desc) {
        if (!isStatic) {
            return false;
        }
        Type[] args = Type.getArgumentTypes(desc);
        if (args.length > 2) {
            return false;
        }
        for (Type a : args) {
            int s = a.getSort();
            if (s != Type.BOOLEAN && s != Type.BYTE && s != Type.CHAR
                    && s != Type.SHORT && s != Type.INT && s != Type.LONG) {
                return false;
            }
        }
        int rs = Type.getReturnType(desc).getSort();
        return rs == Type.VOID || rs == Type.BOOLEAN || rs == Type.BYTE || rs == Type.CHAR
                || rs == Type.SHORT || rs == Type.INT || rs == Type.LONG;
    }

    private static void pushInt(InsnList out, int v) {
        if (v >= -1 && v <= 5) {
            out.add(new InsnNode(Opcodes.ICONST_0 + v));
        } else if (v >= Byte.MIN_VALUE && v <= Byte.MAX_VALUE) {
            out.add(new IntInsnNode(Opcodes.BIPUSH, v));
        } else if (v >= Short.MIN_VALUE && v <= Short.MAX_VALUE) {
            out.add(new IntInsnNode(Opcodes.SIPUSH, v));
        } else {
            out.add(new LdcInsnNode(v));
        }
    }

    private static void emitPrimGatewayBody(MethodNode method, String loaderOwner, String gatePrimName, int encSlot) {
        InsnList out = method.instructions;
        Type[] args = Type.getArgumentTypes(method.desc);
        Type ret = Type.getReturnType(method.desc);

        out.add(new LdcInsnNode(encSlot));
        int localSlot = 0;
        for (int i = 0; i < 2; i++) {
            if (i < args.length) {
                if (args[i].getSort() == Type.LONG) {
                    out.add(new VarInsnNode(Opcodes.LLOAD, localSlot));
                } else {
                    out.add(new VarInsnNode(Opcodes.ILOAD, localSlot));
                    out.add(new InsnNode(Opcodes.I2L));
                }
                localSlot += args[i].getSize();
            } else {
                out.add(new InsnNode(Opcodes.LCONST_0));
            }
        }
        out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, loaderOwner, gatePrimName, "(IJJ)J", false));
        switch (ret.getSort()) {
            case Type.VOID:
                out.add(new InsnNode(Opcodes.POP2));
                out.add(new InsnNode(Opcodes.RETURN));
                break;
            case Type.LONG:
                out.add(new InsnNode(Opcodes.LRETURN));
                break;
            case Type.BOOLEAN:
                out.add(new InsnNode(Opcodes.L2I));
                out.add(new InsnNode(Opcodes.ICONST_1));
                out.add(new InsnNode(Opcodes.IAND));
                out.add(new InsnNode(Opcodes.IRETURN));
                break;
            case Type.BYTE:
                out.add(new InsnNode(Opcodes.L2I));
                out.add(new InsnNode(Opcodes.I2B));
                out.add(new InsnNode(Opcodes.IRETURN));
                break;
            case Type.CHAR:
                out.add(new InsnNode(Opcodes.L2I));
                out.add(new InsnNode(Opcodes.I2C));
                out.add(new InsnNode(Opcodes.IRETURN));
                break;
            case Type.SHORT:
                out.add(new InsnNode(Opcodes.L2I));
                out.add(new InsnNode(Opcodes.I2S));
                out.add(new InsnNode(Opcodes.IRETURN));
                break;
            default:
                out.add(new InsnNode(Opcodes.L2I));
                out.add(new InsnNode(Opcodes.IRETURN));
                break;
        }
    }

    private static void emitGenGatewayBody(
            MethodNode method, boolean isStatic, String loaderOwner, String gateGenName, int encSlot
    ) {
        InsnList out = method.instructions;
        Type[] args = Type.getArgumentTypes(method.desc);
        Type ret = Type.getReturnType(method.desc);

        int primCount = 0;
        int refCount = isStatic ? 0 : 1;
        for (Type a : args) {
            if (a.getSort() == Type.OBJECT || a.getSort() == Type.ARRAY) {
                refCount++;
            } else {
                primCount++;
            }
        }

        out.add(new LdcInsnNode(encSlot));

        if (primCount == 0) {
            out.add(new InsnNode(Opcodes.ACONST_NULL));
        } else {
            pushInt(out, primCount);
            out.add(new IntInsnNode(Opcodes.NEWARRAY, Opcodes.T_LONG));
            int slot = isStatic ? 0 : 1;
            int pIdx = 0;
            for (Type a : args) {
                int s = a.getSort();
                if (s != Type.OBJECT && s != Type.ARRAY) {
                    out.add(new InsnNode(Opcodes.DUP));
                    pushInt(out, pIdx++);
                    if (s == Type.LONG) {
                        out.add(new VarInsnNode(Opcodes.LLOAD, slot));
                    } else if (s == Type.FLOAT) {
                        out.add(new VarInsnNode(Opcodes.FLOAD, slot));
                        out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Float", "floatToRawIntBits", "(F)I", false));
                        out.add(new InsnNode(Opcodes.I2L));
                    } else if (s == Type.DOUBLE) {
                        out.add(new VarInsnNode(Opcodes.DLOAD, slot));
                        out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Double", "doubleToRawLongBits", "(D)J", false));
                    } else {
                        out.add(new VarInsnNode(Opcodes.ILOAD, slot));
                        out.add(new InsnNode(Opcodes.I2L));
                    }
                    out.add(new InsnNode(Opcodes.LASTORE));
                }
                slot += a.getSize();
            }
        }

        if (refCount == 0) {
            out.add(new InsnNode(Opcodes.ACONST_NULL));
        } else {
            pushInt(out, refCount);
            out.add(new TypeInsnNode(Opcodes.ANEWARRAY, "java/lang/Object"));
            int rIdx = 0;
            int slot = 0;
            if (!isStatic) {
                out.add(new InsnNode(Opcodes.DUP));
                pushInt(out, rIdx++);
                out.add(new VarInsnNode(Opcodes.ALOAD, 0));
                out.add(new InsnNode(Opcodes.AASTORE));
                slot = 1;
            }
            for (Type a : args) {
                int s = a.getSort();
                if (s == Type.OBJECT || s == Type.ARRAY) {
                    out.add(new InsnNode(Opcodes.DUP));
                    pushInt(out, rIdx++);
                    out.add(new VarInsnNode(Opcodes.ALOAD, slot));
                    out.add(new InsnNode(Opcodes.AASTORE));
                }
                slot += a.getSize();
            }
        }

        out.add(new MethodInsnNode(
                Opcodes.INVOKESTATIC,
                loaderOwner,
                gateGenName,
                "(I[J[Ljava/lang/Object;)Ljava/lang/Object;",
                false
        ));

        int rs = ret.getSort();
        if (rs == Type.VOID) {
            out.add(new InsnNode(Opcodes.POP));
            out.add(new InsnNode(Opcodes.RETURN));
        } else if (rs == Type.OBJECT || rs == Type.ARRAY) {
            String internal = ret.getInternalName();
            if (!"java/lang/Object".equals(internal)) {
                out.add(new TypeInsnNode(Opcodes.CHECKCAST, internal));
            }
            out.add(new InsnNode(Opcodes.ARETURN));
        } else {
            out.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Long"));
            out.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Long", "longValue", "()J", false));
            switch (rs) {
                case Type.LONG:
                    out.add(new InsnNode(Opcodes.LRETURN));
                    break;
                case Type.DOUBLE:
                    out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Double", "longBitsToDouble", "(J)D", false));
                    out.add(new InsnNode(Opcodes.DRETURN));
                    break;
                case Type.FLOAT:
                    out.add(new InsnNode(Opcodes.L2I));
                    out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Float", "intBitsToFloat", "(I)F", false));
                    out.add(new InsnNode(Opcodes.FRETURN));
                    break;
                case Type.BOOLEAN:
                    out.add(new InsnNode(Opcodes.L2I));
                    out.add(new InsnNode(Opcodes.ICONST_1));
                    out.add(new InsnNode(Opcodes.IAND));
                    out.add(new InsnNode(Opcodes.IRETURN));
                    break;
                case Type.BYTE:
                    out.add(new InsnNode(Opcodes.L2I));
                    out.add(new InsnNode(Opcodes.I2B));
                    out.add(new InsnNode(Opcodes.IRETURN));
                    break;
                case Type.CHAR:
                    out.add(new InsnNode(Opcodes.L2I));
                    out.add(new InsnNode(Opcodes.I2C));
                    out.add(new InsnNode(Opcodes.IRETURN));
                    break;
                case Type.SHORT:
                    out.add(new InsnNode(Opcodes.L2I));
                    out.add(new InsnNode(Opcodes.I2S));
                    out.add(new InsnNode(Opcodes.IRETURN));
                    break;
                default:
                    out.add(new InsnNode(Opcodes.L2I));
                    out.add(new InsnNode(Opcodes.IRETURN));
                    break;
            }
        }
    }
}
