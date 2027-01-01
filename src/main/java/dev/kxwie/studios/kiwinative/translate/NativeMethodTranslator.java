package dev.kxwie.studios.kiwinative.translate;

import dev.kxwie.studios.kiwinative.pipeline.Options;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.objectweb.asm.ConstantDynamic;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.MultiANewArrayInsnNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

public final class NativeMethodTranslator {
    public interface BridgeEmitter {
        String bridgeInvokeDynamic(InvokeDynamicInsnNode indy);

        String bridgeConstantDynamic(ConstantDynamic condy);
    }

    private static final Set<String> POLYMORPHIC_OWNERS = Set.of(
            "java/lang/invoke/MethodHandle",
            "java/lang/invoke/VarHandle"
    );

    private static final class HandlerEntry {
        final String exceptionType;
        final int handlerIndex;

        HandlerEntry(String exceptionType, int handlerIndex) {
            this.exceptionType = exceptionType;
            this.handlerIndex = handlerIndex;
        }
    }

    private final MethodNode method;
    private final Options options;
    private final NativeMetaPool meta;
    private final BridgeEmitter bridge;
    private final StaticArrayHoister.MethodHoistMap hoistMap;
    private final CExprObfuscator expr;
    private final StackFlow.State[] states;
    private final Map<AbstractInsnNode, Integer> indexes = new IdentityHashMap<>();
    private final List<List<HandlerEntry>> handlersByInsn;
    private final String owner;

    private StringBuilder out = new StringBuilder(2048);
    private final Type[] arguments;
    private final Type result;
    private final boolean isStatic;
    private final int localCount;
    private CNonlinearFlowObfuscator flow;
    private CNonlinearFlowObfuscator.Block currentBlock;

    private NativeMethodTranslator(
            String owner,
            MethodNode method,
            Options options,
            NativeMetaPool meta,
            BridgeEmitter bridge,
            StaticArrayHoister.MethodHoistMap hoistMap
    ) {
        this.owner = owner;
        this.method = method;
        this.options = options != null ? options : new Options();
        this.meta = meta != null ? meta : new NativeMetaPool();
        this.bridge = bridge;
        this.hoistMap = hoistMap;
        this.expr = new CExprObfuscator(
                this.meta,
                this.options.isConstObfuscationEnabled(),
                this.options.isMbaObfuscationEnabled()
        );
        this.isStatic = (method.access & Opcodes.ACC_STATIC) != 0;
        this.arguments = Type.getArgumentTypes(method.desc);
        this.result = Type.getReturnType(method.desc);
        this.localCount = Math.max(1, Math.max(this.method.maxLocals, this.initialLocalCount()));
        int size = method.instructions.size();
        this.states = StackFlow.analyze(method);
        this.handlersByInsn = new ArrayList<>(size);
        for (int index = 0; index < size; index++) {
            this.indexes.put(method.instructions.get(index), index);
            this.handlersByInsn.add(null);
        }
        this.mapHandlers();
    }

    public static boolean canTranslate(MethodNode method) {
        if (method == null || method.instructions == null || method.instructions.size() == 0) {
            return false;
        }
        if ((method.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) {
            return false;
        }
        if ("<init>".equals(method.name) || "<clinit>".equals(method.name)) {
            return false;
        }
        for (AbstractInsnNode node : method.instructions) {
            int opcode = node.getOpcode();
            if (opcode < 0) {
                continue;
            }
            if (node instanceof MethodInsnNode mi) {
                if ("java/lang/StackWalker".equals(mi.owner)
                        || "java/lang/StackWalker$StackFrame".equals(mi.owner)) {
                    return false;
                }
            }
            switch (opcode) {
                case Opcodes.JSR:
                case Opcodes.RET:
                    return false;
                case Opcodes.INVOKEVIRTUAL:
                case Opcodes.INVOKESPECIAL:
                case Opcodes.INVOKESTATIC:
                case Opcodes.INVOKEINTERFACE:
                    if (POLYMORPHIC_OWNERS.contains(((MethodInsnNode) node).owner)) {
                        return false;
                    }
                    break;
                case Opcodes.INVOKEDYNAMIC:
                    break;
                case Opcodes.LDC: {
                    Object constant = ((LdcInsnNode) node).cst;
                    if (!(constant instanceof Integer || constant instanceof Long
                            || constant instanceof Float || constant instanceof Double
                            || constant instanceof String || constant instanceof Type
                            || constant instanceof ConstantDynamic)) {
                        return false;
                    }
                    if (constant instanceof Type && ((Type) constant).getSort() == Type.METHOD) {
                        return false;
                    }
                    break;
                }
                default:
                    break;
            }
        }
        try {
            StackFlow.analyze(method);
            return true;
        } catch (RuntimeException unsupported) {
            return false;
        }
    }

    public static String signature(String functionName, boolean isStatic, String descriptor) {
        StringBuilder sig = new StringBuilder(192);
        sig.append("static KN_OBF_ATTR ").append(CType.declare(Type.getReturnType(descriptor).getDescriptor()))
                .append(" JNICALL ").append(functionName).append("(JNIEnv *env, ")
                .append(isStatic ? "jclass clazz" : "jobject self");
        Type[] args = Type.getArgumentTypes(descriptor);
        for (int index = 0; index < args.length; index++) {
            sig.append(", ").append(CType.declare(args[index].getDescriptor()))
                    .append(" arg").append(index);
        }
        return sig.append(')').toString();
    }

    public static String translate(String functionName, String owner, MethodNode method, Options options) {
        return translate(functionName, owner, method, options, new NativeMetaPool(), null, null);
    }

    public static String translate(
            String functionName, String owner, MethodNode method, Options options, NativeMetaPool meta
    ) {
        return translate(functionName, owner, method, options, meta, null, null);
    }

    public static String translate(
            String functionName,
            String owner,
            MethodNode method,
            Options options,
            NativeMetaPool meta,
            BridgeEmitter bridge
    ) {
        return translate(functionName, owner, method, options, meta, bridge, null);
    }

    public static String translate(
            String functionName,
            String owner,
            MethodNode method,
            Options options,
            NativeMetaPool meta,
            BridgeEmitter bridge,
            StaticArrayHoister.MethodHoistMap hoistMap
    ) {
        return new NativeMethodTranslator(owner, method, options, meta, bridge, hoistMap).emit(functionName);
    }

    private void mapHandlers() {
        if (this.method.tryCatchBlocks == null) {
            return;
        }
        for (TryCatchBlockNode block : this.method.tryCatchBlocks) {
            Integer start = this.indexes.get(block.start);
            Integer end = this.indexes.get(block.end);
            Integer handler = this.indexes.get(block.handler);
            if (start == null || end == null || handler == null) {
                continue;
            }
            HandlerEntry entry = new HandlerEntry(block.type, handler);
            for (int index = start; index < end && index < this.handlersByInsn.size(); index++) {
                List<HandlerEntry> list = this.handlersByInsn.get(index);
                if (list == null) {
                    list = new ArrayList<>(2);
                    this.handlersByInsn.set(index, list);
                }
                list.add(entry);
            }
        }
    }

    private int inputHeight(int index) {
        StackFlow.State state = this.states[index];
        return state == null ? -1 : state.height();
    }

    private int outputHeight(int index) {
        StackFlow.State state = this.states[index];
        if (state == null) {
            return -1;
        }
        return StackFlow.step(this.method.instructions.get(index), state).height();
    }

    private String popDefaultReturn() {
        return "(*env)->PopLocalFrame(env, NULL); " + CType.defaultReturn(this.result.getDescriptor());
    }

    private String emit(String functionName) {
        int stackCount = this.maxStackHeight() + 2;

        this.out.append(signature(functionName, this.isStatic, this.method.desc)).append(" {\n");
        this.out.append("    (void)env; ").append(this.isStatic ? "(void)clazz;\n" : "(void)self;\n");
        this.out.append("    kn_probe_checkpoint();\n");
        this.out.append("    if ((*env)->PushLocalFrame(env, 128) < 0) { ")
                .append(CType.defaultReturn(this.result.getDescriptor())).append(" }\n");
        this.out.append("    jvalue local[").append(this.localCount).append("];\n");
        this.out.append("    uint8_t _lref[").append(this.localCount).append("];\n");
        this.out.append("    jvalue stack[").append(stackCount).append("];\n");
        this.out.append("    uint32_t _kn_allocs = 0u; (void)_kn_allocs;\n");
        this.out.append("    memset(local, 0, sizeof(local));\n");
        this.out.append("    memset(_lref, 0, sizeof(_lref));\n");
        this.out.append("    memset(stack, 0, sizeof(stack));\n");

        int local = 0;
        if (!this.isStatic) {
            this.out.append("    local[0].l = self; _lref[0] = 1;\n");
            local = 1;
        }
        for (int index = 0; index < this.arguments.length; index++) {
            String descriptor = this.arguments[index].getDescriptor();
            this.out.append("    local[").append(local).append("].").append(CType.slot(descriptor))
                    .append(" = arg").append(index).append(";");
            if (StackFlow.kind(descriptor) == StackFlow.REF) {
                this.out.append(" _lref[").append(local).append("] = 1;");
            }
            this.out.append('\n');
            local += this.arguments[index].getSize();
        }

        this.flow = this.options.isFlowObfuscationEnabled()
                ? CNonlinearFlowObfuscator.build(this.method, this.meta, functionName)
                : null;

        if (this.flow != null) {
            StringBuilder mainOut = this.out;
            List<CNonlinearFlowObfuscator.Block> allBlocks = this.flow.allBlocks();
            List<String> bodies = new ArrayList<>(allBlocks.size());
            for (CNonlinearFlowObfuscator.Block block : allBlocks) {
                if (block.decoy) {
                    bodies.add(this.flow.emitDecoyBody(block));
                    continue;
                }
                this.currentBlock = block;
                this.out = new StringBuilder(512);
                this.out.append("            ").append(this.flow.emitBlockEntryUpdate(block)).append('\n');
                boolean terminated = false;
                for (int index = block.startIndex; index < block.endIndex; index++) {
                    AbstractInsnNode node = this.method.instructions.get(index);
                    int opcode = node.getOpcode();
                    if (opcode < 0) {
                        continue;
                    }
                    int before = this.inputHeight(index);
                    if (before < 0) {
                        continue;
                    }
                    int after = this.outputHeight(index);
                    this.emitInstruction(node, opcode, before, after, index);
                    if (mayThrow(opcode) && fallsThrough(opcode)) {
                        this.emitExceptionCheck(index);
                    }
                    if (CNonlinearFlowObfuscator.isBlockTerminator(opcode)) {
                        terminated = true;
                    }
                }
                if (!terminated) {
                    CNonlinearFlowObfuscator.Block nextBlock = block.nextBlockIdx >= 0
                            ? this.flow.blockByTableIndex(block.nextBlockIdx)
                            : null;
                    this.out.append("            ").append(this.flow.emitTransitionTo(block, nextBlock, "")).append('\n');
                }
                bodies.add(this.out.toString());
            }
            this.currentBlock = null;
            this.out = mainOut;
            List<String> intArgExprs = new ArrayList<>();
            for (int idx = 0; idx < this.arguments.length; idx++) {
                int sort = this.arguments[idx].getSort();
                if (sort == Type.LONG) {
                    intArgExprs.add("(uint64_t)arg" + idx);
                } else if (sort == Type.INT || sort == Type.SHORT || sort == Type.CHAR
                        || sort == Type.BYTE || sort == Type.BOOLEAN) {
                    intArgExprs.add("(uint64_t)(uint32_t)arg" + idx);
                }
            }
            this.flow.emitPrologueAndDispatch(this.out, popDefaultReturn(), bodies, intArgExprs);
        } else {
            int size = this.method.instructions.size();
            for (int index = 0; index < size; index++) {
                AbstractInsnNode node = this.method.instructions.get(index);
                if (node instanceof LabelNode) {
                    this.out.append("  L").append(index).append(":;\n");
                    continue;
                }
                int opcode = node.getOpcode();
                if (opcode < 0) {
                    continue;
                }
                int before = this.inputHeight(index);
                if (before < 0) {
                    continue;
                }
                int after = this.outputHeight(index);
                this.emitInstruction(node, opcode, before, after, index);
                if (mayThrow(opcode) && fallsThrough(opcode)) {
                    this.emitExceptionCheck(index);
                }
            }
            this.out.append("    ").append(popDefaultReturn()).append('\n');
        }
        return this.out.append("}\n").toString();
    }

    private String compactSnippet(StackFlow.State targetState) {
        if (targetState == null || targetState.height() > 64) {
            return "";
        }
        return "if (_kn_allocs >= 48u && !(*env)->ExceptionCheck(env)) { "
                + "kn_compact_frame(env, local, _lref, " + this.localCount + ", stack, 0x"
                + Long.toHexString(targetState.refMask()) + "ULL, " + targetState.height()
                + "); _kn_allocs = 0u; } ";
    }

    private String jumpToLabel(int labelIndex) {
        return jumpToLabel(labelIndex, -1);
    }

    private String jumpToLabel(int labelIndex, int fromIndex) {
        String compact = "";
        if (fromIndex >= 0 && (labelIndex <= fromIndex || this.flow != null)) {
            StackFlow.State targetState = labelIndex < this.states.length ? this.states[labelIndex] : null;
            compact = compactSnippet(targetState);
        }
        if (this.flow != null) {
            CNonlinearFlowObfuscator.Block targetBlock = this.flow.blockForIndex(labelIndex);
            if (targetBlock == null) {
                throw new IllegalStateException("Missing nonlinear block for label " + labelIndex);
            }
            return this.flow.emitTransitionTo(this.currentBlock, targetBlock, compact);
        }
        if (compact.isEmpty()) {
            return "goto L" + labelIndex + ";";
        }
        return "{ " + compact + "goto L" + labelIndex + "; }";
    }

    private void emitExceptionCheck(int index) {
        List<HandlerEntry> handlers = this.handlersByInsn.get(index);
        if (handlers == null || handlers.isEmpty()) {
            this.line("if ((*env)->ExceptionCheck(env)) { " + popDefaultReturn() + " }");
            return;
        }
        this.out.append("    if ((*env)->ExceptionCheck(env)) {\n");
        this.out.append("        jthrowable _ex = (*env)->ExceptionOccurred(env);\n");
        this.out.append("        (*env)->ExceptionClear(env);\n");
        this.out.append("        _kn_allocs++;\n");
        this.emitHandlerDispatch("_ex", handlers);
        this.out.append("    }\n");
    }

    private void emitHandlerDispatch(String exVar, List<HandlerEntry> handlers) {
        boolean hasCatchAll = false;
        for (HandlerEntry entry : handlers) {
            if (entry.exceptionType == null) {
                this.out.append("        stack[0].l = ").append(exVar).append("; ")
                        .append(jumpToLabel(entry.handlerIndex)).append('\n');
                hasCatchAll = true;
                break;
            }
            int ecSlot = this.meta.classSlot(entry.exceptionType);
            this.out.append("        { jclass _ec = ").append(cachedClass(entry.exceptionType)).append("; ")
                    .append("if ((*env)->ExceptionCheck(env)) { kn_cls_rel(env, ").append(ecSlot).append("u, _ec); ").append(popDefaultReturn()).append(" } ")
                    .append("int _hm = (_ec != NULL && (*env)->IsInstanceOf(env, ").append(exVar).append(", _ec)) ? 1 : 0; ")
                    .append("kn_cls_rel(env, ").append(ecSlot).append("u, _ec); ")
                    .append("if (_hm) { ")
                    .append("stack[0].l = ").append(exVar).append("; ").append(jumpToLabel(entry.handlerIndex)).append(" } }\n");
        }
        if (!hasCatchAll) {
            this.out.append("        (*env)->Throw(env, ").append(exVar).append("); ")
                    .append(popDefaultReturn()).append('\n');
        }
    }

    private int maxStackHeight() {
        int max = 0;
        for (StackFlow.State state : this.states) {
            if (state != null && state.height() > max) {
                max = state.height();
            }
        }
        return max;
    }

    private int initialLocalCount() {
        int count = this.isStatic ? 0 : 1;
        for (Type argument : this.arguments) {
            count += argument.getSize();
        }
        return count;
    }

    private static boolean fallsThrough(int opcode) {
        switch (opcode) {
            case Opcodes.GOTO:
            case Opcodes.IRETURN:
            case Opcodes.LRETURN:
            case Opcodes.FRETURN:
            case Opcodes.DRETURN:
            case Opcodes.ARETURN:
            case Opcodes.RETURN:
            case Opcodes.ATHROW:
            case Opcodes.TABLESWITCH:
            case Opcodes.LOOKUPSWITCH:
                return false;
            default:
                return true;
        }
    }

    private static boolean mayThrow(int opcode) {
        switch (opcode) {
            case Opcodes.LDC:
            case Opcodes.GETSTATIC:
            case Opcodes.PUTSTATIC:
            case Opcodes.GETFIELD:
            case Opcodes.PUTFIELD:
            case Opcodes.INVOKEVIRTUAL:
            case Opcodes.INVOKESPECIAL:
            case Opcodes.INVOKESTATIC:
            case Opcodes.INVOKEINTERFACE:
            case Opcodes.INVOKEDYNAMIC:
            case Opcodes.NEW:
            case Opcodes.NEWARRAY:
            case Opcodes.ANEWARRAY:
            case Opcodes.MULTIANEWARRAY:
            case Opcodes.ARRAYLENGTH:
            case Opcodes.IALOAD:
            case Opcodes.LALOAD:
            case Opcodes.FALOAD:
            case Opcodes.DALOAD:
            case Opcodes.AALOAD:
            case Opcodes.BALOAD:
            case Opcodes.CALOAD:
            case Opcodes.SALOAD:
            case Opcodes.IASTORE:
            case Opcodes.LASTORE:
            case Opcodes.FASTORE:
            case Opcodes.DASTORE:
            case Opcodes.AASTORE:
            case Opcodes.BASTORE:
            case Opcodes.CASTORE:
            case Opcodes.SASTORE:
            case Opcodes.MONITORENTER:
            case Opcodes.MONITOREXIT:
            case Opcodes.CHECKCAST:
            case Opcodes.INSTANCEOF:
                return true;
            default:
                return false;
        }
    }

    private void line(String statement) {
        this.out.append("    ").append(statement).append('\n');
    }

    private String cachedClass(String internalName) {
        int slot = this.meta.classSlot(internalName);
        int nameId = this.meta.internString(internalName);
        return "kn_cls(env, " + slot + "u, " + nameId + "u)";
    }

    private String cachedMethod(String owner, String name, String desc, boolean isStaticCall, String clsVar) {
        int slot = this.meta.methodSlot(owner, name, desc, isStaticCall);
        int nameId = this.meta.internString(name);
        int descId = this.meta.internString(desc);
        return "kn_mid(env, " + slot + "u, " + clsVar + ", " + nameId + "u, " + descId + "u, " + (isStaticCall ? "1" : "0") + ")";
    }

    private String cachedField(String owner, String name, String desc, boolean isStaticField, String clsVar) {
        int slot = this.meta.fieldSlot(owner, name, desc, isStaticField);
        int nameId = this.meta.internString(name);
        int descId = this.meta.internString(desc);
        return "kn_fid(env, " + slot + "u, " + clsVar + ", " + nameId + "u, " + descId + "u, " + (isStaticField ? "1" : "0") + ")";
    }

    private String throwCall(String exceptionInternalName, String msg) {
        int slot = this.meta.classSlot(exceptionInternalName);
        int nameId = this.meta.internString(exceptionInternalName);
        if (msg == null || msg.isEmpty()) {
            return "kn_throw_id(env, " + slot + "u, " + nameId + "u, 0xFFFFFFFFu)";
        }
        int msgId = this.meta.internString(msg);
        return "kn_throw_id(env, " + slot + "u, " + nameId + "u, " + msgId + "u)";
    }

    private void emitInstruction(AbstractInsnNode node, int opcode, int before, int after, int index) {
        switch (opcode) {
            case Opcodes.NOP:
                return;
            case Opcodes.ACONST_NULL:
                this.line("stack[" + (after - 1) + "].l = NULL;");
                return;
            case Opcodes.ICONST_M1:
            case Opcodes.ICONST_0:
            case Opcodes.ICONST_1:
            case Opcodes.ICONST_2:
            case Opcodes.ICONST_3:
            case Opcodes.ICONST_4:
            case Opcodes.ICONST_5:
                this.line("stack[" + (after - 1) + "].i = " + this.expr.synthI32(opcode - Opcodes.ICONST_0) + ";");
                return;
            case Opcodes.LCONST_0:
            case Opcodes.LCONST_1:
                this.line("stack[" + (after - 1) + "].j = " + this.expr.synthI64(opcode - Opcodes.LCONST_0) + ";");
                return;
            case Opcodes.FCONST_0:
            case Opcodes.FCONST_1:
            case Opcodes.FCONST_2:
                this.line("stack[" + (after - 1) + "].f = " + this.expr.synthF32((float) (opcode - Opcodes.FCONST_0)) + ";");
                return;
            case Opcodes.DCONST_0:
            case Opcodes.DCONST_1:
                this.line("stack[" + (after - 1) + "].d = " + this.expr.synthF64((double) (opcode - Opcodes.DCONST_0)) + ";");
                return;
            case Opcodes.BIPUSH:
            case Opcodes.SIPUSH:
                this.line("stack[" + (after - 1) + "].i = " + this.expr.synthI32(((IntInsnNode) node).operand) + ";");
                return;
            case Opcodes.LDC:
                this.emitLdc((LdcInsnNode) node, after - 1, before, after, index);
                return;
            case Opcodes.ILOAD:
            case Opcodes.FLOAD:
            case Opcodes.ALOAD:
            case Opcodes.LLOAD:
            case Opcodes.DLOAD: {
                String member = memberOf(opcode);
                this.line("stack[" + (after - 1) + "]." + member + " = local["
                        + ((VarInsnNode) node).var + "]." + member + ";");
                return;
            }
            case Opcodes.ISTORE:
            case Opcodes.FSTORE:
            case Opcodes.ASTORE:
            case Opcodes.LSTORE:
            case Opcodes.DSTORE: {
                int v = ((VarInsnNode) node).var;
                String member = memberOf(loadOf(opcode));
                String clearHi = ((opcode == Opcodes.LSTORE || opcode == Opcodes.DSTORE) && v + 1 < this.localCount)
                        ? (" _lref[" + (v + 1) + "] = 0;")
                        : "";
                this.line("local[" + v + "]." + member + " = stack[" + (before - 1) + "]." + member
                        + "; _lref[" + v + "] = " + (opcode == Opcodes.ASTORE ? "1;" : "0;") + clearHi);
                return;
            }
            case Opcodes.ARRAYLENGTH: {
                StaticArrayHoister.HoistSpec hs = this.hoistMap != null ? this.hoistMap.arrayLenSites.get(index) : null;
                if (hs != null) {
                    this.line("stack[" + (before - 1) + "].i = kn_hoist_len(" + hs.hoistId + "u);");
                    return;
                }
                this.emitNullCheck(before - 1, index);
                this.line("stack[" + (before - 1) + "].i = (*env)->GetArrayLength(env, (jarray) stack[" + (before - 1) + "].l);");
                return;
            }
            case Opcodes.IALOAD: {
                StaticArrayHoister.HoistSpec hs = this.hoistMap != null ? this.hoistMap.arrayLoadSites.get(index) : null;
                if (hs != null) {
                    this.line("stack[" + (before - 2) + "].i = kn_hoist_i32(env, " + hs.hoistId + "u, stack[" + (before - 1) + "].i);");
                    return;
                }
                this.emitArrayLoad(before, index, "Int", "jint", 'i');
                return;
            }
            case Opcodes.LALOAD:
                this.emitArrayLoad(before, index, "Long", "jlong", 'j');
                return;
            case Opcodes.FALOAD:
                this.emitArrayLoad(before, index, "Float", "jfloat", 'f');
                return;
            case Opcodes.DALOAD:
                this.emitArrayLoad(before, index, "Double", "jdouble", 'd');
                return;
            case Opcodes.BALOAD: {
                StaticArrayHoister.HoistSpec hs = this.hoistMap != null ? this.hoistMap.arrayLoadSites.get(index) : null;
                if (hs != null) {
                    this.line("stack[" + (before - 2) + "].i = kn_hoist_i8(env, " + hs.hoistId + "u, stack[" + (before - 1) + "].i);");
                    return;
                }
                this.emitNullCheck(before - 2, index);
                this.line("stack[" + (before - 2) + "].i = kn_baload(env, stack[" + (before - 2) + "].l, stack[" + (before - 1) + "].i);");
                return;
            }
            case Opcodes.CALOAD:
                this.emitArrayLoad(before, index, "Char", "jchar", 'i');
                return;
            case Opcodes.SALOAD:
                this.emitArrayLoad(before, index, "Short", "jshort", 'i');
                return;
            case Opcodes.AALOAD:
                this.emitNullCheck(before - 2, index);
                this.line("stack[" + (before - 2) + "].l = (*env)->GetObjectArrayElement(env, (jobjectArray) stack["
                        + (before - 2) + "].l, stack[" + (before - 1) + "].i); _kn_allocs++;");
                return;
            case Opcodes.IASTORE:
                this.emitArrayStore(before, index, "Int", "jint", 'i');
                return;
            case Opcodes.LASTORE:
                this.emitArrayStore(before, index, "Long", "jlong", 'j');
                return;
            case Opcodes.FASTORE:
                this.emitArrayStore(before, index, "Float", "jfloat", 'f');
                return;
            case Opcodes.DASTORE:
                this.emitArrayStore(before, index, "Double", "jdouble", 'd');
                return;
            case Opcodes.BASTORE:
                this.emitNullCheck(before - 3, index);
                this.line("kn_bastore(env, stack[" + (before - 3) + "].l, stack[" + (before - 2) + "].i, stack[" + (before - 1) + "].i);");
                return;
            case Opcodes.CASTORE:
                this.emitArrayStore(before, index, "Char", "jchar", 'i');
                return;
            case Opcodes.SASTORE:
                this.emitArrayStore(before, index, "Short", "jshort", 'i');
                return;
            case Opcodes.AASTORE:
                this.emitNullCheck(before - 3, index);
                this.line("(*env)->SetObjectArrayElement(env, (jobjectArray) stack[" + (before - 3) + "].l, stack["
                        + (before - 2) + "].i, stack[" + (before - 1) + "].l);");
                return;
            case Opcodes.POP:
            case Opcodes.POP2:
                return;
            case Opcodes.DUP:
            case Opcodes.DUP_X1:
            case Opcodes.DUP_X2:
            case Opcodes.DUP2:
            case Opcodes.DUP2_X1:
            case Opcodes.DUP2_X2:
            case Opcodes.SWAP:
                this.emitStackManip(opcode, before, this.states[index]);
                return;
            case Opcodes.IADD:
                this.line("stack[" + (before - 2) + "].i = "
                        + this.expr.add32("stack[" + (before - 2) + "].i", "stack[" + (before - 1) + "].i") + ";");
                return;
            case Opcodes.ISUB:
                this.line("stack[" + (before - 2) + "].i = "
                        + this.expr.sub32("stack[" + (before - 2) + "].i", "stack[" + (before - 1) + "].i") + ";");
                return;
            case Opcodes.IMUL:
                this.line("stack[" + (before - 2) + "].i = "
                        + this.expr.mul32("stack[" + (before - 2) + "].i", "stack[" + (before - 1) + "].i") + ";");
                return;
            case Opcodes.IDIV:
                this.emitIntDiv(before, false, index);
                return;
            case Opcodes.IREM:
                this.emitIntDiv(before, true, index);
                return;
            case Opcodes.IAND:
                this.line("stack[" + (before - 2) + "].i = "
                        + this.expr.and32("stack[" + (before - 2) + "].i", "stack[" + (before - 1) + "].i") + ";");
                return;
            case Opcodes.IOR:
                this.line("stack[" + (before - 2) + "].i = "
                        + this.expr.or32("stack[" + (before - 2) + "].i", "stack[" + (before - 1) + "].i") + ";");
                return;
            case Opcodes.IXOR:
                this.line("stack[" + (before - 2) + "].i = "
                        + this.expr.xor32("stack[" + (before - 2) + "].i", "stack[" + (before - 1) + "].i") + ";");
                return;
            case Opcodes.LADD:
                this.line("stack[" + (before - 2) + "].j = "
                        + this.expr.add64("stack[" + (before - 2) + "].j", "stack[" + (before - 1) + "].j") + ";");
                return;
            case Opcodes.LSUB:
                this.line("stack[" + (before - 2) + "].j = "
                        + this.expr.sub64("stack[" + (before - 2) + "].j", "stack[" + (before - 1) + "].j") + ";");
                return;
            case Opcodes.LMUL:
                this.line("stack[" + (before - 2) + "].j = (jlong)((uint64_t)stack[" + (before - 2) + "].j * (uint64_t)stack[" + (before - 1) + "].j);");
                return;
            case Opcodes.LDIV:
                this.emitLongDiv(before, false, index);
                return;
            case Opcodes.LREM:
                this.emitLongDiv(before, true, index);
                return;
            case Opcodes.LAND:
                this.binary(before, 'j', "&");
                return;
            case Opcodes.LOR:
                this.binary(before, 'j', "|");
                return;
            case Opcodes.LXOR:
                this.line("stack[" + (before - 2) + "].j = "
                        + this.expr.xor64("stack[" + (before - 2) + "].j", "stack[" + (before - 1) + "].j") + ";");
                return;
            case Opcodes.FADD:
                this.binary(before, 'f', "+");
                return;
            case Opcodes.FSUB:
                this.binary(before, 'f', "-");
                return;
            case Opcodes.FMUL:
                this.binary(before, 'f', "*");
                return;
            case Opcodes.FDIV:
                this.binary(before, 'f', "/");
                return;
            case Opcodes.FREM:
                this.line("stack[" + (before - 2) + "].f = fmodf(stack[" + (before - 2) + "].f, stack[" + (before - 1) + "].f);");
                return;
            case Opcodes.DADD:
                this.binary(before, 'd', "+");
                return;
            case Opcodes.DSUB:
                this.binary(before, 'd', "-");
                return;
            case Opcodes.DMUL:
                this.binary(before, 'd', "*");
                return;
            case Opcodes.DDIV:
                this.binary(before, 'd', "/");
                return;
            case Opcodes.DREM:
                this.line("stack[" + (before - 2) + "].d = fmod(stack[" + (before - 2) + "].d, stack[" + (before - 1) + "].d);");
                return;
            case Opcodes.ISHL:
                this.line("stack[" + (before - 2) + "].i = (jint)((uint32_t)stack[" + (before - 2) + "].i << ((uint32_t)stack[" + (before - 1) + "].i & 31u));");
                return;
            case Opcodes.ISHR:
                this.line("stack[" + (before - 2) + "].i = stack[" + (before - 2) + "].i >> (stack[" + (before - 1) + "].i & 31);");
                return;
            case Opcodes.IUSHR:
                this.line("stack[" + (before - 2) + "].i = (jint)((uint32_t)stack[" + (before - 2) + "].i >> ((uint32_t)stack[" + (before - 1) + "].i & 31u));");
                return;
            case Opcodes.LSHL:
                this.line("stack[" + (before - 2) + "].j = (jlong)((uint64_t)stack[" + (before - 2) + "].j << ((uint32_t)stack[" + (before - 1) + "].i & 63u));");
                return;
            case Opcodes.LSHR:
                this.line("stack[" + (before - 2) + "].j = stack[" + (before - 2) + "].j >> (stack[" + (before - 1) + "].i & 63);");
                return;
            case Opcodes.LUSHR:
                this.line("stack[" + (before - 2) + "].j = (jlong)((uint64_t)stack[" + (before - 2) + "].j >> ((uint32_t)stack[" + (before - 1) + "].i & 63u));");
                return;
            case Opcodes.INEG:
                this.line("stack[" + (before - 1) + "].i = " + this.expr.neg32("stack[" + (before - 1) + "].i") + ";");
                return;
            case Opcodes.LNEG:
                this.line("stack[" + (before - 1) + "].j = (jlong)(0ull - (uint64_t)stack[" + (before - 1) + "].j);");
                return;
            case Opcodes.FNEG:
                this.line("stack[" + (before - 1) + "].f = -stack[" + (before - 1) + "].f;");
                return;
            case Opcodes.DNEG:
                this.line("stack[" + (before - 1) + "].d = -stack[" + (before - 1) + "].d;");
                return;
            case Opcodes.IINC: {
                IincInsnNode iinc = (IincInsnNode) node;
                this.line("local[" + iinc.var + "].i = "
                        + this.expr.add32("local[" + iinc.var + "].i", this.expr.synthI32(iinc.incr)) + ";");
                return;
            }
            case Opcodes.I2L:
                this.convert(before, 'j', "jlong", ".i");
                return;
            case Opcodes.I2F:
                this.convert(before, 'f', "jfloat", ".i");
                return;
            case Opcodes.I2D:
                this.convert(before, 'd', "jdouble", ".i");
                return;
            case Opcodes.L2I:
                this.convert(before, 'i', "jint", ".j");
                return;
            case Opcodes.L2F:
                this.convert(before, 'f', "jfloat", ".j");
                return;
            case Opcodes.L2D:
                this.convert(before, 'd', "jdouble", ".j");
                return;
            case Opcodes.F2I:
                this.line("stack[" + (before - 1) + "].i = kn_f2i(stack[" + (before - 1) + "].f);");
                return;
            case Opcodes.F2L:
                this.line("stack[" + (before - 1) + "].j = kn_f2l(stack[" + (before - 1) + "].f);");
                return;
            case Opcodes.F2D:
                this.convert(before, 'd', "jdouble", ".f");
                return;
            case Opcodes.D2I:
                this.line("stack[" + (before - 1) + "].i = kn_d2i(stack[" + (before - 1) + "].d);");
                return;
            case Opcodes.D2L:
                this.line("stack[" + (before - 1) + "].j = kn_d2l(stack[" + (before - 1) + "].d);");
                return;
            case Opcodes.D2F:
                this.convert(before, 'f', "jfloat", ".d");
                return;
            case Opcodes.I2B:
                this.convert(before, 'i', "jbyte", ".i");
                return;
            case Opcodes.I2C:
                this.convert(before, 'i', "jchar", ".i");
                return;
            case Opcodes.I2S:
                this.convert(before, 'i', "jshort", ".i");
                return;
            case Opcodes.LCMP:
                this.line("stack[" + (before - 2) + "].i = (stack[" + (before - 2) + "].j > stack[" + (before - 1)
                        + "].j) ? 1 : ((stack[" + (before - 2) + "].j < stack[" + (before - 1) + "].j) ? -1 : 0);");
                return;
            case Opcodes.FCMPL:
                this.cmp(before, 'f', false);
                return;
            case Opcodes.FCMPG:
                this.cmp(before, 'f', true);
                return;
            case Opcodes.DCMPL:
                this.cmp(before, 'd', false);
                return;
            case Opcodes.DCMPG:
                this.cmp(before, 'd', true);
                return;
            case Opcodes.IFEQ:
                this.branch(this.expr.cmp32("stack[" + (before - 1) + "].i", "0", 0, "=="), node, index);
                return;
            case Opcodes.IFNE:
                this.branch(this.expr.cmp32("stack[" + (before - 1) + "].i", "0", 1, "!="), node, index);
                return;
            case Opcodes.IFLT:
                this.branch(this.expr.cmp32("stack[" + (before - 1) + "].i", "0", 2, "<"), node, index);
                return;
            case Opcodes.IFGE:
                this.branch(this.expr.cmp32("stack[" + (before - 1) + "].i", "0", 3, ">="), node, index);
                return;
            case Opcodes.IFGT:
                this.branch(this.expr.cmp32("stack[" + (before - 1) + "].i", "0", 4, ">"), node, index);
                return;
            case Opcodes.IFLE:
                this.branch(this.expr.cmp32("stack[" + (before - 1) + "].i", "0", 5, "<="), node, index);
                return;
            case Opcodes.IFNULL:
                this.branch("stack[" + (before - 1) + "].l == NULL", node, index);
                return;
            case Opcodes.IFNONNULL:
                this.branch("stack[" + (before - 1) + "].l != NULL", node, index);
                return;
            case Opcodes.IF_ICMPEQ:
                this.branch(this.expr.cmp32("stack[" + (before - 2) + "].i", "stack[" + (before - 1) + "].i", 0, "=="), node, index);
                return;
            case Opcodes.IF_ICMPNE:
                this.branch(this.expr.cmp32("stack[" + (before - 2) + "].i", "stack[" + (before - 1) + "].i", 1, "!="), node, index);
                return;
            case Opcodes.IF_ICMPLT:
                this.branch(this.expr.cmp32("stack[" + (before - 2) + "].i", "stack[" + (before - 1) + "].i", 2, "<"), node, index);
                return;
            case Opcodes.IF_ICMPGE:
                this.branch(this.expr.cmp32("stack[" + (before - 2) + "].i", "stack[" + (before - 1) + "].i", 3, ">="), node, index);
                return;
            case Opcodes.IF_ICMPGT:
                this.branch(this.expr.cmp32("stack[" + (before - 2) + "].i", "stack[" + (before - 1) + "].i", 4, ">"), node, index);
                return;
            case Opcodes.IF_ICMPLE:
                this.branch(this.expr.cmp32("stack[" + (before - 2) + "].i", "stack[" + (before - 1) + "].i", 5, "<="), node, index);
                return;
            case Opcodes.IF_ACMPEQ:
                this.branch("(*env)->IsSameObject(env, stack[" + (before - 2) + "].l, stack[" + (before - 1) + "].l)", node, index);
                return;
            case Opcodes.IF_ACMPNE:
                this.branch("!(*env)->IsSameObject(env, stack[" + (before - 2) + "].l, stack[" + (before - 1) + "].l)", node, index);
                return;
            case Opcodes.GOTO:
                this.line(this.jumpToLabel(this.indexes.get(((JumpInsnNode) node).label), index));
                return;
            case Opcodes.TABLESWITCH:
                this.emitTableSwitch((TableSwitchInsnNode) node, before, index);
                return;
            case Opcodes.LOOKUPSWITCH:
                this.emitLookupSwitch((LookupSwitchInsnNode) node, before, index);
                return;
            case Opcodes.IRETURN: {
                String retDesc = this.result.getDescriptor();
                String decl = CType.declare(retDesc);
                String exprRet = "Z".equals(retDesc)
                        ? "(jboolean)(stack[" + (before - 1) + "].i & 1)"
                        : "(" + decl + ") stack[" + (before - 1) + "].i";
                this.line("{ " + decl + " _rv = " + exprRet + "; (*env)->PopLocalFrame(env, NULL); return _rv; }");
                return;
            }
            case Opcodes.FRETURN:
                this.line("{ jfloat _rv = stack[" + (before - 1) + "].f; (*env)->PopLocalFrame(env, NULL); return _rv; }");
                return;
            case Opcodes.LRETURN:
            case Opcodes.DRETURN: {
                String decl = CType.declare(this.result.getDescriptor());
                char sl = CType.slot(this.result.getDescriptor());
                this.line("{ " + decl + " _rv = stack[" + (before - 1) + "]." + sl + "; (*env)->PopLocalFrame(env, NULL); return _rv; }");
                return;
            }
            case Opcodes.ARETURN:
                this.line("return (" + CType.declare(this.result.getDescriptor())
                        + ") kn_pop_ret(env, stack[" + (before - 1) + "].l);");
                return;
            case Opcodes.RETURN:
                this.line("{ (*env)->PopLocalFrame(env, NULL); return; }");
                return;
            case Opcodes.GETSTATIC:
            case Opcodes.PUTSTATIC:
            case Opcodes.GETFIELD:
            case Opcodes.PUTFIELD:
                this.emitField((FieldInsnNode) node, opcode, before, after, index);
                return;
            case Opcodes.INVOKEVIRTUAL:
            case Opcodes.INVOKESPECIAL:
            case Opcodes.INVOKESTATIC:
            case Opcodes.INVOKEINTERFACE:
                this.emitInvoke((MethodInsnNode) node, opcode, before, after, index);
                return;
            case Opcodes.INVOKEDYNAMIC: {
                InvokeDynamicInsnNode indy = (InvokeDynamicInsnNode) node;
                if (isSupportedStringConcat(indy)) {
                    this.emitStringConcat(indy, before, after);
                } else {
                    if (this.bridge == null) {
                        throw new IllegalStateException("BridgeEmitter required for invokedynamic " + indy.name);
                    }
                    String bridgeName = this.bridge.bridgeInvokeDynamic(indy);
                    MethodInsnNode call = new MethodInsnNode(
                            Opcodes.INVOKESTATIC, this.owner, bridgeName, indy.desc, false);
                    this.emitInvoke(call, Opcodes.INVOKESTATIC, before, after, index);
                }
                return;
            }
            case Opcodes.NEW: {
                String desc = ((TypeInsnNode) node).desc;
                int cSlot = this.meta.classSlot(desc);
                this.line("{ jclass _c = " + cachedClass(desc)
                        + "; if (_c != NULL) { stack[" + (after - 1) + "].l = (*env)->AllocObject(env, _c); _kn_allocs++; kn_cls_rel(env, " + cSlot + "u, _c); } }");
                return;
            }
            case Opcodes.NEWARRAY:
                this.line("if (stack[" + (before - 1) + "].i < 0) { "
                        + throwCall("java/lang/NegativeArraySizeException", "") + "; }");
                this.emitExceptionCheck(index);
                this.line("stack[" + (after - 1) + "].l = (*env)->New" + newArraySuffix(((IntInsnNode) node).operand)
                        + "Array(env, stack[" + (before - 1) + "].i); _kn_allocs++;");
                return;
            case Opcodes.ANEWARRAY: {
                String desc = ((TypeInsnNode) node).desc;
                int cSlot = this.meta.classSlot(desc);
                this.line("if (stack[" + (before - 1) + "].i < 0) { "
                        + throwCall("java/lang/NegativeArraySizeException", "") + "; }");
                this.emitExceptionCheck(index);
                this.line("{ jclass _c = " + cachedClass(desc)
                        + "; if (_c != NULL) { stack[" + (after - 1) + "].l = (*env)->NewObjectArray(env, stack["
                        + (before - 1) + "].i, _c, NULL); _kn_allocs++; kn_cls_rel(env, " + cSlot + "u, _c); } }");
                return;
            }
            case Opcodes.MULTIANEWARRAY:
                this.emitMultiANewArray((MultiANewArrayInsnNode) node, before, after);
                return;
            case Opcodes.CHECKCAST:
                this.emitCheckCast((TypeInsnNode) node, before, index);
                return;
            case Opcodes.INSTANCEOF: {
                String desc = ((TypeInsnNode) node).desc;
                int cSlot = this.meta.classSlot(desc);
                this.line("{ jclass _c = " + cachedClass(desc)
                        + "; stack[" + (after - 1) + "].i = (stack[" + (before - 1)
                        + "].l != NULL && _c != NULL && (*env)->IsInstanceOf(env, stack[" + (before - 1)
                        + "].l, _c)) ? 1 : 0; kn_cls_rel(env, " + cSlot + "u, _c); }");
                return;
            }
            case Opcodes.MONITORENTER:
                this.emitNullCheck(before - 1, index);
                this.line("(*env)->MonitorEnter(env, stack[" + (before - 1) + "].l);");
                return;
            case Opcodes.MONITOREXIT:
                this.emitNullCheck(before - 1, index);
                this.line("(*env)->MonitorExit(env, stack[" + (before - 1) + "].l);");
                return;
            case Opcodes.ATHROW:
                this.emitThrow(before, index);
                return;
            default:
                throw new IllegalStateException("Unsupported opcode " + opcode + " in " + this.owner + "." + this.method.name);
        }
    }

    private void binary(int before, char slot, String operator) {
        this.line("stack[" + (before - 2) + "]." + slot + " = stack[" + (before - 2) + "]." + slot + " " + operator
                + " stack[" + (before - 1) + "]." + slot + ";");
    }

    private void emitIntDiv(int before, boolean rem, int index) {
        String a = "stack[" + (before - 2) + "].i";
        String b = "stack[" + (before - 1) + "].i";
        this.line("if (" + b + " == 0) { " + throwCall("java/lang/ArithmeticException", "/ by zero") + "; }");
        this.emitExceptionCheck(index);
        this.line(a + " = (" + a + " == INT32_MIN && " + b + " == -1) ? " + (rem ? "0" : "INT32_MIN")
                + " : (" + a + (rem ? " % " : " / ") + b + ");");
    }

    private void emitLongDiv(int before, boolean rem, int index) {
        String a = "stack[" + (before - 2) + "].j";
        String b = "stack[" + (before - 1) + "].j";
        this.line("if (" + b + " == 0LL) { " + throwCall("java/lang/ArithmeticException", "/ by zero") + "; }");
        this.emitExceptionCheck(index);
        this.line(a + " = (" + a + " == INT64_MIN && " + b + " == -1LL) ? " + (rem ? "0LL" : "INT64_MIN")
                + " : (" + a + (rem ? " % " : " / ") + b + ");");
    }

    private void convert(int before, char slot, String cast, String source) {
        this.line("stack[" + (before - 1) + "]." + slot + " = (" + cast + ") stack[" + (before - 1) + "]" + source + ";");
    }

    private void emitThrow(int before, int index) {
        List<HandlerEntry> handlers = this.handlersByInsn.get(index);
        this.out.append("    {\n");
        this.out.append("        jthrowable _ex = (jthrowable) stack[").append(before - 1).append("].l;\n");
        this.out.append("        if (_ex == NULL) { ").append(throwCall("java/lang/NullPointerException", ""))
                .append("; _ex = (*env)->ExceptionOccurred(env); (*env)->ExceptionClear(env); _kn_allocs++; }\n");
        if (handlers != null && !handlers.isEmpty()) {
            this.emitHandlerDispatch("_ex", handlers);
        } else {
            this.out.append("        (*env)->Throw(env, _ex); ")
                    .append(popDefaultReturn()).append('\n');
        }
        this.out.append("    }\n");
    }

    private void emitCheckCast(TypeInsnNode node, int before, int index) {
        if ("java/lang/Object".equals(node.desc)) {
            return;
        }
        int cSlot = this.meta.classSlot(node.desc);
        this.line("{ jclass _c = " + cachedClass(node.desc) + "; if (stack[" + (before - 1)
                + "].l != NULL && _c != NULL && !(*env)->IsInstanceOf(env, stack[" + (before - 1)
                + "].l, _c)) { kn_cls_rel(env, " + cSlot + "u, _c); " + throwCall("java/lang/ClassCastException", "")
                + "; } else { kn_cls_rel(env, " + cSlot + "u, _c); } }");
        this.emitExceptionCheck(index);
    }

    private void emitNullCheck(int slot, int index) {
        this.line("if (stack[" + slot + "].l == NULL) { " + throwCall("java/lang/NullPointerException", "") + "; }");
        this.emitExceptionCheck(index);
    }

    private void emitField(FieldInsnNode node, int opcode, int before, int after, int index) {
        if (opcode == Opcodes.GETSTATIC && this.hoistMap != null && this.hoistMap.getStaticSites.containsKey(index)) {
            this.line("stack[" + (after - 1) + "].l = NULL;");
            return;
        }
        String accessor = CType.accessor(node.desc);
        char slot = CType.slot(node.desc);
        boolean isStaticField = opcode == Opcodes.GETSTATIC || opcode == Opcodes.PUTSTATIC;
        boolean refResult = StackFlow.kind(node.desc) == StackFlow.REF;
        String clsExpr = cachedClass(node.owner);
        int cSlot = this.meta.classSlot(node.owner);
        String fidExpr = cachedField(node.owner, node.name, node.desc, isStaticField, "_c");
        switch (opcode) {
            case Opcodes.GETSTATIC:
                this.line("{ jclass _c = " + clsExpr + "; if (_c != NULL) { jfieldID _f = " + fidExpr
                        + "; if (_f != NULL) { stack[" + (after - 1) + "]." + slot + " = (*env)->GetStatic"
                        + accessor + "Field(env, _c, _f);" + (refResult ? " _kn_allocs++;" : "") + " } kn_cls_rel(env, " + cSlot + "u, _c); } }");
                return;
            case Opcodes.PUTSTATIC:
                this.line("{ jclass _c = " + clsExpr + "; if (_c != NULL) { jfieldID _f = " + fidExpr
                        + "; if (_f != NULL) (*env)->SetStatic" + accessor + "Field(env, _c, _f, "
                        + jniArgExpr(node.desc, before - 1) + "); kn_cls_rel(env, " + cSlot + "u, _c); } }");
                return;
            case Opcodes.GETFIELD:
                this.emitNullCheck(before - 1, index);
                this.line("{ jclass _c = " + clsExpr + "; if (_c != NULL) { jfieldID _f = " + fidExpr
                        + "; if (_f != NULL) { stack[" + (after - 1) + "]." + slot + " = (*env)->Get"
                        + accessor + "Field(env, stack[" + (before - 1) + "].l, _f);" + (refResult ? " _kn_allocs++;" : "") + " } kn_cls_rel(env, " + cSlot + "u, _c); } }");
                return;
            case Opcodes.PUTFIELD:
                this.emitNullCheck(before - 2, index);
                this.line("{ jclass _c = " + clsExpr + "; if (_c != NULL) { jfieldID _f = " + fidExpr
                        + "; if (_f != NULL) (*env)->Set" + accessor + "Field(env, stack[" + (before - 2)
                        + "].l, _f, " + jniArgExpr(node.desc, before - 1) + "); kn_cls_rel(env, " + cSlot + "u, _c); } }");
                return;
            default:
                return;
        }
    }

    private static boolean isSupportedStringConcat(InvokeDynamicInsnNode indy) {
        if (indy == null || indy.bsm == null) {
            return false;
        }
        if (!"java/lang/invoke/StringConcatFactory".equals(indy.bsm.getOwner())) {
            return false;
        }
        if ("makeConcat".equals(indy.bsm.getName())) {
            return true;
        }
        if (!"makeConcatWithConstants".equals(indy.bsm.getName())
                || indy.bsmArgs == null
                || indy.bsmArgs.length < 1
                || !(indy.bsmArgs[0] instanceof String)) {
            return false;
        }
        for (int i = 1; i < indy.bsmArgs.length; i++) {
            Object arg = indy.bsmArgs[i];
            if (!(arg instanceof String || arg instanceof Integer || arg instanceof Long
                    || arg instanceof Float || arg instanceof Double)) {
                return false;
            }
        }
        return true;
    }

    private void emitMultiANewArray(MultiANewArrayInsnNode node, int before, int after) {
        int dims = node.dims;
        int base = before - dims;
        int descId = this.meta.internString(node.desc);
        StringBuilder sb = new StringBuilder(160);
        sb.append("{ jint _dims[").append(dims).append("] = {");
        for (int i = 0; i < dims; i++) {
            if (i > 0) sb.append(", ");
            sb.append("stack[").append(base + i).append("].i");
        }
        sb.append("}; char _dsb[256]; size_t _dn = 0; char *_ds = kn_meta_dec(").append(descId)
                .append("u, _dsb, sizeof(_dsb), &_dn); ")
                .append("if (_ds != NULL) { stack[").append(after - 1)
                .append("].l = kn_multianewarray_entry(env, _ds, _dims, ").append(dims)
                .append("); kn_meta_free(_ds, _dsb, _dn); _kn_allocs++; } }");
        this.line(sb.toString());
    }

    private void emitStringConcat(InvokeDynamicInsnNode indy, int before, int after) {
        Type[] argTypes = Type.getArgumentTypes(indy.desc);
        int base = before - argTypes.length;
        String sbCls = cachedClass("java/lang/StringBuilder");
        String sbInit = cachedMethod("java/lang/StringBuilder", "<init>", "()V", false, "_sbc");
        String sbToStr = cachedMethod("java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false, "_sbc");
        this.out.append("    {\n");
        this.out.append("        jclass _sbc = ").append(sbCls).append(";\n");
        this.out.append("        jobject _sb = NULL;\n");
        this.out.append("        if (_sbc != NULL) {\n");
        this.out.append("            jmethodID _init = ").append(sbInit).append(";\n");
        this.out.append("            if (_init != NULL) _sb = (*env)->NewObject(env, _sbc, _init);\n");
        this.out.append("        }\n");
        this.out.append("        if (_sb != NULL && !(*env)->ExceptionCheck(env)) {\n");
        this.out.append("            do {\n");

        if ("makeConcat".equals(indy.bsm.getName())) {
            for (int i = 0; i < argTypes.length; i++) {
                this.emitAppendDynamicArg(argTypes[i], base + i);
            }
        } else {
            String recipe = (String) indy.bsmArgs[0];
            StringBuilder literal = new StringBuilder();
            int dynIdx = 0;
            int constIdx = 1;
            for (int i = 0; i < recipe.length(); i++) {
                char c = recipe.charAt(i);
                if (c == '\u0001') {
                    if (literal.length() > 0) {
                        this.emitAppendLiteralString(literal.toString());
                        literal.setLength(0);
                    }
                    if (dynIdx < argTypes.length) {
                        this.emitAppendDynamicArg(argTypes[dynIdx], base + dynIdx);
                        dynIdx++;
                    }
                } else if (c == '\u0002') {
                    if (literal.length() > 0) {
                        this.emitAppendLiteralString(literal.toString());
                        literal.setLength(0);
                    }
                    if (constIdx < indy.bsmArgs.length) {
                        this.emitAppendLiteralString(String.valueOf(indy.bsmArgs[constIdx++]));
                    }
                } else {
                    literal.append(c);
                }
            }
            if (literal.length() > 0) {
                this.emitAppendLiteralString(literal.toString());
            }
        }

        this.out.append("                jmethodID _ts = ").append(sbToStr).append(";\n");
        this.out.append("                if (_ts != NULL) { stack[").append(after - 1)
                .append("].l = (*env)->CallObjectMethod(env, _sb, _ts); _kn_allocs++; }\n");
        this.out.append("            } while (0);\n");
        this.out.append("        }\n");
        this.out.append("        if (_sb != NULL) (*env)->DeleteLocalRef(env, _sb);\n");
        this.out.append("    }\n");
    }

    private void emitAppendLiteralString(String value) {
        if (value.isEmpty()) {
            return;
        }
        long key = this.meta.nextKey();
        String apExpr = cachedMethod("java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false, "_sbc");
        this.out.append("                { static const jchar _cs[").append(value.length()).append("] = {");
        for (int i = 0; i < value.length(); i++) {
            if (i > 0) this.out.append(',');
            int ch = value.charAt(i);
            if (this.options.isStringObfuscationEnabled()) {
                int mask = (int) (this.meta.mix64(key ^ (long) i) & 0xFFFFL);
                ch = (ch ^ mask) & 0xFFFF;
            }
            this.out.append(ch);
        }
        this.out.append("};\n");
        if (this.options.isStringObfuscationEnabled()) {
            long rtMasked = key ^ this.meta.runtimeXor();
            this.out.append("                  jstring _frag = kn_str_dec(env, _cs, ").append(value.length())
                    .append(", 0x").append(Long.toHexString(rtMasked)).append("ULL, 0);\n");
        } else {
            this.out.append("                  jstring _frag = (*env)->NewString(env, _cs, ").append(value.length()).append(");\n");
        }
        this.out.append("                  if (_frag == NULL || (*env)->ExceptionCheck(env)) { if (_frag != NULL) (*env)->DeleteLocalRef(env, _frag); break; }\n");
        this.out.append("                  jmethodID _ap = ").append(apExpr).append(";\n");
        this.out.append("                  jobject _r = (_ap != NULL) ? (*env)->CallObjectMethod(env, _sb, _ap, _frag) : NULL;\n");
        this.out.append("                  if (_r != NULL) (*env)->DeleteLocalRef(env, _r);\n");
        this.out.append("                  (*env)->DeleteLocalRef(env, _frag);\n");
        this.out.append("                  if ((*env)->ExceptionCheck(env)) break; }\n");
    }

    private void emitAppendDynamicArg(Type type, int slotIndex) {
        String desc = type.getDescriptor();
        String appendDesc;
        String argExpr;
        switch (desc.charAt(0)) {
            case 'Z':
                appendDesc = "(Z)Ljava/lang/StringBuilder;";
                argExpr = "(jboolean)(stack[" + slotIndex + "].i & 1)";
                break;
            case 'C':
                appendDesc = "(C)Ljava/lang/StringBuilder;";
                argExpr = "(jchar) stack[" + slotIndex + "].i";
                break;
            case 'B':
            case 'S':
            case 'I':
                appendDesc = "(I)Ljava/lang/StringBuilder;";
                argExpr = "stack[" + slotIndex + "].i";
                break;
            case 'J':
                appendDesc = "(J)Ljava/lang/StringBuilder;";
                argExpr = "stack[" + slotIndex + "].j";
                break;
            case 'F':
                appendDesc = "(F)Ljava/lang/StringBuilder;";
                argExpr = "stack[" + slotIndex + "].f";
                break;
            case 'D':
                appendDesc = "(D)Ljava/lang/StringBuilder;";
                argExpr = "stack[" + slotIndex + "].d";
                break;
            default:
                if ("Ljava/lang/String;".equals(desc)) {
                    appendDesc = "(Ljava/lang/String;)Ljava/lang/StringBuilder;";
                } else {
                    appendDesc = "(Ljava/lang/Object;)Ljava/lang/StringBuilder;";
                }
                argExpr = "stack[" + slotIndex + "].l";
                break;
        }
        String apExpr = cachedMethod("java/lang/StringBuilder", "append", appendDesc, false, "_sbc");
        this.out.append("                { jmethodID _ap = ").append(apExpr).append(";\n")
                .append("                  jobject _r = (_ap != NULL) ? (*env)->CallObjectMethod(env, _sb, _ap, ")
                .append(argExpr).append(") : NULL;\n")
                .append("                  if (_r != NULL) (*env)->DeleteLocalRef(env, _r);\n")
                .append("                  if ((*env)->ExceptionCheck(env)) break; }\n");
    }

    private void emitInvoke(MethodInsnNode node, int opcode, int before, int after, int index) {
        Type[] argumentTypes = Type.getArgumentTypes(node.desc);
        Type returnType = Type.getReturnType(node.desc);
        boolean isStaticCall = opcode == Opcodes.INVOKESTATIC;
        boolean refResult = returnType.getSort() != Type.VOID && StackFlow.kind(returnType.getDescriptor()) == StackFlow.REF;
        int base = before - argumentTypes.length - (isStaticCall ? 0 : 1);
        if (!isStaticCall) {
            this.emitNullCheck(base, index);
        }
        String accessor = CType.accessor(returnType.getDescriptor());
        int cSlot = this.meta.classSlot(node.owner);
        StringBuilder call = new StringBuilder(256);
        call.append("{ jclass _c = ").append(cachedClass(node.owner))
                .append("; if (_c != NULL) { jmethodID _m = ")
                .append(cachedMethod(node.owner, node.name, node.desc, isStaticCall, "_c"))
                .append("; if (_m != NULL) { ");
        if (!"V".equals(returnType.getDescriptor())) {
            call.append("stack[").append(after - 1).append("].").append(CType.slot(returnType.getDescriptor())).append(" = ");
        }
        if (isStaticCall) {
            call.append("(*env)->CallStatic").append(accessor).append("Method(env, _c, _m");
            this.appendArguments(call, argumentTypes, base);
        } else if (opcode == Opcodes.INVOKESPECIAL) {
            call.append("(*env)->CallNonvirtual").append(accessor).append("Method(env, stack[").append(base)
                    .append("].l, _c, _m");
            this.appendArguments(call, argumentTypes, base + 1);
        } else {
            call.append("(*env)->Call").append(accessor).append("Method(env, stack[").append(base)
                    .append("].l, _m");
            this.appendArguments(call, argumentTypes, base + 1);
        }
        call.append(");");
        if (refResult) {
            call.append(" _kn_allocs++;");
        }
        call.append(" } kn_cls_rel(env, ").append(cSlot).append("u, _c); } }");
        this.line(call.toString());
    }

    private void appendArguments(StringBuilder call, Type[] argumentTypes, int first) {
        for (int index = 0; index < argumentTypes.length; index++) {
            call.append(", ").append(jniArgExpr(argumentTypes[index].getDescriptor(), first + index));
        }
    }

    private static String jniArgExpr(String desc, int slotIdx) {
        if (desc.charAt(0) == 'Z') {
            return "(jboolean)(stack[" + slotIdx + "].i & 1)";
        }
        return "(" + jniArgCast(desc) + ") stack[" + slotIdx + "]." + CType.slot(desc);
    }

    private static String jniArgCast(String desc) {
        switch (desc.charAt(0)) {
            case 'Z': return "jboolean";
            case 'B': return "jbyte";
            case 'C': return "jchar";
            case 'S': return "jshort";
            case 'I': return "jint";
            case 'J': return "jlong";
            case 'F': return "jfloat";
            case 'D': return "jdouble";
            default: return "jobject";
        }
    }

    private void emitLdc(LdcInsnNode node, int target, int before, int after, int index) {
        Object constant = node.cst;
        if (constant instanceof Integer iv) {
            this.line("stack[" + target + "].i = " + this.expr.synthI32(iv) + ";");
        } else if (constant instanceof Long lv) {
            this.line("stack[" + target + "].j = " + this.expr.synthI64(lv) + ";");
        } else if (constant instanceof Float fv) {
            this.line("stack[" + target + "].f = " + this.expr.synthF32(fv) + ";");
        } else if (constant instanceof Double dv) {
            this.line("stack[" + target + "].d = " + this.expr.synthF64(dv) + ";");
        } else if (constant instanceof String sv) {
            this.emitString(sv, target);
        } else if (constant instanceof Type tv) {
            this.emitClassLiteral(tv, target);
        } else if (constant instanceof ConstantDynamic condy) {
            if (this.bridge == null) {
                throw new IllegalStateException("BridgeEmitter required for ConstantDynamic");
            }
            String bridgeName = this.bridge.bridgeConstantDynamic(condy);
            MethodInsnNode call = new MethodInsnNode(
                    Opcodes.INVOKESTATIC, this.owner, bridgeName, "()" + condy.getDescriptor(), false);
            this.emitInvoke(call, Opcodes.INVOKESTATIC, before, after, index);
        } else {
            throw new IllegalStateException("Unsupported LDC constant " + constant);
        }
    }

    private void emitString(String value, int target) {
        if (value.isEmpty()) {
            this.line("{ static const jchar _e[1] = {0}; stack[" + target
                    + "].l = kn_intern(env, (*env)->NewString(env, _e, 0)); _kn_allocs++; }");
            return;
        }
        long key = this.meta.nextKey();
        this.out.append("    { static const jchar _s[").append(value.length()).append("] = {");
        for (int i = 0; i < value.length(); i++) {
            if (i > 0) this.out.append(',');
            int ch = value.charAt(i);
            if (this.options.isStringObfuscationEnabled()) {
                int mask = (int) (this.meta.mix64(key ^ (long) i) & 0xFFFFL);
                ch = (ch ^ mask) & 0xFFFF;
            }
            this.out.append(ch);
        }
        this.out.append("};\n");
        if (this.options.isStringObfuscationEnabled()) {
            long rtMasked = key ^ this.meta.runtimeXor();
            this.out.append("      stack[").append(target).append("].l = kn_str_dec(env, _s, ")
                    .append(value.length()).append(", 0x").append(Long.toHexString(rtMasked)).append("ULL, 1); _kn_allocs++; }\n");
        } else {
            this.out.append("      stack[").append(target).append("].l = kn_intern(env, (*env)->NewString(env, _s, ")
                    .append(value.length()).append(")); _kn_allocs++; }\n");
        }
    }

    private void emitClassLiteral(Type type, int target) {
        switch (type.getSort()) {
            case Type.BOOLEAN:
            case Type.BYTE:
            case Type.CHAR:
            case Type.SHORT:
            case Type.INT:
            case Type.LONG:
            case Type.FLOAT:
            case Type.DOUBLE: {
                String wrapper = wrapperClass(type.getSort());
                String fid = cachedField(wrapper, "TYPE", "Ljava/lang/Class;", true, "_w");
                this.line("{ jclass _w = " + cachedClass(wrapper) + "; if (_w != NULL) { jfieldID _f = " + fid
                        + "; if (_f != NULL) { stack[" + target + "].l = (*env)->GetStaticObjectField(env, _w, _f); _kn_allocs++; } } }");
                return;
            }
            case Type.VOID: {
                String fid = cachedField("java/lang/Void", "TYPE", "Ljava/lang/Class;", true, "_w");
                this.line("{ jclass _w = " + cachedClass("java/lang/Void") + "; if (_w != NULL) { jfieldID _f = " + fid
                        + "; if (_f != NULL) { stack[" + target + "].l = (*env)->GetStaticObjectField(env, _w, _f); _kn_allocs++; } } }");
                return;
            }
            case Type.ARRAY:
                this.line("stack[" + target + "].l = " + cachedClass(type.getDescriptor()) + "; _kn_allocs++;");
                return;
            default:
                this.line("stack[" + target + "].l = " + cachedClass(type.getInternalName()) + "; _kn_allocs++;");
                return;
        }
    }

    private static String wrapperClass(int sort) {
        switch (sort) {
            case Type.BOOLEAN: return "java/lang/Boolean";
            case Type.BYTE: return "java/lang/Byte";
            case Type.CHAR: return "java/lang/Character";
            case Type.SHORT: return "java/lang/Short";
            case Type.INT: return "java/lang/Integer";
            case Type.LONG: return "java/lang/Long";
            case Type.FLOAT: return "java/lang/Float";
            default: return "java/lang/Double";
        }
    }

    private void emitArrayLoad(int before, int index, String suffix, String ctype, char member) {
        this.emitNullCheck(before - 2, index);
        this.line("{ " + ctype + " _v = 0; (*env)->Get" + suffix
                + "ArrayRegion(env, (" + ctype + "Array) stack[" + (before - 2) + "].l, stack["
                + (before - 1) + "].i, 1, &_v); stack[" + (before - 2) + "]." + member + " = _v; }");
    }

    private void emitArrayStore(int before, int index, String suffix, String ctype, char member) {
        this.emitNullCheck(before - 3, index);
        this.line("{ " + ctype + " _v = (" + ctype + ") stack[" + (before - 1) + "]." + member
                + "; (*env)->Set" + suffix + "ArrayRegion(env, (" + ctype + "Array) stack["
                + (before - 3) + "].l, stack[" + (before - 2) + "].i, 1, &_v); }");
    }

    private void cmp(int before, char slot, boolean nanHigh) {
        String a = "stack[" + (before - 2) + "]." + slot;
        String b = "stack[" + (before - 1) + "]." + slot;
        String nan = nanHigh ? "1" : "-1";
        this.line("stack[" + (before - 2) + "].i = (" + a + " > " + b + ") ? 1 : ((" + a + " < " + b
                + ") ? -1 : ((" + a + " == " + b + ") ? 0 : " + nan + "));");
    }

    private void branch(String condition, AbstractInsnNode node, int fromIndex) {
        int targetIdx = this.indexes.get(((JumpInsnNode) node).label);
        if (this.flow != null) {
            CNonlinearFlowObfuscator.Block trueBlock = this.flow.blockForIndex(targetIdx);
            if (trueBlock == null) {
                throw new IllegalStateException("Missing nonlinear branch block for label " + targetIdx);
            }
            CNonlinearFlowObfuscator.Block falseBlock = this.currentBlock.nextBlockIdx >= 0
                    ? this.flow.blockByTableIndex(this.currentBlock.nextBlockIdx)
                    : null;
            StackFlow.State afterState = StackFlow.step(node, this.states[fromIndex]);
            String compact = compactSnippet(afterState);
            this.line(this.flow.emitBranchlessTransition(this.currentBlock, condition, trueBlock, falseBlock, compact));
            return;
        }
        this.line("if (" + condition + ") " + this.jumpToLabel(targetIdx, fromIndex));
    }

    private static String cIntCase(int value) {
        return value == Integer.MIN_VALUE ? "INT32_MIN" : Integer.toString(value);
    }

    private void emitTableSwitch(TableSwitchInsnNode node, int before, int fromIndex) {
        this.out.append("    switch (stack[").append(before - 1).append("].i) {\n");
        for (int index = 0; index < node.labels.size(); index++) {
            this.out.append("        case ").append(cIntCase(node.min + index)).append(": ")
                    .append(this.jumpToLabel(this.indexes.get(node.labels.get(index)), fromIndex)).append('\n');
        }
        this.out.append("        default: ").append(this.jumpToLabel(this.indexes.get(node.dflt), fromIndex)).append("\n    }\n");
    }

    private void emitLookupSwitch(LookupSwitchInsnNode node, int before, int fromIndex) {
        this.out.append("    switch (stack[").append(before - 1).append("].i) {\n");
        for (int index = 0; index < node.keys.size(); index++) {
            this.out.append("        case ").append(cIntCase(node.keys.get(index))).append(": ")
                    .append(this.jumpToLabel(this.indexes.get(node.labels.get(index)), fromIndex)).append('\n');
        }
        this.out.append("        default: ").append(this.jumpToLabel(this.indexes.get(node.dflt), fromIndex)).append("\n    }\n");
    }

    private void emitStackManip(int opcode, int before, StackFlow.State state) {
        int consumed;
        int[] perm;
        int cat0 = state.category(0);
        switch (opcode) {
            case Opcodes.DUP:
                consumed = 1;
                perm = new int[]{0, 0};
                break;
            case Opcodes.DUP_X1:
                consumed = 2;
                perm = new int[]{1, 0, 1};
                break;
            case Opcodes.DUP_X2:
                if (state.category(1) == 2) {
                    consumed = 2;
                    perm = new int[]{1, 0, 1};
                } else {
                    consumed = 3;
                    perm = new int[]{2, 0, 1, 2};
                }
                break;
            case Opcodes.DUP2:
                if (cat0 == 2) {
                    consumed = 1;
                    perm = new int[]{0, 0};
                } else {
                    consumed = 2;
                    perm = new int[]{0, 1, 0, 1};
                }
                break;
            case Opcodes.DUP2_X1:
                if (cat0 == 2) {
                    consumed = 2;
                    perm = new int[]{1, 0, 1};
                } else {
                    consumed = 3;
                    perm = new int[]{1, 2, 0, 1, 2};
                }
                break;
            case Opcodes.DUP2_X2:
                if (cat0 == 2) {
                    if (state.category(1) == 2) {
                        consumed = 2;
                        perm = new int[]{1, 0, 1};
                    } else {
                        consumed = 3;
                        perm = new int[]{2, 0, 1, 2};
                    }
                } else if (state.category(2) == 2) {
                    consumed = 3;
                    perm = new int[]{1, 2, 0, 1, 2};
                } else {
                    consumed = 4;
                    perm = new int[]{2, 3, 0, 1, 2, 3};
                }
                break;
            default:
                consumed = 2;
                perm = new int[]{1, 0};
                break;
        }
        int base = before - consumed;
        StringBuilder block = new StringBuilder(128);
        block.append("    { jvalue _t[").append(consumed).append("];\n");
        for (int index = 0; index < consumed; index++) {
            block.append("      _t[").append(index).append("] = stack[").append(base + index).append("];\n");
        }
        for (int index = 0; index < perm.length; index++) {
            block.append("      stack[").append(base + index).append("] = _t[").append(perm[index]).append("];\n");
        }
        block.append("    }\n");
        this.out.append(block);
    }

    private static String memberOf(int opcode) {
        switch (opcode) {
            case Opcodes.ILOAD:
            case Opcodes.ISTORE:
                return "i";
            case Opcodes.LLOAD:
            case Opcodes.LSTORE:
                return "j";
            case Opcodes.FLOAD:
            case Opcodes.FSTORE:
                return "f";
            case Opcodes.DLOAD:
            case Opcodes.DSTORE:
                return "d";
            default:
                return "l";
        }
    }

    private static int loadOf(int storeOpcode) {
        switch (storeOpcode) {
            case Opcodes.ISTORE: return Opcodes.ILOAD;
            case Opcodes.LSTORE: return Opcodes.LLOAD;
            case Opcodes.FSTORE: return Opcodes.FLOAD;
            case Opcodes.DSTORE: return Opcodes.DLOAD;
            default: return Opcodes.ALOAD;
        }
    }

    private static String newArraySuffix(int operand) {
        switch (operand) {
            case Opcodes.T_BOOLEAN: return "Boolean";
            case Opcodes.T_CHAR: return "Char";
            case Opcodes.T_FLOAT: return "Float";
            case Opcodes.T_DOUBLE: return "Double";
            case Opcodes.T_BYTE: return "Byte";
            case Opcodes.T_SHORT: return "Short";
            case Opcodes.T_INT: return "Int";
            case Opcodes.T_LONG: return "Long";
            default: throw new IllegalArgumentException("Bad array operand " + operand);
        }
    }
}
