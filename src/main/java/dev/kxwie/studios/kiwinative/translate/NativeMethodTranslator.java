package dev.kxwie.studios.kiwinative.translate;

import dev.kxwie.studios.kiwinative.pipeline.Options;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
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
    private final StackFlow.State[] states;
    private final Map<AbstractInsnNode, Integer> indexes = new IdentityHashMap<>();
    private final List<List<HandlerEntry>> handlersByInsn;
    private final String owner;

    private final StringBuilder out = new StringBuilder(2048);
    private final Type[] arguments;
    private final Type result;
    private final boolean isStatic;
    private int stringSeedCounter = 0;

    private NativeMethodTranslator(String owner, MethodNode method, Options options) {
        this.owner = owner;
        this.method = method;
        this.options = options != null ? options : new Options();
        this.isStatic = (method.access & Opcodes.ACC_STATIC) != 0;
        this.arguments = Type.getArgumentTypes(method.desc);
        this.result = Type.getReturnType(method.desc);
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
            switch (opcode) {
                case Opcodes.JSR:
                case Opcodes.RET:
                    return false;
                case Opcodes.INVOKEDYNAMIC:
                    if (!isSupportedStringConcat((InvokeDynamicInsnNode) node)) {
                        return false;
                    }
                    break;
                case Opcodes.LDC: {
                    Object constant = ((LdcInsnNode) node).cst;
                    if (!(constant instanceof Integer || constant instanceof Long
                            || constant instanceof Float || constant instanceof Double
                            || constant instanceof String || constant instanceof Type)) {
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
        sig.append("static ").append(CType.declare(Type.getReturnType(descriptor).getDescriptor()))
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
        return new NativeMethodTranslator(owner, method, options).emit(functionName);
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

    private String emit(String functionName) {
        int localCount = Math.max(this.method.maxLocals, this.initialLocalCount());
        if (localCount < 1) {
            localCount = 1;
        }
        int stackCount = this.maxStackHeight() + 2;

        this.out.append(signature(functionName, this.isStatic, this.method.desc)).append(" {\n");
        this.out.append("    (void)env; ").append(this.isStatic ? "(void)clazz;\n" : "(void)self;\n");
        this.out.append("    jvalue local[").append(localCount).append("];\n");
        this.out.append("    jvalue stack[").append(stackCount).append("];\n");
        this.out.append("    memset(local, 0, sizeof(local));\n");
        this.out.append("    memset(stack, 0, sizeof(stack));\n");

        if (this.options.isFlowObfuscationEnabled()) {
            long seed = 0x9E3779B97F4A7C15L;
            for (int i = 0; i < functionName.length(); i++) {
                seed = (seed ^ functionName.charAt(i)) * 0x100000001B3L;
            }
            long u = seed & 0xFFFFFFFFL;
            this.out.append("    { volatile uint32_t _k = ").append(u).append("u; ")
                    .append("if ((((_k * (_k + 1u)) & 1u) != 0u) || ((((_k | 1u) * (_k | 1u)) & 7u) != 1u)) { ")
                    .append(CType.defaultReturn(this.result.getDescriptor())).append(" } }\n");
        }

        int local = 0;
        if (!this.isStatic) {
            this.out.append("    local[0].l = self;\n");
            local = 1;
        }
        for (int index = 0; index < this.arguments.length; index++) {
            String descriptor = this.arguments[index].getDescriptor();
            this.out.append("    local[").append(local).append("].").append(CType.slot(descriptor))
                    .append(" = arg").append(index).append(";\n");
            local += this.arguments[index].getSize();
        }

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

        this.out.append("    ").append(CType.defaultReturn(this.result.getDescriptor())).append('\n');
        return this.out.append("}\n").toString();
    }

    private void emitExceptionCheck(int index) {
        List<HandlerEntry> handlers = this.handlersByInsn.get(index);
        if (handlers == null || handlers.isEmpty()) {
            this.line("if ((*env)->ExceptionCheck(env)) { " + CType.defaultReturn(this.result.getDescriptor()) + " }");
            return;
        }
        this.out.append("    if ((*env)->ExceptionCheck(env)) {\n");
        this.out.append("        jthrowable _ex = (*env)->ExceptionOccurred(env);\n");
        this.out.append("        (*env)->ExceptionClear(env);\n");
        this.emitHandlerDispatch("_ex", handlers);
        this.out.append("    }\n");
    }

    private void emitHandlerDispatch(String exVar, List<HandlerEntry> handlers) {
        boolean hasCatchAll = false;
        for (HandlerEntry entry : handlers) {
            if (entry.exceptionType == null) {
                this.out.append("        stack[0].l = ").append(exVar).append("; goto L").append(entry.handlerIndex).append(";\n");
                hasCatchAll = true;
                break;
            }
            this.out.append("        { jclass _ec = ").append(findClass(entry.exceptionType)).append("; ")
                    .append("jboolean _hit = (_ec != NULL && (*env)->IsInstanceOf(env, ").append(exVar).append(", _ec)) ? JNI_TRUE : JNI_FALSE; ")
                    .append("if (_ec != NULL) (*env)->DeleteLocalRef(env, _ec); ")
                    .append("if (_hit) { stack[0].l = ").append(exVar).append("; goto L").append(entry.handlerIndex).append("; } }\n");
        }
        if (!hasCatchAll) {
            this.out.append("        (*env)->Throw(env, ").append(exVar).append("); ")
                    .append(CType.defaultReturn(this.result.getDescriptor())).append('\n');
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

    private static String findClass(String internalName) {
        return "(*env)->FindClass(env, \"" + escape(internalName) + "\")";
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
                this.line("stack[" + (after - 1) + "].i = " + (opcode - Opcodes.ICONST_0) + ";");
                return;
            case Opcodes.LCONST_0:
            case Opcodes.LCONST_1:
                this.line("stack[" + (after - 1) + "].j = " + (opcode - Opcodes.LCONST_0) + "LL;");
                return;
            case Opcodes.FCONST_0:
            case Opcodes.FCONST_1:
            case Opcodes.FCONST_2:
                this.line("stack[" + (after - 1) + "].f = " + (opcode - Opcodes.FCONST_0) + ".0f;");
                return;
            case Opcodes.DCONST_0:
            case Opcodes.DCONST_1:
                this.line("stack[" + (after - 1) + "].d = " + (opcode - Opcodes.DCONST_0) + ".0;");
                return;
            case Opcodes.BIPUSH:
            case Opcodes.SIPUSH:
                this.line("stack[" + (after - 1) + "].i = " + ((IntInsnNode) node).operand + ";");
                return;
            case Opcodes.LDC:
                this.emitLdc((LdcInsnNode) node, after - 1);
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
                String member = memberOf(loadOf(opcode));
                this.line("local[" + ((VarInsnNode) node).var + "]." + member + " = stack["
                        + (before - 1) + "]." + member + ";");
                return;
            }
            case Opcodes.ARRAYLENGTH:
                this.emitNullCheck(before - 1, index);
                this.line("stack[" + (before - 1) + "].i = (*env)->GetArrayLength(env, (jarray) stack[" + (before - 1) + "].l);");
                return;
            case Opcodes.IALOAD:
                this.emitArrayLoad(before, index, "Int", "jint", 'i');
                return;
            case Opcodes.LALOAD:
                this.emitArrayLoad(before, index, "Long", "jlong", 'j');
                return;
            case Opcodes.FALOAD:
                this.emitArrayLoad(before, index, "Float", "jfloat", 'f');
                return;
            case Opcodes.DALOAD:
                this.emitArrayLoad(before, index, "Double", "jdouble", 'd');
                return;
            case Opcodes.BALOAD:
                this.emitNullCheck(before - 2, index);
                this.line("stack[" + (before - 2) + "].i = kn_baload(env, stack[" + (before - 2) + "].l, stack[" + (before - 1) + "].i);");
                return;
            case Opcodes.CALOAD:
                this.emitArrayLoad(before, index, "Char", "jchar", 'i');
                return;
            case Opcodes.SALOAD:
                this.emitArrayLoad(before, index, "Short", "jshort", 'i');
                return;
            case Opcodes.AALOAD:
                this.emitNullCheck(before - 2, index);
                this.line("stack[" + (before - 2) + "].l = (*env)->GetObjectArrayElement(env, (jobjectArray) stack["
                        + (before - 2) + "].l, stack[" + (before - 1) + "].i);");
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
                this.line("stack[" + (before - 2) + "].i = (jint)((uint32_t)stack[" + (before - 2) + "].i + (uint32_t)stack[" + (before - 1) + "].i);");
                return;
            case Opcodes.ISUB:
                this.line("stack[" + (before - 2) + "].i = (jint)((uint32_t)stack[" + (before - 2) + "].i - (uint32_t)stack[" + (before - 1) + "].i);");
                return;
            case Opcodes.IMUL:
                this.line("stack[" + (before - 2) + "].i = (jint)((uint32_t)stack[" + (before - 2) + "].i * (uint32_t)stack[" + (before - 1) + "].i);");
                return;
            case Opcodes.IDIV:
                this.emitIntDiv(before, false, index);
                return;
            case Opcodes.IREM:
                this.emitIntDiv(before, true, index);
                return;
            case Opcodes.IAND:
                this.binary(before, 'i', "&");
                return;
            case Opcodes.IOR:
                this.binary(before, 'i', "|");
                return;
            case Opcodes.IXOR:
                this.binary(before, 'i', "^");
                return;
            case Opcodes.LADD:
                this.line("stack[" + (before - 2) + "].j = (jlong)((uint64_t)stack[" + (before - 2) + "].j + (uint64_t)stack[" + (before - 1) + "].j);");
                return;
            case Opcodes.LSUB:
                this.line("stack[" + (before - 2) + "].j = (jlong)((uint64_t)stack[" + (before - 2) + "].j - (uint64_t)stack[" + (before - 1) + "].j);");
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
                this.binary(before, 'j', "^");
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
                this.line("stack[" + (before - 1) + "].i = (jint)(0u - (uint32_t)stack[" + (before - 1) + "].i);");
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
                this.line("local[" + iinc.var + "].i = (jint)((uint32_t)local[" + iinc.var + "].i + (uint32_t)((jint)" + iinc.incr + "));");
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
                this.branch("stack[" + (before - 1) + "].i == 0", node);
                return;
            case Opcodes.IFNE:
                this.branch("stack[" + (before - 1) + "].i != 0", node);
                return;
            case Opcodes.IFLT:
                this.branch("stack[" + (before - 1) + "].i < 0", node);
                return;
            case Opcodes.IFGE:
                this.branch("stack[" + (before - 1) + "].i >= 0", node);
                return;
            case Opcodes.IFGT:
                this.branch("stack[" + (before - 1) + "].i > 0", node);
                return;
            case Opcodes.IFLE:
                this.branch("stack[" + (before - 1) + "].i <= 0", node);
                return;
            case Opcodes.IFNULL:
                this.branch("stack[" + (before - 1) + "].l == NULL", node);
                return;
            case Opcodes.IFNONNULL:
                this.branch("stack[" + (before - 1) + "].l != NULL", node);
                return;
            case Opcodes.IF_ICMPEQ:
                this.branch(this.compare(before, "=="), node);
                return;
            case Opcodes.IF_ICMPNE:
                this.branch(this.compare(before, "!="), node);
                return;
            case Opcodes.IF_ICMPLT:
                this.branch(this.compare(before, "<"), node);
                return;
            case Opcodes.IF_ICMPGE:
                this.branch(this.compare(before, ">="), node);
                return;
            case Opcodes.IF_ICMPGT:
                this.branch(this.compare(before, ">"), node);
                return;
            case Opcodes.IF_ICMPLE:
                this.branch(this.compare(before, "<="), node);
                return;
            case Opcodes.IF_ACMPEQ:
                this.branch("(*env)->IsSameObject(env, stack[" + (before - 2) + "].l, stack[" + (before - 1) + "].l)", node);
                return;
            case Opcodes.IF_ACMPNE:
                this.branch("!(*env)->IsSameObject(env, stack[" + (before - 2) + "].l, stack[" + (before - 1) + "].l)", node);
                return;
            case Opcodes.GOTO:
                this.line("goto L" + this.indexes.get(((JumpInsnNode) node).label) + ";");
                return;
            case Opcodes.TABLESWITCH:
                this.emitTableSwitch((TableSwitchInsnNode) node, before);
                return;
            case Opcodes.LOOKUPSWITCH:
                this.emitLookupSwitch((LookupSwitchInsnNode) node, before);
                return;
            case Opcodes.IRETURN: {
                String retDesc = this.result.getDescriptor();
                if ("Z".equals(retDesc)) {
                    this.line("return (jboolean)(stack[" + (before - 1) + "].i & 1);");
                } else {
                    this.line("return (" + CType.declare(retDesc) + ") stack[" + (before - 1) + "].i;");
                }
                return;
            }
            case Opcodes.FRETURN:
                this.line("return stack[" + (before - 1) + "].f;");
                return;
            case Opcodes.LRETURN:
            case Opcodes.DRETURN:
                this.line("return stack[" + (before - 1) + "]." + CType.slot(this.result.getDescriptor()) + ";");
                return;
            case Opcodes.ARETURN:
                this.line("return (" + CType.declare(this.result.getDescriptor()) + ") stack[" + (before - 1) + "].l;");
                return;
            case Opcodes.RETURN:
                this.line("return;");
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
            case Opcodes.INVOKEDYNAMIC:
                this.emitStringConcat((InvokeDynamicInsnNode) node, before, after);
                return;
            case Opcodes.NEW:
                this.line("{ jclass _c = " + findClass(((TypeInsnNode) node).desc)
                        + "; if (_c != NULL) { stack[" + (after - 1) + "].l = (*env)->AllocObject(env, _c); (*env)->DeleteLocalRef(env, _c); } }");
                return;
            case Opcodes.NEWARRAY:
                this.line("stack[" + (after - 1) + "].l = (*env)->New" + newArraySuffix(((IntInsnNode) node).operand)
                        + "Array(env, stack[" + (before - 1) + "].i);");
                return;
            case Opcodes.ANEWARRAY:
                this.line("{ jclass _c = " + findClass(((TypeInsnNode) node).desc)
                        + "; if (_c != NULL) { stack[" + (after - 1) + "].l = (*env)->NewObjectArray(env, stack["
                        + (before - 1) + "].i, _c, NULL); (*env)->DeleteLocalRef(env, _c); } }");
                return;
            case Opcodes.MULTIANEWARRAY:
                this.emitMultiANewArray((MultiANewArrayInsnNode) node, before, after);
                return;
            case Opcodes.CHECKCAST:
                this.emitCheckCast((TypeInsnNode) node, before, index);
                return;
            case Opcodes.INSTANCEOF:
                this.line("{ jclass _c = " + findClass(((TypeInsnNode) node).desc)
                        + "; stack[" + (after - 1) + "].i = (stack[" + (before - 1)
                        + "].l != NULL && _c != NULL && (*env)->IsInstanceOf(env, stack[" + (before - 1)
                        + "].l, _c)) ? 1 : 0; if (_c != NULL) (*env)->DeleteLocalRef(env, _c); }");
                return;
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
        this.out.append("    if (").append(b).append(" == 0) { (*env)->ThrowNew(env, ")
                .append(findClass("java/lang/ArithmeticException")).append(", \"/ by zero\"); }\n");
        this.emitExceptionCheck(index);
        this.line(a + " = (" + a + " == INT32_MIN && " + b + " == -1) ? " + (rem ? "0" : "INT32_MIN")
                + " : (" + a + (rem ? " % " : " / ") + b + ");");
    }

    private void emitLongDiv(int before, boolean rem, int index) {
        String a = "stack[" + (before - 2) + "].j";
        String b = "stack[" + (before - 1) + "].j";
        this.out.append("    if (").append(b).append(" == 0LL) { (*env)->ThrowNew(env, ")
                .append(findClass("java/lang/ArithmeticException")).append(", \"/ by zero\"); }\n");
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
        this.out.append("        if (_ex == NULL) { (*env)->ThrowNew(env, ")
                .append(findClass("java/lang/NullPointerException"))
                .append(", \"\"); _ex = (*env)->ExceptionOccurred(env); (*env)->ExceptionClear(env); }\n");
        if (handlers != null && !handlers.isEmpty()) {
            this.emitHandlerDispatch("_ex", handlers);
        } else {
            this.out.append("        (*env)->Throw(env, _ex); ")
                    .append(CType.defaultReturn(this.result.getDescriptor())).append('\n');
        }
        this.out.append("    }\n");
    }

    private void emitCheckCast(TypeInsnNode node, int before, int index) {
        if ("java/lang/Object".equals(node.desc)) {
            return;
        }
        String cls = findClass(node.desc);
        this.line("{ jclass _c = " + cls + "; jboolean _bad = (stack[" + (before - 1)
                + "].l != NULL && _c != NULL && !(*env)->IsInstanceOf(env, stack[" + (before - 1)
                + "].l, _c)) ? JNI_TRUE : JNI_FALSE; if (_c != NULL) (*env)->DeleteLocalRef(env, _c); "
                + "if (_bad) { (*env)->ThrowNew(env, " + findClass("java/lang/ClassCastException")
                + ", \"" + escape(node.desc) + "\"); } }");
        this.emitExceptionCheck(index);
    }

    private void emitNullCheck(int slot, int index) {
        this.line("if (stack[" + slot + "].l == NULL) { (*env)->ThrowNew(env, "
                + findClass("java/lang/NullPointerException") + ", \"\"); }");
        this.emitExceptionCheck(index);
    }

    private void emitField(FieldInsnNode node, int opcode, int before, int after, int index) {
        String accessor = CType.accessor(node.desc);
        char slot = CType.slot(node.desc);
        String classId = findClass(node.owner);
        boolean isStaticField = opcode == Opcodes.GETSTATIC || opcode == Opcodes.PUTSTATIC;
        String id = "(*env)->" + (isStaticField ? "GetStaticFieldID" : "GetFieldID") + "(env, _c, \""
                + escape(node.name) + "\", \"" + escape(node.desc) + "\")";
        switch (opcode) {
            case Opcodes.GETSTATIC:
                this.line("{ jclass _c = " + classId + "; if (_c != NULL) { jfieldID _f = " + id
                        + "; if (_f != NULL) stack[" + (after - 1) + "]." + slot + " = (*env)->GetStatic"
                        + accessor + "Field(env, _c, _f); (*env)->DeleteLocalRef(env, _c); } }");
                return;
            case Opcodes.PUTSTATIC:
                this.line("{ jclass _c = " + classId + "; if (_c != NULL) { jfieldID _f = " + id
                        + "; if (_f != NULL) (*env)->SetStatic" + accessor + "Field(env, _c, _f, ("
                        + jniArgCast(node.desc) + ") stack[" + (before - 1) + "]." + slot + "); (*env)->DeleteLocalRef(env, _c); } }");
                return;
            case Opcodes.GETFIELD:
                this.emitNullCheck(before - 1, index);
                this.line("{ jclass _c = " + classId + "; if (_c != NULL) { jfieldID _f = " + id
                        + "; if (_f != NULL) stack[" + (after - 1) + "]." + slot + " = (*env)->Get"
                        + accessor + "Field(env, stack[" + (before - 1) + "].l, _f); (*env)->DeleteLocalRef(env, _c); } }");
                return;
            case Opcodes.PUTFIELD:
                this.emitNullCheck(before - 2, index);
                this.line("{ jclass _c = " + classId + "; if (_c != NULL) { jfieldID _f = " + id
                        + "; if (_f != NULL) (*env)->Set" + accessor + "Field(env, stack[" + (before - 2)
                        + "].l, _f, (" + jniArgCast(node.desc) + ") stack[" + (before - 1) + "]." + slot + "); (*env)->DeleteLocalRef(env, _c); } }");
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
        return "makeConcatWithConstants".equals(indy.bsm.getName())
                && indy.bsmArgs != null
                && indy.bsmArgs.length >= 1
                && indy.bsmArgs[0] instanceof String;
    }

    private void emitMultiANewArray(MultiANewArrayInsnNode node, int before, int after) {
        int dims = node.dims;
        int base = before - dims;
        StringBuilder sb = new StringBuilder(160);
        sb.append("{ jint _dims[").append(dims).append("] = {");
        for (int i = 0; i < dims; i++) {
            if (i > 0) sb.append(", ");
            sb.append("stack[").append(base + i).append("].i");
        }
        sb.append("}; stack[").append(after - 1).append("].l = kn_multianewarray(env, \"")
                .append(escape(node.desc)).append("\", _dims, ").append(dims).append("); }");
        this.line(sb.toString());
    }

    private void emitStringConcat(InvokeDynamicInsnNode indy, int before, int after) {
        Type[] argTypes = Type.getArgumentTypes(indy.desc);
        int base = before - argTypes.length;
        this.out.append("    {\n");
        this.out.append("        jclass _sbc = (*env)->FindClass(env, \"java/lang/StringBuilder\");\n");
        this.out.append("        jobject _sb = NULL;\n");
        this.out.append("        if (_sbc != NULL) {\n");
        this.out.append("            jmethodID _init = (*env)->GetMethodID(env, _sbc, \"<init>\", \"()V\");\n");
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

        this.out.append("                jmethodID _ts = (*env)->GetMethodID(env, _sbc, \"toString\", \"()Ljava/lang/String;\");\n");
        this.out.append("                if (_ts != NULL) stack[").append(after - 1).append("].l = (*env)->CallObjectMethod(env, _sb, _ts);\n");
        this.out.append("            } while (0);\n");
        this.out.append("        }\n");
        this.out.append("        if (_sb != NULL) (*env)->DeleteLocalRef(env, _sb);\n");
        this.out.append("        if (_sbc != NULL) (*env)->DeleteLocalRef(env, _sbc);\n");
        this.out.append("    }\n");
    }

    private void emitAppendLiteralString(String value) {
        if (value.isEmpty()) {
            return;
        }
        int seed = ((value.hashCode() ^ (++this.stringSeedCounter * 0x9E37)) & 0xFFFF) | 1;
        int mult = (((this.stringSeedCounter * 131) ^ 0x45D9) & 0xFFFF) | 1;
        this.out.append("                { static const jchar _cs[").append(value.length()).append("] = {");
        for (int i = 0; i < value.length(); i++) {
            if (i > 0) this.out.append(',');
            int ch = value.charAt(i);
            if (this.options.isStringObfuscationEnabled()) {
                ch = (ch ^ ((seed + i * mult) & 0xFFFF)) & 0xFFFF;
            }
            this.out.append(ch);
        }
        this.out.append("};\n");
        if (this.options.isStringObfuscationEnabled()) {
            this.out.append("                  jstring _frag = kn_str_dec(env, _cs, ").append(value.length())
                    .append(", ").append(seed).append("u, ").append(mult).append("u);\n");
        } else {
            this.out.append("                  jstring _frag = (*env)->NewString(env, _cs, ").append(value.length()).append(");\n");
        }
        this.out.append("                  jmethodID _ap = (*env)->GetMethodID(env, _sbc, \"append\", \"(Ljava/lang/String;)Ljava/lang/StringBuilder;\");\n");
        this.out.append("                  jobject _r = (_ap != NULL) ? (*env)->CallObjectMethod(env, _sb, _ap, _frag) : NULL;\n");
        this.out.append("                  if (_r != NULL) (*env)->DeleteLocalRef(env, _r);\n");
        this.out.append("                  if (_frag != NULL) (*env)->DeleteLocalRef(env, _frag);\n");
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
        this.out.append("                { jmethodID _ap = (*env)->GetMethodID(env, _sbc, \"append\", \"")
                .append(appendDesc).append("\");\n")
                .append("                  jobject _r = (_ap != NULL) ? (*env)->CallObjectMethod(env, _sb, _ap, ")
                .append(argExpr).append(") : NULL;\n")
                .append("                  if (_r != NULL) (*env)->DeleteLocalRef(env, _r);\n")
                .append("                  if ((*env)->ExceptionCheck(env)) break; }\n");
    }

    private void emitInvoke(MethodInsnNode node, int opcode, int before, int after, int index) {
        Type[] argumentTypes = Type.getArgumentTypes(node.desc);
        Type returnType = Type.getReturnType(node.desc);
        boolean isStaticCall = opcode == Opcodes.INVOKESTATIC;
        int base = before - argumentTypes.length - (isStaticCall ? 0 : 1);
        if (!isStaticCall) {
            this.emitNullCheck(base, index);
        }
        String accessor = CType.accessor(returnType.getDescriptor());
        StringBuilder call = new StringBuilder(256);
        call.append("{ jclass _c = ").append(findClass(node.owner)).append("; if (_c != NULL) { jmethodID _m = (*env)->")
                .append(isStaticCall ? "GetStaticMethodID" : "GetMethodID")
                .append("(env, _c, \"").append(escape(node.name)).append("\", \"").append(escape(node.desc))
                .append("\"); if (_m != NULL) { ");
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
        call.append("); } (*env)->DeleteLocalRef(env, _c); } }");
        this.line(call.toString());
    }

    private void appendArguments(StringBuilder call, Type[] argumentTypes, int first) {
        for (int index = 0; index < argumentTypes.length; index++) {
            String desc = argumentTypes[index].getDescriptor();
            call.append(", (").append(jniArgCast(desc)).append(") stack[").append(first + index).append("].")
                    .append(CType.slot(desc));
        }
    }

    private static String jniArgCast(String desc) {
        switch (desc.charAt(0)) {
            case 'Z':
                return "jboolean";
            case 'B':
                return "jbyte";
            case 'C':
                return "jchar";
            case 'S':
                return "jshort";
            case 'I':
                return "jint";
            case 'J':
                return "jlong";
            case 'F':
                return "jfloat";
            case 'D':
                return "jdouble";
            default:
                return "jobject";
        }
    }

    private void emitLdc(LdcInsnNode node, int target) {
        Object constant = node.cst;
        if (constant instanceof Integer) {
            int v = (Integer) constant;
            this.line("stack[" + target + "].i = " + (v == Integer.MIN_VALUE ? "INT32_MIN" : v) + ";");
        } else if (constant instanceof Long) {
            long v = (Long) constant;
            this.line("stack[" + target + "].j = " + (v == Long.MIN_VALUE ? "INT64_MIN" : (v + "LL")) + ";");
        } else if (constant instanceof Float) {
            this.line("stack[" + target + "].f = kn_f(0x"
                    + Integer.toHexString(Float.floatToRawIntBits((Float) constant)) + "u);");
        } else if (constant instanceof Double) {
            this.line("stack[" + target + "].d = kn_d(0x"
                    + Long.toHexString(Double.doubleToRawLongBits((Double) constant)) + "ull);");
        } else if (constant instanceof String) {
            this.emitString((String) constant, target);
        } else if (constant instanceof Type) {
            this.emitClassLiteral((Type) constant, target);
        } else {
            throw new IllegalStateException("Unsupported LDC constant " + constant);
        }
    }

    private void emitString(String value, int target) {
        if (value.isEmpty()) {
            this.line("{ static const jchar _e[1] = {0}; stack[" + target + "].l = (*env)->NewString(env, _e, 0); }");
            return;
        }
        int seed = ((value.hashCode() ^ (++this.stringSeedCounter * 0x9E37)) & 0xFFFF) | 1;
        int mult = (((this.stringSeedCounter * 131) ^ 0x45D9) & 0xFFFF) | 1;
        this.out.append("    { static const jchar _s[").append(value.length()).append("] = {");
        for (int i = 0; i < value.length(); i++) {
            if (i > 0) {
                this.out.append(',');
            }
            int ch = value.charAt(i);
            if (this.options.isStringObfuscationEnabled()) {
                int mask = (seed + i * mult) & 0xFFFF;
                ch = (ch ^ mask) & 0xFFFF;
            }
            this.out.append(ch);
        }
        this.out.append("};\n");
        if (this.options.isStringObfuscationEnabled()) {
            this.out.append("      stack[").append(target).append("].l = kn_str_dec(env, _s, ")
                    .append(value.length()).append(", ").append(seed).append("u, ").append(mult).append("u); }\n");
        } else {
            this.out.append("      stack[").append(target).append("].l = (*env)->NewString(env, _s, ")
                    .append(value.length()).append("); }\n");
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
                this.line("{ jclass _w = " + findClass(wrapper) + "; if (_w != NULL) { stack[" + target
                        + "].l = (*env)->GetStaticObjectField(env, _w, (*env)->GetStaticFieldID(env, _w, \"TYPE\", \"Ljava/lang/Class;\")); (*env)->DeleteLocalRef(env, _w); } }");
                return;
            }
            case Type.VOID:
                this.line("{ jclass _w = " + findClass("java/lang/Void") + "; if (_w != NULL) { stack[" + target
                        + "].l = (*env)->GetStaticObjectField(env, _w, (*env)->GetStaticFieldID(env, _w, \"TYPE\", \"Ljava/lang/Class;\")); (*env)->DeleteLocalRef(env, _w); } }");
                return;
            case Type.ARRAY:
                this.line("stack[" + target + "].l = (*env)->FindClass(env, \"" + escape(type.getDescriptor()) + "\");");
                return;
            default:
                this.line("stack[" + target + "].l = (*env)->FindClass(env, \"" + escape(type.getInternalName()) + "\");");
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

    private void branch(String condition, AbstractInsnNode node) {
        this.line("if (" + condition + ") goto L" + this.indexes.get(((JumpInsnNode) node).label) + ";");
    }

    private String compare(int before, String operator) {
        return "stack[" + (before - 2) + "].i " + operator + " stack[" + (before - 1) + "].i";
    }

    private void emitTableSwitch(TableSwitchInsnNode node, int before) {
        this.out.append("    switch (stack[").append(before - 1).append("].i) {\n");
        for (int index = 0; index < node.labels.size(); index++) {
            this.out.append("        case ").append(node.min + index).append(": goto L")
                    .append(this.indexes.get(node.labels.get(index))).append(";\n");
        }
        this.out.append("        default: goto L").append(this.indexes.get(node.dflt)).append(";\n    }\n");
    }

    private void emitLookupSwitch(LookupSwitchInsnNode node, int before) {
        this.out.append("    switch (stack[").append(before - 1).append("].i) {\n");
        for (int index = 0; index < node.keys.size(); index++) {
            this.out.append("        case ").append(node.keys.get(index)).append(": goto L")
                    .append(this.indexes.get(node.labels.get(index))).append(";\n");
        }
        this.out.append("        default: goto L").append(this.indexes.get(node.dflt)).append(";\n    }\n");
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

    private static String escape(String value) {
        return value.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}
