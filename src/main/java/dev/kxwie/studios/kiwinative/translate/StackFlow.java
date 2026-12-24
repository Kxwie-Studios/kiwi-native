package dev.kxwie.studios.kiwinative.translate;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.FieldInsnNode;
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

public final class StackFlow {
    public static final class State {
        final int[] categories;

        State(int[] categories) {
            this.categories = categories;
        }

        public int height() {
            return this.categories.length;
        }

        public int category(int offsetFromTop) {
            int index = this.categories.length - 1 - offsetFromTop;
            return index >= 0 && index < this.categories.length ? this.categories[index] : 1;
        }
    }

    private StackFlow() {
    }

    public static State[] analyze(MethodNode method) {
        int size = method.instructions.size();
        State[] states = new State[size];
        if (size == 0) {
            return states;
        }

        Map<AbstractInsnNode, Integer> indexes = new IdentityHashMap<>(size * 2);
        for (int index = 0; index < size; index++) {
            indexes.put(method.instructions.get(index), index);
        }

        Deque<Integer> pending = new ArrayDeque<>();
        merge(states, pending, 0, new State(new int[0]));
        if (method.tryCatchBlocks != null) {
            for (TryCatchBlockNode block : method.tryCatchBlocks) {
                if (block.handler != null) {
                    Integer idx = indexes.get(block.handler);
                    if (idx != null) {
                        merge(states, pending, idx, new State(new int[]{1}));
                    }
                }
            }
        }

        while (!pending.isEmpty()) {
            int index = pending.removeFirst();
            State input = states[index];
            if (input == null) {
                continue;
            }
            AbstractInsnNode node = method.instructions.get(index);
            if (node.getOpcode() < 0) {
                merge(states, pending, index + 1, input);
                continue;
            }
            State output = step(node, input);
            for (int next : successors(indexes, node, index, size)) {
                merge(states, pending, next, output);
            }
        }
        return states;
    }

    private static void merge(State[] states, Deque<Integer> pending, int index, State incoming) {
        if (index < 0 || index >= states.length) {
            return;
        }
        State existing = states[index];
        if (existing == null) {
            states[index] = incoming;
            pending.addLast(index);
            return;
        }
        if (existing.categories.length != incoming.categories.length) {
            return;
        }
        int[] merged = null;
        for (int i = 0; i < existing.categories.length; i++) {
            int v = (existing.categories[i] == 2 || incoming.categories[i] == 2) ? 2 : 1;
            if (v != existing.categories[i]) {
                if (merged == null) {
                    merged = existing.categories.clone();
                }
                merged[i] = v;
            }
        }
        if (merged != null) {
            states[index] = new State(merged);
            pending.addLast(index);
        }
    }

    private static List<Integer> successors(Map<AbstractInsnNode, Integer> indexes, AbstractInsnNode node, int index, int size) {
        List<Integer> out = new ArrayList<>(2);
        int op = node.getOpcode();
        switch (op) {
            case Opcodes.GOTO:
                addTarget(out, indexes, ((JumpInsnNode) node).label);
                return out;
            case Opcodes.TABLESWITCH: {
                TableSwitchInsnNode ts = (TableSwitchInsnNode) node;
                addTarget(out, indexes, ts.dflt);
                for (LabelNode l : ts.labels) {
                    addTarget(out, indexes, l);
                }
                return out;
            }
            case Opcodes.LOOKUPSWITCH: {
                LookupSwitchInsnNode ls = (LookupSwitchInsnNode) node;
                addTarget(out, indexes, ls.dflt);
                for (LabelNode l : ls.labels) {
                    addTarget(out, indexes, l);
                }
                return out;
            }
            case Opcodes.IRETURN:
            case Opcodes.LRETURN:
            case Opcodes.FRETURN:
            case Opcodes.DRETURN:
            case Opcodes.ARETURN:
            case Opcodes.RETURN:
            case Opcodes.ATHROW:
                return out;
            default:
                break;
        }
        if ((op >= Opcodes.IFEQ && op <= Opcodes.IF_ACMPNE) || op == Opcodes.IFNULL || op == Opcodes.IFNONNULL) {
            addTarget(out, indexes, ((JumpInsnNode) node).label);
        }
        if (index + 1 < size) {
            out.add(index + 1);
        }
        return out;
    }

    private static void addTarget(List<Integer> out, Map<AbstractInsnNode, Integer> indexes, LabelNode label) {
        Integer idx = indexes.get(label);
        if (idx != null) {
            out.add(idx);
        }
    }

    public static State step(AbstractInsnNode node, State input) {
        int op = node.getOpcode();
        List<Integer> s = new ArrayList<>(input.categories.length + 4);
        for (int c : input.categories) {
            s.add(c);
        }

        switch (op) {
            case Opcodes.NOP:
            case Opcodes.IINC:
            case Opcodes.GOTO:
            case Opcodes.INEG:
            case Opcodes.LNEG:
            case Opcodes.FNEG:
            case Opcodes.DNEG:
            case Opcodes.I2B:
            case Opcodes.I2C:
            case Opcodes.I2S:
            case Opcodes.CHECKCAST:
            case Opcodes.RETURN:
                break;
            case Opcodes.ACONST_NULL:
            case Opcodes.ICONST_M1:
            case Opcodes.ICONST_0:
            case Opcodes.ICONST_1:
            case Opcodes.ICONST_2:
            case Opcodes.ICONST_3:
            case Opcodes.ICONST_4:
            case Opcodes.ICONST_5:
            case Opcodes.BIPUSH:
            case Opcodes.SIPUSH:
            case Opcodes.FCONST_0:
            case Opcodes.FCONST_1:
            case Opcodes.FCONST_2:
            case Opcodes.ILOAD:
            case Opcodes.FLOAD:
            case Opcodes.ALOAD:
            case Opcodes.NEW:
                s.add(1);
                break;
            case Opcodes.LCONST_0:
            case Opcodes.LCONST_1:
            case Opcodes.DCONST_0:
            case Opcodes.DCONST_1:
            case Opcodes.LLOAD:
            case Opcodes.DLOAD:
                s.add(2);
                break;
            case Opcodes.LDC: {
                Object cst = ((LdcInsnNode) node).cst;
                s.add(cst instanceof Long || cst instanceof Double ? 2 : 1);
                break;
            }
            case Opcodes.ISTORE:
            case Opcodes.FSTORE:
            case Opcodes.ASTORE:
            case Opcodes.LSTORE:
            case Opcodes.DSTORE:
            case Opcodes.POP:
            case Opcodes.IFEQ:
            case Opcodes.IFNE:
            case Opcodes.IFLT:
            case Opcodes.IFGE:
            case Opcodes.IFGT:
            case Opcodes.IFLE:
            case Opcodes.IFNULL:
            case Opcodes.IFNONNULL:
            case Opcodes.TABLESWITCH:
            case Opcodes.LOOKUPSWITCH:
            case Opcodes.IRETURN:
            case Opcodes.LRETURN:
            case Opcodes.FRETURN:
            case Opcodes.DRETURN:
            case Opcodes.ARETURN:
            case Opcodes.ATHROW:
            case Opcodes.MONITORENTER:
            case Opcodes.MONITOREXIT:
                pop(s, 1);
                break;
            case Opcodes.POP2: {
                int top = popOne(s);
                if (top == 1) {
                    pop(s, 1);
                }
                break;
            }
            case Opcodes.DUP: {
                int v1 = popOne(s);
                s.add(v1);
                s.add(v1);
                break;
            }
            case Opcodes.DUP_X1: {
                int v1 = popOne(s);
                int v2 = popOne(s);
                s.add(v1);
                s.add(v2);
                s.add(v1);
                break;
            }
            case Opcodes.DUP_X2: {
                int v1 = popOne(s);
                int v2 = popOne(s);
                if (v2 == 2) {
                    s.add(v1);
                    s.add(v2);
                    s.add(v1);
                } else {
                    int v3 = popOne(s);
                    s.add(v1);
                    s.add(v3);
                    s.add(v2);
                    s.add(v1);
                }
                break;
            }
            case Opcodes.DUP2: {
                int v1 = popOne(s);
                if (v1 == 2) {
                    s.add(v1);
                    s.add(v1);
                } else {
                    int v2 = popOne(s);
                    s.add(v2);
                    s.add(v1);
                    s.add(v2);
                    s.add(v1);
                }
                break;
            }
            case Opcodes.DUP2_X1: {
                int v1 = popOne(s);
                int v2 = popOne(s);
                if (v1 == 2) {
                    s.add(v1);
                    s.add(v2);
                    s.add(v1);
                } else {
                    int v3 = popOne(s);
                    s.add(v2);
                    s.add(v1);
                    s.add(v3);
                    s.add(v2);
                    s.add(v1);
                }
                break;
            }
            case Opcodes.DUP2_X2: {
                int v1 = popOne(s);
                int v2 = popOne(s);
                if (v1 == 2 && v2 == 2) {
                    s.add(v1);
                    s.add(v2);
                    s.add(v1);
                } else if (v1 == 2) {
                    int v3 = popOne(s);
                    s.add(v1);
                    s.add(v3);
                    s.add(v2);
                    s.add(v1);
                } else {
                    int v3 = popOne(s);
                    if (v3 == 2) {
                        s.add(v2);
                        s.add(v1);
                        s.add(v3);
                        s.add(v2);
                        s.add(v1);
                    } else {
                        int v4 = popOne(s);
                        s.add(v2);
                        s.add(v1);
                        s.add(v4);
                        s.add(v3);
                        s.add(v2);
                        s.add(v1);
                    }
                }
                break;
            }
            case Opcodes.SWAP: {
                int v1 = popOne(s);
                int v2 = popOne(s);
                s.add(v1);
                s.add(v2);
                break;
            }
            case Opcodes.IALOAD:
            case Opcodes.FALOAD:
            case Opcodes.AALOAD:
            case Opcodes.BALOAD:
            case Opcodes.CALOAD:
            case Opcodes.SALOAD:
            case Opcodes.IADD:
            case Opcodes.ISUB:
            case Opcodes.IMUL:
            case Opcodes.IDIV:
            case Opcodes.IREM:
            case Opcodes.ISHL:
            case Opcodes.ISHR:
            case Opcodes.IUSHR:
            case Opcodes.IAND:
            case Opcodes.IOR:
            case Opcodes.IXOR:
            case Opcodes.FADD:
            case Opcodes.FSUB:
            case Opcodes.FMUL:
            case Opcodes.FDIV:
            case Opcodes.FREM:
            case Opcodes.LCMP:
            case Opcodes.FCMPL:
            case Opcodes.FCMPG:
            case Opcodes.DCMPL:
            case Opcodes.DCMPG:
                pop(s, 2);
                s.add(1);
                break;
            case Opcodes.LALOAD:
            case Opcodes.DALOAD:
            case Opcodes.LADD:
            case Opcodes.LSUB:
            case Opcodes.LMUL:
            case Opcodes.LDIV:
            case Opcodes.LREM:
            case Opcodes.LSHL:
            case Opcodes.LSHR:
            case Opcodes.LUSHR:
            case Opcodes.LAND:
            case Opcodes.LOR:
            case Opcodes.LXOR:
            case Opcodes.DADD:
            case Opcodes.DSUB:
            case Opcodes.DMUL:
            case Opcodes.DDIV:
            case Opcodes.DREM:
                pop(s, 2);
                s.add(2);
                break;
            case Opcodes.IASTORE:
            case Opcodes.LASTORE:
            case Opcodes.FASTORE:
            case Opcodes.DASTORE:
            case Opcodes.AASTORE:
            case Opcodes.BASTORE:
            case Opcodes.CASTORE:
            case Opcodes.SASTORE:
                pop(s, 3);
                break;
            case Opcodes.I2L:
            case Opcodes.I2D:
            case Opcodes.F2L:
            case Opcodes.F2D:
                pop(s, 1);
                s.add(2);
                break;
            case Opcodes.L2I:
            case Opcodes.L2F:
            case Opcodes.D2I:
            case Opcodes.D2F:
            case Opcodes.I2F:
            case Opcodes.F2I:
            case Opcodes.ARRAYLENGTH:
            case Opcodes.NEWARRAY:
            case Opcodes.ANEWARRAY:
            case Opcodes.INSTANCEOF:
                pop(s, 1);
                s.add(1);
                break;
            case Opcodes.L2D:
            case Opcodes.D2L:
                pop(s, 1);
                s.add(2);
                break;
            case Opcodes.IF_ICMPEQ:
            case Opcodes.IF_ICMPNE:
            case Opcodes.IF_ICMPLT:
            case Opcodes.IF_ICMPGE:
            case Opcodes.IF_ICMPGT:
            case Opcodes.IF_ICMPLE:
            case Opcodes.IF_ACMPEQ:
            case Opcodes.IF_ACMPNE:
                pop(s, 2);
                break;
            case Opcodes.GETSTATIC:
                s.add(category(((FieldInsnNode) node).desc));
                break;
            case Opcodes.PUTSTATIC:
                pop(s, 1);
                break;
            case Opcodes.GETFIELD:
                pop(s, 1);
                s.add(category(((FieldInsnNode) node).desc));
                break;
            case Opcodes.PUTFIELD:
                pop(s, 2);
                break;
            case Opcodes.INVOKEVIRTUAL:
            case Opcodes.INVOKESPECIAL:
            case Opcodes.INVOKESTATIC:
            case Opcodes.INVOKEINTERFACE: {
                MethodInsnNode call = (MethodInsnNode) node;
                int args = Type.getArgumentTypes(call.desc).length + (op == Opcodes.INVOKESTATIC ? 0 : 1);
                pop(s, args);
                Type ret = Type.getReturnType(call.desc);
                if (ret.getSort() != Type.VOID) {
                    s.add(ret.getSize());
                }
                break;
            }
            case Opcodes.INVOKEDYNAMIC: {
                InvokeDynamicInsnNode indy = (InvokeDynamicInsnNode) node;
                int args = Type.getArgumentTypes(indy.desc).length;
                pop(s, args);
                Type ret = Type.getReturnType(indy.desc);
                if (ret.getSort() != Type.VOID) {
                    s.add(ret.getSize());
                }
                break;
            }
            case Opcodes.MULTIANEWARRAY:
                pop(s, ((MultiANewArrayInsnNode) node).dims);
                s.add(1);
                break;
            default:
                throw new IllegalStateException("Unsupported stack opcode: " + op);
        }

        int[] next = new int[s.size()];
        for (int i = 0; i < next.length; i++) {
            next[i] = s.get(i);
        }
        return new State(next);
    }

    private static int category(String desc) {
        char c = desc.charAt(0);
        return (c == 'J' || c == 'D') ? 2 : 1;
    }

    private static void pop(List<Integer> s, int count) {
        if (s.size() < count) {
            throw new IllegalStateException("Stack underflow: need " + count + ", have " + s.size());
        }
        for (int i = 0; i < count; i++) {
            s.remove(s.size() - 1);
        }
    }

    private static int popOne(List<Integer> s) {
        if (s.isEmpty()) {
            throw new IllegalStateException("Stack underflow");
        }
        return s.remove(s.size() - 1);
    }
}
