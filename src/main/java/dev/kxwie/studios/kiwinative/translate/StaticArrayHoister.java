package dev.kxwie.studios.kiwinative.translate;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.VarInsnNode;

public final class StaticArrayHoister {
    public static final class HoistSpec {
        public final int hoistId;
        public final boolean isIntArray;

        HoistSpec(int hoistId, boolean isIntArray) {
            this.hoistId = hoistId;
            this.isIntArray = isIntArray;
        }
    }

    public static final class MethodHoistMap {
        public final Map<Integer, HoistSpec> getStaticSites = new HashMap<>();
        public final Map<Integer, HoistSpec> arrayLenSites = new HashMap<>();
        public final Map<Integer, HoistSpec> arrayLoadSites = new HashMap<>();

        public boolean isEmpty() {
            return this.getStaticSites.isEmpty()
                    && this.arrayLenSites.isEmpty()
                    && this.arrayLoadSites.isEmpty();
        }
    }

    public static final class ClassHoistResult {
        public final Map<MethodNode, MethodHoistMap> byMethod;
        public final int hoistedFieldCount;

        ClassHoistResult(Map<MethodNode, MethodHoistMap> byMethod, int hoistedFieldCount) {
            this.byMethod = byMethod;
            this.hoistedFieldCount = hoistedFieldCount;
        }
    }

    private static final class Candidate {
        final FieldNode field;
        final boolean isIntArray;
        final int[] intValues;
        final byte[] byteValues;
        final int initStart;
        final int initEnd;
        int hoistId = -1;

        Candidate(FieldNode field, boolean isIntArray, int[] intValues, byte[] byteValues, int initStart, int initEnd) {
            this.field = field;
            this.isIntArray = isIntArray;
            this.intValues = intValues;
            this.byteValues = byteValues;
            this.initStart = initStart;
            this.initEnd = initEnd;
        }
    }

    private static final int NONE = 0;
    private static final int CONFLICT = -1;

    private StaticArrayHoister() {
    }

    public static ClassHoistResult analyzeAndHoist(
            ClassNode classNode,
            Set<MethodNode> nativizedMethods,
            Set<String> externallyReferencedFields,
            NativeMetaPool meta
    ) {
        if (classNode == null || nativizedMethods.isEmpty() || classNode.fields == null) {
            return new ClassHoistResult(Map.of(), 0);
        }

        MethodNode clinit = null;
        for (MethodNode m : classNode.methods) {
            if ("<clinit>".equals(m.name) && "()V".equals(m.desc)) {
                clinit = m;
                break;
            }
        }
        if (clinit == null || clinit.instructions == null || clinit.instructions.size() == 0) {
            return new ClassHoistResult(Map.of(), 0);
        }

        Map<String, FieldNode> eligibleFields = new LinkedHashMap<>();
        for (FieldNode f : classNode.fields) {
            if ((f.access & (Opcodes.ACC_STATIC | Opcodes.ACC_FINAL)) != (Opcodes.ACC_STATIC | Opcodes.ACC_FINAL)) {
                continue;
            }
            if ((f.access & (Opcodes.ACC_PUBLIC | Opcodes.ACC_PROTECTED)) != 0) {
                continue;
            }
            if (!"[I".equals(f.desc) && !"[B".equals(f.desc)) {
                continue;
            }
            String fullKey = classNode.name + "." + f.name + ":" + f.desc;
            if (externallyReferencedFields != null && externallyReferencedFields.contains(fullKey)) {
                continue;
            }
            eligibleFields.put(f.name + ":" + f.desc, f);
        }
        if (eligibleFields.isEmpty()) {
            return new ClassHoistResult(Map.of(), 0);
        }

        Map<String, Candidate> candidates = extractClinitInitializers(classNode.name, clinit, eligibleFields);
        if (candidates.isEmpty()) {
            return new ClassHoistResult(Map.of(), 0);
        }

        Set<String> disqualified = new HashSet<>();
        for (MethodNode m : classNode.methods) {
            if (m == clinit || nativizedMethods.contains(m) || m.instructions == null) {
                continue;
            }
            for (AbstractInsnNode insn : m.instructions) {
                if (insn instanceof FieldInsnNode fi && classNode.name.equals(fi.owner)) {
                    String k = fi.name + ":" + fi.desc;
                    if (candidates.containsKey(k)) {
                        disqualified.add(k);
                    }
                }
            }
        }

        Set<String> usedInNativized = new HashSet<>();
        Map<String, Integer> keyToTag = new LinkedHashMap<>();
        List<String> tagToKey = new ArrayList<>();
        tagToKey.add(null);
        for (String k : candidates.keySet()) {
            if (!disqualified.contains(k)) {
                keyToTag.put(k, tagToKey.size());
                tagToKey.add(k);
            }
        }

        Map<MethodNode, Map<Integer, Integer>> getStaticTagByMethod = new IdentityHashMap<>();
        Map<MethodNode, Map<Integer, Integer>> arrLenTagByMethod = new IdentityHashMap<>();
        Map<MethodNode, Map<Integer, Integer>> arrLoadTagByMethod = new IdentityHashMap<>();

        for (MethodNode m : nativizedMethods) {
            if (keyToTag.isEmpty()) {
                break;
            }
            analyzeMethodUsage(
                    classNode.name,
                    m,
                    candidates,
                    keyToTag,
                    tagToKey,
                    disqualified,
                    usedInNativized,
                    getStaticTagByMethod,
                    arrLenTagByMethod,
                    arrLoadTagByMethod
            );
        }

        Map<String, Candidate> surviving = new LinkedHashMap<>();
        for (Map.Entry<String, Candidate> e : candidates.entrySet()) {
            if (!disqualified.contains(e.getKey()) && usedInNativized.contains(e.getKey())) {
                Candidate c = e.getValue();
                c.hoistId = c.isIntArray
                        ? meta.hoistIntArray(c.intValues)
                        : meta.hoistByteArray(c.byteValues);
                surviving.put(e.getKey(), c);
            }
        }
        if (surviving.isEmpty()) {
            return new ClassHoistResult(Map.of(), 0);
        }

        Map<MethodNode, MethodHoistMap> resultMaps = new IdentityHashMap<>();
        for (MethodNode m : nativizedMethods) {
            MethodHoistMap map = new MethodHoistMap();
            Map<Integer, Integer> gs = getStaticTagByMethod.get(m);
            if (gs != null) {
                for (Map.Entry<Integer, Integer> e : gs.entrySet()) {
                    Candidate c = surviving.get(tagToKey.get(e.getValue()));
                    if (c != null) {
                        map.getStaticSites.put(e.getKey(), new HoistSpec(c.hoistId, c.isIntArray));
                    }
                }
            }
            Map<Integer, Integer> al = arrLenTagByMethod.get(m);
            if (al != null) {
                for (Map.Entry<Integer, Integer> e : al.entrySet()) {
                    Candidate c = surviving.get(tagToKey.get(e.getValue()));
                    if (c != null) {
                        map.arrayLenSites.put(e.getKey(), new HoistSpec(c.hoistId, c.isIntArray));
                    }
                }
            }
            Map<Integer, Integer> ld = arrLoadTagByMethod.get(m);
            if (ld != null) {
                for (Map.Entry<Integer, Integer> e : ld.entrySet()) {
                    Candidate c = surviving.get(tagToKey.get(e.getValue()));
                    if (c != null) {
                        map.arrayLoadSites.put(e.getKey(), new HoistSpec(c.hoistId, c.isIntArray));
                    }
                }
            }
            if (!map.isEmpty()) {
                resultMaps.put(m, map);
            }
        }

        List<Candidate> toStrip = new ArrayList<>(surviving.values());
        toStrip.sort((a, b) -> Integer.compare(b.initStart, a.initStart));
        AbstractInsnNode[] clinitInsns = clinit.instructions.toArray();
        for (Candidate c : toStrip) {
            for (int i = c.initStart; i <= c.initEnd; i++) {
                clinit.instructions.remove(clinitInsns[i]);
            }
            classNode.fields.remove(c.field);
        }

        return new ClassHoistResult(resultMaps, surviving.size());
    }

    private static Map<String, Candidate> extractClinitInitializers(
            String owner, MethodNode clinit, Map<String, FieldNode> eligibleFields
    ) {
        Map<String, Candidate> found = new LinkedHashMap<>();
        Set<String> seenCount = new HashSet<>();
        Set<String> multipleOrNonConst = new HashSet<>();

        int size = clinit.instructions.size();
        AbstractInsnNode[] insns = clinit.instructions.toArray();
        Set<LabelNode> referencedLabels = collectReferencedLabels(clinit);

        for (int i = 0; i < size; i++) {
            AbstractInsnNode n = insns[i];
            if (n instanceof FieldInsnNode fi && owner.equals(fi.owner)) {
                String key = fi.name + ":" + fi.desc;
                if (!eligibleFields.containsKey(key)) {
                    continue;
                }
                if (fi.getOpcode() != Opcodes.PUTSTATIC) {
                    multipleOrNonConst.add(key);
                } else if (!seenCount.add(key)) {
                    multipleOrNonConst.add(key);
                }
            }
        }

        int i = 0;
        while (i < size) {
            Integer arrLen = constIntValue(insns[i]);
            if (arrLen == null || arrLen < 1 || arrLen > 65536) {
                i++;
                continue;
            }
            int nextIdx = nextReal(insns, i + 1, referencedLabels);
            if (nextIdx < 0 || insns[nextIdx].getOpcode() != Opcodes.NEWARRAY) {
                i++;
                continue;
            }
            int atype = ((IntInsnNode) insns[nextIdx]).operand;
            if (atype != Opcodes.T_INT && atype != Opcodes.T_BYTE) {
                i++;
                continue;
            }
            boolean isInt = atype == Opcodes.T_INT;
            int expectedStoreOp = isInt ? Opcodes.IASTORE : Opcodes.BASTORE;
            int[] intVals = isInt ? new int[arrLen] : null;
            byte[] byteVals = isInt ? null : new byte[arrLen];

            int cursor = nextReal(insns, nextIdx + 1, referencedLabels);
            boolean ok = true;
            while (cursor >= 0 && insns[cursor].getOpcode() == Opcodes.DUP) {
                int idxPos = nextReal(insns, cursor + 1, referencedLabels);
                if (idxPos < 0) { ok = false; break; }
                Integer elemIdx = constIntValue(insns[idxPos]);
                if (elemIdx == null || elemIdx < 0 || elemIdx >= arrLen) { ok = false; break; }
                int valPos = nextReal(insns, idxPos + 1, referencedLabels);
                if (valPos < 0) { ok = false; break; }
                Integer elemVal = constIntValue(insns[valPos]);
                if (elemVal == null) { ok = false; break; }
                int stPos = nextReal(insns, valPos + 1, referencedLabels);
                if (stPos < 0 || insns[stPos].getOpcode() != expectedStoreOp) { ok = false; break; }
                if (isInt) {
                    intVals[elemIdx] = elemVal;
                } else {
                    byteVals[elemIdx] = (byte) (int) elemVal;
                }
                cursor = nextReal(insns, stPos + 1, referencedLabels);
            }

            if (ok && cursor >= 0 && insns[cursor].getOpcode() == Opcodes.PUTSTATIC) {
                FieldInsnNode fi = (FieldInsnNode) insns[cursor];
                String key = fi.name + ":" + fi.desc;
                FieldNode fn = eligibleFields.get(key);
                if (fn != null && owner.equals(fi.owner) && !multipleOrNonConst.contains(key)) {
                    boolean rangeClean = true;
                    for (int k = i + 1; k <= cursor; k++) {
                        if (insns[k] instanceof LabelNode ln && referencedLabels.contains(ln)) {
                            rangeClean = false;
                            break;
                        }
                    }
                    if (rangeClean) {
                        found.put(key, new Candidate(fn, isInt, intVals, byteVals, i, cursor));
                        i = cursor + 1;
                        continue;
                    }
                }
            }
            i++;
        }

        for (String bad : multipleOrNonConst) {
            found.remove(bad);
        }
        return found;
    }

    private static Set<LabelNode> collectReferencedLabels(MethodNode m) {
        Set<LabelNode> set = new HashSet<>();
        if (m.tryCatchBlocks != null) {
            for (TryCatchBlockNode tc : m.tryCatchBlocks) {
                if (tc.start != null) set.add(tc.start);
                if (tc.end != null) set.add(tc.end);
                if (tc.handler != null) set.add(tc.handler);
            }
        }
        for (AbstractInsnNode n : m.instructions) {
            if (n instanceof JumpInsnNode j) {
                set.add(j.label);
            } else if (n instanceof TableSwitchInsnNode ts) {
                set.add(ts.dflt);
                set.addAll(ts.labels);
            } else if (n instanceof LookupSwitchInsnNode ls) {
                set.add(ls.dflt);
                set.addAll(ls.labels);
            }
        }
        return set;
    }

    private static int nextReal(AbstractInsnNode[] insns, int start, Set<LabelNode> referencedLabels) {
        for (int i = start; i < insns.length; i++) {
            AbstractInsnNode n = insns[i];
            if (n instanceof LabelNode ln && referencedLabels.contains(ln)) {
                return -1;
            }
            if (n.getOpcode() >= 0) {
                return i;
            }
        }
        return -1;
    }

    private static Integer constIntValue(AbstractInsnNode n) {
        int op = n.getOpcode();
        if (op >= Opcodes.ICONST_M1 && op <= Opcodes.ICONST_5) {
            return op - Opcodes.ICONST_0;
        }
        if (op == Opcodes.BIPUSH || op == Opcodes.SIPUSH) {
            return ((IntInsnNode) n).operand;
        }
        if (op == Opcodes.LDC && ((LdcInsnNode) n).cst instanceof Integer v) {
            return v;
        }
        return null;
    }

    private static final class Frame {
        final int[] locals;
        final int[] stack;
        final int sp;

        Frame(int[] locals, int[] stack, int sp) {
            this.locals = locals;
            this.stack = stack;
            this.sp = sp;
        }

        Frame copy() {
            return new Frame(this.locals.clone(), this.stack.clone(), this.sp);
        }
    }

    private static void analyzeMethodUsage(
            String owner,
            MethodNode method,
            Map<String, Candidate> candidates,
            Map<String, Integer> keyToTag,
            List<String> tagToKey,
            Set<String> disqualified,
            Set<String> usedInNativized,
            Map<MethodNode, Map<Integer, Integer>> getStaticTagByMethod,
            Map<MethodNode, Map<Integer, Integer>> arrLenTagByMethod,
            Map<MethodNode, Map<Integer, Integer>> arrLoadTagByMethod
    ) {
        int size = method.instructions.size();
        if (size == 0) {
            return;
        }
        StackFlow.State[] stackStates = StackFlow.analyze(method);
        Map<AbstractInsnNode, Integer> indexes = new IdentityHashMap<>(size * 2);
        for (int i = 0; i < size; i++) {
            indexes.put(method.instructions.get(i), i);
        }

        int maxLocals = Math.max(1, method.maxLocals);
        int maxStack = 1;
        for (StackFlow.State st : stackStates) {
            if (st != null && st.height() + 4 > maxStack) {
                maxStack = st.height() + 4;
            }
        }

        Frame[] frames = new Frame[size];
        Deque<Integer> queue = new ArrayDeque<>();
        frames[0] = new Frame(new int[maxLocals], new int[maxStack], 0);
        queue.add(0);

        if (method.tryCatchBlocks != null) {
            for (TryCatchBlockNode tc : method.tryCatchBlocks) {
                Integer hIdx = indexes.get(tc.handler);
                if (hIdx != null && frames[hIdx] == null) {
                    int[] st = new int[maxStack];
                    st[0] = NONE;
                    frames[hIdx] = new Frame(new int[maxLocals], st, 1);
                    queue.add(hIdx);
                }
            }
        }

        Map<Integer, Integer> gsMap = new HashMap<>();
        Map<Integer, Integer> lenMap = new HashMap<>();
        Map<Integer, Integer> loadMap = new HashMap<>();

        while (!queue.isEmpty()) {
            int idx = queue.removeFirst();
            Frame in = frames[idx];
            if (in == null) continue;
            AbstractInsnNode node = method.instructions.get(idx);
            int op = node.getOpcode();
            if (op < 0) {
                mergeFrame(frames, queue, idx + 1, in, disqualified, tagToKey);
                continue;
            }
            StackFlow.State sf = stackStates[idx];
            if (sf == null) continue;

            Frame out = in.copy();
            int before = sf.height();
            int after = StackFlow.step(node, sf).height();
            int sp = before;

            switch (op) {
                case Opcodes.GETSTATIC: {
                    FieldInsnNode fi = (FieldInsnNode) node;
                    String key = fi.name + ":" + fi.desc;
                    Integer tag = owner.equals(fi.owner) ? keyToTag.get(key) : null;
                    if (tag != null && !disqualified.contains(key)) {
                        out.stack[after - 1] = tag;
                        gsMap.put(idx, tag);
                        usedInNativized.add(key);
                    } else {
                        out.stack[after - 1] = NONE;
                    }
                    break;
                }
                case Opcodes.PUTSTATIC: {
                    FieldInsnNode fi = (FieldInsnNode) node;
                    String key = fi.name + ":" + fi.desc;
                    if (owner.equals(fi.owner) && candidates.containsKey(key)) {
                        disqualified.add(key);
                    }
                    disqualifyIfHoisted(in.stack[sp - 1], disqualified, tagToKey);
                    break;
                }
                case Opcodes.ALOAD: {
                    int v = ((VarInsnNode) node).var;
                    out.stack[after - 1] = v < in.locals.length ? in.locals[v] : NONE;
                    break;
                }
                case Opcodes.ASTORE: {
                    int v = ((VarInsnNode) node).var;
                    if (v < out.locals.length) {
                        out.locals[v] = in.stack[sp - 1];
                    }
                    break;
                }
                case Opcodes.ISTORE:
                case Opcodes.FSTORE:
                case Opcodes.LSTORE:
                case Opcodes.DSTORE: {
                    int v = ((VarInsnNode) node).var;
                    if (v < out.locals.length) {
                        out.locals[v] = NONE;
                    }
                    break;
                }
                case Opcodes.DUP: {
                    out.stack[after - 1] = in.stack[sp - 1];
                    break;
                }
                case Opcodes.POP:
                    break;
                case Opcodes.ARRAYLENGTH: {
                    int tag = in.stack[sp - 1];
                    if (tag > 0) {
                        lenMap.put(idx, tag);
                    } else if (tag == CONFLICT) {
                        disqualifyAll(tagToKey, disqualified);
                    }
                    out.stack[after - 1] = NONE;
                    break;
                }
                case Opcodes.IALOAD:
                case Opcodes.BALOAD: {
                    int arrTag = in.stack[sp - 2];
                    disqualifyIfHoisted(in.stack[sp - 1], disqualified, tagToKey);
                    if (arrTag > 0) {
                        Candidate c = candidates.get(tagToKey.get(arrTag));
                        boolean match = c != null && ((c.isIntArray && op == Opcodes.IALOAD)
                                || (!c.isIntArray && op == Opcodes.BALOAD));
                        if (match) {
                            loadMap.put(idx, arrTag);
                        } else {
                            disqualified.add(tagToKey.get(arrTag));
                        }
                    } else if (arrTag == CONFLICT) {
                        disqualifyAll(tagToKey, disqualified);
                    }
                    out.stack[after - 1] = NONE;
                    break;
                }
                default: {
                    int popped = poppedCount(node, op, sf);
                    for (int p = sp - popped; p < sp; p++) {
                        if (p >= 0 && p < in.stack.length) {
                            disqualifyIfHoisted(in.stack[p], disqualified, tagToKey);
                        }
                    }
                    for (int p = Math.max(0, sp - popped); p < after; p++) {
                        out.stack[p] = NONE;
                    }
                    break;
                }
            }

            Frame nextFrame = new Frame(out.locals, out.stack, after);
            for (int succ : successors(indexes, node, idx, size)) {
                mergeFrame(frames, queue, succ, nextFrame, disqualified, tagToKey);
            }
            if (method.tryCatchBlocks != null) {
                for (TryCatchBlockNode tc : method.tryCatchBlocks) {
                    Integer sIdx = indexes.get(tc.start);
                    Integer eIdx = indexes.get(tc.end);
                    Integer hIdx = indexes.get(tc.handler);
                    if (sIdx != null && eIdx != null && hIdx != null && idx >= sIdx && idx < eIdx) {
                        int[] hStack = new int[maxStack];
                        hStack[0] = NONE;
                        mergeFrame(frames, queue, hIdx, new Frame(out.locals.clone(), hStack, 1), disqualified, tagToKey);
                    }
                }
            }
        }

        if (!gsMap.isEmpty()) getStaticTagByMethod.put(method, gsMap);
        if (!lenMap.isEmpty()) arrLenTagByMethod.put(method, lenMap);
        if (!loadMap.isEmpty()) arrLoadTagByMethod.put(method, loadMap);
    }

    private static void disqualifyIfHoisted(int tag, Set<String> disqualified, List<String> tagToKey) {
        if (tag > 0 && tag < tagToKey.size()) {
            disqualified.add(tagToKey.get(tag));
        } else if (tag == CONFLICT) {
            disqualifyAll(tagToKey, disqualified);
        }
    }

    private static void disqualifyAll(List<String> tagToKey, Set<String> disqualified) {
        for (int i = 1; i < tagToKey.size(); i++) {
            disqualified.add(tagToKey.get(i));
        }
    }

    private static void mergeFrame(
            Frame[] frames, Deque<Integer> queue, int index, Frame incoming, Set<String> disqualified, List<String> tagToKey
    ) {
        if (index < 0 || index >= frames.length) {
            return;
        }
        Frame existing = frames[index];
        if (existing == null) {
            frames[index] = incoming.copy();
            queue.addLast(index);
            return;
        }
        boolean changed = false;
        for (int i = 0; i < existing.locals.length; i++) {
            int merged = mergeTag(existing.locals[i], incoming.locals[i], disqualified, tagToKey);
            if (merged != existing.locals[i]) {
                existing.locals[i] = merged;
                changed = true;
            }
        }
        int limit = Math.min(existing.sp, incoming.sp);
        for (int i = 0; i < limit; i++) {
            int merged = mergeTag(existing.stack[i], incoming.stack[i], disqualified, tagToKey);
            if (merged != existing.stack[i]) {
                existing.stack[i] = merged;
                changed = true;
            }
        }
        if (changed) {
            queue.addLast(index);
        }
    }

    private static int mergeTag(int a, int b, Set<String> disqualified, List<String> tagToKey) {
        if (a == b) return a;
        if (a > 0) disqualified.add(tagToKey.get(a));
        if (b > 0) disqualified.add(tagToKey.get(b));
        return CONFLICT;
    }

    private static int poppedCount(AbstractInsnNode node, int op, StackFlow.State sf) {
        switch (op) {
            case Opcodes.NOP:
            case Opcodes.IINC:
            case Opcodes.GOTO:
            case Opcodes.RETURN:
            case Opcodes.ACONST_NULL:
            case Opcodes.ICONST_M1:
            case Opcodes.ICONST_0:
            case Opcodes.ICONST_1:
            case Opcodes.ICONST_2:
            case Opcodes.ICONST_3:
            case Opcodes.ICONST_4:
            case Opcodes.ICONST_5:
            case Opcodes.LCONST_0:
            case Opcodes.LCONST_1:
            case Opcodes.FCONST_0:
            case Opcodes.FCONST_1:
            case Opcodes.FCONST_2:
            case Opcodes.DCONST_0:
            case Opcodes.DCONST_1:
            case Opcodes.BIPUSH:
            case Opcodes.SIPUSH:
            case Opcodes.LDC:
            case Opcodes.ILOAD:
            case Opcodes.LLOAD:
            case Opcodes.FLOAD:
            case Opcodes.DLOAD:
            case Opcodes.NEW:
                return 0;
            case Opcodes.POP2:
                return sf.category(0) == 2 ? 1 : 2;
            case Opcodes.DUP_X1:
            case Opcodes.SWAP:
                return 2;
            case Opcodes.DUP_X2:
                return sf.category(1) == 2 ? 2 : 3;
            case Opcodes.DUP2:
                return sf.category(0) == 2 ? 1 : 2;
            case Opcodes.DUP2_X1:
                return sf.category(0) == 2 ? 2 : 3;
            case Opcodes.DUP2_X2:
                return Math.min(sf.height(), 4);
            case Opcodes.IASTORE:
            case Opcodes.LASTORE:
            case Opcodes.FASTORE:
            case Opcodes.DASTORE:
            case Opcodes.AASTORE:
            case Opcodes.BASTORE:
            case Opcodes.CASTORE:
            case Opcodes.SASTORE:
                return 3;
            case Opcodes.PUTFIELD:
            case Opcodes.IF_ICMPEQ:
            case Opcodes.IF_ICMPNE:
            case Opcodes.IF_ICMPLT:
            case Opcodes.IF_ICMPGE:
            case Opcodes.IF_ICMPGT:
            case Opcodes.IF_ICMPLE:
            case Opcodes.IF_ACMPEQ:
            case Opcodes.IF_ACMPNE:
            case Opcodes.LALOAD:
            case Opcodes.FALOAD:
            case Opcodes.DALOAD:
            case Opcodes.AALOAD:
            case Opcodes.CALOAD:
            case Opcodes.SALOAD:
                return 2;
            case Opcodes.INVOKEVIRTUAL:
            case Opcodes.INVOKESPECIAL:
            case Opcodes.INVOKESTATIC:
            case Opcodes.INVOKEINTERFACE: {
                org.objectweb.asm.tree.MethodInsnNode call = (org.objectweb.asm.tree.MethodInsnNode) node;
                return Type.getArgumentTypes(call.desc).length + (op == Opcodes.INVOKESTATIC ? 0 : 1);
            }
            case Opcodes.INVOKEDYNAMIC:
                return Type.getArgumentTypes(((org.objectweb.asm.tree.InvokeDynamicInsnNode) node).desc).length;
            case Opcodes.MULTIANEWARRAY:
                return ((org.objectweb.asm.tree.MultiANewArrayInsnNode) node).dims;
            default: {
                int before = sf.height();
                int after = StackFlow.step(node, sf).height();
                return Math.max(0, before - after + (after > before ? 0 : 1));
            }
        }
    }

    private static List<Integer> successors(Map<AbstractInsnNode, Integer> indexes, AbstractInsnNode node, int idx, int size) {
        List<Integer> out = new ArrayList<>(2);
        int op = node.getOpcode();
        if (op == Opcodes.GOTO) {
            Integer t = indexes.get(((JumpInsnNode) node).label);
            if (t != null) out.add(t);
            return out;
        }
        if (op == Opcodes.TABLESWITCH) {
            TableSwitchInsnNode ts = (TableSwitchInsnNode) node;
            Integer d = indexes.get(ts.dflt);
            if (d != null) out.add(d);
            for (LabelNode l : ts.labels) {
                Integer t = indexes.get(l);
                if (t != null) out.add(t);
            }
            return out;
        }
        if (op == Opcodes.LOOKUPSWITCH) {
            LookupSwitchInsnNode ls = (LookupSwitchInsnNode) node;
            Integer d = indexes.get(ls.dflt);
            if (d != null) out.add(d);
            for (LabelNode l : ls.labels) {
                Integer t = indexes.get(l);
                if (t != null) out.add(t);
            }
            return out;
        }
        if (op >= Opcodes.IRETURN && op <= Opcodes.RETURN || op == Opcodes.ATHROW) {
            return out;
        }
        if ((op >= Opcodes.IFEQ && op <= Opcodes.IF_ACMPNE) || op == Opcodes.IFNULL || op == Opcodes.IFNONNULL) {
            Integer t = indexes.get(((JumpInsnNode) node).label);
            if (t != null) out.add(t);
        }
        if (idx + 1 < size) {
            out.add(idx + 1);
        }
        return out;
    }
}
