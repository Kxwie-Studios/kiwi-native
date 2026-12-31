package dev.kxwie.studios.kiwinative.translate;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeSet;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.MethodNode;

public final class CNonlinearFlowObfuscator {
    public static final class Block {
        public final int startIndex;
        public final int endIndex;
        public final boolean decoy;
        public int tableIndex;
        public int tag;
        public int entryRk;
        public int postRk;
        public int stateToken;
        public int dispatchValue;
        public int blockSalt;
        public int rot;
        public int shareSlot;
        public int gotoBias;
        public int nextBlockIdx = -1;

        Block(int startIndex, int endIndex, boolean decoy) {
            this.startIndex = startIndex;
            this.endIndex = endIndex;
            this.decoy = decoy;
        }
    }

    private final NativeMetaPool meta;
    private final List<Block> allBlocks;
    private final List<Block> realBlocks;
    private final Map<Integer, Block> startToBlock = new HashMap<>();
    private final int exitStateToken;
    private final int exitEntryRk;

    private CNonlinearFlowObfuscator(
            NativeMetaPool meta,
            List<Block> allBlocks,
            List<Block> realBlocks,
            int exitStateToken,
            int exitEntryRk
    ) {
        this.meta = meta;
        this.allBlocks = allBlocks;
        this.realBlocks = realBlocks;
        for (Block b : realBlocks) {
            this.startToBlock.put(b.startIndex, b);
        }
        this.exitStateToken = exitStateToken;
        this.exitEntryRk = exitEntryRk;
    }

    public static CNonlinearFlowObfuscator build(MethodNode method, NativeMetaPool meta, String functionName) {
        int size = method.instructions.size();
        TreeSet<Integer> starts = new TreeSet<>();
        starts.add(0);
        for (int i = 0; i < size; i++) {
            AbstractInsnNode n = method.instructions.get(i);
            if (n instanceof LabelNode) {
                starts.add(i);
            } else {
                int op = n.getOpcode();
                if (isBlockTerminator(op) && i + 1 < size) {
                    starts.add(i + 1);
                }
            }
        }
        if (starts.size() < 2) {
            return null;
        }

        List<Integer> startList = new ArrayList<>(starts);
        List<Block> real = new ArrayList<>(startList.size());
        for (int i = 0; i < startList.size(); i++) {
            int s = startList.get(i);
            int e = (i + 1 < startList.size()) ? startList.get(i + 1) : size;
            real.add(new Block(s, e, false));
        }

        Random rng = new Random(meta.nextKey() ^ functionName.hashCode());
        int decoyCount = 6 + rng.nextInt(5);
        List<Block> all = new ArrayList<>(real.size() + decoyCount);
        all.addAll(real);
        for (int d = 0; d < decoyCount; d++) {
            all.add(new Block(-1 - d, -1 - d, true));
        }
        Collections.shuffle(all, rng);

        int flowMask = meta.flowMask();
        Set<Integer> usedDispatch = new HashSet<>();
        for (int i = 0; i < all.size(); i++) {
            Block b = all.get(i);
            b.tableIndex = i;
            int tag;
            int dv;
            do {
                tag = (rng.nextInt() & 0xFFFF);
                dv = (tag << 16) | (i & 0xFFFF);
            } while (tag == 0 || !usedDispatch.add(dv));
            b.tag = tag;
            b.dispatchValue = dv;
            b.entryRk = nextNonZero(rng);
            b.stateToken = dv ^ b.entryRk ^ flowMask;
            b.blockSalt = nextNonZero(rng);
            b.rot = 1 + rng.nextInt(31);
            b.shareSlot = rng.nextInt(64);
            int shareLow = ((int) meta.expectedShare(b.shareSlot)) & 0xFFFF;
            b.postRk = Integer.rotateLeft(b.entryRk ^ b.blockSalt, b.rot) + shareLow;
            b.gotoBias = rng.nextInt(0x007FFFFF) - 0x003FFFFF;
        }

        for (int i = 0; i < real.size(); i++) {
            real.get(i).nextBlockIdx = (i + 1 < real.size()) ? real.get(i + 1).tableIndex : -1;
        }

        int exitIdx = all.size() + 17;
        int exitDv = ((1 + rng.nextInt(0xFFFE)) << 16) | (exitIdx & 0xFFFF);
        int exitRk = nextNonZero(rng);
        int exitSt = exitDv ^ exitRk ^ flowMask;
        return new CNonlinearFlowObfuscator(meta, all, real, exitSt, exitRk);
    }

    private static int nextNonZero(Random rng) {
        int v;
        do {
            v = rng.nextInt();
        } while (v == 0);
        return v;
    }

    public static boolean isBlockTerminator(int op) {
        if ((op >= Opcodes.IFEQ && op <= Opcodes.IF_ACMPNE)
                || op == Opcodes.IFNULL
                || op == Opcodes.IFNONNULL) {
            return true;
        }
        switch (op) {
            case Opcodes.GOTO:
            case Opcodes.TABLESWITCH:
            case Opcodes.LOOKUPSWITCH:
            case Opcodes.IRETURN:
            case Opcodes.LRETURN:
            case Opcodes.FRETURN:
            case Opcodes.DRETURN:
            case Opcodes.ARETURN:
            case Opcodes.RETURN:
            case Opcodes.ATHROW:
                return true;
            default:
                return false;
        }
    }

    public static boolean isConditionalBranch(int op) {
        return (op >= Opcodes.IFEQ && op <= Opcodes.IF_ACMPNE)
                || op == Opcodes.IFNULL
                || op == Opcodes.IFNONNULL;
    }

    public List<Block> allBlocks() {
        return this.allBlocks;
    }

    public Block entryBlock() {
        return this.realBlocks.get(0);
    }

    public Block blockForIndex(int insnIndex) {
        return this.startToBlock.get(insnIndex);
    }

    public Block blockByTableIndex(int tableIndex) {
        return this.allBlocks.get(tableIndex);
    }

    public int stepMix(int st, int rk) {
        return this.meta.stepMix32(st, rk);
    }

    public String emitBlockEntryUpdate(Block b) {
        return "_rk = kn_rotl32(_rk ^ " + Integer.toUnsignedString(b.blockSalt) + "u, " + b.rot
                + "u) + ((uint32_t)kn_rt_shares[" + b.shareSlot + "] & 0xFFFFu); "
                + "{ uint32_t _bv = _rk ^ (_st ^ (uint32_t)_pacc) ^ _kn_allocs; if (kn_bij32(_bv) == kn_bij32_twin(_bv)) _rk ^= (_bv | 1u); }";
    }

    public String emitTransitionTo(Block from, Block to, String compactPrefix) {
        int dstSt = to != null ? to.stateToken : this.exitStateToken;
        int dstRk = to != null ? to.entryRk : this.exitEntryRk;
        int deltaSt = dstSt ^ stepMix(from.stateToken, from.postRk);
        int deltaRk = dstRk ^ stepMix(from.postRk, dstSt);
        long pSalt = this.meta.nextKey() | 1L;
        long pMul = this.meta.nextKey() | 1L;
        int pRot = 7 + this.meta.nextInt(45);
        StringBuilder sb = new StringBuilder(256);
        sb.append("{ ");
        if (compactPrefix != null && !compactPrefix.isEmpty()) {
            sb.append(compactPrefix);
        }
        sb.append("_st = kn_step_state(_st ^ (uint32_t)_pacc, _rk, ").append(Integer.toUnsignedString(deltaSt)).append("u); ")
                .append("_rk = kn_step_state(_rk, _st, ").append(Integer.toUnsignedString(deltaRk)).append("u); ")
                .append("_pacc = kn_sbox_arx64(_pacc, 0x").append(Long.toHexString(pSalt))
                .append("ULL, 0x").append(Long.toHexString(pMul)).append("ULL, ").append(pRot).append("u); ")
                .append("_st ^= (uint32_t)_pacc; ")
                .append("KN_DISPATCH(); }");
        return sb.toString();
    }

    public String emitBranchlessTransition(
            Block from, String condExpr, Block trueTarget, Block falseTarget, String compactPrefix
    ) {
        int tSt = trueTarget.stateToken;
        int tRk = trueTarget.entryRk;
        int fSt = falseTarget != null ? falseTarget.stateToken : this.exitStateToken;
        int fRk = falseTarget != null ? falseTarget.entryRk : this.exitEntryRk;

        int stMix = stepMix(from.stateToken, from.postRk);
        int dStTrue = tSt ^ stMix;
        int dStFalse = fSt ^ stMix;
        int dRkTrue = tRk ^ stepMix(from.postRk, tSt);
        int dRkFalse = fRk ^ stepMix(from.postRk, fSt);
        long pSalt = this.meta.nextKey() | 1L;
        long pMul = this.meta.nextKey() | 1L;
        int pRot = 7 + this.meta.nextInt(45);

        StringBuilder sb = new StringBuilder(384);
        sb.append("{ int _bc = (").append(condExpr).append(") ? 1 : 0; ");
        if (compactPrefix != null && !compactPrefix.isEmpty()) {
            sb.append(compactPrefix);
        }
        sb.append("uint32_t _m = (uint32_t)(-(int32_t)_bc); ")
                .append("uint32_t _ds = (").append(Integer.toUnsignedString(dStTrue)).append("u & _m) | (")
                .append(Integer.toUnsignedString(dStFalse)).append("u & ~_m); ")
                .append("uint32_t _dr = (").append(Integer.toUnsignedString(dRkTrue)).append("u & _m) | (")
                .append(Integer.toUnsignedString(dRkFalse)).append("u & ~_m); ")
                .append("_st = kn_step_state(_st ^ (uint32_t)_pacc, _rk, _ds); ")
                .append("_rk = kn_step_state(_rk, _st, _dr); ")
                .append("_pacc = kn_sbox_arx64(_pacc, 0x").append(Long.toHexString(pSalt))
                .append("ULL, 0x").append(Long.toHexString(pMul)).append("ULL, ").append(pRot).append("u); ")
                .append("_st ^= (uint32_t)_pacc; ")
                .append("KN_DISPATCH(); }");
        return sb.toString();
    }

    public String emitDecoyBody(Block decoyBlock) {
        int targetIdx = this.meta.nextInt(this.allBlocks.size());
        Block target = this.allBlocks.get(targetIdx);
        int s1 = this.meta.nextInt(64);
        int s2 = this.meta.nextInt(64);
        int c1 = this.meta.nextInt();
        int deltaSt = target.stateToken ^ stepMix(decoyBlock.stateToken, decoyBlock.postRk);
        int deltaRk = target.entryRk ^ stepMix(decoyBlock.postRk, target.stateToken);
        long pSalt = this.meta.nextKey() | 1L;
        long pMul = this.meta.nextKey() | 1L;
        int pRot = 7 + this.meta.nextInt(45);
        return "            " + emitBlockEntryUpdate(decoyBlock) + "\n"
                + "            _kn_dacc = kn_mba_xor32(kn_mba_add32(_kn_dacc, (uint32_t)kn_rt_shares[" + s1 + "], "
                + s2 + "u), " + Integer.toUnsignedString(c1) + "u, " + s1 + "u);\n"
                + "            _st = kn_step_state(_st ^ (uint32_t)_pacc, _rk, " + Integer.toUnsignedString(deltaSt) + "u);\n"
                + "            _rk = kn_step_state(_rk, _st, " + Integer.toUnsignedString(deltaRk) + "u);\n"
                + "            _pacc = kn_sbox_arx64(_pacc, 0x" + Long.toHexString(pSalt)
                + "ULL, 0x" + Long.toHexString(pMul) + "ULL, " + pRot + "u);\n"
                + "            _st ^= (uint32_t)_pacc;\n"
                + "            KN_DISPATCH();\n";
    }

    public void emitPrologueAndDispatch(StringBuilder out, String popDefaultReturn, List<String> blockBodies) {
        emitPrologueAndDispatch(out, popDefaultReturn, blockBodies, List.of());
    }

    public void emitPrologueAndDispatch(
            StringBuilder out, String popDefaultReturn, List<String> blockBodies, List<String> intArgExprs
    ) {
        Block entry = entryBlock();
        int n = this.allBlocks.size();
        int flowMask = this.meta.flowMask();
        int initMask = this.meta.nextInt();
        int initStMasked = entry.stateToken ^ initMask;
        int initRkMasked = entry.entryRk ^ (initMask ^ flowMask);
        int pSlot = this.meta.nextInt(64);

        out.append("    uint32_t _kn_dacc = 0u; (void)_kn_dacc;\n");
        out.append("    uint64_t _pacc = kn_rt_shares[").append(pSlot).append("];\n");
        if (intArgExprs != null) {
            for (String argExpr : intArgExprs) {
                long am = this.meta.nextKey() | 1L;
                long aa = this.meta.nextKey() | 1L;
                out.append("    _pacc = (_pacc ^ ").append(argExpr).append(") * 0x")
                        .append(Long.toHexString(am)).append("ULL + 0x")
                        .append(Long.toHexString(aa)).append("ULL;\n");
            }
        }
        for (int r = 0; r < 4; r++) {
            long rSalt = this.meta.nextKey() | 1L;
            long rMul = this.meta.nextKey() | 1L;
            int rRot = 7 + this.meta.nextInt(45);
            out.append("    _pacc = kn_sbox_arx64(_pacc, 0x").append(Long.toHexString(rSalt))
                    .append("ULL, 0x").append(Long.toHexString(rMul)).append("ULL, ").append(rRot).append("u);\n");
        }
        out.append("    uint32_t _st = (kn_bar32(").append(Integer.toUnsignedString(initStMasked))
                .append("u) ^ ").append(Integer.toUnsignedString(initMask)).append("u) ^ (uint32_t)_pacc;\n");
        out.append("    uint32_t _rk = kn_bar32(").append(Integer.toUnsignedString(initRkMasked))
                .append("u) ^ (").append(Integer.toUnsignedString(initMask)).append("u ^ kn_flow_mask);\n");

        out.append("#if (defined(__GNUC__) || defined(__clang__)) && !defined(_MSC_VER)\n");
        out.append("#undef KN_DISPATCH\n");
        out.append("#define KN_DISPATCH() goto L_kn_disp\n");
        out.append("    static const uint32_t _jk[").append(n).append("] = {");
        for (int i = 0; i < n; i++) {
            if (i > 0) out.append(',');
            int maskedBias = this.allBlocks.get(i).gotoBias ^ flowMask;
            out.append(Integer.toUnsignedString(maskedBias)).append('u');
        }
        out.append("};\n");
        out.append("    L_kn_base:;\n");
        out.append("    __extension__ uintptr_t _jbase = (uintptr_t)(const void *)&&L_kn_base;\n");
        out.append("    uint32_t _jfm = kn_flow_mask;\n");
        out.append("    uintptr_t _jt[").append(n).append("];\n");
        for (int i = 0; i < n; i++) {
            out.append("    __extension__ _jt[").append(i)
                    .append("] = ((uintptr_t)(const void *)&&L_kn_b").append(i)
                    .append(" - _jbase) ^ (uintptr_t)kn_bar32(_jk[").append(i).append("] ^ _jfm);\n");
        }
        out.append("    L_kn_disp:;\n");
        out.append("    {\n");
        out.append("        uint32_t _dv = kn_bar32((_st ^ (uint32_t)_pacc) ^ _rk ^ kn_flow_mask);\n");
        out.append("        uint32_t _idx = _dv & 0xFFFFu;\n");
        out.append("        if (_idx >= ").append(n).append("u) { ").append(popDefaultReturn).append(" }\n");
        out.append("        uintptr_t _off = _jt[_idx] ^ (uintptr_t)kn_bar32(_jk[_idx] ^ kn_flow_mask);\n");
        out.append("        goto *(const void *)(_jbase + _off);\n");
        out.append("    }\n");
        for (int i = 0; i < n; i++) {
            out.append("    L_kn_b").append(i).append(": {\n");
            out.append(blockBodies.get(i));
            out.append("    }\n");
        }
        out.append("#else\n");
        out.append("#undef KN_DISPATCH\n");
        out.append("#define KN_DISPATCH() goto L_kn_disp\n");
        out.append("    L_kn_disp:;\n");
        out.append("    {\n");
        out.append("        uint32_t _dv = kn_bar32((_st ^ (uint32_t)_pacc) ^ _rk ^ kn_flow_mask);\n");
        out.append("        uint32_t _hub = (_dv ^ kn_flow_mask) & 3u;\n");
        out.append("        switch (_hub) {\n");
        for (int h = 0; h < 4; h++) {
            out.append("        case ").append(h).append("u:\n");
            out.append("            switch (_dv) {\n");
            for (int i = 0; i < n; i++) {
                Block b = this.allBlocks.get(i);
                if (((b.dispatchValue ^ flowMask) & 3) == h) {
                    out.append("            case ").append(Integer.toUnsignedString(b.dispatchValue)).append("u: {\n");
                    out.append(blockBodies.get(i));
                    out.append("            }\n");
                }
            }
            out.append("            default: ").append(popDefaultReturn).append('\n');
            out.append("            }\n");
        }
        out.append("        default: ").append(popDefaultReturn).append('\n');
        out.append("        }\n");
        out.append("    }\n");
        out.append("#endif\n");
        out.append("#undef KN_DISPATCH\n");
    }
}
