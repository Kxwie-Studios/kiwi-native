package dev.kxwie.studios.kiwinative.translate;

import java.io.ByteArrayOutputStream;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;

public final class NativeMetaPool {
    private static final class Entry {
        final int offset;
        final int length;
        final long nonce;

        Entry(int offset, int length, long nonce) {
            this.offset = offset;
            this.length = length;
            this.nonce = nonce;
        }
    }

    private static final class HoistEntry {
        final int offset;
        final int encLen;
        final int lenSlot;
        final int elemSize;
        final long nonce;

        HoistEntry(int offset, int encLen, int lenSlot, int elemSize, long nonce) {
            this.offset = offset;
            this.encLen = encLen;
            this.lenSlot = lenSlot;
            this.elemSize = elemSize;
            this.nonce = nonce;
        }
    }

    private static final class MbaTerm {
        final int kind;
        final String expr32;
        final String expr64;
        final int[] truth;
        int coeff;

        MbaTerm(int kind, String expr32, String expr64, int[] truth, int coeff) {
            this.kind = kind;
            this.expr32 = expr32;
            this.expr64 = expr64;
            this.truth = truth;
            this.coeff = coeff;
        }
    }

    private final long masterKey;
    private final long runtimeXor;
    private final long shareSalt;
    private final int flowMask;
    private final long mixGamma;
    private final long mixM1;
    private final long mixM2;
    private final int mixS1;
    private final int mixS2;
    private final int mixS3;
    private final long idxMul;
    private final long poisonMul;
    private final long rdataInit;
    private final long loaderInit;
    private final int stepMul1;
    private final int stepMul2;
    private final int stepRot;
    private final int stepShift;
    private final long regMaskMul;
    private final long regMaskAdd;
    private final long vmFbMul;
    private final int vmFbRot;
    private final int vmRkRot;
    private final long pebHashInit;
    private final long pebHashPrime;

    private final long[] expectedShares = new long[64];
    private final int poly32S0;
    private final int poly32S1;
    private final int poly32S2;
    private final int poly64S0;
    private final int poly64S1;
    private final int poly64S2;
    private final int bijS0;
    private final int bijS1;
    private final int bijA0Enc;
    private final int bijA1;
    private final int bijB0Enc;
    private final int bijM1;
    private final int bijK1;
    private final int bijSh1;
    private final int bijM2;
    private final int bijK2;
    private final int bijSh2;
    private final int signMaskSlot;
    private final int signMaskEnc;
    private final int wbShareSlot;
    private final byte[] wbXor = new byte[256];
    private final byte[] wbAnd = new byte[256];
    private final byte[] wbOr = new byte[256];
    private final byte[] wbAdd = new byte[512];
    private final byte[] sboxS0 = new byte[256];
    private final byte[] sboxS1 = new byte[256];

    private final String mba1Add32;
    private final String mba1Sub32;
    private final String mba1Xor32;
    private final String mba1And32;
    private final String mba1Or32;
    private final String mba2Add32;
    private final String mba2Sub32;
    private final String mba2Xor32;
    private final String mba2And32;
    private final String mba2Or32;
    private final String mba1Add64;
    private final String mba1Sub64;
    private final String mba1Xor64;
    private final String mba2Add64;
    private final String mba2Sub64;
    private final String mba2Xor64;

    private final SecureRandom rng;
    private final ByteArrayOutputStream encryptedBytes = new ByteArrayOutputStream(4096);
    private final Map<String, Integer> stringIds = new LinkedHashMap<>();
    private final List<Entry> entries = new ArrayList<>();
    private final Map<String, Integer> classSlots = new LinkedHashMap<>();
    private final Map<String, Integer> methodSlots = new LinkedHashMap<>();
    private final Map<String, Integer> fieldSlots = new LinkedHashMap<>();
    private final ByteArrayOutputStream hoistBytes = new ByteArrayOutputStream(1024);
    private final List<HoistEntry> hoistEntries = new ArrayList<>();

    private int aioobeSlot = -1;
    private int aioobeNameId = -1;
    private int adProcStatusId = -1;
    private int adTracerPidId = -1;
    private int adProcMapsId = -1;
    private int adJdwpDllId = -1;
    private int adInstrDllId = -1;
    private int adFridaAgentId = -1;
    private int adFridaGadgetId = -1;
    private int adLibJdwpId = -1;
    private int adLibInstrId = -1;
    private int adFridaId = -1;
    private int uleSlot = -1;
    private int uleNameId = -1;
    private int regFailMsgId = -1;
    private boolean internalReserved;

    public NativeMetaPool() {
        this.rng = new SecureRandom();
        this.masterKey = this.rng.nextLong() | 1L;
        this.runtimeXor = this.rng.nextLong() | 1L;
        this.shareSalt = this.rng.nextLong() | 1L;
        int fm;
        do {
            fm = this.rng.nextInt();
        } while (fm == 0);
        this.flowMask = fm;

        this.mixGamma = randomOdd64(this.rng);
        this.mixM1 = randomOdd64(this.rng);
        this.mixM2 = randomOdd64(this.rng);
        this.mixS1 = 25 + this.rng.nextInt(9);
        this.mixS2 = 23 + this.rng.nextInt(9);
        this.mixS3 = 27 + this.rng.nextInt(9);
        this.idxMul = randomOdd64(this.rng);
        this.poisonMul = randomOdd64(this.rng);
        this.rdataInit = randomOdd64(this.rng);
        this.loaderInit = randomOdd64(this.rng);
        this.stepMul1 = randomOdd32(this.rng);
        this.stepMul2 = randomOdd32(this.rng);
        this.stepRot = 5 + this.rng.nextInt(21);
        this.stepShift = 13 + this.rng.nextInt(7);
        this.regMaskMul = randomOdd64(this.rng);
        this.regMaskAdd = randomOdd64(this.rng);
        this.vmFbMul = randomOdd64(this.rng);
        this.vmFbRot = 3 + this.rng.nextInt(25);
        this.vmRkRot = 5 + this.rng.nextInt(21);
        this.pebHashInit = randomOdd64(this.rng);
        this.pebHashPrime = randomOdd64(this.rng);

        for (int i = 0; i < 64; i++) {
            this.expectedShares[i] = mix64(this.runtimeXor ^ this.shareSalt ^ ((long) i * this.idxMul));
        }

        int[] p32 = pickDistinctSlots(3);
        this.poly32S0 = p32[0];
        this.poly32S1 = p32[1];
        this.poly32S2 = p32[2];
        int[] p64 = pickDistinctSlots(3);
        this.poly64S0 = p64[0];
        this.poly64S1 = p64[1];
        this.poly64S2 = p64[2];
        int[] bij = pickDistinctSlots(2);
        this.bijS0 = bij[0];
        this.bijS1 = bij[1];

        int a0 = this.rng.nextInt();
        this.bijA1 = randomOdd32(this.rng);
        int d = randomOdd32(this.rng);
        int b0 = a0 + this.bijA1 * d;
        this.bijA0Enc = a0 - (int) this.expectedShares[this.bijS0];
        this.bijB0Enc = b0 + (int) this.expectedShares[this.bijS1];
        this.bijM1 = randomOdd32(this.rng);
        this.bijK1 = this.rng.nextInt() | 1;
        this.bijSh1 = 7 + this.rng.nextInt(9);
        this.bijM2 = randomOdd32(this.rng);
        this.bijK2 = this.rng.nextInt() | 1;
        this.bijSh2 = 9 + this.rng.nextInt(9);

        this.signMaskSlot = this.rng.nextInt(64);
        this.signMaskEnc = ((int) this.expectedShares[this.signMaskSlot]) ^ 0x80000000;

        this.wbShareSlot = this.rng.nextInt(64);
        int wbs = (int) this.expectedShares[this.wbShareSlot];
        int ia = wbs & 0xF;
        int ib = (wbs >>> 4) & 0xF;
        int omXor = (wbs >>> 8) & 0xF;
        int omAnd = (wbs >>> 12) & 0xF;
        int omOr = (wbs >>> 16) & 0xF;
        int omAdd = (wbs >>> 20) & 0xF;
        int em = (wbs >>> 24) & 0xFF;
        for (int a = 0; a < 16; a++) {
            for (int b = 0; b < 16; b++) {
                int idx = ((a ^ ia) << 4) | (b ^ ib);
                this.wbXor[idx] = (byte) ((((a ^ b) ^ omXor) ^ em) & 0xFF);
                this.wbAnd[idx] = (byte) ((((a & b) ^ omAnd) ^ em) & 0xFF);
                this.wbOr[idx] = (byte) ((((a | b) ^ omOr) ^ em) & 0xFF);
            }
        }
        for (int c = 0; c < 2; c++) {
            for (int a = 0; a < 16; a++) {
                for (int b = 0; b < 16; b++) {
                    int sum = a + b + c;
                    int nib = sum & 0xF;
                    int cout = (sum >>> 4) & 1;
                    int idx = ((c ^ (ia & 1)) << 8) | ((a ^ ia) << 4) | (b ^ ib);
                    this.wbAdd[idx] = (byte) ((((cout << 4) | (nib ^ omAdd)) ^ em) & 0xFF);
                }
            }
        }

        int[] perm = new int[256];
        for (int i = 0; i < 256; i++) {
            perm[i] = i;
        }
        for (int i = 255; i > 0; i--) {
            int j = this.rng.nextInt(i + 1);
            int tmp = perm[i];
            perm[i] = perm[j];
            perm[j] = tmp;
        }
        for (int i = 0; i < 256; i++) {
            int m = this.rng.nextInt(256);
            this.sboxS0[i] = (byte) (m & 0xFF);
            this.sboxS1[i] = (byte) ((perm[i] ^ m) & 0xFF);
        }

        Random mbaRng = new Random(this.rng.nextLong());
        this.mba1Add32 = synthesize3VarMbaBody("add", false, mbaRng, 17);
        this.mba1Sub32 = synthesize3VarMbaBody("sub", false, mbaRng, 19);
        this.mba1Xor32 = synthesize3VarMbaBody("xor", false, mbaRng, 29);
        this.mba1And32 = synthesize3VarMbaBody("and", false, mbaRng, 31);
        this.mba1Or32 = synthesize3VarMbaBody("or", false, mbaRng, 37);
        this.mba2Add32 = synthesize3VarMbaBody("add", false, mbaRng, 43);
        this.mba2Sub32 = synthesize3VarMbaBody("sub", false, mbaRng, 47);
        this.mba2Xor32 = synthesize3VarMbaBody("xor", false, mbaRng, 53);
        this.mba2And32 = synthesize3VarMbaBody("and", false, mbaRng, 59);
        this.mba2Or32 = synthesize3VarMbaBody("or", false, mbaRng, 61);
        this.mba1Add64 = synthesize3VarMbaBody("add", true, mbaRng, 11);
        this.mba1Sub64 = synthesize3VarMbaBody("sub", true, mbaRng, 13);
        this.mba1Xor64 = synthesize3VarMbaBody("xor", true, mbaRng, 23);
        this.mba2Add64 = synthesize3VarMbaBody("add", true, mbaRng, 41);
        this.mba2Sub64 = synthesize3VarMbaBody("sub", true, mbaRng, 51);
        this.mba2Xor64 = synthesize3VarMbaBody("xor", true, mbaRng, 57);
    }

    private static long randomOdd64(Random r) {
        long v;
        do {
            v = r.nextLong() | 1L;
        } while (v == 1L || v == -1L
                || v == 0x9E3779B97F4A7C15L
                || v == 0xBF58476D1CE4E5B9L
                || v == 0x94D049BB133111EBL
                || v == 0xD1B54A32D192ED03L
                || v == 0xCBF29CE484222325L
                || v == 0x84222325CBF29CE4L);
        return v;
    }

    private static int randomOdd32(Random r) {
        int v;
        do {
            v = r.nextInt() | 1;
        } while (v == 1 || v == -1
                || v == 0x9E3779B1
                || v == 0x85EBCA6B
                || v == 0x5BD1E995);
        return v;
    }

    private static int[] truthOf(int kind) {
        int[] t = new int[8];
        for (int b = 0; b < 8; b++) {
            int x = (b >>> 2) & 1;
            int y = (b >>> 1) & 1;
            int z = b & 1;
            int v = switch (kind) {
                case 0 -> 1;
                case 1 -> x;
                case 2 -> y;
                case 3 -> z;
                case 4 -> x & y;
                case 5 -> x & z;
                case 6 -> y & z;
                case 7 -> x & y & z;
                case 8 -> x | y;
                case 9 -> x ^ y;
                case 10 -> x & (1 - y);
                case 11 -> (1 - x) & y;
                case 12 -> x | z;
                case 13 -> y | z;
                case 14 -> x ^ z;
                case 15 -> y ^ z;
                case 16 -> (x ^ y) & z;
                case 17 -> (1 - (x | y)) & z;
                case 18 -> (x | y) ^ z;
                case 19 -> (1 - x) & (1 - y) & z;
                case 20 -> (x & (1 - z)) | (y & z);
                case 21 -> (1 - (x & y)) & (x | z);
                default -> 0;
            };
            t[b] = v & 1;
        }
        return t;
    }

    private static String exprForKind(int kind, boolean is64) {
        String ones = is64 ? "(~(uint64_t)0)" : "(~(uint32_t)0)";
        return switch (kind) {
            case 0 -> ones;
            case 1 -> "bx";
            case 2 -> "by";
            case 3 -> "bz";
            case 4 -> "(bx & by)";
            case 5 -> "(bx & bz)";
            case 6 -> "(by & bz)";
            case 7 -> "(bx & by & bz)";
            case 8 -> "(bx | by)";
            case 9 -> "(bx ^ by)";
            case 10 -> "(bx & ~by)";
            case 11 -> "(~bx & by)";
            case 12 -> "(bx | bz)";
            case 13 -> "(by | bz)";
            case 14 -> "(bx ^ bz)";
            case 15 -> "(by ^ bz)";
            case 16 -> "((bx ^ by) & bz)";
            case 17 -> "(~(bx | by) & bz)";
            case 18 -> "((bx | by) ^ bz)";
            case 19 -> "(~bx & ~by & bz)";
            case 20 -> "((bx & ~bz) | (by & bz))";
            case 21 -> "(~(bx & by) & (bx | bz))";
            default -> "0";
        };
    }

    private static long evalKind64(int kind, long bx, long by, long bz) {
        return switch (kind) {
            case 0 -> ~0L;
            case 1 -> bx;
            case 2 -> by;
            case 3 -> bz;
            case 4 -> bx & by;
            case 5 -> bx & bz;
            case 6 -> by & bz;
            case 7 -> bx & by & bz;
            case 8 -> bx | by;
            case 9 -> bx ^ by;
            case 10 -> bx & ~by;
            case 11 -> ~bx & by;
            case 12 -> bx | bz;
            case 13 -> by | bz;
            case 14 -> bx ^ bz;
            case 15 -> by ^ bz;
            case 16 -> (bx ^ by) & bz;
            case 17 -> ~(bx | by) & bz;
            case 18 -> (bx | by) ^ bz;
            case 19 -> ~bx & ~by & bz;
            case 20 -> (bx & ~bz) | (by & bz);
            case 21 -> ~(bx & by) & (bx | bz);
            default -> 0L;
        };
    }

    private static String synthesize3VarMbaBody(String op, boolean is64, Random r, int shareOff) {
        int[] target = new int[8];
        for (int b = 0; b < 8; b++) {
            int x = (b >>> 2) & 1;
            int y = (b >>> 1) & 1;
            target[b] = switch (op) {
                case "add" -> x + y;
                case "sub" -> x - y;
                case "xor" -> x ^ y;
                case "and" -> x & y;
                case "or" -> x | y;
                default -> throw new IllegalArgumentException(op);
            };
        }

        List<Integer> extras = new ArrayList<>();
        for (int k = 8; k <= 21; k++) {
            extras.add(k);
        }
        Collections.shuffle(extras, r);
        int[] choices = new int[]{-5, -3, -2, -1, 1, 2, 3, 5};
        List<MbaTerm> terms = new ArrayList<>(12);
        int[] res = target.clone();
        for (int i = 0; i < 4; i++) {
            int kind = extras.get(i);
            int coeff = choices[r.nextInt(choices.length)];
            int[] tv = truthOf(kind);
            for (int b = 0; b < 8; b++) {
                res[b] -= coeff * tv[b];
            }
            terms.add(new MbaTerm(kind, exprForKind(kind, false), exprForKind(kind, true), tv, coeff));
        }

        int[] mobius = new int[8];
        mobius[0] = res[0];
        mobius[1] = res[4] - res[0];
        mobius[2] = res[2] - res[0];
        mobius[3] = res[1] - res[0];
        mobius[4] = res[6] - res[4] - res[2] + res[0];
        mobius[5] = res[5] - res[4] - res[1] + res[0];
        mobius[6] = res[3] - res[2] - res[1] + res[0];
        mobius[7] = res[7] - res[6] - res[5] - res[3] + res[4] + res[2] + res[1] - res[0];

        for (int k = 0; k < 8; k++) {
            if (mobius[k] != 0) {
                terms.add(new MbaTerm(k, exprForKind(k, false), exprForKind(k, true), truthOf(k), mobius[k]));
            }
        }
        Collections.shuffle(terms, r);

        long[] edges = new long[]{0L, 1L, -1L, 0x80000000L, 0x7FFFFFFFL, Long.MIN_VALUE, Long.MAX_VALUE};
        for (int t = 0; t < 128; t++) {
            long x = t < edges.length ? edges[t] : r.nextLong();
            long y = t < edges.length ? edges[(t + 3) % edges.length] : r.nextLong();
            long z = r.nextLong();
            long acc = 0L;
            for (MbaTerm term : terms) {
                acc += (long) term.coeff * evalKind64(term.kind, x, y, z);
            }
            long expected = switch (op) {
                case "add" -> x + y;
                case "sub" -> x - y;
                case "xor" -> x ^ y;
                case "and" -> x & y;
                case "or" -> x | y;
                default -> 0L;
            };
            if (is64) {
                if (acc != expected) {
                    throw new IllegalStateException("64-bit MBA synthesis check failed for " + op);
                }
            } else {
                if ((int) acc != (int) expected) {
                    throw new IllegalStateException("32-bit MBA synthesis check failed for " + op);
                }
            }
        }

        String ty = is64 ? "uint64_t" : "uint32_t";
        String bar = is64 ? "kn_bar64" : "kn_bar32";
        String suf = is64 ? "ULL" : "u";
        int mid = Math.max(1, terms.size() / 2);

        StringBuilder sb = new StringBuilder(512);
        if (is64) {
            sb.append("    uint64_t bx = kn_bar64(x), by = kn_bar64(y), bz = kn_bar64(kn_rt_shares[(s + ")
                    .append(shareOff).append("u) & 63u]);\n");
        } else {
            sb.append("    uint32_t bx = kn_bar32(x), by = kn_bar32(y), bz = kn_bar32((uint32_t)kn_rt_shares[(s + ")
                    .append(shareOff).append("u) & 63u]);\n");
        }
        sb.append("    ").append(ty).append(" p0 = 0").append(suf);
        for (int i = 0; i < mid; i++) {
            appendMbaTerm(sb, terms.get(i), is64, suf);
        }
        sb.append(";\n");
        sb.append("    ").append(ty).append(" p1 = 0").append(suf);
        for (int i = mid; i < terms.size(); i++) {
            appendMbaTerm(sb, terms.get(i), is64, suf);
        }
        sb.append(";\n");
        if (is64) {
            long slotSalt = randomOdd64(r);
            long memMask = randomOdd64(r);
            sb.append("    volatile uint64_t _ms[4];\n")
                    .append("    uint32_t _si = (uint32_t)((bz ^ 0x").append(Long.toHexString(slotSalt)).append("ULL) & 3ULL);\n")
                    .append("    _ms[_si] = p0 ^ 0x").append(Long.toHexString(memMask)).append("ULL;\n")
                    .append("    uint64_t _p0r = _ms[_si] ^ 0x").append(Long.toHexString(memMask)).append("ULL;\n")
                    .append("    return ").append(bar).append("(_p0r) + ").append(bar).append("(p1);\n");
        } else {
            int slotSalt = randomOdd32(r);
            int memMask = randomOdd32(r);
            sb.append("    volatile uint32_t _ms[4];\n")
                    .append("    uint32_t _si = (bz ^ ").append(Integer.toUnsignedString(slotSalt)).append("u) & 3u;\n")
                    .append("    _ms[_si] = p0 ^ ").append(Integer.toUnsignedString(memMask)).append("u;\n")
                    .append("    uint32_t _p0r = _ms[_si] ^ ").append(Integer.toUnsignedString(memMask)).append("u;\n")
                    .append("    return ").append(bar).append("(_p0r) + ").append(bar).append("(p1);\n");
        }
        return sb.toString();
    }

    private static void appendMbaTerm(StringBuilder sb, MbaTerm term, boolean is64, String suf) {
        String e = is64 ? term.expr64 : term.expr32;
        int c = term.coeff;
        if (c == 1) {
            sb.append(" + ").append(e);
        } else if (c == -1) {
            sb.append(" - ").append(e);
        } else if (c > 1) {
            sb.append(" + ").append(c).append(suf).append(" * ").append(e);
        } else {
            sb.append(" - ").append(-c).append(suf).append(" * ").append(e);
        }
    }

    private int[] pickDistinctSlots(int count) {
        int[] res = new int[count];
        for (int i = 0; i < count; i++) {
            int candidate;
            boolean dup;
            do {
                candidate = this.rng.nextInt(64);
                dup = false;
                for (int j = 0; j < i; j++) {
                    if (res[j] == candidate) {
                        dup = true;
                        break;
                    }
                }
            } while (dup);
            res[i] = candidate;
        }
        return res;
    }

    public long masterKey() {
        return this.masterKey;
    }

    public long runtimeXor() {
        return this.runtimeXor;
    }

    public long shareSalt() {
        return this.shareSalt;
    }

    public int flowMask() {
        return this.flowMask;
    }

    public long idxMul() {
        return this.idxMul;
    }

    public long rdataInit() {
        return this.rdataInit;
    }

    public long loaderInit() {
        return this.loaderInit;
    }

    public long regMaskMul() {
        return this.regMaskMul;
    }

    public long regMaskAdd() {
        return this.regMaskAdd;
    }

    public long vmFbMul() {
        return this.vmFbMul;
    }

    public int vmFbRot() {
        return this.vmFbRot;
    }

    public int vmRkRot() {
        return this.vmRkRot;
    }

    public long expectedShare(int index) {
        return this.expectedShares[index & 63];
    }

    public int poly32S0() {
        return this.poly32S0;
    }

    public int poly32S1() {
        return this.poly32S1;
    }

    public int poly32S2() {
        return this.poly32S2;
    }

    public int poly64S0() {
        return this.poly64S0;
    }

    public int poly64S1() {
        return this.poly64S1;
    }

    public int poly64S2() {
        return this.poly64S2;
    }

    public int uleSlot() {
        reserveInternalStrings();
        return this.uleSlot;
    }

    public int uleNameId() {
        reserveInternalStrings();
        return this.uleNameId;
    }

    public int regFailMsgId() {
        reserveInternalStrings();
        return this.regFailMsgId;
    }

    public long mix64(long x) {
        x += this.mixGamma;
        x = (x ^ (x >>> this.mixS1)) * this.mixM1;
        x = (x ^ (x >>> this.mixS2)) * this.mixM2;
        return x ^ (x >>> this.mixS3);
    }

    public int stepMix32(int st, int rk) {
        int mix = (st * this.stepMul1) ^ Integer.rotateLeft(rk, this.stepRot);
        mix ^= (mix >>> this.stepShift);
        mix *= this.stepMul2;
        return mix;
    }

    public long hashBytesWithPool(byte[] data) {
        long h = this.loaderInit ^ (long) data.length;
        for (int i = 0; i < data.length; i++) {
            h = mix64(h ^ (data[i] & 0xFFL) ^ ((long) i << 8));
        }
        return h;
    }

    public void reserveInternalStrings() {
        if (this.internalReserved) {
            return;
        }
        this.internalReserved = true;
        this.aioobeSlot = classSlot("java/lang/ArrayIndexOutOfBoundsException");
        this.aioobeNameId = internString("java/lang/ArrayIndexOutOfBoundsException");
        this.uleSlot = classSlot("java/lang/UnsatisfiedLinkError");
        this.uleNameId = internString("java/lang/UnsatisfiedLinkError");
        this.regFailMsgId = internString("RegisterNatives failed");
        this.adProcStatusId = internString("/proc/self/status");
        this.adTracerPidId = internString("TracerPid:");
        this.adProcMapsId = internString("/proc/self/maps");
        this.adJdwpDllId = internString("jdwp.dll");
        this.adInstrDllId = internString("instrument.dll");
        this.adFridaAgentId = internString("frida-agent.dll");
        this.adFridaGadgetId = internString("frida-gadget.dll");
        this.adLibJdwpId = internString("libjdwp");
        this.adLibInstrId = internString("libinstrument");
        this.adFridaId = internString("frida");
    }

    public int internString(String value) {
        Integer existing = this.stringIds.get(value);
        if (existing != null) {
            return existing;
        }
        byte[] mutf8 = toModifiedUtf8(value);
        int id = this.entries.size();
        int offset = this.encryptedBytes.size();
        long nonce = this.rng.nextLong();
        for (int i = 0; i < mutf8.length; i++) {
            int mask = (int) (mix64(this.masterKey ^ nonce ^ ((long) id << 32) ^ (long) i) & 0xFFL);
            this.encryptedBytes.write((mutf8[i] & 0xFF) ^ mask);
        }
        this.entries.add(new Entry(offset, mutf8.length, nonce));
        this.stringIds.put(value, id);
        return id;
    }

    public int hoistIntArray(int[] values) {
        reserveInternalStrings();
        int id = this.hoistEntries.size();
        int offset = this.hoistBytes.size();
        long nonce = this.rng.nextLong();
        int lenSlot = this.rng.nextInt(64);
        int encLen = values.length ^ ((int) this.expectedShares[lenSlot]);
        for (int i = 0; i < values.length; i++) {
            int mask = (int) mix64(this.masterKey ^ nonce ^ ((long) id << 32) ^ (long) i);
            int enc = values[i] ^ mask;
            this.hoistBytes.write(enc & 0xFF);
            this.hoistBytes.write((enc >>> 8) & 0xFF);
            this.hoistBytes.write((enc >>> 16) & 0xFF);
            this.hoistBytes.write((enc >>> 24) & 0xFF);
        }
        this.hoistEntries.add(new HoistEntry(offset, encLen, lenSlot, 4, nonce));
        return id;
    }

    public int hoistByteArray(byte[] values) {
        reserveInternalStrings();
        int id = this.hoistEntries.size();
        int offset = this.hoistBytes.size();
        long nonce = this.rng.nextLong();
        int lenSlot = this.rng.nextInt(64);
        int encLen = values.length ^ ((int) this.expectedShares[lenSlot]);
        for (int i = 0; i < values.length; i++) {
            int mask = (int) (mix64(this.masterKey ^ nonce ^ ((long) id << 32) ^ (long) i) & 0xFFL);
            this.hoistBytes.write((values[i] & 0xFF) ^ mask);
        }
        this.hoistEntries.add(new HoistEntry(offset, encLen, lenSlot, 1, nonce));
        return id;
    }

    public int classSlot(String internalName) {
        Integer existing = this.classSlots.get(internalName);
        if (existing != null) {
            return existing;
        }
        internString(internalName);
        int slot = this.classSlots.size();
        this.classSlots.put(internalName, slot);
        return slot;
    }

    public int methodSlot(String owner, String name, String desc, boolean isStatic) {
        String key = (isStatic ? "S:" : "I:") + owner + '\0' + name + '\0' + desc;
        Integer existing = this.methodSlots.get(key);
        if (existing != null) {
            return existing;
        }
        classSlot(owner);
        internString(name);
        internString(desc);
        int slot = this.methodSlots.size();
        this.methodSlots.put(key, slot);
        return slot;
    }

    public int fieldSlot(String owner, String name, String desc, boolean isStatic) {
        String key = (isStatic ? "S:" : "I:") + owner + '\0' + name + '\0' + desc;
        Integer existing = this.fieldSlots.get(key);
        if (existing != null) {
            return existing;
        }
        classSlot(owner);
        internString(name);
        internString(desc);
        int slot = this.fieldSlots.size();
        this.fieldSlots.put(key, slot);
        return slot;
    }

    public long nextKey() {
        return this.rng.nextLong();
    }

    public int nextInt() {
        return this.rng.nextInt();
    }

    public int nextInt(int bound) {
        return this.rng.nextInt(bound);
    }

    public long computeRdataHash(int[] vmCodeWords) {
        byte[] mp = this.encryptedBytes.toByteArray();
        byte[] hd = this.hoistBytes.toByteArray();
        int mpLen = mp.length;
        int vmLen = vmCodeWords != null ? vmCodeWords.length : 0;
        int hdLen = hd.length;
        long h = this.rdataInit;
        for (int i = 0; i < mpLen; i++) {
            h = mix64(h ^ (mp[i] & 0xFFL) ^ ((long) i << 8));
        }
        for (int i = 0; i < vmLen; i++) {
            h = mix64(h ^ (vmCodeWords[i] & 0xFFFFFFFFL) ^ ((long) i << 16));
        }
        for (int i = 0; i < hdLen; i++) {
            h = mix64(h ^ (hd[i] & 0xFFL) ^ ((long) i << 24));
        }
        for (int i = 0; i < 256; i++) {
            h = mix64(h ^ (this.wbXor[i] & 0xFFL) ^ ((long) (this.wbAnd[i] & 0xFF) << 8) ^ ((long) (this.wbOr[i] & 0xFF) << 16) ^ ((long) i << 32));
        }
        for (int i = 0; i < 512; i++) {
            h = mix64(h ^ (this.wbAdd[i] & 0xFFL) ^ ((long) i << 40));
        }
        for (int i = 0; i < 256; i++) {
            h = mix64(h ^ (this.sboxS0[i] & 0xFFL) ^ ((long) (this.sboxS1[i] & 0xFF) << 8) ^ ((long) i << 48));
        }
        return h;
    }

    public static byte[] toModifiedUtf8(String value) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(value.length());
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c >= 0x0001 && c <= 0x007F) {
                out.write(c);
            } else if (c <= 0x07FF) {
                out.write(0xC0 | ((c >> 6) & 0x1F));
                out.write(0x80 | (c & 0x3F));
            } else {
                out.write(0xE0 | ((c >> 12) & 0x0F));
                out.write(0x80 | ((c >> 6) & 0x3F));
                out.write(0x80 | (c & 0x3F));
            }
        }
        return out.toByteArray();
    }

    private static boolean isBootstrapClass(String name) {
        if (name == null) {
            return false;
        }
        int i = 0;
        while (i < name.length() && name.charAt(i) == '[') {
            i++;
        }
        if (i > 0 && i == name.length() - 1) {
            return true;
        }
        String core = (i > 0 && i < name.length() && name.charAt(i) == 'L')
                ? name.substring(i + 1)
                : name;
        return core.startsWith("java/") || core.startsWith("javax/");
    }

    private static void emitByteArray(StringBuilder out, String decl, byte[] arr) {
        out.append(decl).append(" = {");
        for (int i = 0; i < arr.length; i++) {
            if (i > 0) out.append(',');
            if (i % 24 == 0) out.append('\n').append("    ");
            out.append(arr[i] & 0xFF);
        }
        out.append("\n};\n");
    }

    public String emitInlineHelpers(boolean singleTu) {
        StringBuilder out = new StringBuilder(8192);
        out.append("typedef void (JNICALL *kn_generic_fn)(void);\n")
                .append("static inline uintptr_t kn_fn_addr(kn_generic_fn f) { uintptr_t u = 0; memcpy(&u, &f, sizeof(u)); return u; }\n")
                .append("static inline void *kn_addr_ptr(uintptr_t u) { void *p = NULL; memcpy(&p, &u, sizeof(p)); return p; }\n")
                .append("static inline uint32_t kn_rotl32(uint32_t x, uint32_t r) { r &= 31u; return r ? ((x << r) | (x >> (32u - r))) : x; }\n");

        if (singleTu) {
            out.append("#ifdef _MSC_VER\n")
                    .append("static __declspec(noinline) uint32_t kn_bar32(uint32_t x) {\n")
                    .append("    uint32_t idx = x & 63u;\n")
                    .append("    uint64_t a = kn_rt_shares[idx];\n")
                    .append("    _ReadWriteBarrier();\n")
                    .append("    uint64_t b = kn_rt_shares[idx];\n")
                    .append("    return x ^ (uint32_t)(a ^ b);\n")
                    .append("}\n")
                    .append("static __declspec(noinline) uint64_t kn_bar64(uint64_t x) {\n")
                    .append("    uint32_t idx = (uint32_t)(x & 63u);\n")
                    .append("    uint64_t a = kn_rt_shares[idx];\n")
                    .append("    _ReadWriteBarrier();\n")
                    .append("    uint64_t b = kn_rt_shares[idx];\n")
                    .append("    return x ^ (a ^ b);\n")
                    .append("}\n")
                    .append("#else\n")
                    .append("static inline uint32_t kn_bar32(uint32_t x) { __asm__ volatile(\"\" : \"+r\"(x)); return x; }\n")
                    .append("static inline uint64_t kn_bar64(uint64_t x) { __asm__ volatile(\"\" : \"+r\"(x)); return x; }\n")
                    .append("#endif\n");
        } else {
            out.append("#ifdef _MSC_VER\n")
                    .append("extern uint32_t kn_bar32(uint32_t x);\n")
                    .append("extern uint64_t kn_bar64(uint64_t x);\n")
                    .append("#else\n")
                    .append("static inline uint32_t kn_bar32(uint32_t x) { __asm__ volatile(\"\" : \"+r\"(x)); return x; }\n")
                    .append("static inline uint64_t kn_bar64(uint64_t x) { __asm__ volatile(\"\" : \"+r\"(x)); return x; }\n")
                    .append("#endif\n");
        }

        out.append("static inline uint32_t kn_poly_dec32(uint32_t x) {\n")
                .append("    uint32_t k0 = (uint32_t)kn_rt_shares[").append(this.poly32S0).append("];\n")
                .append("    uint32_t k1 = (uint32_t)kn_rt_shares[").append(this.poly32S1).append("] | 1u;\n")
                .append("    uint32_t k2 = (uint32_t)kn_rt_shares[").append(this.poly32S2).append("] & ~1u;\n")
                .append("    return k0 + x * (k1 + x * k2);\n")
                .append("}\n")
                .append("static inline uint64_t kn_poly_dec64(uint64_t x) {\n")
                .append("    uint64_t k0 = kn_rt_shares[").append(this.poly64S0).append("];\n")
                .append("    uint64_t k1 = kn_rt_shares[").append(this.poly64S1).append("] | 1ULL;\n")
                .append("    uint64_t k2 = kn_rt_shares[").append(this.poly64S2).append("] & ~1ULL;\n")
                .append("    return k0 + x * (k1 + x * k2);\n")
                .append("}\n")
                .append("static inline uint32_t kn_bij_spn32(uint32_t v) {\n")
                .append("    v = kn_bar32(v) * ").append(Integer.toUnsignedString(this.bijM1))
                .append("u + ").append(Integer.toUnsignedString(this.bijK1)).append("u;\n")
                .append("    uint32_t i0 = v & 0xFFu, i2 = (v >> 16) & 0xFFu;\n")
                .append("    uint32_t s0 = (uint32_t)(uint8_t)(kn_sbox_s0[i0] ^ kn_sbox_s1[i0]);\n")
                .append("    uint32_t s2 = (uint32_t)(uint8_t)(kn_sbox_s0[i2] ^ kn_sbox_s1[i2]);\n")
                .append("    v = (v & 0xFF00FF00u) | s0 | (s2 << 16);\n")
                .append("    v = kn_bar32(v ^ (v >> ").append(this.bijSh1).append("u));\n")
                .append("    v = v * ").append(Integer.toUnsignedString(this.bijM2))
                .append("u + ").append(Integer.toUnsignedString(this.bijK2)).append("u;\n")
                .append("    uint32_t i1 = (v >> 8) & 0xFFu, i3 = (v >> 24) & 0xFFu;\n")
                .append("    uint32_t s1 = (uint32_t)(uint8_t)(kn_sbox_s0[i1] ^ kn_sbox_s1[i1]);\n")
                .append("    uint32_t s3 = (uint32_t)(uint8_t)(kn_sbox_s0[i3] ^ kn_sbox_s1[i3]);\n")
                .append("    v = (v & 0x00FF00FFu) | (s1 << 8) | (s3 << 24);\n")
                .append("    return kn_bar32(v ^ (v >> ").append(this.bijSh2).append("u));\n")
                .append("}\n")
                .append("static inline uint32_t kn_bij32(uint32_t x) {\n")
                .append("    uint32_t bx = kn_bar32(x);\n")
                .append("    uint32_t a0 = ").append(Integer.toUnsignedString(this.bijA0Enc))
                .append("u + (uint32_t)kn_rt_shares[").append(this.bijS0).append("];\n")
                .append("    return kn_bij_spn32(bx * ").append(Integer.toUnsignedString(this.bijA1))
                .append("u + a0);\n")
                .append("}\n")
                .append("static inline uint32_t kn_bij32_twin(uint32_t x) {\n")
                .append("    uint32_t bx = kn_bar32(x);\n")
                .append("    uint32_t b0 = ").append(Integer.toUnsignedString(this.bijB0Enc))
                .append("u - (uint32_t)kn_rt_shares[").append(this.bijS1).append("];\n")
                .append("    return kn_bij_spn32(bx * ").append(Integer.toUnsignedString(this.bijA1))
                .append("u + b0);\n")
                .append("}\n")
                .append("static inline uint32_t kn_step_state(uint32_t st, uint32_t rk, uint32_t delta) {\n")
                .append("    uint32_t mix = kn_bar32((st * ").append(Integer.toUnsignedString(this.stepMul1))
                .append("u) ^ kn_rotl32(rk, ").append(this.stepRot).append("u));\n")
                .append("    mix ^= mix >> ").append(this.stepShift).append("u;\n")
                .append("    mix *= ").append(Integer.toUnsignedString(this.stepMul2)).append("u;\n")
                .append("    return mix ^ delta;\n")
                .append("}\n")
                .append("static inline uint32_t kn_wb_xor32(uint32_t x, uint32_t y) {\n")
                .append("    uint32_t wbs = kn_bar32((uint32_t)kn_rt_shares[").append(this.wbShareSlot).append("]);\n")
                .append("    uint32_t ia = wbs & 0xFu, ib = (wbs >> 4) & 0xFu, om = (wbs >> 8) & 0xFu, em = (wbs >> 24) & 0xFFu;\n")
                .append("    uint32_t out = 0u;\n")
                .append("    for (uint32_t sh = 0u; sh < 32u; sh += 4u) {\n")
                .append("        uint32_t na = ((x >> sh) & 0xFu) ^ ia, nb = ((y >> sh) & 0xFu) ^ ib;\n")
                .append("        out |= ((((uint32_t)kn_wb_xor[(na << 4) | nb] ^ em ^ om) & 0xFu) << sh);\n")
                .append("    }\n")
                .append("    return out;\n")
                .append("}\n")
                .append("static inline uint32_t kn_wb_and32(uint32_t x, uint32_t y) {\n")
                .append("    uint32_t wbs = kn_bar32((uint32_t)kn_rt_shares[").append(this.wbShareSlot).append("]);\n")
                .append("    uint32_t ia = wbs & 0xFu, ib = (wbs >> 4) & 0xFu, om = (wbs >> 12) & 0xFu, em = (wbs >> 24) & 0xFFu;\n")
                .append("    uint32_t out = 0u;\n")
                .append("    for (uint32_t sh = 0u; sh < 32u; sh += 4u) {\n")
                .append("        uint32_t na = ((x >> sh) & 0xFu) ^ ia, nb = ((y >> sh) & 0xFu) ^ ib;\n")
                .append("        out |= ((((uint32_t)kn_wb_and[(na << 4) | nb] ^ em ^ om) & 0xFu) << sh);\n")
                .append("    }\n")
                .append("    return out;\n")
                .append("}\n")
                .append("static inline uint32_t kn_wb_or32(uint32_t x, uint32_t y) {\n")
                .append("    uint32_t wbs = kn_bar32((uint32_t)kn_rt_shares[").append(this.wbShareSlot).append("]);\n")
                .append("    uint32_t ia = wbs & 0xFu, ib = (wbs >> 4) & 0xFu, om = (wbs >> 16) & 0xFu, em = (wbs >> 24) & 0xFFu;\n")
                .append("    uint32_t out = 0u;\n")
                .append("    for (uint32_t sh = 0u; sh < 32u; sh += 4u) {\n")
                .append("        uint32_t na = ((x >> sh) & 0xFu) ^ ia, nb = ((y >> sh) & 0xFu) ^ ib;\n")
                .append("        out |= ((((uint32_t)kn_wb_or[(na << 4) | nb] ^ em ^ om) & 0xFu) << sh);\n")
                .append("    }\n")
                .append("    return out;\n")
                .append("}\n")
                .append("static inline uint32_t kn_wb_add32(uint32_t x, uint32_t y) {\n")
                .append("    uint32_t wbs = kn_bar32((uint32_t)kn_rt_shares[").append(this.wbShareSlot).append("]);\n")
                .append("    uint32_t ia = wbs & 0xFu, ib = (wbs >> 4) & 0xFu, om = (wbs >> 20) & 0xFu, em = (wbs >> 24) & 0xFFu;\n")
                .append("    uint32_t c = 0u, out = 0u;\n")
                .append("    for (uint32_t sh = 0u; sh < 32u; sh += 4u) {\n")
                .append("        uint32_t na = ((x >> sh) & 0xFu) ^ ia, nb = ((y >> sh) & 0xFu) ^ ib;\n")
                .append("        uint32_t raw = (uint32_t)kn_wb_add[((c ^ (ia & 1u)) << 8) | (na << 4) | nb] ^ em;\n")
                .append("        c = (raw >> 4) & 1u;\n")
                .append("        out |= (((raw & 0xFu) ^ om) << sh);\n")
                .append("    }\n")
                .append("    return out;\n")
                .append("}\n")
                .append("static inline uint32_t kn_wb_sub32(uint32_t x, uint32_t y) {\n")
                .append("    uint32_t wbs = kn_bar32((uint32_t)kn_rt_shares[").append(this.wbShareSlot).append("]);\n")
                .append("    uint32_t ia = wbs & 0xFu, ib = (wbs >> 4) & 0xFu, om = (wbs >> 20) & 0xFu, em = (wbs >> 24) & 0xFFu;\n")
                .append("    uint32_t ny = ~y, c = 1u, out = 0u;\n")
                .append("    for (uint32_t sh = 0u; sh < 32u; sh += 4u) {\n")
                .append("        uint32_t na = ((x >> sh) & 0xFu) ^ ia, nb = ((ny >> sh) & 0xFu) ^ ib;\n")
                .append("        uint32_t raw = (uint32_t)kn_wb_add[((c ^ (ia & 1u)) << 8) | (na << 4) | nb] ^ em;\n")
                .append("        c = (raw >> 4) & 1u;\n")
                .append("        out |= (((raw & 0xFu) ^ om) << sh);\n")
                .append("    }\n")
                .append("    return out;\n")
                .append("}\n")
                .append("static inline uint64_t kn_sbox_arx64(uint64_t x, uint64_t salt, uint64_t mul, uint32_t rot) {\n")
                .append("    uint64_t v = (x + salt) * (mul | 1ULL);\n")
                .append("    uint32_t r = (rot % 53u) + 5u;\n")
                .append("    v ^= (v << r) | (v >> (64u - r));\n")
                .append("    uint32_t i0 = (uint32_t)(v & 0xFFu);\n")
                .append("    uint32_t i1 = (uint32_t)((v >> 24) & 0xFFu);\n")
                .append("    uint64_t s0 = (uint64_t)(uint8_t)(kn_sbox_s0[i0] ^ kn_sbox_s1[i0]);\n")
                .append("    uint64_t s1 = (uint64_t)(uint8_t)(kn_sbox_s0[i1] ^ kn_sbox_s1[i1]);\n")
                .append("    return kn_bar64((v ^ (v >> 19)) ^ (s0 << 11) ^ (s1 << 43));\n")
                .append("}\n")
                .append("static inline uint32_t kn_wb_enc_xor32(uint32_t ea, uint32_t ka, uint32_t eb, uint32_t kb, uint32_t knew) {\n")
                .append("    uint32_t wbs = kn_bar32((uint32_t)kn_rt_shares[").append(this.wbShareSlot).append("]);\n")
                .append("    uint32_t ia = wbs & 0xFu, ib = (wbs >> 4) & 0xFu, om = (wbs >> 8) & 0xFu, em = (wbs >> 24) & 0xFFu;\n")
                .append("    uint32_t out = 0u;\n")
                .append("    for (uint32_t sh = 0u; sh < 32u; sh += 4u) {\n")
                .append("        uint32_t ma = ((ka >> sh) & 0xFu) ^ ia, mb = ((kb >> sh) & 0xFu) ^ ib;\n")
                .append("        uint32_t na = ((ea >> sh) & 0xFu) ^ ma, nb = ((eb >> sh) & 0xFu) ^ mb;\n")
                .append("        uint32_t mo = ((knew >> sh) & 0xFu) ^ om ^ (em & 0xFu);\n")
                .append("        out |= ((((uint32_t)kn_wb_xor[(na << 4) | nb] ^ mo) & 0xFu) << sh);\n")
                .append("    }\n")
                .append("    return out;\n")
                .append("}\n")
                .append("static inline uint32_t kn_wb_enc_and32(uint32_t ea, uint32_t ka, uint32_t eb, uint32_t kb, uint32_t knew) {\n")
                .append("    uint32_t wbs = kn_bar32((uint32_t)kn_rt_shares[").append(this.wbShareSlot).append("]);\n")
                .append("    uint32_t ia = wbs & 0xFu, ib = (wbs >> 4) & 0xFu, om = (wbs >> 12) & 0xFu, em = (wbs >> 24) & 0xFFu;\n")
                .append("    uint32_t out = 0u;\n")
                .append("    for (uint32_t sh = 0u; sh < 32u; sh += 4u) {\n")
                .append("        uint32_t ma = ((ka >> sh) & 0xFu) ^ ia, mb = ((kb >> sh) & 0xFu) ^ ib;\n")
                .append("        uint32_t na = ((ea >> sh) & 0xFu) ^ ma, nb = ((eb >> sh) & 0xFu) ^ mb;\n")
                .append("        uint32_t mo = ((knew >> sh) & 0xFu) ^ om ^ (em & 0xFu);\n")
                .append("        out |= ((((uint32_t)kn_wb_and[(na << 4) | nb] ^ mo) & 0xFu) << sh);\n")
                .append("    }\n")
                .append("    return out;\n")
                .append("}\n")
                .append("static inline uint32_t kn_wb_enc_or32(uint32_t ea, uint32_t ka, uint32_t eb, uint32_t kb, uint32_t knew) {\n")
                .append("    uint32_t wbs = kn_bar32((uint32_t)kn_rt_shares[").append(this.wbShareSlot).append("]);\n")
                .append("    uint32_t ia = wbs & 0xFu, ib = (wbs >> 4) & 0xFu, om = (wbs >> 16) & 0xFu, em = (wbs >> 24) & 0xFFu;\n")
                .append("    uint32_t out = 0u;\n")
                .append("    for (uint32_t sh = 0u; sh < 32u; sh += 4u) {\n")
                .append("        uint32_t ma = ((ka >> sh) & 0xFu) ^ ia, mb = ((kb >> sh) & 0xFu) ^ ib;\n")
                .append("        uint32_t na = ((ea >> sh) & 0xFu) ^ ma, nb = ((eb >> sh) & 0xFu) ^ mb;\n")
                .append("        uint32_t mo = ((knew >> sh) & 0xFu) ^ om ^ (em & 0xFu);\n")
                .append("        out |= ((((uint32_t)kn_wb_or[(na << 4) | nb] ^ mo) & 0xFu) << sh);\n")
                .append("    }\n")
                .append("    return out;\n")
                .append("}\n")
                .append("static inline uint32_t kn_wb_enc_add32(uint32_t ea, uint32_t ka, uint32_t eb, uint32_t kb, uint32_t knew) {\n")
                .append("    uint32_t wbs = kn_bar32((uint32_t)kn_rt_shares[").append(this.wbShareSlot).append("]);\n")
                .append("    uint32_t ia = wbs & 0xFu, ib = (wbs >> 4) & 0xFu, om = (wbs >> 20) & 0xFu, em = (wbs >> 24) & 0xFFu;\n")
                .append("    uint32_t c = 0u, out = 0u;\n")
                .append("    for (uint32_t sh = 0u; sh < 32u; sh += 4u) {\n")
                .append("        uint32_t ma = ((ka >> sh) & 0xFu) ^ ia, mb = ((kb >> sh) & 0xFu) ^ ib;\n")
                .append("        uint32_t na = ((ea >> sh) & 0xFu) ^ ma, nb = ((eb >> sh) & 0xFu) ^ mb;\n")
                .append("        uint32_t tbl = (uint32_t)kn_wb_add[((c ^ (ia & 1u)) << 8) | (na << 4) | nb];\n")
                .append("        uint32_t mo = ((knew >> sh) & 0xFu) ^ om ^ (em & 0xFu);\n")
                .append("        c = ((tbl ^ em) >> 4) & 1u;\n")
                .append("        out |= (((tbl ^ mo) & 0xFu) << sh);\n")
                .append("    }\n")
                .append("    return out;\n")
                .append("}\n")
                .append("static inline uint32_t kn_wb_enc_sub32(uint32_t ea, uint32_t ka, uint32_t eb, uint32_t kb, uint32_t knew) {\n")
                .append("    uint32_t wbs = kn_bar32((uint32_t)kn_rt_shares[").append(this.wbShareSlot).append("]);\n")
                .append("    uint32_t ia = wbs & 0xFu, ib = (wbs >> 4) & 0xFu, om = (wbs >> 20) & 0xFu, em = (wbs >> 24) & 0xFFu;\n")
                .append("    uint32_t nkb = ~kb, c = 1u, out = 0u;\n")
                .append("    for (uint32_t sh = 0u; sh < 32u; sh += 4u) {\n")
                .append("        uint32_t ma = ((ka >> sh) & 0xFu) ^ ia, mb = ((nkb >> sh) & 0xFu) ^ ib;\n")
                .append("        uint32_t na = ((ea >> sh) & 0xFu) ^ ma, nb = ((eb >> sh) & 0xFu) ^ mb;\n")
                .append("        uint32_t tbl = (uint32_t)kn_wb_add[((c ^ (ia & 1u)) << 8) | (na << 4) | nb];\n")
                .append("        uint32_t mo = ((knew >> sh) & 0xFu) ^ om ^ (em & 0xFu);\n")
                .append("        c = ((tbl ^ em) >> 4) & 1u;\n")
                .append("        out |= (((tbl ^ mo) & 0xFu) << sh);\n")
                .append("    }\n")
                .append("    return out;\n")
                .append("}\n")
                .append("static inline uint64_t kn_wb_enc_xor64(uint64_t ea, uint64_t ka, uint64_t eb, uint64_t kb, uint64_t knew) {\n")
                .append("    uint32_t wbs = kn_bar32((uint32_t)kn_rt_shares[").append(this.wbShareSlot).append("]);\n")
                .append("    uint32_t ia = wbs & 0xFu, ib = (wbs >> 4) & 0xFu, om = (wbs >> 8) & 0xFu, em = (wbs >> 24) & 0xFFu;\n")
                .append("    uint64_t out = 0ULL;\n")
                .append("    for (uint32_t sh = 0u; sh < 64u; sh += 4u) {\n")
                .append("        uint32_t ma = ((uint32_t)(ka >> sh) & 0xFu) ^ ia, mb = ((uint32_t)(kb >> sh) & 0xFu) ^ ib;\n")
                .append("        uint32_t na = ((uint32_t)(ea >> sh) & 0xFu) ^ ma, nb = ((uint32_t)(eb >> sh) & 0xFu) ^ mb;\n")
                .append("        uint32_t mo = ((uint32_t)(knew >> sh) & 0xFu) ^ om ^ (em & 0xFu);\n")
                .append("        out |= ((uint64_t)(((uint32_t)kn_wb_xor[(na << 4) | nb] ^ mo) & 0xFu) << sh);\n")
                .append("    }\n")
                .append("    return out;\n")
                .append("}\n")
                .append("static inline uint64_t kn_wb_enc_and64(uint64_t ea, uint64_t ka, uint64_t eb, uint64_t kb, uint64_t knew) {\n")
                .append("    uint32_t wbs = kn_bar32((uint32_t)kn_rt_shares[").append(this.wbShareSlot).append("]);\n")
                .append("    uint32_t ia = wbs & 0xFu, ib = (wbs >> 4) & 0xFu, om = (wbs >> 12) & 0xFu, em = (wbs >> 24) & 0xFFu;\n")
                .append("    uint64_t out = 0ULL;\n")
                .append("    for (uint32_t sh = 0u; sh < 64u; sh += 4u) {\n")
                .append("        uint32_t ma = ((uint32_t)(ka >> sh) & 0xFu) ^ ia, mb = ((uint32_t)(kb >> sh) & 0xFu) ^ ib;\n")
                .append("        uint32_t na = ((uint32_t)(ea >> sh) & 0xFu) ^ ma, nb = ((uint32_t)(eb >> sh) & 0xFu) ^ mb;\n")
                .append("        uint32_t mo = ((uint32_t)(knew >> sh) & 0xFu) ^ om ^ (em & 0xFu);\n")
                .append("        out |= ((uint64_t)(((uint32_t)kn_wb_and[(na << 4) | nb] ^ mo) & 0xFu) << sh);\n")
                .append("    }\n")
                .append("    return out;\n")
                .append("}\n")
                .append("static inline uint64_t kn_wb_enc_or64(uint64_t ea, uint64_t ka, uint64_t eb, uint64_t kb, uint64_t knew) {\n")
                .append("    uint32_t wbs = kn_bar32((uint32_t)kn_rt_shares[").append(this.wbShareSlot).append("]);\n")
                .append("    uint32_t ia = wbs & 0xFu, ib = (wbs >> 4) & 0xFu, om = (wbs >> 16) & 0xFu, em = (wbs >> 24) & 0xFFu;\n")
                .append("    uint64_t out = 0ULL;\n")
                .append("    for (uint32_t sh = 0u; sh < 64u; sh += 4u) {\n")
                .append("        uint32_t ma = ((uint32_t)(ka >> sh) & 0xFu) ^ ia, mb = ((uint32_t)(kb >> sh) & 0xFu) ^ ib;\n")
                .append("        uint32_t na = ((uint32_t)(ea >> sh) & 0xFu) ^ ma, nb = ((uint32_t)(eb >> sh) & 0xFu) ^ mb;\n")
                .append("        uint32_t mo = ((uint32_t)(knew >> sh) & 0xFu) ^ om ^ (em & 0xFu);\n")
                .append("        out |= ((uint64_t)(((uint32_t)kn_wb_or[(na << 4) | nb] ^ mo) & 0xFu) << sh);\n")
                .append("    }\n")
                .append("    return out;\n")
                .append("}\n")
                .append("static inline uint64_t kn_wb_enc_add64(uint64_t ea, uint64_t ka, uint64_t eb, uint64_t kb, uint64_t knew) {\n")
                .append("    uint32_t wbs = kn_bar32((uint32_t)kn_rt_shares[").append(this.wbShareSlot).append("]);\n")
                .append("    uint32_t ia = wbs & 0xFu, ib = (wbs >> 4) & 0xFu, om = (wbs >> 20) & 0xFu, em = (wbs >> 24) & 0xFFu;\n")
                .append("    uint32_t c = 0u;\n")
                .append("    uint64_t out = 0ULL;\n")
                .append("    for (uint32_t sh = 0u; sh < 64u; sh += 4u) {\n")
                .append("        uint32_t ma = ((uint32_t)(ka >> sh) & 0xFu) ^ ia, mb = ((uint32_t)(kb >> sh) & 0xFu) ^ ib;\n")
                .append("        uint32_t na = ((uint32_t)(ea >> sh) & 0xFu) ^ ma, nb = ((uint32_t)(eb >> sh) & 0xFu) ^ mb;\n")
                .append("        uint32_t tbl = (uint32_t)kn_wb_add[((c ^ (ia & 1u)) << 8) | (na << 4) | nb];\n")
                .append("        uint32_t mo = ((uint32_t)(knew >> sh) & 0xFu) ^ om ^ (em & 0xFu);\n")
                .append("        c = ((tbl ^ em) >> 4) & 1u;\n")
                .append("        out |= ((uint64_t)((tbl ^ mo) & 0xFu) << sh);\n")
                .append("    }\n")
                .append("    return out;\n")
                .append("}\n")
                .append("static inline uint64_t kn_wb_enc_sub64(uint64_t ea, uint64_t ka, uint64_t eb, uint64_t kb, uint64_t knew) {\n")
                .append("    uint32_t wbs = kn_bar32((uint32_t)kn_rt_shares[").append(this.wbShareSlot).append("]);\n")
                .append("    uint32_t ia = wbs & 0xFu, ib = (wbs >> 4) & 0xFu, om = (wbs >> 20) & 0xFu, em = (wbs >> 24) & 0xFFu;\n")
                .append("    uint64_t nkb = ~kb, out = 0ULL;\n")
                .append("    uint32_t c = 1u;\n")
                .append("    for (uint32_t sh = 0u; sh < 64u; sh += 4u) {\n")
                .append("        uint32_t ma = ((uint32_t)(ka >> sh) & 0xFu) ^ ia, mb = ((uint32_t)(nkb >> sh) & 0xFu) ^ ib;\n")
                .append("        uint32_t na = ((uint32_t)(ea >> sh) & 0xFu) ^ ma, nb = ((uint32_t)(eb >> sh) & 0xFu) ^ mb;\n")
                .append("        uint32_t tbl = (uint32_t)kn_wb_add[((c ^ (ia & 1u)) << 8) | (na << 4) | nb];\n")
                .append("        uint32_t mo = ((uint32_t)(knew >> sh) & 0xFu) ^ om ^ (em & 0xFu);\n")
                .append("        c = ((tbl ^ em) >> 4) & 1u;\n")
                .append("        out |= ((uint64_t)((tbl ^ mo) & 0xFu) << sh);\n")
                .append("    }\n")
                .append("    return out;\n")
                .append("}\n")
                .append("static inline uint32_t kn_mba_add32(uint32_t x, uint32_t y, uint32_t s) {\n").append(this.mba1Add32).append("}\n")
                .append("static inline uint32_t kn_mba_sub32(uint32_t x, uint32_t y, uint32_t s) {\n").append(this.mba1Sub32).append("}\n")
                .append("static inline uint32_t kn_mba_xor32(uint32_t x, uint32_t y, uint32_t s) {\n").append(this.mba1Xor32).append("}\n")
                .append("static inline uint32_t kn_mba_and32(uint32_t x, uint32_t y, uint32_t s) {\n").append(this.mba1And32).append("}\n")
                .append("static inline uint32_t kn_mba_or32(uint32_t x, uint32_t y, uint32_t s) {\n").append(this.mba1Or32).append("}\n")
                .append("static inline uint32_t kn_mba2_add32(uint32_t x, uint32_t y, uint32_t s) {\n").append(this.mba2Add32).append("}\n")
                .append("static inline uint32_t kn_mba2_sub32(uint32_t x, uint32_t y, uint32_t s) {\n").append(this.mba2Sub32).append("}\n")
                .append("static inline uint32_t kn_mba2_xor32(uint32_t x, uint32_t y, uint32_t s) {\n").append(this.mba2Xor32).append("}\n")
                .append("static inline uint32_t kn_mba2_and32(uint32_t x, uint32_t y, uint32_t s) {\n").append(this.mba2And32).append("}\n")
                .append("static inline uint32_t kn_mba2_or32(uint32_t x, uint32_t y, uint32_t s) {\n").append(this.mba2Or32).append("}\n")
                .append("static inline uint32_t kn_mba_mul32(uint32_t x, uint32_t y, uint32_t s) {\n")
                .append("    uint32_t r1 = (uint32_t)kn_rt_shares[s & 63u];\n")
                .append("    uint32_t r2 = (uint32_t)kn_rt_shares[(s + 23u) & 63u];\n")
                .append("    uint32_t xp = kn_bar32(kn_mba_add32(x, r1, s + 3u));\n")
                .append("    uint32_t yp = kn_bar32(kn_mba_add32(y, r2, s + 5u));\n")
                .append("    uint32_t t0 = kn_mba_sub32(xp * yp, xp * r2, s + 7u);\n")
                .append("    uint32_t t1 = kn_mba_sub32(t0, r1 * yp, s + 11u);\n")
                .append("    return kn_mba_add32(t1, r1 * r2, s + 13u);\n")
                .append("}\n")
                .append("static inline uint32_t kn_mba2_mul32(uint32_t x, uint32_t y, uint32_t s) {\n")
                .append("    uint32_t r1 = (uint32_t)kn_rt_shares[(s + 9u) & 63u];\n")
                .append("    uint32_t r2 = (uint32_t)kn_rt_shares[(s + 35u) & 63u];\n")
                .append("    uint32_t xp = kn_bar32(kn_wb_add32(x, r1));\n")
                .append("    uint32_t yp = kn_bar32(kn_wb_add32(y, r2));\n")
                .append("    return kn_wb_add32(kn_wb_sub32(kn_wb_sub32(xp * yp, xp * r2), r1 * yp), r1 * r2);\n")
                .append("}\n")
                .append("static inline uint32_t kn_mba_neg32(uint32_t x, uint32_t s) {\n")
                .append("    return kn_mba_sub32(0u, x, s);\n")
                .append("}\n")
                .append("static inline uint64_t kn_mba_add64(uint64_t x, uint64_t y, uint32_t s) {\n").append(this.mba1Add64).append("}\n")
                .append("static inline uint64_t kn_mba_sub64(uint64_t x, uint64_t y, uint32_t s) {\n").append(this.mba1Sub64).append("}\n")
                .append("static inline uint64_t kn_mba_xor64(uint64_t x, uint64_t y, uint32_t s) {\n").append(this.mba1Xor64).append("}\n")
                .append("static inline uint64_t kn_mba2_add64(uint64_t x, uint64_t y, uint32_t s) {\n").append(this.mba2Add64).append("}\n")
                .append("static inline uint64_t kn_mba2_sub64(uint64_t x, uint64_t y, uint32_t s) {\n").append(this.mba2Sub64).append("}\n")
                .append("static inline uint64_t kn_mba2_xor64(uint64_t x, uint64_t y, uint32_t s) {\n").append(this.mba2Xor64).append("}\n")
                .append("static inline int kn_mba_cmp32(jint a, jint b, int op, uint32_t s) {\n")
                .append("    uint32_t sm = kn_bar32((uint32_t)kn_rt_shares[").append(this.signMaskSlot)
                .append("]) ^ ").append(Integer.toUnsignedString(this.signMaskEnc)).append("u;\n")
                .append("    if (op == 0) {\n")
                .append("        uint32_t d = kn_mba_xor32((uint32_t)a, (uint32_t)b, s);\n")
                .append("        return (int)(1u ^ ((d | (0u - d)) >> 31));\n")
                .append("    }\n")
                .append("    if (op == 1) {\n")
                .append("        uint32_t d = kn_mba_xor32((uint32_t)a, (uint32_t)b, s);\n")
                .append("        return (int)((d | (0u - d)) >> 31);\n")
                .append("    }\n")
                .append("    uint64_t ua = (uint64_t)kn_mba_xor32((uint32_t)a, sm, s);\n")
                .append("    uint64_t ub = (uint64_t)kn_mba_xor32((uint32_t)b, sm, s + 7u);\n")
                .append("    if (op == 2) return (int)(kn_mba_sub64(ua, ub, s + 13u) >> 63);\n")
                .append("    if (op == 3) return (int)(1ULL ^ (kn_mba_sub64(ua, ub, s + 13u) >> 63));\n")
                .append("    if (op == 4) return (int)(kn_mba_sub64(ub, ua, s + 13u) >> 63);\n")
                .append("    return (int)(1ULL ^ (kn_mba_sub64(ub, ua, s + 13u) >> 63));\n")
                .append("}\n\n");
        return out.toString();
    }

    public String emitC() {
        return emitC(true);
    }

    public String emitC(boolean isStaticLinkage) {
        reserveInternalStrings();
        String lk = isStaticLinkage ? "static " : "";
        byte[] bytes = this.encryptedBytes.toByteArray();
        byte[] hbytes = this.hoistBytes.toByteArray();
        int classCount = Math.max(1, this.classSlots.size());
        int methodCount = Math.max(1, this.methodSlots.size());
        int fieldCount = Math.max(1, this.fieldSlots.size());
        long storedMaster = this.masterKey ^ this.runtimeXor;

        StringBuilder out = new StringBuilder(Math.max(12288, bytes.length * 4 + hbytes.length * 4 + 8192));
        out.append("#ifdef _MSC_VER\n")
                .append("#include <intrin.h>\n")
                .append("static void *kn_ptr_load(void *volatile *slot) {\n")
                .append("#if defined(_M_ARM64) || defined(_M_ARM64EC)\n")
                .append("    void *v = (void *)__iso_volatile_load64((const volatile __int64 *)slot);\n")
                .append("    __dmb(_ARM64_BARRIER_ISH);\n")
                .append("    return v;\n")
                .append("#else\n")
                .append("    void *v = *slot; _ReadWriteBarrier(); return v;\n")
                .append("#endif\n")
                .append("}\n")
                .append("static void *kn_ptr_cas(void *volatile *slot, void *expected, void *desired) {\n")
                .append("    return InterlockedCompareExchangePointer(slot, desired, expected);\n")
                .append("}\n")
                .append("static void *kn_ptr_swap(void *volatile *slot, void *desired) {\n")
                .append("    return InterlockedExchangePointer(slot, desired);\n")
                .append("}\n")
                .append("static uint64_t kn_u64_load(volatile uint64_t *slot) {\n")
                .append("    return (uint64_t)InterlockedCompareExchange64((volatile LONG64 *)slot, 0, 0);\n")
                .append("}\n")
                .append("static void kn_u64_store(volatile uint64_t *slot, uint64_t val) {\n")
                .append("    InterlockedExchange64((volatile LONG64 *)slot, (LONG64)val);\n")
                .append("}\n")
                .append("#else\n")
                .append("static void *kn_ptr_load(void *volatile *slot) {\n")
                .append("    return __atomic_load_n(slot, __ATOMIC_ACQUIRE);\n")
                .append("}\n")
                .append("static void *kn_ptr_cas(void *volatile *slot, void *expected, void *desired) {\n")
                .append("    void *cur = expected;\n")
                .append("    __atomic_compare_exchange_n(slot, &cur, desired, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);\n")
                .append("    return cur;\n")
                .append("}\n")
                .append("static void *kn_ptr_swap(void *volatile *slot, void *desired) {\n")
                .append("    return __atomic_exchange_n(slot, desired, __ATOMIC_ACQ_REL);\n")
                .append("}\n")
                .append("static uint64_t kn_u64_load(volatile uint64_t *slot) {\n")
                .append("    return __atomic_load_n(slot, __ATOMIC_ACQUIRE);\n")
                .append("}\n")
                .append("static void kn_u64_store(volatile uint64_t *slot, uint64_t val) {\n")
                .append("    __atomic_store_n(slot, val, __ATOMIC_RELEASE);\n")
                .append("}\n")
                .append("#endif\n\n");

        out.append("typedef struct { uint32_t off; uint32_t len; uint64_t nonce; } KnMeta;\n");
        out.append("typedef struct { uint32_t off; uint32_t enc_len; uint8_t len_slot; uint8_t elem_size; uint64_t nonce; } KnHoist;\n");
        out.append(lk).append("volatile uint64_t kn_rt_shares[64];\n");
        out.append(lk).append("volatile uint32_t kn_flow_mask = 0u;\n");
        out.append("static volatile uint64_t kn_rt_key = 0ULL;\n");
        out.append("static volatile uint32_t kn_probe_tick = 0u;\n");

        emitByteArray(out, lk + "const uint8_t kn_wb_xor[256]", this.wbXor);
        emitByteArray(out, lk + "const uint8_t kn_wb_and[256]", this.wbAnd);
        emitByteArray(out, lk + "const uint8_t kn_wb_or[256]", this.wbOr);
        emitByteArray(out, lk + "const uint8_t kn_wb_add[512]", this.wbAdd);
        emitByteArray(out, lk + "const uint8_t kn_sbox_s0[256]", this.sboxS0);
        emitByteArray(out, lk + "const uint8_t kn_sbox_s1[256]", this.sboxS1);

        if (isStaticLinkage) {
            out.append(emitInlineHelpers(true));
        } else {
            out.append("#ifdef _MSC_VER\n")
                    .append("__declspec(noinline) uint32_t kn_bar32(uint32_t x) {\n")
                    .append("    uint32_t idx = x & 63u;\n")
                    .append("    uint64_t a = kn_rt_shares[idx];\n")
                    .append("    _ReadWriteBarrier();\n")
                    .append("    uint64_t b = kn_rt_shares[idx];\n")
                    .append("    return x ^ (uint32_t)(a ^ b);\n")
                    .append("}\n")
                    .append("__declspec(noinline) uint64_t kn_bar64(uint64_t x) {\n")
                    .append("    uint32_t idx = (uint32_t)(x & 63u);\n")
                    .append("    uint64_t a = kn_rt_shares[idx];\n")
                    .append("    _ReadWriteBarrier();\n")
                    .append("    uint64_t b = kn_rt_shares[idx];\n")
                    .append("    return x ^ (a ^ b);\n")
                    .append("}\n")
                    .append("#endif\n");
        }

        out.append(lk).append("uint64_t kn_sm64(uint64_t x) {\n")
                .append("    x += 0x").append(Long.toHexString(this.mixGamma)).append("ULL;\n")
                .append("    x = (x ^ (x >> ").append(this.mixS1).append(")) * 0x").append(Long.toHexString(this.mixM1)).append("ULL;\n")
                .append("    x = (x ^ (x >> ").append(this.mixS2).append(")) * 0x").append(Long.toHexString(this.mixM2)).append("ULL;\n")
                .append("    return x ^ (x >> ").append(this.mixS3).append(");\n")
                .append("}\n");

        out.append("#define KN_MP_LEN ").append(bytes.length).append("u\n");
        out.append("static const uint8_t kn_mp[").append(Math.max(1, bytes.length)).append("] = {");
        if (bytes.length == 0) {
            out.append('0');
        } else {
            for (int i = 0; i < bytes.length; i++) {
                if (i > 0) out.append(',');
                if (i % 24 == 0) out.append('\n').append("    ");
                out.append(bytes[i] & 0xFF);
            }
        }
        out.append("\n};\n");

        out.append("static const KnMeta kn_mt[").append(Math.max(1, this.entries.size())).append("] = {\n");
        if (this.entries.isEmpty()) {
            out.append("    {0u, 0u, 0ULL}\n");
        } else {
            for (int i = 0; i < this.entries.size(); i++) {
                Entry e = this.entries.get(i);
                out.append("    {").append(e.offset).append("u, ").append(e.length).append("u, 0x")
                        .append(Long.toHexString(e.nonce)).append("ULL},\n");
            }
        }
        out.append("};\n");

        out.append("#define KN_HOIST_DATA_LEN ").append(hbytes.length).append("u\n");
        out.append("#define KN_HOIST_COUNT ").append(this.hoistEntries.size()).append("u\n");
        out.append("static const uint8_t kn_hoist_data[").append(Math.max(1, hbytes.length)).append("] = {");
        if (hbytes.length == 0) {
            out.append('0');
        } else {
            for (int i = 0; i < hbytes.length; i++) {
                if (i > 0) out.append(',');
                if (i % 24 == 0) out.append('\n').append("    ");
                out.append(hbytes[i] & 0xFF);
            }
        }
        out.append("\n};\n");
        out.append("static const KnHoist kn_hoist_tbl[").append(Math.max(1, this.hoistEntries.size())).append("] = {\n");
        if (this.hoistEntries.isEmpty()) {
            out.append("    {0u, 0u, 0u, 4u, 0ULL}\n");
        } else {
            for (HoistEntry h : this.hoistEntries) {
                out.append("    {").append(h.offset).append("u, ")
                        .append(Integer.toUnsignedString(h.encLen)).append("u, ")
                        .append(h.lenSlot).append("u, ")
                        .append(h.elemSize).append("u, 0x")
                        .append(Long.toHexString(h.nonce)).append("ULL},\n");
            }
        }
        out.append("};\n");

        out.append("#define KN_CC_LEN ").append(classCount).append("u\n");
        out.append("#define KN_MC_LEN ").append(methodCount).append("u\n");
        out.append("#define KN_FC_LEN ").append(fieldCount).append("u\n");
        out.append("static const uint8_t kn_cc_weak[KN_CC_LEN] = {");
        if (this.classSlots.isEmpty()) {
            out.append('0');
        } else {
            int ci = 0;
            for (String cname : this.classSlots.keySet()) {
                if (ci++ > 0) out.append(',');
                out.append(isBootstrapClass(cname) ? '0' : '1');
            }
        }
        out.append("};\n");
        out.append("static const uint8_t kn_mc_weak[KN_MC_LEN] = {");
        if (this.methodSlots.isEmpty()) {
            out.append('0');
        } else {
            int mi = 0;
            for (String mkey : this.methodSlots.keySet()) {
                if (mi++ > 0) out.append(',');
                int sep = mkey.indexOf('\0');
                String owner = sep > 2 ? mkey.substring(2, sep) : "";
                out.append(isBootstrapClass(owner) ? '0' : '1');
            }
        }
        out.append("};\n");
        out.append("static const uint8_t kn_fc_weak[KN_FC_LEN] = {");
        if (this.fieldSlots.isEmpty()) {
            out.append('0');
        } else {
            int fi = 0;
            for (String fkey : this.fieldSlots.keySet()) {
                if (fi++ > 0) out.append(',');
                int sep = fkey.indexOf('\0');
                String owner = sep > 2 ? fkey.substring(2, sep) : "";
                out.append(isBootstrapClass(owner) ? '0' : '1');
            }
        }
        out.append("};\n");
        out.append("static void *volatile kn_cc[KN_CC_LEN];\n");
        out.append("static void *volatile kn_mc[KN_MC_LEN];\n");
        out.append("static void *volatile kn_fc[KN_FC_LEN];\n");
        out.append("static const uint64_t kn_mk_enc = 0x").append(Long.toHexString(storedMaster)).append("ULL;\n");
        out.append("static const uint64_t kn_share_salt = 0x").append(Long.toHexString(this.shareSalt)).append("ULL;\n");
        out.append(lk).append("uint64_t kn_rt_load(void) { return kn_u64_load(&kn_rt_key); }\n\n");

        out.append(lk).append("void kn_wipe(void *ptr, size_t n) {\n")
                .append("    volatile uint8_t *p = (volatile uint8_t *)ptr;\n")
                .append("    for (size_t i = 0; i < n; i++) p[i] = 0;\n")
                .append("}\n")
                .append("static void kn_poison_apply(uint32_t bits) {\n")
                .append("    if (bits == 0u) return;\n")
                .append("    uint64_t salt = kn_sm64((uint64_t)bits * 0x").append(Long.toHexString(this.idxMul)).append("ULL);\n")
                .append("    kn_u64_store(&kn_rt_key, kn_u64_load(&kn_rt_key) ^ salt);\n")
                .append("    kn_flow_mask ^= (uint32_t)salt;\n")
                .append("    for (uint32_t i = 0; i < 64u; i++) {\n")
                .append("        kn_rt_shares[i] ^= kn_sm64(salt ^ ((uint64_t)i * 0x").append(Long.toHexString(this.poisonMul)).append("ULL));\n")
                .append("    }\n")
                .append("}\n")
                .append(lk).append("char *kn_meta_dec(uint32_t id, char *sbuf, size_t scap, size_t *out_len) {\n")
                .append("    KnMeta m = kn_mt[id];\n")
                .append("    uint64_t mk = kn_mk_enc ^ kn_u64_load(&kn_rt_key);\n")
                .append("    char *dst = (m.len + 1u <= scap) ? sbuf : (char *)malloc((size_t)m.len + 1u);\n")
                .append("    if (dst == NULL) return NULL;\n")
                .append("    for (uint32_t i = 0; i < m.len; i++) {\n")
                .append("        uint8_t k = (uint8_t)(kn_sm64(mk ^ m.nonce ^ ((uint64_t)id << 32) ^ (uint64_t)i) & 0xFFu);\n")
                .append("        dst[i] = (char)(kn_mp[m.off + i] ^ k);\n")
                .append("    }\n")
                .append("    dst[m.len] = '\\0';\n")
                .append("    if (out_len != NULL) *out_len = (size_t)m.len;\n")
                .append("    return dst;\n")
                .append("}\n")
                .append(lk).append("void kn_meta_free(char *p, char *sbuf, size_t len) {\n")
                .append("    if (p == NULL) return;\n")
                .append("    kn_wipe(p, len + 1u);\n")
                .append("    if (p != sbuf) free(p);\n")
                .append("}\n")
                .append("static int kn_valid_mutf8(const char *s, size_t len) {\n")
                .append("    if (s == NULL) return 0;\n")
                .append("    const uint8_t *p = (const uint8_t *)s;\n")
                .append("    size_t i = 0;\n")
                .append("    while (i < len) {\n")
                .append("        uint8_t c = p[i];\n")
                .append("        if (c >= 0x01u && c <= 0x7Fu) { i++; continue; }\n")
                .append("        if (c >= 0xC0u && c <= 0xDFu) {\n")
                .append("            if (i + 1u >= len || (p[i + 1u] & 0xC0u) != 0x80u) return 0;\n")
                .append("            i += 2u; continue;\n")
                .append("        }\n")
                .append("        if (c >= 0xE0u && c <= 0xEFu) {\n")
                .append("            if (i + 2u >= len || (p[i + 1u] & 0xC0u) != 0x80u || (p[i + 2u] & 0xC0u) != 0x80u) return 0;\n")
                .append("            i += 3u; continue;\n")
                .append("        }\n")
                .append("        return 0;\n")
                .append("    }\n")
                .append("    return 1;\n")
                .append("}\n")
                .append(emitAntiDebugProbes(lk))
                .append(lk).append("jclass kn_cls(JNIEnv *env, uint32_t slot, uint32_t name_id) {\n")
                .append("    int weak = kn_cc_weak[slot];\n")
                .append("    void *cached = kn_ptr_load(&kn_cc[slot]);\n")
                .append("    if (cached != NULL) {\n")
                .append("        if (!weak) return (jclass)cached;\n")
                .append("        if (!(*env)->IsSameObject(env, (jweak)cached, NULL)) {\n")
                .append("            jclass loc = (jclass)(*env)->NewLocalRef(env, (jweak)cached);\n")
                .append("            if (loc != NULL) return loc;\n")
                .append("        }\n")
                .append("        if (kn_ptr_cas(&kn_cc[slot], cached, NULL) == cached) {\n")
                .append("            (*env)->DeleteWeakGlobalRef(env, (jweak)cached);\n")
                .append("        }\n")
                .append("        cached = NULL;\n")
                .append("    }\n")
                .append("    char sb[256]; size_t n = 0;\n")
                .append("    char *s = kn_meta_dec(name_id, sb, sizeof(sb), &n);\n")
                .append("    if (s == NULL) return NULL;\n")
                .append("    if (!kn_valid_mutf8(s, n)) { kn_meta_free(s, sb, n); return NULL; }\n")
                .append("    jclass local = (*env)->FindClass(env, s);\n")
                .append("    kn_meta_free(s, sb, n);\n")
                .append("    if (local == NULL) return NULL;\n")
                .append("    if (weak) {\n")
                .append("        jweak nw = (*env)->NewWeakGlobalRef(env, local);\n")
                .append("        if (nw != NULL && kn_ptr_cas(&kn_cc[slot], NULL, (void *)nw) != NULL) {\n")
                .append("            (*env)->DeleteWeakGlobalRef(env, nw);\n")
                .append("        }\n")
                .append("        return local;\n")
                .append("    }\n")
                .append("    jclass global = (jclass)(*env)->NewGlobalRef(env, local);\n")
                .append("    (*env)->DeleteLocalRef(env, local);\n")
                .append("    if (global == NULL) return NULL;\n")
                .append("    void *prev = kn_ptr_cas(&kn_cc[slot], NULL, (void *)global);\n")
                .append("    if (prev != NULL) {\n")
                .append("        (*env)->DeleteGlobalRef(env, global);\n")
                .append("        return (jclass)prev;\n")
                .append("    }\n")
                .append("    return global;\n")
                .append("}\n")
                .append(lk).append("jobject kn_pop_ret(JNIEnv *env, jobject ref) {\n")
                .append("    if (ref == NULL) return (*env)->PopLocalFrame(env, NULL);\n")
                .append("    if ((*env)->GetObjectRefType(env, ref) != JNILocalRefType) {\n")
                .append("        jobject loc = (*env)->NewLocalRef(env, ref);\n")
                .append("        return (*env)->PopLocalFrame(env, loc);\n")
                .append("    }\n")
                .append("    return (*env)->PopLocalFrame(env, ref);\n")
                .append("}\n")
                .append(lk).append("void kn_cls_rel(JNIEnv *env, uint32_t slot, jclass cls) {\n")
                .append("    if (cls != NULL && kn_cc_weak[slot]) (*env)->DeleteLocalRef(env, cls);\n")
                .append("}\n")
                .append(lk).append("jmethodID kn_mid(JNIEnv *env, uint32_t slot, jclass cls, uint32_t name_id, uint32_t desc_id, int is_static) {\n")
                .append("    int weak = kn_mc_weak[slot];\n")
                .append("    if (!weak) {\n")
                .append("        void *cached = kn_ptr_load(&kn_mc[slot]);\n")
                .append("        if (cached != NULL) return (jmethodID)cached;\n")
                .append("    }\n")
                .append("    if (cls == NULL) return NULL;\n")
                .append("    char nsb[192], dsb[256]; size_t nl = 0, dl = 0;\n")
                .append("    char *ns = kn_meta_dec(name_id, nsb, sizeof(nsb), &nl);\n")
                .append("    char *ds = kn_meta_dec(desc_id, dsb, sizeof(dsb), &dl);\n")
                .append("    jmethodID m = NULL;\n")
                .append("    if (ns != NULL && ds != NULL && kn_valid_mutf8(ns, nl) && kn_valid_mutf8(ds, dl)) {\n")
                .append("        m = is_static ? (*env)->GetStaticMethodID(env, cls, ns, ds) : (*env)->GetMethodID(env, cls, ns, ds);\n")
                .append("    }\n")
                .append("    kn_meta_free(ns, nsb, nl);\n")
                .append("    kn_meta_free(ds, dsb, dl);\n")
                .append("    if (m != NULL && !weak) kn_ptr_cas(&kn_mc[slot], NULL, (void *)m);\n")
                .append("    return m;\n")
                .append("}\n")
                .append(lk).append("jfieldID kn_fid(JNIEnv *env, uint32_t slot, jclass cls, uint32_t name_id, uint32_t desc_id, int is_static) {\n")
                .append("    int weak = kn_fc_weak[slot];\n")
                .append("    if (!weak) {\n")
                .append("        void *cached = kn_ptr_load(&kn_fc[slot]);\n")
                .append("        if (cached != NULL) return (jfieldID)cached;\n")
                .append("    }\n")
                .append("    if (cls == NULL) return NULL;\n")
                .append("    char nsb[192], dsb[256]; size_t nl = 0, dl = 0;\n")
                .append("    char *ns = kn_meta_dec(name_id, nsb, sizeof(nsb), &nl);\n")
                .append("    char *ds = kn_meta_dec(desc_id, dsb, sizeof(dsb), &dl);\n")
                .append("    jfieldID f = NULL;\n")
                .append("    if (ns != NULL && ds != NULL && kn_valid_mutf8(ns, nl) && kn_valid_mutf8(ds, dl)) {\n")
                .append("        f = is_static ? (*env)->GetStaticFieldID(env, cls, ns, ds) : (*env)->GetFieldID(env, cls, ns, ds);\n")
                .append("    }\n")
                .append("    kn_meta_free(ns, nsb, nl);\n")
                .append("    kn_meta_free(ds, dsb, dl);\n")
                .append("    if (f != NULL && !weak) kn_ptr_cas(&kn_fc[slot], NULL, (void *)f);\n")
                .append("    return f;\n")
                .append("}\n")
                .append(lk).append("void kn_throw(JNIEnv *env, uint32_t cls_slot, uint32_t cls_name_id, const char *msg) {\n")
                .append("    jclass c = kn_cls(env, cls_slot, cls_name_id);\n")
                .append("    if (c != NULL) { (*env)->ThrowNew(env, c, msg != NULL ? msg : \"\"); kn_cls_rel(env, cls_slot, c); }\n")
                .append("}\n")
                .append(lk).append("void kn_throw_id(JNIEnv *env, uint32_t cls_slot, uint32_t cls_name_id, uint32_t msg_id) {\n")
                .append("    jclass c = kn_cls(env, cls_slot, cls_name_id);\n")
                .append("    if (c == NULL) return;\n")
                .append("    if (msg_id == 0xFFFFFFFFu) {\n")
                .append("        (*env)->ThrowNew(env, c, \"\");\n")
                .append("    } else {\n")
                .append("        char msb[128]; size_t ml = 0;\n")
                .append("        char *ms = kn_meta_dec(msg_id, msb, sizeof(msb), &ml);\n")
                .append("        (*env)->ThrowNew(env, c, (ms != NULL && kn_valid_mutf8(ms, ml)) ? ms : \"\");\n")
                .append("        kn_meta_free(ms, msb, ml);\n")
                .append("    }\n")
                .append("    kn_cls_rel(env, cls_slot, c);\n")
                .append("}\n")
                .append(lk).append("jint kn_hoist_len(uint32_t arr_id) {\n")
                .append("    if (arr_id >= KN_HOIST_COUNT) return 0;\n")
                .append("    KnHoist h = kn_hoist_tbl[arr_id];\n")
                .append("    return (jint)(kn_bar32((uint32_t)kn_rt_shares[h.len_slot]) ^ h.enc_len);\n")
                .append("}\n")
                .append(lk).append("jint kn_hoist_i32(JNIEnv *env, uint32_t arr_id, jint idx) {\n")
                .append("    uint32_t len = (uint32_t)kn_hoist_len(arr_id);\n")
                .append("    if ((uint32_t)idx >= len) {\n")
                .append("        kn_throw_id(env, ").append(this.aioobeSlot).append("u, ").append(this.aioobeNameId).append("u, 0xFFFFFFFFu);\n")
                .append("        return 0;\n")
                .append("    }\n")
                .append("    KnHoist h = kn_hoist_tbl[arr_id];\n")
                .append("    uint32_t pos = h.off + (uint32_t)idx * 4u;\n")
                .append("    uint32_t enc = (uint32_t)kn_hoist_data[pos]\n")
                .append("            | ((uint32_t)kn_hoist_data[pos + 1u] << 8)\n")
                .append("            | ((uint32_t)kn_hoist_data[pos + 2u] << 16)\n")
                .append("            | ((uint32_t)kn_hoist_data[pos + 3u] << 24);\n")
                .append("    uint64_t mk = kn_mk_enc ^ kn_u64_load(&kn_rt_key);\n")
                .append("    uint32_t mask = (uint32_t)kn_sm64(mk ^ h.nonce ^ ((uint64_t)arr_id << 32) ^ (uint64_t)(uint32_t)idx);\n")
                .append("    return (jint)kn_wb_xor32(enc, mask);\n")
                .append("}\n")
                .append(lk).append("jint kn_hoist_i8(JNIEnv *env, uint32_t arr_id, jint idx) {\n")
                .append("    uint32_t len = (uint32_t)kn_hoist_len(arr_id);\n")
                .append("    if ((uint32_t)idx >= len) {\n")
                .append("        kn_throw_id(env, ").append(this.aioobeSlot).append("u, ").append(this.aioobeNameId).append("u, 0xFFFFFFFFu);\n")
                .append("        return 0;\n")
                .append("    }\n")
                .append("    KnHoist h = kn_hoist_tbl[arr_id];\n")
                .append("    uint32_t enc = (uint32_t)kn_hoist_data[h.off + (uint32_t)idx];\n")
                .append("    uint64_t mk = kn_mk_enc ^ kn_u64_load(&kn_rt_key);\n")
                .append("    uint32_t mask = (uint32_t)(kn_sm64(mk ^ h.nonce ^ ((uint64_t)arr_id << 32) ^ (uint64_t)(uint32_t)idx) & 0xFFu);\n")
                .append("    uint32_t dec = kn_wb_xor32(enc, mask);\n")
                .append("    return (jint)(jbyte)(dec & 0xFFu);\n")
                .append("}\n")
                .append("static void kn_meta_unload(JNIEnv *env) {\n")
                .append("    for (uint32_t i = 0; i < KN_CC_LEN; i++) {\n")
                .append("        void *p = kn_ptr_swap(&kn_cc[i], NULL);\n")
                .append("        if (p != NULL && env != NULL) {\n")
                .append("            if (kn_cc_weak[i]) (*env)->DeleteWeakGlobalRef(env, (jweak)p);\n")
                .append("            else (*env)->DeleteGlobalRef(env, (jobject)p);\n")
                .append("        }\n")
                .append("    }\n")
                .append("    for (uint32_t i = 0; i < KN_MC_LEN; i++) kn_ptr_swap(&kn_mc[i], NULL);\n")
                .append("    for (uint32_t i = 0; i < KN_FC_LEN; i++) kn_ptr_swap(&kn_fc[i], NULL);\n")
                .append("}\n\n");

        return out.toString();
    }

    private long pebHash(String s, boolean lowercase) {
        long h = this.pebHashInit;
        for (int i = 0; i < s.length(); i++) {
            int c = s.charAt(i) & 0xFF;
            if (lowercase && c >= 'A' && c <= 'Z') {
                c += 32;
            }
            h = (h ^ (long) c) * this.pebHashPrime;
        }
        return h;
    }

    private String emitAntiDebugProbes(String lk) {
        StringBuilder out = new StringBuilder(4096);
        long hKernel32 = pebHash("kernel32.dll", true);
        long hIsDbg = pebHash("IsDebuggerPresent", false);
        long hCheckRemote = pebHash("CheckRemoteDebuggerPresent", false);
        long hGetThreadCtx = pebHash("GetThreadContext", false);
        long hGetModHandleA = pebHash("GetModuleHandleA", false);
        String hInitHex = Long.toHexString(this.pebHashInit);
        String hPrimeHex = Long.toHexString(this.pebHashPrime);

        out.append("#if KN_ANTI_DEBUG && defined(_WIN32) && (defined(_M_X64) || defined(_M_AMD64) || defined(__x86_64__))\n")
                .append("static uint64_t kn_peb_ptr(void) {\n")
                .append("    uint64_t peb = 0ULL;\n")
                .append("#ifdef _MSC_VER\n")
                .append("    peb = __readgsqword(0x60);\n")
                .append("#else\n")
                .append("    __asm__ volatile(\"movq %%gs:0x60, %0\" : \"=r\"(peb));\n")
                .append("#endif\n")
                .append("    return peb;\n")
                .append("}\n")
                .append("static void *kn_peb_resolve(uint64_t mod_hash, uint64_t fn_hash) {\n")
                .append("    uint64_t peb = kn_peb_ptr();\n")
                .append("    if (peb == 0ULL) return NULL;\n")
                .append("    const uint8_t *ldr = *(const uint8_t *const *)(uintptr_t)(peb + 0x18ULL);\n")
                .append("    if (ldr == NULL) return NULL;\n")
                .append("    const uint8_t *head = ldr + 0x20;\n")
                .append("    const uint8_t *cur = *(const uint8_t *const *)head;\n")
                .append("    for (int step = 0; cur != NULL && cur != head && step < 512; step++) {\n")
                .append("        const uint8_t *base = *(const uint8_t *const *)(cur + 0x20);\n")
                .append("        uint16_t nbytes = *(const uint16_t *)(cur + 0x48);\n")
                .append("        const uint16_t *wbuf = *(const uint16_t *const *)(cur + 0x50);\n")
                .append("        if (base != NULL && wbuf != NULL && nbytes > 0u) {\n")
                .append("            uint64_t mh = 0x").append(hInitHex).append("ULL;\n")
                .append("            uint32_t wlen = (uint32_t)(nbytes >> 1);\n")
                .append("            for (uint32_t i = 0; i < wlen; i++) {\n")
                .append("                uint32_t c = (uint32_t)(wbuf[i] & 0xFFu);\n")
                .append("                if (c >= (uint32_t)'A' && c <= (uint32_t)'Z') c += 32u;\n")
                .append("                mh = (mh ^ (uint64_t)c) * 0x").append(hPrimeHex).append("ULL;\n")
                .append("            }\n")
                .append("            if (mh == mod_hash) {\n")
                .append("                if (*(const uint16_t *)base != 0x5A4Du) return NULL;\n")
                .append("                uint32_t lfanew = *(const uint32_t *)(base + 0x3C);\n")
                .append("                if (*(const uint32_t *)(base + lfanew) != 0x00004550u) return NULL;\n")
                .append("                const uint8_t *opt = base + lfanew + 0x18;\n")
                .append("                uint16_t magic = *(const uint16_t *)opt;\n")
                .append("                uint32_t ddoff = (magic == 0x20Bu) ? 0x70u : 0x60u;\n")
                .append("                uint32_t exprva = *(const uint32_t *)(opt + ddoff);\n")
                .append("                uint32_t expsz = *(const uint32_t *)(opt + ddoff + 4u);\n")
                .append("                if (exprva == 0u) return NULL;\n")
                .append("                const uint8_t *exp = base + exprva;\n")
                .append("                uint32_t nnames = *(const uint32_t *)(exp + 0x18);\n")
                .append("                const uint32_t *fn_rvas = (const uint32_t *)(base + *(const uint32_t *)(exp + 0x1C));\n")
                .append("                const uint32_t *nm_rvas = (const uint32_t *)(base + *(const uint32_t *)(exp + 0x20));\n")
                .append("                const uint16_t *ords = (const uint16_t *)(base + *(const uint32_t *)(exp + 0x24));\n")
                .append("                for (uint32_t i = 0; i < nnames; i++) {\n")
                .append("                    const char *nm = (const char *)(base + nm_rvas[i]);\n")
                .append("                    uint64_t fh = 0x").append(hInitHex).append("ULL;\n")
                .append("                    for (const unsigned char *q = (const unsigned char *)nm; *q != 0u; q++) {\n")
                .append("                        fh = (fh ^ (uint64_t)(*q)) * 0x").append(hPrimeHex).append("ULL;\n")
                .append("                    }\n")
                .append("                    if (fh == fn_hash) {\n")
                .append("                        uint32_t frva = fn_rvas[ords[i]];\n")
                .append("                        if (frva < exprva || frva >= exprva + expsz) {\n")
                .append("                            return (void *)(uintptr_t)(base + frva);\n")
                .append("                        }\n")
                .append("                        return NULL;\n")
                .append("                    }\n")
                .append("                }\n")
                .append("                return NULL;\n")
                .append("            }\n")
                .append("        }\n")
                .append("        cur = *(const uint8_t *const *)cur;\n")
                .append("    }\n")
                .append("    return NULL;\n")
                .append("}\n")
                .append("#endif\n")
                .append("static uint32_t kn_probe_early(void) {\n")
                .append("    uint32_t p = 0u;\n")
                .append("#if KN_ANTI_DEBUG\n")
                .append("#ifdef _WIN32\n")
                .append("#if defined(_M_X64) || defined(_M_AMD64) || defined(__x86_64__)\n")
                .append("    {\n")
                .append("        typedef BOOL (WINAPI *kn_idp_fn)(void);\n")
                .append("        typedef BOOL (WINAPI *kn_crdp_fn)(HANDLE, PBOOL);\n")
                .append("        typedef BOOL (WINAPI *kn_gtc_fn)(HANDLE, LPCONTEXT);\n")
                .append("        kn_idp_fn fn_idp = (kn_idp_fn)kn_peb_resolve(0x").append(Long.toHexString(hKernel32)).append("ULL, 0x").append(Long.toHexString(hIsDbg)).append("ULL);\n")
                .append("        if (fn_idp != NULL && fn_idp()) p |= 1u;\n")
                .append("        kn_crdp_fn fn_crdp = (kn_crdp_fn)kn_peb_resolve(0x").append(Long.toHexString(hKernel32)).append("ULL, 0x").append(Long.toHexString(hCheckRemote)).append("ULL);\n")
                .append("        BOOL remote = FALSE;\n")
                .append("        if (fn_crdp != NULL && fn_crdp((HANDLE)(intptr_t)-1, &remote) && remote) p |= 2u;\n")
                .append("        uint64_t peb = kn_peb_ptr();\n")
                .append("        if (peb != 0ULL) {\n")
                .append("            const uint8_t *pb = (const uint8_t *)(uintptr_t)peb;\n")
                .append("            if (pb[0x02] != 0u) p |= 4u;\n")
                .append("            uint32_t ntgf = 0u;\n")
                .append("            memcpy(&ntgf, pb + 0xBC, sizeof(ntgf));\n")
                .append("            if ((ntgf & 0x70u) != 0u) p |= 8u;\n")
                .append("        }\n")
                .append("        kn_gtc_fn fn_gtc = (kn_gtc_fn)kn_peb_resolve(0x").append(Long.toHexString(hKernel32)).append("ULL, 0x").append(Long.toHexString(hGetThreadCtx)).append("ULL);\n")
                .append("        CONTEXT ctx;\n")
                .append("        memset(&ctx, 0, sizeof(ctx));\n")
                .append("        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;\n")
                .append("        if (fn_gtc != NULL && fn_gtc((HANDLE)(intptr_t)-2, &ctx)) {\n")
                .append("            if ((ctx.Dr0 | ctx.Dr1 | ctx.Dr2 | ctx.Dr3) != 0) p |= 16u;\n")
                .append("        }\n")
                .append("    }\n")
                .append("#else\n")
                .append("    if (IsDebuggerPresent()) p |= 1u;\n")
                .append("    BOOL remote = FALSE;\n")
                .append("    if (CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote) && remote) p |= 2u;\n")
                .append("#endif\n")
                .append("#elif defined(__APPLE__)\n")
                .append("    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid() };\n")
                .append("    struct kinfo_proc info;\n")
                .append("    size_t sz = sizeof(info);\n")
                .append("    memset(&info, 0, sizeof(info));\n")
                .append("    if (sysctl(mib, 4, &info, &sz, NULL, 0) == 0 && (info.kp_proc.p_flag & P_TRACED) != 0) p |= 1u;\n")
                .append("#endif\n")
                .append("#endif\n")
                .append("    return p;\n")
                .append("}\n")
                .append("static uint32_t kn_probe_full(void) {\n")
                .append("    uint32_t p = kn_probe_early();\n")
                .append("#if KN_ANTI_DEBUG\n")
                .append("#ifdef _WIN32\n")
                .append("    const uint32_t mods[4] = { ")
                .append(this.adJdwpDllId).append("u, ")
                .append(this.adInstrDllId).append("u, ")
                .append(this.adFridaAgentId).append("u, ")
                .append(this.adFridaGadgetId).append("u };\n")
                .append("#if defined(_M_X64) || defined(_M_AMD64) || defined(__x86_64__)\n")
                .append("    typedef HMODULE (WINAPI *kn_gmha_fn)(LPCSTR);\n")
                .append("    kn_gmha_fn fn_gmha = (kn_gmha_fn)kn_peb_resolve(0x").append(Long.toHexString(hKernel32)).append("ULL, 0x").append(Long.toHexString(hGetModHandleA)).append("ULL);\n")
                .append("    for (int i = 0; i < 4; i++) {\n")
                .append("        char mb[64]; size_t ml = 0;\n")
                .append("        char *ms = kn_meta_dec(mods[i], mb, sizeof(mb), &ml);\n")
                .append("        if (ms != NULL) {\n")
                .append("            if (fn_gmha != NULL && fn_gmha(ms) != NULL) p |= (32u << i);\n")
                .append("            kn_meta_free(ms, mb, ml);\n")
                .append("        }\n")
                .append("    }\n")
                .append("#else\n")
                .append("    for (int i = 0; i < 4; i++) {\n")
                .append("        char mb[64]; size_t ml = 0;\n")
                .append("        char *ms = kn_meta_dec(mods[i], mb, sizeof(mb), &ml);\n")
                .append("        if (ms != NULL) {\n")
                .append("            if (GetModuleHandleA(ms) != NULL) p |= (32u << i);\n")
                .append("            kn_meta_free(ms, mb, ml);\n")
                .append("        }\n")
                .append("    }\n")
                .append("#endif\n")
                .append("#elif defined(__linux__)\n")
                .append("    {\n")
                .append("        char pb[64], tb[64]; size_t pl = 0, tl = 0;\n")
                .append("        char *ps = kn_meta_dec(").append(this.adProcStatusId).append("u, pb, sizeof(pb), &pl);\n")
                .append("        char *ts = kn_meta_dec(").append(this.adTracerPidId).append("u, tb, sizeof(tb), &tl);\n")
                .append("        if (ps != NULL && ts != NULL) {\n")
                .append("            FILE *f = fopen(ps, \"r\");\n")
                .append("            if (f != NULL) {\n")
                .append("                char line[256];\n")
                .append("                while (fgets(line, sizeof(line), f) != NULL) {\n")
                .append("                    if (strncmp(line, ts, tl) == 0) {\n")
                .append("                        if (atoi(line + tl) > 0) p |= 1u;\n")
                .append("                        break;\n")
                .append("                    }\n")
                .append("                }\n")
                .append("                fclose(f);\n")
                .append("            }\n")
                .append("        }\n")
                .append("        kn_meta_free(ps, pb, pl);\n")
                .append("        kn_meta_free(ts, tb, tl);\n")
                .append("    }\n")
                .append("    {\n")
                .append("        char mpb[64], s1b[64], s2b[64], s3b[64];\n")
                .append("        size_t mpl = 0, s1l = 0, s2l = 0, s3l = 0;\n")
                .append("        char *mps = kn_meta_dec(").append(this.adProcMapsId).append("u, mpb, sizeof(mpb), &mpl);\n")
                .append("        char *s1 = kn_meta_dec(").append(this.adLibJdwpId).append("u, s1b, sizeof(s1b), &s1l);\n")
                .append("        char *s2 = kn_meta_dec(").append(this.adLibInstrId).append("u, s2b, sizeof(s2b), &s2l);\n")
                .append("        char *s3 = kn_meta_dec(").append(this.adFridaId).append("u, s3b, sizeof(s3b), &s3l);\n")
                .append("        if (mps != NULL && s1 != NULL && s2 != NULL && s3 != NULL) {\n")
                .append("            FILE *f = fopen(mps, \"r\");\n")
                .append("            if (f != NULL) {\n")
                .append("                char line[512];\n")
                .append("                while (fgets(line, sizeof(line), f) != NULL) {\n")
                .append("                    if (strstr(line, s1) != NULL || strstr(line, s2) != NULL || strstr(line, s3) != NULL) {\n")
                .append("                        p |= 2u;\n")
                .append("                        break;\n")
                .append("                    }\n")
                .append("                }\n")
                .append("                fclose(f);\n")
                .append("            }\n")
                .append("        }\n")
                .append("        kn_meta_free(mps, mpb, mpl);\n")
                .append("        kn_meta_free(s1, s1b, s1l);\n")
                .append("        kn_meta_free(s2, s2b, s2l);\n")
                .append("        kn_meta_free(s3, s3b, s3l);\n")
                .append("    }\n")
                .append("#elif defined(__APPLE__)\n")
                .append("    {\n")
                .append("        char s1b[64], s2b[64], s3b[64];\n")
                .append("        size_t s1l = 0, s2l = 0, s3l = 0;\n")
                .append("        char *s1 = kn_meta_dec(").append(this.adLibJdwpId).append("u, s1b, sizeof(s1b), &s1l);\n")
                .append("        char *s2 = kn_meta_dec(").append(this.adLibInstrId).append("u, s2b, sizeof(s2b), &s2l);\n")
                .append("        char *s3 = kn_meta_dec(").append(this.adFridaId).append("u, s3b, sizeof(s3b), &s3l);\n")
                .append("        if (s1 != NULL && s2 != NULL && s3 != NULL) {\n")
                .append("            uint32_t cnt = _dyld_image_count();\n")
                .append("            for (uint32_t i = 0; i < cnt; i++) {\n")
                .append("                const char *img = _dyld_get_image_name(i);\n")
                .append("                if (img != NULL && (strstr(img, s1) != NULL || strstr(img, s2) != NULL || strstr(img, s3) != NULL)) {\n")
                .append("                    p |= 2u;\n")
                .append("                    break;\n")
                .append("                }\n")
                .append("            }\n")
                .append("        }\n")
                .append("        kn_meta_free(s1, s1b, s1l);\n")
                .append("        kn_meta_free(s2, s2b, s2l);\n")
                .append("        kn_meta_free(s3, s3b, s3l);\n")
                .append("    }\n")
                .append("#endif\n")
                .append("#endif\n")
                .append("    return p;\n")
                .append("}\n")
                .append(lk).append("void kn_probe_checkpoint(void) {\n")
                .append("#if KN_ANTI_DEBUG\n")
                .append("    uint32_t t = ++kn_probe_tick;\n")
                .append("    if ((t & 63u) == 0u) {\n")
                .append("        uint32_t p = kn_probe_early();\n")
                .append("        if (p != 0u) kn_poison_apply(p);\n")
                .append("    }\n")
                .append("#endif\n")
                .append("}\n");
        return out.toString();
    }
}
