package dev.kxwie.studios.kiwinative.translate;

import dev.kxwie.studios.kiwinative.pipeline.Options;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

public final class NativeVmTranslator {
    enum VmOp {
        NOP(1),
        MOV(3),
        LOAD_NULL(1),
        LOAD_I32(3),
        LOAD_I64(2),
        LOAD_F32(1),
        LOAD_F64(1),
        LOAD_STR(1),
        LOAD_CLS(1),
        ADD_I(3),
        SUB_I(3),
        MUL_I(3),
        DIV_I(1),
        REM_I(1),
        NEG_I(2),
        SHL_I(2),
        SHR_I(2),
        USHR_I(2),
        AND_I(2),
        OR_I(2),
        XOR_I(3),
        IINC(3),
        ADD_L(2),
        SUB_L(2),
        MUL_L(2),
        DIV_L(1),
        REM_L(1),
        NEG_L(1),
        SHL_L(1),
        SHR_L(1),
        USHR_L(1),
        AND_L(1),
        OR_L(1),
        XOR_L(2),
        LCMP(1),
        ADD_F(1),
        SUB_F(1),
        MUL_F(1),
        DIV_F(1),
        REM_F(1),
        NEG_F(1),
        FCMP(1),
        ADD_D(1),
        SUB_D(1),
        MUL_D(1),
        DIV_D(1),
        REM_D(1),
        NEG_D(1),
        DCMP(1),
        CAST_PRIM(2),
        ARR_LEN(1),
        ARR_NEW_PRIM(1),
        ARR_NEW_OBJ(1),
        ARR_LOAD_PRIM(1),
        ARR_LOAD_OBJ(1),
        ARR_STORE_PRIM(1),
        ARR_STORE_OBJ(1),
        HOIST_LEN(1),
        HOIST_LOAD_I(1),
        HOIST_LOAD_B(1),
        JMP(3),
        IF_Z_BR(2),
        ICMP_BR(3),
        ACMP_BR(1),
        NULL_BR(1),
        SWITCH_TBL(1),
        SWITCH_LKP(1),
        RET_PRIM(1),
        RET_REF(1),
        RET_VOID(1),
        THROW(1),
        NEW_OBJ(1),
        GET_STATIC(1),
        PUT_STATIC(1),
        GET_FIELD(1),
        PUT_FIELD(1),
        INVOKE(2),
        CHECKCAST(1),
        INSTANCEOF(1),
        ADD_MUL(3),
        MUL_ADD(3),
        ADD_XOR(3),
        XOR_ROTL(3);

        final int aliases;

        VmOp(int aliases) {
            this.aliases = aliases;
        }
    }

    private static final class CallInfo {
        final int clsSlot;
        final int clsNameId;
        final int midSlot;
        final int nameId;
        final int descId;
        final int kind;
        final int argCount;
        final int retKind;
        final long argTypes;

        CallInfo(
                int clsSlot, int clsNameId, int midSlot, int nameId, int descId,
                int kind, int argCount, int retKind, long argTypes
        ) {
            this.clsSlot = clsSlot;
            this.clsNameId = clsNameId;
            this.midSlot = midSlot;
            this.nameId = nameId;
            this.descId = descId;
            this.kind = kind;
            this.argCount = argCount;
            this.retKind = retKind;
            this.argTypes = argTypes;
        }
    }

    private static final class FieldInfo {
        final int clsSlot;
        final int clsNameId;
        final int fidSlot;
        final int nameId;
        final int descId;
        final int typeTag;

        FieldInfo(int clsSlot, int clsNameId, int fidSlot, int nameId, int descId, int typeTag) {
            this.clsSlot = clsSlot;
            this.clsNameId = clsNameId;
            this.fidSlot = fidSlot;
            this.nameId = nameId;
            this.descId = descId;
            this.typeTag = typeTag;
        }
    }

    private static final class StrInfo {
        final int offset;
        final int length;
        final long keyMasked;

        StrInfo(int offset, int length, long keyMasked) {
            this.offset = offset;
            this.length = length;
            this.keyMasked = keyMasked;
        }
    }

    private static final class ExEntry {
        final int startPc;
        final int endPc;
        final int handlerPc;
        final int clsSlot;
        final int clsNameId;
        final int catchReg;
        final int handlerRkEnc;

        ExEntry(int startPc, int endPc, int handlerPc, int clsSlot, int clsNameId, int catchReg, int handlerRkEnc) {
            this.startPc = startPc;
            this.endPc = endPc;
            this.handlerPc = handlerPc;
            this.clsSlot = clsSlot;
            this.clsNameId = clsNameId;
            this.catchReg = catchReg;
            this.handlerRkEnc = handlerRkEnc;
        }
    }

    private static final class MethodDesc {
        final int startPc;
        final int endPc;
        final int initRkEnc;
        final int methodSalt;
        final int exStart;
        final int exCount;

        MethodDesc(int startPc, int endPc, int initRkEnc, int methodSalt, int exStart, int exCount) {
            this.startPc = startPc;
            this.endPc = endPc;
            this.initRkEnc = initRkEnc;
            this.methodSalt = methodSalt;
            this.exStart = exStart;
            this.exCount = exCount;
        }
    }

    public static final class VmContext {
        private final NativeMetaPool meta;
        private final Random rng;
        private final long tblSalt;
        private final Map<VmOp, int[]> opAliases = new HashMap<>();
        private final VmOp[] opcodeMap = new VmOp[256];
        private final int[] aliasMap = new int[256];
        private final List<Integer> codeWords = new ArrayList<>();
        private final List<MethodDesc> methods = new ArrayList<>();
        private final List<ExEntry> exEntries = new ArrayList<>();
        private final List<CallInfo> callInfos = new ArrayList<>();
        private final List<FieldInfo> fieldInfos = new ArrayList<>();
        private final List<Integer> strChars = new ArrayList<>();
        private final List<StrInfo> strInfos = new ArrayList<>();
        private int npeSlot = -1;
        private int npeNameId = -1;
        private int arithSlot = -1;
        private int arithNameId = -1;
        private int divZeroMsgId = -1;
        private int naseSlot = -1;
        private int naseNameId = -1;
        private int cceSlot = -1;
        private int cceNameId = -1;
        private int oomSlot = -1;
        private int oomNameId = -1;
        private int objSlot = -1;
        private int objNameId = -1;
        private int fusedSuperCount = 0;

        public VmContext(NativeMetaPool meta) {
            this.meta = meta;
            this.rng = new Random(meta.nextKey());
            this.tblSalt = meta.nextKey() | 1L;
            List<Integer> pool = new ArrayList<>(256);
            for (int i = 0; i < 256; i++) {
                pool.add(i);
            }
            Collections.shuffle(pool, this.rng);
            int cursor = 0;
            for (VmOp op : VmOp.values()) {
                int[] ids = new int[op.aliases];
                for (int k = 0; k < op.aliases; k++) {
                    int id = pool.get(cursor++);
                    ids[k] = id;
                    this.opcodeMap[id] = op;
                    this.aliasMap[id] = k;
                }
                this.opAliases.put(op, ids);
            }
        }

        public boolean hasMethods() {
            return !this.methods.isEmpty();
        }

        public int methodCount() {
            return this.methods.size();
        }

        public int fusedSuperCount() {
            return this.fusedSuperCount;
        }

        public int[] codeWordsArray() {
            int[] arr = new int[this.codeWords.size()];
            for (int i = 0; i < arr.length; i++) {
                arr[i] = this.codeWords.get(i);
            }
            return arr;
        }

        int pickAliasIdx(VmOp op) {
            return this.rng.nextInt(op.aliases);
        }

        int opcodeFor(VmOp op, int aliasIdx) {
            return this.opAliases.get(op)[aliasIdx];
        }

        static int packW0(int opByte, int aliasIdx, int a, int b, int c) {
            return switch (aliasIdx) {
                case 1 -> (opByte & 0xFF) | ((c & 0xFF) << 8) | ((a & 0xFF) << 16) | ((b & 0xFF) << 24);
                case 2 -> (opByte & 0xFF) | ((b & 0xFF) << 8) | ((c & 0xFF) << 16) | ((a & 0xFF) << 24);
                default -> (opByte & 0xFF) | ((a & 0xFF) << 8) | ((b & 0xFF) << 16) | ((c & 0xFF) << 24);
            };
        }

        public void reserveRuntimeMeta() {
            if (this.npeSlot >= 0) {
                return;
            }
            this.npeSlot = this.meta.classSlot("java/lang/NullPointerException");
            this.npeNameId = this.meta.internString("java/lang/NullPointerException");
            this.arithSlot = this.meta.classSlot("java/lang/ArithmeticException");
            this.arithNameId = this.meta.internString("java/lang/ArithmeticException");
            this.divZeroMsgId = this.meta.internString("/ by zero");
            this.naseSlot = this.meta.classSlot("java/lang/NegativeArraySizeException");
            this.naseNameId = this.meta.internString("java/lang/NegativeArraySizeException");
            this.cceSlot = this.meta.classSlot("java/lang/ClassCastException");
            this.cceNameId = this.meta.internString("java/lang/ClassCastException");
            this.oomSlot = this.meta.classSlot("java/lang/OutOfMemoryError");
            this.oomNameId = this.meta.internString("java/lang/OutOfMemoryError");
            this.objSlot = this.meta.classSlot("java/lang/Object");
            this.objNameId = this.meta.internString("java/lang/Object");
        }

        int addString(String value, boolean obfuscate) {
            int off = this.strChars.size();
            long key = this.meta.nextKey();
            for (int i = 0; i < value.length(); i++) {
                int ch = value.charAt(i);
                if (obfuscate) {
                    int mask = (int) (this.meta.mix64(key ^ (long) i) & 0xFFFFL);
                    ch = (ch ^ mask) & 0xFFFF;
                }
                this.strChars.add(ch);
            }
            long keyMasked = obfuscate ? (key ^ this.meta.runtimeXor()) : 0L;
            int id = this.strInfos.size();
            this.strInfos.add(new StrInfo(off, value.length(), keyMasked));
            return id;
        }

        int addCallInfo(CallInfo info) {
            int id = this.callInfos.size();
            this.callInfos.add(info);
            return id;
        }

        int addFieldInfo(FieldInfo info) {
            int id = this.fieldInfos.size();
            this.fieldInfos.add(info);
            return id;
        }

        public String emitVmRuntime(boolean singleTu, boolean stringObf) {
            String lk = singleTu ? "static " : "";
            StringBuilder out = new StringBuilder(49152);
            int codeLen = this.codeWords.size();

            out.append("#define KN_VM_CODE_LEN ").append(codeLen).append("u\n");
            out.append("static const uint32_t kn_vm_code[").append(Math.max(1, codeLen)).append("] = {");
            if (codeLen == 0) {
                out.append("0u");
            } else {
                for (int i = 0; i < codeLen; i++) {
                    if (i > 0) out.append(',');
                    if (i % 12 == 0) out.append("\n    ");
                    out.append(Integer.toUnsignedString(this.codeWords.get(i))).append('u');
                }
            }
            out.append("\n};\n");

            if (!hasMethods()) {
                out.append("static void kn_vm_init(uint64_t rt) { (void)rt; }\n\n");
                return out.toString();
            }
            reserveRuntimeMeta();

            out.append("#ifdef _MSC_VER\n")
                    .append("#define KN_VM_NOINLINE __declspec(noinline)\n")
                    .append("#else\n")
                    .append("#define KN_VM_NOINLINE __attribute__((noinline))\n")
                    .append("#endif\n");

            out.append("typedef struct { uint32_t start_pc; uint32_t end_pc; uint32_t handler_pc; uint32_t cls_slot; uint32_t cls_name_id; uint32_t catch_reg; uint32_t handler_rk_enc; } KnVmEx;\n")
                    .append("typedef struct { uint32_t start_pc; uint32_t end_pc; uint32_t init_rk_enc; uint32_t method_salt; uint32_t ex_start; uint32_t ex_count; } KnVmMethod;\n")
                    .append("typedef struct { uint32_t cls_slot; uint32_t cls_name_id; uint32_t mid_slot; uint32_t name_id; uint32_t desc_id; uint8_t kind; uint8_t argc; uint8_t ret_kind; uint64_t arg_types; } KnVmCall;\n")
                    .append("typedef struct { uint32_t cls_slot; uint32_t cls_name_id; uint32_t fid_slot; uint32_t name_id; uint32_t desc_id; uint8_t type_tag; } KnVmField;\n")
                    .append("typedef struct { uint32_t off; uint32_t len; uint64_t key_masked; } KnVmStr;\n");

            out.append("static const KnVmMethod kn_vm_methods[").append(Math.max(1, this.methods.size())).append("] = {\n");
            for (MethodDesc m : this.methods) {
                out.append("    {").append(m.startPc).append("u, ").append(m.endPc).append("u, ")
                        .append(Integer.toUnsignedString(m.initRkEnc)).append("u, ")
                        .append(Integer.toUnsignedString(m.methodSalt)).append("u, ")
                        .append(m.exStart).append("u, ").append(m.exCount).append("u},\n");
            }
            out.append("};\n");

            out.append("static const KnVmEx kn_vm_ex[").append(Math.max(1, this.exEntries.size())).append("] = {\n");
            if (this.exEntries.isEmpty()) {
                out.append("    {0u, 0u, 0u, 0u, 0u, 0u, 0u}\n");
            } else {
                for (ExEntry e : this.exEntries) {
                    out.append("    {").append(e.startPc).append("u, ").append(e.endPc).append("u, ")
                            .append(e.handlerPc).append("u, ")
                            .append(Integer.toUnsignedString(e.clsSlot)).append("u, ")
                            .append(Integer.toUnsignedString(e.clsNameId)).append("u, ")
                            .append(e.catchReg).append("u, ")
                            .append(Integer.toUnsignedString(e.handlerRkEnc)).append("u},\n");
                }
            }
            out.append("};\n");

            out.append("static const KnVmCall kn_vm_calls[").append(Math.max(1, this.callInfos.size())).append("] = {\n");
            if (this.callInfos.isEmpty()) {
                out.append("    {0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0ULL}\n");
            } else {
                for (CallInfo c : this.callInfos) {
                    out.append("    {").append(c.clsSlot).append("u, ").append(c.clsNameId).append("u, ")
                            .append(c.midSlot).append("u, ").append(c.nameId).append("u, ").append(c.descId).append("u, ")
                            .append(c.kind).append("u, ").append(c.argCount).append("u, ").append(c.retKind)
                            .append("u, 0x").append(Long.toHexString(c.argTypes)).append("ULL},\n");
                }
            }
            out.append("};\n");

            out.append("static const KnVmField kn_vm_fields[").append(Math.max(1, this.fieldInfos.size())).append("] = {\n");
            if (this.fieldInfos.isEmpty()) {
                out.append("    {0u, 0u, 0u, 0u, 0u, 0u}\n");
            } else {
                for (FieldInfo f : this.fieldInfos) {
                    out.append("    {").append(f.clsSlot).append("u, ").append(f.clsNameId).append("u, ")
                            .append(f.fidSlot).append("u, ").append(f.nameId).append("u, ").append(f.descId)
                            .append("u, ").append(f.typeTag).append("u},\n");
                }
            }
            out.append("};\n");

            out.append("static const jchar kn_vm_str_chars[").append(Math.max(1, this.strChars.size())).append("] = {");
            if (this.strChars.isEmpty()) {
                out.append('0');
            } else {
                for (int i = 0; i < this.strChars.size(); i++) {
                    if (i > 0) out.append(',');
                    if (i % 20 == 0) out.append("\n    ");
                    out.append(this.strChars.get(i));
                }
            }
            out.append("\n};\n");

            out.append("static const KnVmStr kn_vm_strs[").append(Math.max(1, this.strInfos.size())).append("] = {\n");
            if (this.strInfos.isEmpty()) {
                out.append("    {0u, 0u, 0ULL}\n");
            } else {
                for (StrInfo s : this.strInfos) {
                    out.append("    {").append(s.offset).append("u, ").append(s.length)
                            .append("u, 0x").append(Long.toHexString(s.keyMasked)).append("ULL},\n");
                }
            }
            out.append("};\n\n");

            out.append("typedef struct {\n")
                    .append("    JNIEnv *env;\n")
                    .append("    jvalue *regs;\n")
                    .append("    uint64_t *reg_k;\n")
                    .append("    uint8_t *is_ref;\n")
                    .append("    uint32_t pc;\n")
                    .append("    uint32_t cur_pc;\n")
                    .append("    uint32_t rk;\n")
                    .append("    uint32_t word_fb;\n")
                    .append("    uint32_t noise;\n")
                    .append("    uint32_t reg_count;\n")
                    .append("    uint32_t local_count;\n")
                    .append("    uint32_t allocs;\n")
                    .append("    uint32_t method_salt;\n")
                    .append("    uint64_t rt_key;\n")
                    .append("    uint64_t sacc;\n")
                    .append("    jvalue ret_val;\n")
                    .append("    uint8_t jumped;\n")
                    .append("    uint8_t halted;\n")
                    .append("    uint8_t has_exc;\n")
                    .append("} KnVmFrame;\n\n")
                    .append("typedef void (*kn_vm_handler_fn)(KnVmFrame *f, uint32_t w0);\n")
                    .append("static inline uintptr_t kn_vm_fn_addr(kn_vm_handler_fn fn) { uintptr_t u = 0; memcpy(&u, &fn, sizeof(u)); return u; }\n")
                    .append("static inline kn_vm_handler_fn kn_addr_vm_fn(uintptr_t u) { kn_vm_handler_fn fn = NULL; memcpy(&fn, &u, sizeof(fn)); return fn; }\n")
                    .append("static intptr_t kn_vm_rel[256];\n")
                    .append("static const uint64_t kn_vm_tbl_salt = 0x").append(Long.toHexString(this.tblSalt)).append("ULL;\n")
                    .append("static void kn_vm_anchor(KnVmFrame *f, uint32_t w0) { (void)f; (void)w0; kn_rt_shares[1] ^= 0ULL; }\n\n")
                    .append("static inline uint64_t kn_vm_next_key(KnVmFrame *f, uint32_t r) {\n")
                    .append("    uint64_t salt = ((uint64_t)f->cur_pc << 32) ^ (uint64_t)f->rk ^ ((uint64_t)r * 0x")
                    .append(Long.toHexString(this.meta.regMaskMul())).append("ULL) ^ (uint64_t)f->noise;\n")
                    .append("    f->sacc = kn_sbox_arx64(f->sacc, salt, 0x").append(Long.toHexString(this.meta.regMaskAdd()))
                    .append("ULL, ").append(this.meta.vmRkRot()).append("u);\n")
                    .append("    return f->sacc ^ ((uint64_t)f->rk << 17);\n")
                    .append("}\n")
                    .append("static inline void kn_vm_store_enc_i(KnVmFrame *f, uint32_t r, uint32_t enc, uint64_t nk) {\n")
                    .append("    f->reg_k[r] = nk;\n")
                    .append("    f->regs[r].j = (jlong)((nk & 0xFFFFFFFF00000000ULL) | (uint64_t)enc);\n")
                    .append("    f->is_ref[r] = 0u;\n")
                    .append("}\n")
                    .append("static inline void kn_vm_store_enc_j(KnVmFrame *f, uint32_t r, uint64_t enc, uint64_t nk) {\n")
                    .append("    f->reg_k[r] = nk;\n")
                    .append("    f->regs[r].j = (jlong)enc;\n")
                    .append("    f->is_ref[r] = 0u;\n")
                    .append("}\n")
                    .append("static inline uint64_t kn_vm_get_raw(KnVmFrame *f, uint32_t r) { return (uint64_t)f->regs[r].j ^ f->reg_k[r]; }\n")
                    .append("static inline void kn_vm_set_raw(KnVmFrame *f, uint32_t r, uint64_t v) {\n")
                    .append("    uint64_t nk = kn_vm_next_key(f, r);\n")
                    .append("    f->reg_k[r] = nk;\n")
                    .append("    f->regs[r].j = (jlong)(v ^ nk);\n")
                    .append("    f->is_ref[r] = 0u;\n")
                    .append("}\n")
                    .append("static inline jint kn_vm_get_i(KnVmFrame *f, uint32_t r) { return (jint)(uint32_t)kn_vm_get_raw(f, r); }\n")
                    .append("static inline void kn_vm_set_i(KnVmFrame *f, uint32_t r, jint v) { kn_vm_set_raw(f, r, (uint64_t)(uint32_t)v); }\n")
                    .append("static inline jlong kn_vm_get_j(KnVmFrame *f, uint32_t r) { return (jlong)kn_vm_get_raw(f, r); }\n")
                    .append("static inline void kn_vm_set_j(KnVmFrame *f, uint32_t r, jlong v) { kn_vm_set_raw(f, r, (uint64_t)v); }\n")
                    .append("static inline jfloat kn_vm_get_f(KnVmFrame *f, uint32_t r) { return kn_f((uint32_t)kn_vm_get_raw(f, r)); }\n")
                    .append("static inline void kn_vm_set_f(KnVmFrame *f, uint32_t r, jfloat v) { uint32_t b = 0u; memcpy(&b, &v, sizeof(b)); kn_vm_set_raw(f, r, (uint64_t)b); }\n")
                    .append("static inline jdouble kn_vm_get_d(KnVmFrame *f, uint32_t r) { return kn_d(kn_vm_get_raw(f, r)); }\n")
                    .append("static inline void kn_vm_set_d(KnVmFrame *f, uint32_t r, jdouble v) { uint64_t b = 0ULL; memcpy(&b, &v, sizeof(b)); kn_vm_set_raw(f, r, b); }\n")
                    .append("static inline uint32_t kn_vm_fetch(KnVmFrame *f) {\n")
                    .append("    uint32_t p = f->pc++;\n")
                    .append("    uint32_t cw = kn_vm_code[p];\n")
                    .append("    uint32_t m = (uint32_t)kn_sm64(f->rt_key ^ (uint64_t)f->method_salt ^ ((uint64_t)p << 32) ^ (uint64_t)f->rk ^ ((uint64_t)f->word_fb * 0x")
                    .append(Long.toHexString(this.meta.vmFbMul())).append("ULL));\n")
                    .append("    uint32_t plain = cw ^ m;\n")
                    .append("    f->word_fb = kn_rotl32(f->word_fb ^ cw, ").append(this.meta.vmFbRot()).append("u) + plain;\n")
                    .append("    return plain;\n")
                    .append("}\n")
                    .append("static void kn_vm_compact(KnVmFrame *f, uint32_t live_limit) {\n")
                    .append("    JNIEnv *env = f->env;\n")
                    .append("    if (f->allocs < 48u || (*env)->ExceptionCheck(env)) return;\n")
                    .append("    uint32_t lim = live_limit < f->reg_count ? live_limit : f->reg_count;\n")
                    .append("    int live = 0;\n")
                    .append("    for (uint32_t i = 0; i < lim; i++) if (f->is_ref[i] && f->regs[i].l != NULL) live++;\n")
                    .append("    if (live == 0) {\n")
                    .append("        (*env)->PopLocalFrame(env, NULL);\n")
                    .append("        if ((*env)->PushLocalFrame(env, 128) < 0) {\n")
                    .append("            (*env)->ExceptionClear(env); (*env)->PushLocalFrame(env, 16);\n")
                    .append("            kn_throw_id(env, ").append(this.oomSlot).append("u, ").append(this.oomNameId).append("u, 0xFFFFFFFFu);\n")
                    .append("            f->has_exc = 1;\n")
                    .append("        }\n")
                    .append("        f->allocs = 0u;\n")
                    .append("        return;\n")
                    .append("    }\n")
                    .append("    jclass oc = kn_cls(env, ").append(this.objSlot).append("u, ").append(this.objNameId).append("u);\n")
                    .append("    if (oc == NULL || (*env)->ExceptionCheck(env)) return;\n")
                    .append("    jobjectArray snap = (*env)->NewObjectArray(env, (jsize)live, oc, NULL);\n")
                    .append("    if (snap == NULL || (*env)->ExceptionCheck(env)) return;\n")
                    .append("    int idx = 0;\n")
                    .append("    for (uint32_t i = 0; i < lim; i++) if (f->is_ref[i] && f->regs[i].l != NULL) (*env)->SetObjectArrayElement(env, snap, idx++, f->regs[i].l);\n")
                    .append("    if ((*env)->ExceptionCheck(env)) { (*env)->DeleteLocalRef(env, snap); return; }\n")
                    .append("    jobjectArray gsnap = (jobjectArray)(*env)->NewGlobalRef(env, snap);\n")
                    .append("    (*env)->DeleteLocalRef(env, snap);\n")
                    .append("    if (gsnap == NULL) return;\n")
                    .append("    (*env)->PopLocalFrame(env, NULL);\n")
                    .append("    if ((*env)->PushLocalFrame(env, (jint)(live + 128)) < 0) {\n")
                    .append("        (*env)->ExceptionClear(env); (*env)->PushLocalFrame(env, 16);\n")
                    .append("        (*env)->DeleteGlobalRef(env, gsnap);\n")
                    .append("        kn_throw_id(env, ").append(this.oomSlot).append("u, ").append(this.oomNameId).append("u, 0xFFFFFFFFu);\n")
                    .append("        f->has_exc = 1;\n")
                    .append("        return;\n")
                    .append("    }\n")
                    .append("    idx = 0;\n")
                    .append("    for (uint32_t i = 0; i < lim; i++) if (f->is_ref[i] && f->regs[i].l != NULL) f->regs[i].l = (*env)->GetObjectArrayElement(env, gsnap, idx++);\n")
                    .append("    (*env)->DeleteGlobalRef(env, gsnap);\n")
                    .append("    f->allocs = 0u;\n")
                    .append("}\n")
                    .append("static inline void kn_vm_branch_to(KnVmFrame *f, uint32_t target_pc, uint32_t delta_rk, uint32_t live_lim) {\n")
                    .append("    if (target_pc <= f->cur_pc) kn_vm_compact(f, live_lim);\n")
                    .append("    f->pc = target_pc;\n")
                    .append("    f->rk ^= delta_rk;\n")
                    .append("    f->jumped = 1u;\n")
                    .append("}\n\n");

            emitVmHandlers(out, stringObf);

            out.append("static void kn_vm_init(uint64_t rt) {\n")
                    .append("    uintptr_t anchor = kn_vm_fn_addr(kn_vm_anchor);\n");
            String idxMulHex = Long.toHexString(this.meta.idxMul());
            for (int opByte = 0; opByte < 256; opByte++) {
                VmOp op = this.opcodeMap[opByte];
                String hname = op != null ? handlerName(op, this.aliasMap[opByte]) : ("kn_vm_h_trap_" + (opByte & 3));
                out.append("    kn_vm_rel[").append(opByte).append("] = (intptr_t)((kn_vm_fn_addr(")
                        .append(hname).append(") - anchor) ^ (uintptr_t)kn_sm64(rt ^ (")
                        .append(opByte).append("ULL * 0x").append(idxMulHex).append("ULL) ^ kn_vm_tbl_salt));\n");
            }
            out.append("}\n\n");

            out.append("static void kn_vm_dispatch_exc(KnVmFrame *f, const KnVmMethod *md, uint32_t fault_pc) {\n")
                    .append("    JNIEnv *env = f->env;\n")
                    .append("    jthrowable ex = (*env)->ExceptionOccurred(env);\n")
                    .append("    if (ex == NULL) { f->has_exc = 0u; return; }\n")
                    .append("    (*env)->ExceptionClear(env);\n")
                    .append("    f->allocs++;\n")
                    .append("    for (uint32_t i = 0; i < md->ex_count; i++) {\n")
                    .append("        KnVmEx h = kn_vm_ex[md->ex_start + i];\n")
                    .append("        if (fault_pc < h.start_pc || fault_pc >= h.end_pc) continue;\n")
                    .append("        int match = 0;\n")
                    .append("        if (h.cls_slot == 0xFFFFFFFFu) {\n")
                    .append("            match = 1;\n")
                    .append("        } else {\n")
                    .append("            jclass ec = kn_cls(env, h.cls_slot, h.cls_name_id);\n")
                    .append("            if ((*env)->ExceptionCheck(env)) { kn_cls_rel(env, h.cls_slot, ec); f->halted = 1u; return; }\n")
                    .append("            match = (ec != NULL && (*env)->IsInstanceOf(env, ex, ec)) ? 1 : 0;\n")
                    .append("            kn_cls_rel(env, h.cls_slot, ec);\n")
                    .append("        }\n")
                    .append("        if (match) {\n")
                    .append("            f->regs[h.catch_reg].l = ex;\n")
                    .append("            f->is_ref[h.catch_reg] = 1u;\n")
                    .append("            f->pc = h.handler_pc;\n")
                    .append("            f->rk = h.handler_rk_enc ^ (uint32_t)f->rt_key;\n")
                    .append("            f->jumped = 1u;\n")
                    .append("            f->has_exc = 0u;\n")
                    .append("            return;\n")
                    .append("        }\n")
                    .append("    }\n")
                    .append("    (*env)->Throw(env, ex);\n")
                    .append("    f->halted = 1u;\n")
                    .append("}\n\n");

            out.append(lk).append("KN_OBF_ATTR jvalue kn_vm_run(JNIEnv *env, jvalue *regs, uint64_t *reg_k, uint8_t *is_ref, uint32_t reg_count, uint32_t local_count, uint32_t method_id) {\n")
                    .append("    KnVmMethod md = kn_vm_methods[method_id];\n")
                    .append("    KnVmFrame f;\n")
                    .append("    memset(&f, 0, sizeof(f));\n")
                    .append("    f.env = env;\n")
                    .append("    f.regs = regs;\n")
                    .append("    f.reg_k = reg_k;\n")
                    .append("    f.is_ref = is_ref;\n")
                    .append("    f.pc = md.start_pc;\n")
                    .append("    f.rt_key = kn_rt_load();\n")
                    .append("    f.rk = md.init_rk_enc ^ (uint32_t)f.rt_key;\n")
                    .append("    f.noise = (uint32_t)(f.rt_key >> 32) ^ md.method_salt;\n")
                    .append("    f.reg_count = reg_count;\n")
                    .append("    f.local_count = local_count;\n")
                    .append("    f.method_salt = md.method_salt;\n")
                    .append("    {\n")
                    .append("        uint64_t sa = f.rt_key ^ ((uint64_t)f.method_salt << 32) ^ (uint64_t)f.rk;\n")
                    .append("        for (uint32_t i = 0; i < local_count; i++) {\n")
                    .append("            if (!is_ref[i]) sa = (sa ^ (uint64_t)regs[i].j) * 0x")
                    .append(Long.toHexString(this.meta.regMaskMul())).append("ULL + 0x")
                    .append(Long.toHexString(this.meta.regMaskAdd())).append("ULL;\n")
                    .append("        }\n")
                    .append("        for (uint32_t r = 0; r < 4u; r++) {\n")
                    .append("            sa = kn_sbox_arx64(sa, ((uint64_t)r * 0x").append(Long.toHexString(this.meta.regMaskAdd()))
                    .append("ULL) ^ f.rt_key, 0x").append(Long.toHexString(this.meta.regMaskMul()))
                    .append("ULL, r * 11u + ").append(this.meta.vmRkRot()).append("u);\n")
                    .append("        }\n")
                    .append("        f.sacc = sa;\n")
                    .append("        for (uint32_t i = 0; i < reg_count; i++) {\n")
                    .append("            sa = kn_sbox_arx64(sa, (uint64_t)i * 0x").append(Long.toHexString(this.meta.regMaskMul()))
                    .append("ULL, 0x").append(Long.toHexString(this.meta.regMaskAdd()))
                    .append("ULL, (i & 31u) + 7u);\n")
                    .append("            reg_k[i] = sa;\n")
                    .append("            if (!is_ref[i]) regs[i].j = (jlong)((uint64_t)regs[i].j ^ sa);\n")
                    .append("        }\n")
                    .append("        f.sacc = sa;\n")
                    .append("    }\n")
                    .append("    uintptr_t anchor = kn_vm_fn_addr(kn_vm_anchor);\n")
                    .append("    uint32_t steps = 0u;\n")
                    .append("    while (!f.halted && f.pc < md.end_pc) {\n")
                    .append("        if ((++steps & 255u) == 0u) kn_probe_checkpoint();\n")
                    .append("        f.cur_pc = f.pc;\n")
                    .append("        f.jumped = 0u;\n")
                    .append("        f.word_fb = f.rk ^ f.method_salt;\n")
                    .append("        uint32_t w0_ct = kn_vm_code[f.cur_pc];\n")
                    .append("        uint32_t w0 = kn_vm_fetch(&f);\n")
                    .append("        uint32_t op = w0 & 0xFFu;\n")
                    .append("        uintptr_t mask = (uintptr_t)kn_sm64(f.rt_key ^ ((uint64_t)op * 0x").append(idxMulHex).append("ULL) ^ kn_vm_tbl_salt);\n")
                    .append("        uintptr_t haddr = anchor + (((uintptr_t)kn_vm_rel[op]) ^ mask);\n")
                    .append("        kn_vm_handler_fn fn = kn_addr_vm_fn(haddr);\n")
                    .append("        fn(&f, w0);\n")
                    .append("        if (f.has_exc || (*env)->ExceptionCheck(env)) {\n")
                    .append("            kn_vm_dispatch_exc(&f, &md, f.cur_pc);\n")
                    .append("            if (f.halted) break;\n")
                    .append("            continue;\n")
                    .append("        }\n")
                    .append("        if (!f.jumped) {\n")
                    .append("            f.rk = kn_rotl32(f.rk ^ w0_ct ^ f.method_salt, ").append(this.meta.vmRkRot())
                    .append("u) + ((uint32_t)kn_rt_shares[f.cur_pc & 63u] & 0xFFFFu);\n")
                    .append("        }\n")
                    .append("    }\n")
                    .append("    return f.ret_val;\n")
                    .append("}\n\n");

            return out.toString();
        }

        private static String handlerName(VmOp op, int alias) {
            if (op.aliases <= 1) {
                return "kn_vm_h_" + op.name().toLowerCase();
            }
            return "kn_vm_h_" + op.name().toLowerCase() + "_" + alias;
        }

        private static String unpack(int alias, String nA, String nB, String nC) {
            int shA = alias == 0 ? 8 : (alias == 1 ? 16 : 24);
            int shB = alias == 0 ? 16 : (alias == 1 ? 24 : 8);
            int shC = alias == 0 ? 24 : (alias == 1 ? 8 : 16);
            StringBuilder sb = new StringBuilder();
            sb.append("uint32_t ").append(nA).append(" = (w0 >> ").append(shA).append(") & 0xFFu");
            if (nB != null) sb.append(", ").append(nB).append(" = (w0 >> ").append(shB).append(") & 0xFFu");
            if (nC != null) sb.append(", ").append(nC).append(" = (w0 >> ").append(shC).append(") & 0xFFu");
            sb.append(';');
            return sb.toString();
        }

        private void emitVmHandlers(StringBuilder out, boolean stringObf) {
            for (int t = 0; t < 4; t++) {
                int bits = (t + 1) * 0x3F;
                out.append("static KN_VM_NOINLINE void kn_vm_h_trap_").append(t)
                        .append("(KnVmFrame *f, uint32_t w0) { (void)w0; f->noise ^= (uint32_t)kn_rt_shares[")
                        .append((t * 13 + 3) & 63).append("]; kn_poison_apply(").append(bits).append("u); f->halted = 1u; }\n");
            }
            out.append("static KN_VM_NOINLINE void kn_vm_h_nop(KnVmFrame *f, uint32_t w0) { (void)f; (void)w0; }\n");

            for (int al = 0; al < VmOp.MOV.aliases; al++) {
                out.append("static KN_VM_NOINLINE void ").append(handlerName(VmOp.MOV, al)).append("(KnVmFrame *f, uint32_t w0) {\n")
                        .append("    ").append(unpack(al, "d", "s", "clr")).append('\n')
                        .append("    f->noise ^= (uint32_t)kn_rt_shares[").append((al * 7 + 1) & 63).append("];\n")
                        .append("    if (f->is_ref[s]) { f->regs[d].l = f->regs[s].l; f->is_ref[d] = 1u; }\n")
                        .append("    else { kn_vm_set_raw(f, d, kn_vm_get_raw(f, s)); }\n")
                        .append("    if (clr && d + 1u < f->reg_count) f->is_ref[d + 1u] = 0u;\n")
                        .append("}\n");
            }

            out.append("static KN_VM_NOINLINE void kn_vm_h_load_null(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t d = (w0 >> 8) & 0xFFu; f->regs[d].l = NULL; f->is_ref[d] = 1u;\n")
                    .append("}\n");

            for (int al = 0; al < VmOp.LOAD_I32.aliases; al++) {
                out.append("static KN_VM_NOINLINE void ").append(handlerName(VmOp.LOAD_I32, al)).append("(KnVmFrame *f, uint32_t w0) {\n")
                        .append("    ").append(unpack(al, "d", null, null)).append('\n')
                        .append("    f->noise ^= (uint32_t)kn_rt_shares[").append((al * 11 + 2) & 63).append("];\n")
                        .append("    kn_vm_set_i(f, d, (jint)kn_vm_fetch(f));\n")
                        .append("}\n");
            }

            for (int al = 0; al < VmOp.LOAD_I64.aliases; al++) {
                out.append("static KN_VM_NOINLINE void ").append(handlerName(VmOp.LOAD_I64, al)).append("(KnVmFrame *f, uint32_t w0) {\n")
                        .append("    ").append(unpack(al, "d", null, null)).append('\n')
                        .append("    f->noise ^= (uint32_t)kn_rt_shares[").append((al * 11 + 5) & 63).append("];\n")
                        .append("    uint64_t lo = (uint64_t)kn_vm_fetch(f), hi = (uint64_t)kn_vm_fetch(f);\n")
                        .append("    kn_vm_set_j(f, d, (jlong)(lo | (hi << 32)));\n")
                        .append("}\n");
            }

            out.append("static KN_VM_NOINLINE void kn_vm_h_load_f32(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t d = (w0 >> 8) & 0xFFu; kn_vm_set_f(f, d, kn_f(kn_vm_fetch(f)));\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_load_f64(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t d = (w0 >> 8) & 0xFFu;\n")
                    .append("    uint64_t lo = (uint64_t)kn_vm_fetch(f), hi = (uint64_t)kn_vm_fetch(f);\n")
                    .append("    kn_vm_set_d(f, d, kn_d(lo | (hi << 32)));\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_load_str(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t d = (w0 >> 8) & 0xFFu, sid = kn_vm_fetch(f);\n")
                    .append("    KnVmStr s = kn_vm_strs[sid];\n");
            if (stringObf) {
                out.append("    f->regs[d].l = (s.len == 0u) ? kn_intern(f->env, (*f->env)->NewString(f->env, kn_vm_str_chars, 0)) : kn_str_dec(f->env, kn_vm_str_chars + s.off, (jsize)s.len, s.key_masked, 1);\n");
            } else {
                out.append("    f->regs[d].l = kn_intern(f->env, (*f->env)->NewString(f->env, kn_vm_str_chars + s.off, (jsize)s.len));\n");
            }
            out.append("    f->is_ref[d] = 1u; f->allocs++;\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_load_cls(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t d = (w0 >> 8) & 0xFFu, prim = (w0 >> 16) & 0xFFu;\n")
                    .append("    uint32_t cslot = kn_vm_fetch(f), cname = kn_vm_fetch(f);\n")
                    .append("    if (prim == 0u) {\n")
                    .append("        f->regs[d].l = kn_cls(f->env, cslot, cname);\n")
                    .append("    } else {\n")
                    .append("        uint32_t fslot = kn_vm_fetch(f), fname = kn_vm_fetch(f), fdesc = kn_vm_fetch(f);\n")
                    .append("        jclass w = kn_cls(f->env, cslot, cname);\n")
                    .append("        if (w != NULL) {\n")
                    .append("            jfieldID fid = kn_fid(f->env, fslot, w, fname, fdesc, 1);\n")
                    .append("            if (fid != NULL) f->regs[d].l = (*f->env)->GetStaticObjectField(f->env, w, fid);\n")
                    .append("            kn_cls_rel(f->env, cslot, w);\n")
                    .append("        }\n")
                    .append("    }\n")
                    .append("    f->is_ref[d] = 1u; f->allocs++;\n")
                    .append("}\n");

            for (int al = 0; al < VmOp.ADD_I.aliases; al++) {
                out.append("static KN_VM_NOINLINE KN_OBF_ATTR void ").append(handlerName(VmOp.ADD_I, al)).append("(KnVmFrame *f, uint32_t w0) {\n")
                        .append("    ").append(unpack(al, "d", "a", "b")).append('\n')
                        .append("    uint32_t ea = (uint32_t)(uint64_t)f->regs[a].j, ka = (uint32_t)f->reg_k[a];\n")
                        .append("    uint32_t eb = (uint32_t)(uint64_t)f->regs[b].j, kb = (uint32_t)f->reg_k[b];\n");
                if (al == 0) {
                    out.append("    uint64_t nk = kn_vm_next_key(f, d);\n")
                            .append("    uint32_t er = kn_wb_enc_add32(ea, ka, eb, kb, (uint32_t)nk);\n")
                            .append("    kn_vm_store_enc_i(f, d, er, nk);\n");
                } else if (al == 1) {
                    out.append("    uint64_t nk = kn_vm_next_key(f, d ^ 3u);\n")
                            .append("    uint32_t er = kn_wb_enc_add32(eb, kb, ea, ka, (uint32_t)nk);\n")
                            .append("    kn_vm_store_enc_i(f, d, er, nk);\n");
                } else {
                    out.append("    uint32_t km = (uint32_t)kn_vm_next_key(f, a);\n")
                            .append("    uint32_t m = (uint32_t)f->sacc;\n")
                            .append("    uint32_t em = m ^ km;\n")
                            .append("    uint32_t k1 = (uint32_t)kn_vm_next_key(f, b);\n")
                            .append("    uint32_t t1 = kn_wb_enc_add32(ea, ka, em, km, k1);\n")
                            .append("    uint32_t k2 = (uint32_t)kn_vm_next_key(f, d ^ 5u);\n")
                            .append("    uint32_t t2 = kn_wb_enc_add32(t1, k1, eb, kb, k2);\n")
                            .append("    uint64_t nk = kn_vm_next_key(f, d);\n")
                            .append("    uint32_t er = kn_wb_enc_sub32(t2, k2, em, km, (uint32_t)nk);\n")
                            .append("    kn_vm_store_enc_i(f, d, er, nk);\n");
                }
                out.append("}\n");
            }
            for (int al = 0; al < VmOp.SUB_I.aliases; al++) {
                out.append("static KN_VM_NOINLINE KN_OBF_ATTR void ").append(handlerName(VmOp.SUB_I, al)).append("(KnVmFrame *f, uint32_t w0) {\n")
                        .append("    ").append(unpack(al, "d", "a", "b")).append('\n')
                        .append("    uint32_t ea = (uint32_t)(uint64_t)f->regs[a].j, ka = (uint32_t)f->reg_k[a];\n")
                        .append("    uint32_t eb = (uint32_t)(uint64_t)f->regs[b].j, kb = (uint32_t)f->reg_k[b];\n");
                if (al == 0) {
                    out.append("    uint64_t nk = kn_vm_next_key(f, d);\n")
                            .append("    uint32_t er = kn_wb_enc_sub32(ea, ka, eb, kb, (uint32_t)nk);\n")
                            .append("    kn_vm_store_enc_i(f, d, er, nk);\n");
                } else if (al == 1) {
                    out.append("    uint32_t km = (uint32_t)kn_vm_next_key(f, a);\n")
                            .append("    uint32_t m = (uint32_t)f->sacc;\n")
                            .append("    uint32_t em = m ^ km;\n")
                            .append("    uint32_t k1 = (uint32_t)kn_vm_next_key(f, b);\n")
                            .append("    uint32_t t1 = kn_wb_enc_sub32(ea, ka, em, km, k1);\n")
                            .append("    uint32_t k2 = (uint32_t)kn_vm_next_key(f, d ^ 7u);\n")
                            .append("    uint32_t t2 = kn_wb_enc_sub32(eb, kb, em, km, k2);\n")
                            .append("    uint64_t nk = kn_vm_next_key(f, d);\n")
                            .append("    uint32_t er = kn_wb_enc_sub32(t1, k1, t2, k2, (uint32_t)nk);\n")
                            .append("    kn_vm_store_enc_i(f, d, er, nk);\n");
                } else {
                    out.append("    uint32_t km = (uint32_t)kn_vm_next_key(f, a);\n")
                            .append("    uint32_t m = (uint32_t)f->sacc;\n")
                            .append("    uint32_t em = m ^ km;\n")
                            .append("    uint32_t k1 = (uint32_t)kn_vm_next_key(f, b);\n")
                            .append("    uint32_t t1 = kn_wb_enc_add32(ea, ka, em, km, k1);\n")
                            .append("    uint32_t k2 = (uint32_t)kn_vm_next_key(f, d ^ 9u);\n")
                            .append("    uint32_t t2 = kn_wb_enc_add32(eb, kb, em, km, k2);\n")
                            .append("    uint64_t nk = kn_vm_next_key(f, d);\n")
                            .append("    uint32_t er = kn_wb_enc_sub32(t1, k1, t2, k2, (uint32_t)nk);\n")
                            .append("    kn_vm_store_enc_i(f, d, er, nk);\n");
                }
                out.append("}\n");
            }
            for (int al = 0; al < VmOp.MUL_I.aliases; al++) {
                String expr = switch (al) {
                    case 1 -> "kn_mba2_mul32(va, vb, (f->cur_pc + 7u) & 63u)";
                    case 2 -> "kn_wb_add32(kn_mba_mul32(va, vb, (f->cur_pc + 29u) & 63u), 0u)";
                    default -> "kn_mba_mul32(va, vb, f->cur_pc & 63u)";
                };
                out.append("static KN_VM_NOINLINE KN_OBF_ATTR void ").append(handlerName(VmOp.MUL_I, al)).append("(KnVmFrame *f, uint32_t w0) {\n")
                        .append("    ").append(unpack(al, "d", "a", "b")).append('\n')
                        .append("    uint32_t va = (uint32_t)kn_vm_get_i(f, a), vb = (uint32_t)kn_vm_get_i(f, b);\n")
                        .append("    kn_vm_set_i(f, d, (jint)").append(expr).append(");\n")
                        .append("}\n");
            }

            out.append("static KN_VM_NOINLINE void kn_vm_h_div_i(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t d = (w0 >> 8) & 0xFFu, a = (w0 >> 16) & 0xFFu, b = (w0 >> 24) & 0xFFu;\n")
                    .append("    jint va = kn_vm_get_i(f, a), vb = kn_vm_get_i(f, b);\n")
                    .append("    if (vb == 0) { kn_throw_id(f->env, ").append(this.arithSlot).append("u, ").append(this.arithNameId).append("u, ").append(this.divZeroMsgId).append("u); f->has_exc = 1u; return; }\n")
                    .append("    kn_vm_set_i(f, d, (va == INT32_MIN && vb == -1) ? INT32_MIN : (va / vb));\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_rem_i(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t d = (w0 >> 8) & 0xFFu, a = (w0 >> 16) & 0xFFu, b = (w0 >> 24) & 0xFFu;\n")
                    .append("    jint va = kn_vm_get_i(f, a), vb = kn_vm_get_i(f, b);\n")
                    .append("    if (vb == 0) { kn_throw_id(f->env, ").append(this.arithSlot).append("u, ").append(this.arithNameId).append("u, ").append(this.divZeroMsgId).append("u); f->has_exc = 1u; return; }\n")
                    .append("    kn_vm_set_i(f, d, (va == INT32_MIN && vb == -1) ? 0 : (va % vb));\n")
                    .append("}\n");

            for (int al = 0; al < VmOp.NEG_I.aliases; al++) {
                String expr = al == 0 ? "kn_mba_neg32(va, f->cur_pc & 63u)" : "kn_wb_sub32(0u, va)";
                out.append("static KN_VM_NOINLINE void ").append(handlerName(VmOp.NEG_I, al)).append("(KnVmFrame *f, uint32_t w0) {\n")
                        .append("    ").append(unpack(al, "d", "a", null)).append('\n')
                        .append("    uint32_t va = (uint32_t)kn_vm_get_i(f, a);\n")
                        .append("    kn_vm_set_i(f, d, (jint)").append(expr).append(");\n")
                        .append("}\n");
            }
            for (int al = 0; al < VmOp.SHL_I.aliases; al++) {
                out.append("static KN_VM_NOINLINE void ").append(handlerName(VmOp.SHL_I, al)).append("(KnVmFrame *f, uint32_t w0) {\n")
                        .append("    ").append(unpack(al, "d", "a", "b")).append('\n')
                        .append("    f->noise ^= (uint32_t)kn_rt_shares[").append((al * 9 + 14) & 63).append("];\n")
                        .append("    kn_vm_set_i(f, d, (jint)((uint32_t)kn_vm_get_i(f, a) << ((uint32_t)kn_vm_get_i(f, b) & 31u)));\n")
                        .append("}\n");
            }
            for (int al = 0; al < VmOp.SHR_I.aliases; al++) {
                out.append("static KN_VM_NOINLINE void ").append(handlerName(VmOp.SHR_I, al)).append("(KnVmFrame *f, uint32_t w0) {\n")
                        .append("    ").append(unpack(al, "d", "a", "b")).append('\n')
                        .append("    f->noise ^= (uint32_t)kn_rt_shares[").append((al * 9 + 16) & 63).append("];\n")
                        .append("    kn_vm_set_i(f, d, kn_vm_get_i(f, a) >> (kn_vm_get_i(f, b) & 31));\n")
                        .append("}\n");
            }
            for (int al = 0; al < VmOp.USHR_I.aliases; al++) {
                out.append("static KN_VM_NOINLINE void ").append(handlerName(VmOp.USHR_I, al)).append("(KnVmFrame *f, uint32_t w0) {\n")
                        .append("    ").append(unpack(al, "d", "a", "b")).append('\n')
                        .append("    f->noise ^= (uint32_t)kn_rt_shares[").append((al * 9 + 18) & 63).append("];\n")
                        .append("    kn_vm_set_i(f, d, (jint)((uint32_t)kn_vm_get_i(f, a) >> ((uint32_t)kn_vm_get_i(f, b) & 31u)));\n")
                        .append("}\n");
            }
            for (int al = 0; al < VmOp.AND_I.aliases; al++) {
                out.append("static KN_VM_NOINLINE KN_OBF_ATTR void ").append(handlerName(VmOp.AND_I, al)).append("(KnVmFrame *f, uint32_t w0) {\n")
                        .append("    ").append(unpack(al, "d", "a", "b")).append('\n')
                        .append("    uint32_t ea = (uint32_t)(uint64_t)f->regs[a].j, ka = (uint32_t)f->reg_k[a];\n")
                        .append("    uint32_t eb = (uint32_t)(uint64_t)f->regs[b].j, kb = (uint32_t)f->reg_k[b];\n")
                        .append("    uint64_t nk = kn_vm_next_key(f, d ^ ").append(al * 5 + 1).append("u);\n")
                        .append("    uint32_t er = ").append(al == 0 ? "kn_wb_enc_and32(ea, ka, eb, kb, (uint32_t)nk)" : "kn_wb_enc_and32(eb, kb, ea, ka, (uint32_t)nk)").append(";\n")
                        .append("    kn_vm_store_enc_i(f, d, er, nk);\n")
                        .append("}\n");
            }
            for (int al = 0; al < VmOp.OR_I.aliases; al++) {
                out.append("static KN_VM_NOINLINE KN_OBF_ATTR void ").append(handlerName(VmOp.OR_I, al)).append("(KnVmFrame *f, uint32_t w0) {\n")
                        .append("    ").append(unpack(al, "d", "a", "b")).append('\n')
                        .append("    uint32_t ea = (uint32_t)(uint64_t)f->regs[a].j, ka = (uint32_t)f->reg_k[a];\n")
                        .append("    uint32_t eb = (uint32_t)(uint64_t)f->regs[b].j, kb = (uint32_t)f->reg_k[b];\n")
                        .append("    uint64_t nk = kn_vm_next_key(f, d ^ ").append(al * 7 + 2).append("u);\n")
                        .append("    uint32_t er = ").append(al == 0 ? "kn_wb_enc_or32(ea, ka, eb, kb, (uint32_t)nk)" : "kn_wb_enc_or32(eb, kb, ea, ka, (uint32_t)nk)").append(";\n")
                        .append("    kn_vm_store_enc_i(f, d, er, nk);\n")
                        .append("}\n");
            }
            for (int al = 0; al < VmOp.XOR_I.aliases; al++) {
                out.append("static KN_VM_NOINLINE KN_OBF_ATTR void ").append(handlerName(VmOp.XOR_I, al)).append("(KnVmFrame *f, uint32_t w0) {\n")
                        .append("    ").append(unpack(al, "d", "a", "b")).append('\n')
                        .append("    uint32_t ea = (uint32_t)(uint64_t)f->regs[a].j, ka = (uint32_t)f->reg_k[a];\n")
                        .append("    uint32_t eb = (uint32_t)(uint64_t)f->regs[b].j, kb = (uint32_t)f->reg_k[b];\n");
                if (al == 0) {
                    out.append("    uint64_t nk = kn_vm_next_key(f, d);\n")
                            .append("    uint32_t er = kn_wb_enc_xor32(ea, ka, eb, kb, (uint32_t)nk);\n")
                            .append("    kn_vm_store_enc_i(f, d, er, nk);\n");
                } else if (al == 1) {
                    out.append("    uint64_t nk = kn_vm_next_key(f, d ^ 11u);\n")
                            .append("    uint32_t er = kn_wb_enc_xor32(eb, kb, ea, ka, (uint32_t)nk);\n")
                            .append("    kn_vm_store_enc_i(f, d, er, nk);\n");
                } else {
                    out.append("    uint32_t km = (uint32_t)kn_vm_next_key(f, a);\n")
                            .append("    uint32_t m = (uint32_t)f->sacc;\n")
                            .append("    uint32_t em = m ^ km;\n")
                            .append("    uint32_t k1 = (uint32_t)kn_vm_next_key(f, b);\n")
                            .append("    uint32_t t1 = kn_wb_enc_xor32(ea, ka, em, km, k1);\n")
                            .append("    uint32_t k2 = (uint32_t)kn_vm_next_key(f, d ^ 13u);\n")
                            .append("    uint32_t t2 = kn_wb_enc_xor32(eb, kb, em, km, k2);\n")
                            .append("    uint64_t nk = kn_vm_next_key(f, d);\n")
                            .append("    uint32_t er = kn_wb_enc_xor32(t1, k1, t2, k2, (uint32_t)nk);\n")
                            .append("    kn_vm_store_enc_i(f, d, er, nk);\n");
                }
                out.append("}\n");
            }
            for (int al = 0; al < VmOp.IINC.aliases; al++) {
                out.append("static KN_VM_NOINLINE void ").append(handlerName(VmOp.IINC, al)).append("(KnVmFrame *f, uint32_t w0) {\n")
                        .append("    ").append(unpack(al, "d", null, null)).append('\n')
                        .append("    uint32_t inc = kn_vm_fetch(f);\n")
                        .append("    uint32_t ed = (uint32_t)(uint64_t)f->regs[d].j, kd = (uint32_t)f->reg_k[d];\n")
                        .append("    uint32_t ki = (uint32_t)kn_vm_next_key(f, d ^ ").append(al * 3 + 17).append("u);\n")
                        .append("    uint64_t nk = kn_vm_next_key(f, d);\n")
                        .append("    uint32_t er = kn_wb_enc_add32(ed, kd, inc ^ ki, ki, (uint32_t)nk);\n")
                        .append("    kn_vm_store_enc_i(f, d, er, nk);\n")
                        .append("}\n");
            }
            for (int al = 0; al < VmOp.ADD_L.aliases; al++) {
                out.append("static KN_VM_NOINLINE KN_OBF_ATTR void ").append(handlerName(VmOp.ADD_L, al)).append("(KnVmFrame *f, uint32_t w0) {\n")
                        .append("    ").append(unpack(al, "d", "a", "b")).append('\n')
                        .append("    uint64_t ea = (uint64_t)f->regs[a].j, ka = f->reg_k[a];\n")
                        .append("    uint64_t eb = (uint64_t)f->regs[b].j, kb = f->reg_k[b];\n")
                        .append("    uint64_t nk = kn_vm_next_key(f, d ^ ").append(al * 5 + 3).append("u);\n")
                        .append("    uint64_t er = ").append(al == 0 ? "kn_wb_enc_add64(ea, ka, eb, kb, nk)" : "kn_wb_enc_add64(eb, kb, ea, ka, nk)").append(";\n")
                        .append("    kn_vm_store_enc_j(f, d, er, nk);\n")
                        .append("}\n");
            }
            for (int al = 0; al < VmOp.SUB_L.aliases; al++) {
                out.append("static KN_VM_NOINLINE KN_OBF_ATTR void ").append(handlerName(VmOp.SUB_L, al)).append("(KnVmFrame *f, uint32_t w0) {\n")
                        .append("    ").append(unpack(al, "d", "a", "b")).append('\n')
                        .append("    uint64_t ea = (uint64_t)f->regs[a].j, ka = f->reg_k[a];\n")
                        .append("    uint64_t eb = (uint64_t)f->regs[b].j, kb = f->reg_k[b];\n");
                if (al == 0) {
                    out.append("    uint64_t nk = kn_vm_next_key(f, d);\n")
                            .append("    uint64_t er = kn_wb_enc_sub64(ea, ka, eb, kb, nk);\n")
                            .append("    kn_vm_store_enc_j(f, d, er, nk);\n");
                } else {
                    out.append("    uint64_t km = kn_vm_next_key(f, a);\n")
                            .append("    uint64_t m = f->sacc, em = m ^ km;\n")
                            .append("    uint64_t k1 = kn_vm_next_key(f, b);\n")
                            .append("    uint64_t t1 = kn_wb_enc_add64(ea, ka, em, km, k1);\n")
                            .append("    uint64_t k2 = kn_vm_next_key(f, d ^ 19u);\n")
                            .append("    uint64_t t2 = kn_wb_enc_add64(eb, kb, em, km, k2);\n")
                            .append("    uint64_t nk = kn_vm_next_key(f, d);\n")
                            .append("    uint64_t er = kn_wb_enc_sub64(t1, k1, t2, k2, nk);\n")
                            .append("    kn_vm_store_enc_j(f, d, er, nk);\n");
                }
                out.append("}\n");
            }
            for (int al = 0; al < VmOp.MUL_L.aliases; al++) {
                out.append("static KN_VM_NOINLINE void ").append(handlerName(VmOp.MUL_L, al)).append("(KnVmFrame *f, uint32_t w0) {\n")
                        .append("    ").append(unpack(al, "d", "a", "b")).append('\n')
                        .append("    uint64_t va = (uint64_t)kn_vm_get_j(f, a), vb = (uint64_t)kn_vm_get_j(f, b);\n");
                if (al == 0) {
                    out.append("    kn_vm_set_j(f, d, (jlong)(va * vb));\n");
                } else {
                    out.append("    uint64_t r1 = kn_rt_shares[f->cur_pc & 63u], r2 = kn_rt_shares[(f->cur_pc + 17u) & 63u];\n")
                            .append("    uint64_t xp = kn_bar64(va + r1), yp = kn_bar64(vb + r2);\n")
                            .append("    kn_vm_set_j(f, d, (jlong)(xp * yp - xp * r2 - r1 * yp + r1 * r2));\n");
                }
                out.append("}\n");
            }

            out.append("static KN_VM_NOINLINE void kn_vm_h_div_l(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t d = (w0 >> 8) & 0xFFu, a = (w0 >> 16) & 0xFFu, b = (w0 >> 24) & 0xFFu;\n")
                    .append("    jlong va = kn_vm_get_j(f, a), vb = kn_vm_get_j(f, b);\n")
                    .append("    if (vb == 0LL) { kn_throw_id(f->env, ").append(this.arithSlot).append("u, ").append(this.arithNameId).append("u, ").append(this.divZeroMsgId).append("u); f->has_exc = 1u; return; }\n")
                    .append("    kn_vm_set_j(f, d, (va == INT64_MIN && vb == -1LL) ? INT64_MIN : (va / vb));\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_rem_l(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t d = (w0 >> 8) & 0xFFu, a = (w0 >> 16) & 0xFFu, b = (w0 >> 24) & 0xFFu;\n")
                    .append("    jlong va = kn_vm_get_j(f, a), vb = kn_vm_get_j(f, b);\n")
                    .append("    if (vb == 0LL) { kn_throw_id(f->env, ").append(this.arithSlot).append("u, ").append(this.arithNameId).append("u, ").append(this.divZeroMsgId).append("u); f->has_exc = 1u; return; }\n")
                    .append("    kn_vm_set_j(f, d, (va == INT64_MIN && vb == -1LL) ? 0LL : (va % vb));\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_neg_l(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t d = (w0 >> 8) & 0xFFu, a = (w0 >> 16) & 0xFFu;\n")
                    .append("    kn_vm_set_j(f, d, (jlong)kn_mba_sub64(0ULL, (uint64_t)kn_vm_get_j(f, a), f->cur_pc & 63u));\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_shl_l(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t d = (w0 >> 8) & 0xFFu, a = (w0 >> 16) & 0xFFu, b = (w0 >> 24) & 0xFFu;\n")
                    .append("    kn_vm_set_j(f, d, (jlong)((uint64_t)kn_vm_get_j(f, a) << ((uint32_t)kn_vm_get_i(f, b) & 63u)));\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_shr_l(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t d = (w0 >> 8) & 0xFFu, a = (w0 >> 16) & 0xFFu, b = (w0 >> 24) & 0xFFu;\n")
                    .append("    kn_vm_set_j(f, d, kn_vm_get_j(f, a) >> (kn_vm_get_i(f, b) & 63));\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_ushr_l(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t d = (w0 >> 8) & 0xFFu, a = (w0 >> 16) & 0xFFu, b = (w0 >> 24) & 0xFFu;\n")
                    .append("    kn_vm_set_j(f, d, (jlong)((uint64_t)kn_vm_get_j(f, a) >> ((uint32_t)kn_vm_get_i(f, b) & 63u)));\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_and_l(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t d = (w0 >> 8) & 0xFFu, a = (w0 >> 16) & 0xFFu, b = (w0 >> 24) & 0xFFu;\n")
                    .append("    uint64_t ea = (uint64_t)f->regs[a].j, ka = f->reg_k[a], eb = (uint64_t)f->regs[b].j, kb = f->reg_k[b];\n")
                    .append("    uint64_t nk = kn_vm_next_key(f, d);\n")
                    .append("    kn_vm_store_enc_j(f, d, kn_wb_enc_and64(ea, ka, eb, kb, nk), nk);\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_or_l(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t d = (w0 >> 8) & 0xFFu, a = (w0 >> 16) & 0xFFu, b = (w0 >> 24) & 0xFFu;\n")
                    .append("    uint64_t ea = (uint64_t)f->regs[a].j, ka = f->reg_k[a], eb = (uint64_t)f->regs[b].j, kb = f->reg_k[b];\n")
                    .append("    uint64_t nk = kn_vm_next_key(f, d);\n")
                    .append("    kn_vm_store_enc_j(f, d, kn_wb_enc_or64(ea, ka, eb, kb, nk), nk);\n")
                    .append("}\n");

            for (int al = 0; al < VmOp.XOR_L.aliases; al++) {
                out.append("static KN_VM_NOINLINE KN_OBF_ATTR void ").append(handlerName(VmOp.XOR_L, al)).append("(KnVmFrame *f, uint32_t w0) {\n")
                        .append("    ").append(unpack(al, "d", "a", "b")).append('\n')
                        .append("    uint64_t ea = (uint64_t)f->regs[a].j, ka = f->reg_k[a];\n")
                        .append("    uint64_t eb = (uint64_t)f->regs[b].j, kb = f->reg_k[b];\n")
                        .append("    uint64_t nk = kn_vm_next_key(f, d ^ ").append(al * 7 + 5).append("u);\n")
                        .append("    uint64_t er = ").append(al == 0 ? "kn_wb_enc_xor64(ea, ka, eb, kb, nk)" : "kn_wb_enc_xor64(eb, kb, ea, ka, nk)").append(";\n")
                        .append("    kn_vm_store_enc_j(f, d, er, nk);\n")
                        .append("}\n");
            }

            out.append("static KN_VM_NOINLINE void kn_vm_h_lcmp(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t d = (w0 >> 8) & 0xFFu, a = (w0 >> 16) & 0xFFu, b = (w0 >> 24) & 0xFFu;\n")
                    .append("    jlong va = kn_vm_get_j(f, a), vb = kn_vm_get_j(f, b);\n")
                    .append("    kn_vm_set_i(f, d, (va > vb) ? 1 : ((va < vb) ? -1 : 0));\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_add_f(KnVmFrame *f, uint32_t w0) { uint32_t d=(w0>>8)&0xFFu,a=(w0>>16)&0xFFu,b=(w0>>24)&0xFFu; kn_vm_set_f(f, d, kn_vm_get_f(f, a) + kn_vm_get_f(f, b)); }\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_sub_f(KnVmFrame *f, uint32_t w0) { uint32_t d=(w0>>8)&0xFFu,a=(w0>>16)&0xFFu,b=(w0>>24)&0xFFu; kn_vm_set_f(f, d, kn_vm_get_f(f, a) - kn_vm_get_f(f, b)); }\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_mul_f(KnVmFrame *f, uint32_t w0) { uint32_t d=(w0>>8)&0xFFu,a=(w0>>16)&0xFFu,b=(w0>>24)&0xFFu; kn_vm_set_f(f, d, kn_vm_get_f(f, a) * kn_vm_get_f(f, b)); }\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_div_f(KnVmFrame *f, uint32_t w0) { uint32_t d=(w0>>8)&0xFFu,a=(w0>>16)&0xFFu,b=(w0>>24)&0xFFu; kn_vm_set_f(f, d, kn_vm_get_f(f, a) / kn_vm_get_f(f, b)); }\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_rem_f(KnVmFrame *f, uint32_t w0) { uint32_t d=(w0>>8)&0xFFu,a=(w0>>16)&0xFFu,b=(w0>>24)&0xFFu; kn_vm_set_f(f, d, fmodf(kn_vm_get_f(f, a), kn_vm_get_f(f, b))); }\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_neg_f(KnVmFrame *f, uint32_t w0) { uint32_t d=(w0>>8)&0xFFu,a=(w0>>16)&0xFFu; kn_vm_set_f(f, d, -kn_vm_get_f(f, a)); }\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_fcmp(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t d=(w0>>8)&0xFFu, a=(w0>>16)&0xFFu, b=(w0>>24)&0xFFu; uint32_t nan_hi = kn_vm_fetch(f);\n")
                    .append("    jfloat va = kn_vm_get_f(f, a), vb = kn_vm_get_f(f, b);\n")
                    .append("    kn_vm_set_i(f, d, (va > vb) ? 1 : ((va < vb) ? -1 : ((va == vb) ? 0 : (nan_hi ? 1 : -1))));\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_add_d(KnVmFrame *f, uint32_t w0) { uint32_t d=(w0>>8)&0xFFu,a=(w0>>16)&0xFFu,b=(w0>>24)&0xFFu; kn_vm_set_d(f, d, kn_vm_get_d(f, a) + kn_vm_get_d(f, b)); }\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_sub_d(KnVmFrame *f, uint32_t w0) { uint32_t d=(w0>>8)&0xFFu,a=(w0>>16)&0xFFu,b=(w0>>24)&0xFFu; kn_vm_set_d(f, d, kn_vm_get_d(f, a) - kn_vm_get_d(f, b)); }\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_mul_d(KnVmFrame *f, uint32_t w0) { uint32_t d=(w0>>8)&0xFFu,a=(w0>>16)&0xFFu,b=(w0>>24)&0xFFu; kn_vm_set_d(f, d, kn_vm_get_d(f, a) * kn_vm_get_d(f, b)); }\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_div_d(KnVmFrame *f, uint32_t w0) { uint32_t d=(w0>>8)&0xFFu,a=(w0>>16)&0xFFu,b=(w0>>24)&0xFFu; kn_vm_set_d(f, d, kn_vm_get_d(f, a) / kn_vm_get_d(f, b)); }\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_rem_d(KnVmFrame *f, uint32_t w0) { uint32_t d=(w0>>8)&0xFFu,a=(w0>>16)&0xFFu,b=(w0>>24)&0xFFu; kn_vm_set_d(f, d, fmod(kn_vm_get_d(f, a), kn_vm_get_d(f, b))); }\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_neg_d(KnVmFrame *f, uint32_t w0) { uint32_t d=(w0>>8)&0xFFu,a=(w0>>16)&0xFFu; kn_vm_set_d(f, d, -kn_vm_get_d(f, a)); }\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_dcmp(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t d=(w0>>8)&0xFFu, a=(w0>>16)&0xFFu, b=(w0>>24)&0xFFu; uint32_t nan_hi = kn_vm_fetch(f);\n")
                    .append("    jdouble va = kn_vm_get_d(f, a), vb = kn_vm_get_d(f, b);\n")
                    .append("    kn_vm_set_i(f, d, (va > vb) ? 1 : ((va < vb) ? -1 : ((va == vb) ? 0 : (nan_hi ? 1 : -1))));\n")
                    .append("}\n")
                    .append("static void kn_vm_do_cast(KnVmFrame *f, uint32_t d, uint32_t a, uint32_t sub) {\n")
                    .append("    switch (sub) {\n")
                    .append("        case 0u: kn_vm_set_j(f, d, (jlong)kn_vm_get_i(f, a)); break;\n")
                    .append("        case 1u: kn_vm_set_f(f, d, (jfloat)kn_vm_get_i(f, a)); break;\n")
                    .append("        case 2u: kn_vm_set_d(f, d, (jdouble)kn_vm_get_i(f, a)); break;\n")
                    .append("        case 3u: kn_vm_set_i(f, d, (jint)kn_vm_get_j(f, a)); break;\n")
                    .append("        case 4u: kn_vm_set_f(f, d, (jfloat)kn_vm_get_j(f, a)); break;\n")
                    .append("        case 5u: kn_vm_set_d(f, d, (jdouble)kn_vm_get_j(f, a)); break;\n")
                    .append("        case 6u: kn_vm_set_i(f, d, kn_f2i(kn_vm_get_f(f, a))); break;\n")
                    .append("        case 7u: kn_vm_set_j(f, d, kn_f2l(kn_vm_get_f(f, a))); break;\n")
                    .append("        case 8u: kn_vm_set_d(f, d, (jdouble)kn_vm_get_f(f, a)); break;\n")
                    .append("        case 9u: kn_vm_set_i(f, d, kn_d2i(kn_vm_get_d(f, a))); break;\n")
                    .append("        case 10u: kn_vm_set_j(f, d, kn_d2l(kn_vm_get_d(f, a))); break;\n")
                    .append("        case 11u: kn_vm_set_f(f, d, (jfloat)kn_vm_get_d(f, a)); break;\n")
                    .append("        case 12u: kn_vm_set_i(f, d, (jbyte)kn_vm_get_i(f, a)); break;\n")
                    .append("        case 13u: kn_vm_set_i(f, d, (jchar)kn_vm_get_i(f, a)); break;\n")
                    .append("        case 14u: kn_vm_set_i(f, d, (jshort)kn_vm_get_i(f, a)); break;\n")
                    .append("        default: break;\n")
                    .append("    }\n")
                    .append("}\n");

            for (int al = 0; al < VmOp.CAST_PRIM.aliases; al++) {
                out.append("static KN_VM_NOINLINE void ").append(handlerName(VmOp.CAST_PRIM, al)).append("(KnVmFrame *f, uint32_t w0) {\n")
                        .append("    ").append(unpack(al, "d", "a", "sub")).append('\n')
                        .append("    f->noise ^= (uint32_t)kn_rt_shares[").append((al * 13 + 21) & 63).append("];\n")
                        .append("    kn_vm_do_cast(f, d, a, sub);\n")
                        .append("}\n");
            }

            out.append("static KN_VM_NOINLINE void kn_vm_h_arr_len(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t d = (w0 >> 8) & 0xFFu, a = (w0 >> 16) & 0xFFu;\n")
                    .append("    if (f->regs[a].l == NULL) { kn_throw_id(f->env, ").append(this.npeSlot).append("u, ").append(this.npeNameId).append("u, 0xFFFFFFFFu); f->has_exc = 1u; return; }\n")
                    .append("    kn_vm_set_i(f, d, (*f->env)->GetArrayLength(f->env, (jarray)f->regs[a].l));\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_arr_new_prim(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t d = (w0 >> 8) & 0xFFu, a = (w0 >> 16) & 0xFFu, atype = (w0 >> 24) & 0xFFu;\n")
                    .append("    jint len = kn_vm_get_i(f, a);\n")
                    .append("    if (len < 0) { kn_throw_id(f->env, ").append(this.naseSlot).append("u, ").append(this.naseNameId).append("u, 0xFFFFFFFFu); f->has_exc = 1u; return; }\n")
                    .append("    JNIEnv *env = f->env;\n")
                    .append("    switch (atype) {\n")
                    .append("        case 4u: f->regs[d].l = (*env)->NewBooleanArray(env, len); break;\n")
                    .append("        case 5u: f->regs[d].l = (*env)->NewCharArray(env, len); break;\n")
                    .append("        case 6u: f->regs[d].l = (*env)->NewFloatArray(env, len); break;\n")
                    .append("        case 7u: f->regs[d].l = (*env)->NewDoubleArray(env, len); break;\n")
                    .append("        case 8u: f->regs[d].l = (*env)->NewByteArray(env, len); break;\n")
                    .append("        case 9u: f->regs[d].l = (*env)->NewShortArray(env, len); break;\n")
                    .append("        case 10u: f->regs[d].l = (*env)->NewIntArray(env, len); break;\n")
                    .append("        case 11u: f->regs[d].l = (*env)->NewLongArray(env, len); break;\n")
                    .append("        default: f->regs[d].l = NULL; break;\n")
                    .append("    }\n")
                    .append("    f->is_ref[d] = 1u; f->allocs++;\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_arr_new_obj(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t d = (w0 >> 8) & 0xFFu, a = (w0 >> 16) & 0xFFu;\n")
                    .append("    uint32_t cslot = kn_vm_fetch(f), cname = kn_vm_fetch(f);\n")
                    .append("    jint len = kn_vm_get_i(f, a);\n")
                    .append("    if (len < 0) { kn_throw_id(f->env, ").append(this.naseSlot).append("u, ").append(this.naseNameId).append("u, 0xFFFFFFFFu); f->has_exc = 1u; return; }\n")
                    .append("    jclass c = kn_cls(f->env, cslot, cname);\n")
                    .append("    if (c != NULL) { f->regs[d].l = (*f->env)->NewObjectArray(f->env, len, c, NULL); kn_cls_rel(f->env, cslot, c); f->is_ref[d] = 1u; f->allocs++; }\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_arr_load_prim(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t d = (w0 >> 8) & 0xFFu, a = (w0 >> 16) & 0xFFu, idxr = (w0 >> 24) & 0xFFu;\n")
                    .append("    uint32_t kind = kn_vm_fetch(f);\n")
                    .append("    jobject arr = f->regs[a].l; jint idx = kn_vm_get_i(f, idxr);\n")
                    .append("    if (arr == NULL) { kn_throw_id(f->env, ").append(this.npeSlot).append("u, ").append(this.npeNameId).append("u, 0xFFFFFFFFu); f->has_exc = 1u; return; }\n")
                    .append("    JNIEnv *env = f->env;\n")
                    .append("    switch (kind) {\n")
                    .append("        case 0u: { jint v=0; (*env)->GetIntArrayRegion(env, (jintArray)arr, idx, 1, &v); kn_vm_set_i(f, d, v); break; }\n")
                    .append("        case 1u: { jlong v=0; (*env)->GetLongArrayRegion(env, (jlongArray)arr, idx, 1, &v); kn_vm_set_j(f, d, v); break; }\n")
                    .append("        case 2u: { jfloat v=0; (*env)->GetFloatArrayRegion(env, (jfloatArray)arr, idx, 1, &v); kn_vm_set_f(f, d, v); break; }\n")
                    .append("        case 3u: { jdouble v=0; (*env)->GetDoubleArrayRegion(env, (jdoubleArray)arr, idx, 1, &v); kn_vm_set_d(f, d, v); break; }\n")
                    .append("        case 4u: kn_vm_set_i(f, d, kn_baload(env, arr, idx)); break;\n")
                    .append("        case 5u: { jchar v=0; (*env)->GetCharArrayRegion(env, (jcharArray)arr, idx, 1, &v); kn_vm_set_i(f, d, v); break; }\n")
                    .append("        case 6u: { jshort v=0; (*env)->GetShortArrayRegion(env, (jshortArray)arr, idx, 1, &v); kn_vm_set_i(f, d, v); break; }\n")
                    .append("        default: break;\n")
                    .append("    }\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_arr_load_obj(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t d = (w0 >> 8) & 0xFFu, a = (w0 >> 16) & 0xFFu, idxr = (w0 >> 24) & 0xFFu;\n")
                    .append("    jobject arr = f->regs[a].l; jint idx = kn_vm_get_i(f, idxr);\n")
                    .append("    if (arr == NULL) { kn_throw_id(f->env, ").append(this.npeSlot).append("u, ").append(this.npeNameId).append("u, 0xFFFFFFFFu); f->has_exc = 1u; return; }\n")
                    .append("    f->regs[d].l = (*f->env)->GetObjectArrayElement(f->env, (jobjectArray)arr, idx); f->is_ref[d] = 1u; f->allocs++;\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_arr_store_prim(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t a = (w0 >> 8) & 0xFFu, idxr = (w0 >> 16) & 0xFFu, vr = (w0 >> 24) & 0xFFu;\n")
                    .append("    uint32_t kind = kn_vm_fetch(f);\n")
                    .append("    jobject arr = f->regs[a].l; jint idx = kn_vm_get_i(f, idxr);\n")
                    .append("    if (arr == NULL) { kn_throw_id(f->env, ").append(this.npeSlot).append("u, ").append(this.npeNameId).append("u, 0xFFFFFFFFu); f->has_exc = 1u; return; }\n")
                    .append("    JNIEnv *env = f->env;\n")
                    .append("    switch (kind) {\n")
                    .append("        case 0u: { jint v=kn_vm_get_i(f, vr); (*env)->SetIntArrayRegion(env, (jintArray)arr, idx, 1, &v); break; }\n")
                    .append("        case 1u: { jlong v=kn_vm_get_j(f, vr); (*env)->SetLongArrayRegion(env, (jlongArray)arr, idx, 1, &v); break; }\n")
                    .append("        case 2u: { jfloat v=kn_vm_get_f(f, vr); (*env)->SetFloatArrayRegion(env, (jfloatArray)arr, idx, 1, &v); break; }\n")
                    .append("        case 3u: { jdouble v=kn_vm_get_d(f, vr); (*env)->SetDoubleArrayRegion(env, (jdoubleArray)arr, idx, 1, &v); break; }\n")
                    .append("        case 4u: kn_bastore(env, arr, idx, kn_vm_get_i(f, vr)); break;\n")
                    .append("        case 5u: { jchar v=(jchar)kn_vm_get_i(f, vr); (*env)->SetCharArrayRegion(env, (jcharArray)arr, idx, 1, &v); break; }\n")
                    .append("        case 6u: { jshort v=(jshort)kn_vm_get_i(f, vr); (*env)->SetShortArrayRegion(env, (jshortArray)arr, idx, 1, &v); break; }\n")
                    .append("        default: break;\n")
                    .append("    }\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_arr_store_obj(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t a = (w0 >> 8) & 0xFFu, idxr = (w0 >> 16) & 0xFFu, vr = (w0 >> 24) & 0xFFu;\n")
                    .append("    jobject arr = f->regs[a].l;\n")
                    .append("    if (arr == NULL) { kn_throw_id(f->env, ").append(this.npeSlot).append("u, ").append(this.npeNameId).append("u, 0xFFFFFFFFu); f->has_exc = 1u; return; }\n")
                    .append("    (*f->env)->SetObjectArrayElement(f->env, (jobjectArray)arr, kn_vm_get_i(f, idxr), f->regs[vr].l);\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_hoist_len(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t d = (w0 >> 8) & 0xFFu, hid = kn_vm_fetch(f);\n")
                    .append("    kn_vm_set_i(f, d, kn_hoist_len(hid));\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_hoist_load_i(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t d = (w0 >> 8) & 0xFFu, idxr = (w0 >> 16) & 0xFFu, hid = kn_vm_fetch(f);\n")
                    .append("    kn_vm_set_i(f, d, kn_hoist_i32(f->env, hid, kn_vm_get_i(f, idxr)));\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_hoist_load_b(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t d = (w0 >> 8) & 0xFFu, idxr = (w0 >> 16) & 0xFFu, hid = kn_vm_fetch(f);\n")
                    .append("    kn_vm_set_i(f, d, kn_hoist_i8(f->env, hid, kn_vm_get_i(f, idxr)));\n")
                    .append("}\n");

            for (int al = 0; al < VmOp.JMP.aliases; al++) {
                out.append("static KN_VM_NOINLINE void ").append(handlerName(VmOp.JMP, al)).append("(KnVmFrame *f, uint32_t w0) {\n")
                        .append("    ").append(unpack(al, "lim", null, null)).append('\n')
                        .append("    f->noise ^= (uint32_t)kn_rt_shares[").append((al * 11 + 25) & 63).append("];\n")
                        .append("    uint32_t target = kn_vm_fetch(f), drk = kn_vm_fetch(f);\n")
                        .append("    kn_vm_branch_to(f, target, drk, lim);\n")
                        .append("}\n");
            }
            for (int al = 0; al < VmOp.IF_Z_BR.aliases; al++) {
                out.append("static KN_VM_NOINLINE void ").append(handlerName(VmOp.IF_Z_BR, al)).append("(KnVmFrame *f, uint32_t w0) {\n")
                        .append("    ").append(unpack(al, "sub", "a", "lim")).append('\n')
                        .append("    f->noise ^= (uint32_t)kn_rt_shares[").append((al * 13 + 29) & 63).append("];\n")
                        .append("    uint32_t target = kn_vm_fetch(f), drk = kn_vm_fetch(f);\n")
                        .append("    if (kn_mba_cmp32(kn_vm_get_i(f, a), 0, (int)sub, (f->cur_pc + ").append(al * 7).append("u) & 63u)) kn_vm_branch_to(f, target, drk, lim);\n")
                        .append("}\n");
            }
            for (int al = 0; al < VmOp.ICMP_BR.aliases; al++) {
                out.append("static KN_VM_NOINLINE KN_OBF_ATTR void ").append(handlerName(VmOp.ICMP_BR, al)).append("(KnVmFrame *f, uint32_t w0) {\n")
                        .append("    ").append(unpack(al, "sub", "a", "b")).append('\n')
                        .append("    f->noise ^= (uint32_t)kn_rt_shares[").append((al * 13 + 33) & 63).append("];\n")
                        .append("    uint32_t target = kn_vm_fetch(f), drk = kn_vm_fetch(f), lim = kn_vm_fetch(f);\n")
                        .append("    if (kn_mba_cmp32(kn_vm_get_i(f, a), kn_vm_get_i(f, b), (int)sub, (f->cur_pc + ").append(al * 11).append("u) & 63u)) kn_vm_branch_to(f, target, drk, lim);\n")
                        .append("}\n");
            }

            out.append("static KN_VM_NOINLINE void kn_vm_h_acmp_br(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t neq = (w0 >> 8) & 0xFFu, a = (w0 >> 16) & 0xFFu, b = (w0 >> 24) & 0xFFu;\n")
                    .append("    uint32_t target = kn_vm_fetch(f), drk = kn_vm_fetch(f), lim = kn_vm_fetch(f);\n")
                    .append("    int eq = (*f->env)->IsSameObject(f->env, f->regs[a].l, f->regs[b].l) ? 1 : 0;\n")
                    .append("    if (neq ? !eq : eq) kn_vm_branch_to(f, target, drk, lim);\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_null_br(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t nonnull = (w0 >> 8) & 0xFFu, a = (w0 >> 16) & 0xFFu, lim = (w0 >> 24) & 0xFFu;\n")
                    .append("    uint32_t target = kn_vm_fetch(f), drk = kn_vm_fetch(f);\n")
                    .append("    int is_null = (f->regs[a].l == NULL);\n")
                    .append("    if (nonnull ? !is_null : is_null) kn_vm_branch_to(f, target, drk, lim);\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_switch_tbl(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t a = (w0 >> 8) & 0xFFu, lim = (w0 >> 16) & 0xFFu;\n")
                    .append("    jint minv = (jint)kn_vm_fetch(f);\n")
                    .append("    uint32_t count = kn_vm_fetch(f);\n")
                    .append("    uint32_t dflt_pc = kn_vm_fetch(f), dflt_drk = kn_vm_fetch(f);\n")
                    .append("    jint key = kn_vm_get_i(f, a);\n")
                    .append("    uint32_t chosen_pc = dflt_pc, chosen_drk = dflt_drk;\n")
                    .append("    for (uint32_t i = 0; i < count; i++) {\n")
                    .append("        uint32_t tpc = kn_vm_fetch(f), tdrk = kn_vm_fetch(f);\n")
                    .append("        if ((uint32_t)((uint32_t)key - (uint32_t)minv) == i) { chosen_pc = tpc; chosen_drk = tdrk; }\n")
                    .append("    }\n")
                    .append("    kn_vm_branch_to(f, chosen_pc, chosen_drk, lim);\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_switch_lkp(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t a = (w0 >> 8) & 0xFFu, lim = (w0 >> 16) & 0xFFu;\n")
                    .append("    uint32_t count = kn_vm_fetch(f);\n")
                    .append("    uint32_t dflt_pc = kn_vm_fetch(f), dflt_drk = kn_vm_fetch(f);\n")
                    .append("    jint key = kn_vm_get_i(f, a);\n")
                    .append("    uint32_t chosen_pc = dflt_pc, chosen_drk = dflt_drk;\n")
                    .append("    for (uint32_t i = 0; i < count; i++) {\n")
                    .append("        jint k = (jint)kn_vm_fetch(f); uint32_t tpc = kn_vm_fetch(f), tdrk = kn_vm_fetch(f);\n")
                    .append("        if (key == k) { chosen_pc = tpc; chosen_drk = tdrk; }\n")
                    .append("    }\n")
                    .append("    kn_vm_branch_to(f, chosen_pc, chosen_drk, lim);\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_ret_prim(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t a = (w0 >> 8) & 0xFFu; f->ret_val.j = (jlong)kn_vm_get_raw(f, a); f->halted = 1u;\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_ret_ref(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t a = (w0 >> 8) & 0xFFu; f->ret_val.l = f->regs[a].l; f->halted = 1u;\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_ret_void(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    (void)w0; f->halted = 1u;\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_throw(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t a = (w0 >> 8) & 0xFFu;\n")
                    .append("    jthrowable ex = (jthrowable)f->regs[a].l;\n")
                    .append("    if (ex == NULL) { kn_throw_id(f->env, ").append(this.npeSlot).append("u, ").append(this.npeNameId).append("u, 0xFFFFFFFFu); }\n")
                    .append("    else { (*f->env)->Throw(f->env, ex); }\n")
                    .append("    f->has_exc = 1u;\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_new_obj(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t d = (w0 >> 8) & 0xFFu;\n")
                    .append("    uint32_t cslot = kn_vm_fetch(f), cname = kn_vm_fetch(f);\n")
                    .append("    jclass c = kn_cls(f->env, cslot, cname);\n")
                    .append("    if (c != NULL) { f->regs[d].l = (*f->env)->AllocObject(f->env, c); kn_cls_rel(f->env, cslot, c); f->is_ref[d] = 1u; f->allocs++; }\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_get_static(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t d = (w0 >> 8) & 0xFFu, fi = kn_vm_fetch(f);\n")
                    .append("    KnVmField fd = kn_vm_fields[fi]; JNIEnv *env = f->env;\n")
                    .append("    jclass c = kn_cls(env, fd.cls_slot, fd.cls_name_id);\n")
                    .append("    if (c == NULL) return;\n")
                    .append("    jfieldID fid = kn_fid(env, fd.fid_slot, c, fd.name_id, fd.desc_id, 1);\n")
                    .append("    if (fid != NULL) {\n")
                    .append("        switch (fd.type_tag) {\n")
                    .append("            case 1u: kn_vm_set_i(f, d, (*env)->GetStaticBooleanField(env, c, fid)); break;\n")
                    .append("            case 2u: kn_vm_set_i(f, d, (*env)->GetStaticByteField(env, c, fid)); break;\n")
                    .append("            case 3u: kn_vm_set_i(f, d, (*env)->GetStaticCharField(env, c, fid)); break;\n")
                    .append("            case 4u: kn_vm_set_i(f, d, (*env)->GetStaticShortField(env, c, fid)); break;\n")
                    .append("            case 5u: kn_vm_set_i(f, d, (*env)->GetStaticIntField(env, c, fid)); break;\n")
                    .append("            case 6u: kn_vm_set_j(f, d, (*env)->GetStaticLongField(env, c, fid)); break;\n")
                    .append("            case 7u: kn_vm_set_f(f, d, (*env)->GetStaticFloatField(env, c, fid)); break;\n")
                    .append("            case 8u: kn_vm_set_d(f, d, (*env)->GetStaticDoubleField(env, c, fid)); break;\n")
                    .append("            default: f->regs[d].l = (*env)->GetStaticObjectField(env, c, fid); f->is_ref[d]=1u; f->allocs++; break;\n")
                    .append("        }\n")
                    .append("    }\n")
                    .append("    kn_cls_rel(env, fd.cls_slot, c);\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_put_static(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t vr = (w0 >> 8) & 0xFFu, fi = kn_vm_fetch(f);\n")
                    .append("    KnVmField fd = kn_vm_fields[fi]; JNIEnv *env = f->env;\n")
                    .append("    jclass c = kn_cls(env, fd.cls_slot, fd.cls_name_id);\n")
                    .append("    if (c == NULL) return;\n")
                    .append("    jfieldID fid = kn_fid(env, fd.fid_slot, c, fd.name_id, fd.desc_id, 1);\n")
                    .append("    if (fid != NULL) {\n")
                    .append("        switch (fd.type_tag) {\n")
                    .append("            case 1u: (*env)->SetStaticBooleanField(env, c, fid, (jboolean)(kn_vm_get_i(f, vr) & 1)); break;\n")
                    .append("            case 2u: (*env)->SetStaticByteField(env, c, fid, (jbyte)kn_vm_get_i(f, vr)); break;\n")
                    .append("            case 3u: (*env)->SetStaticCharField(env, c, fid, (jchar)kn_vm_get_i(f, vr)); break;\n")
                    .append("            case 4u: (*env)->SetStaticShortField(env, c, fid, (jshort)kn_vm_get_i(f, vr)); break;\n")
                    .append("            case 5u: (*env)->SetStaticIntField(env, c, fid, kn_vm_get_i(f, vr)); break;\n")
                    .append("            case 6u: (*env)->SetStaticLongField(env, c, fid, kn_vm_get_j(f, vr)); break;\n")
                    .append("            case 7u: (*env)->SetStaticFloatField(env, c, fid, kn_vm_get_f(f, vr)); break;\n")
                    .append("            case 8u: (*env)->SetStaticDoubleField(env, c, fid, kn_vm_get_d(f, vr)); break;\n")
                    .append("            default: (*env)->SetStaticObjectField(env, c, fid, f->regs[vr].l); break;\n")
                    .append("        }\n")
                    .append("    }\n")
                    .append("    kn_cls_rel(env, fd.cls_slot, c);\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_get_field(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t d = (w0 >> 8) & 0xFFu, or_reg = (w0 >> 16) & 0xFFu, fi = kn_vm_fetch(f);\n")
                    .append("    jobject obj = f->regs[or_reg].l;\n")
                    .append("    if (obj == NULL) { kn_throw_id(f->env, ").append(this.npeSlot).append("u, ").append(this.npeNameId).append("u, 0xFFFFFFFFu); f->has_exc = 1u; return; }\n")
                    .append("    KnVmField fd = kn_vm_fields[fi]; JNIEnv *env = f->env;\n")
                    .append("    jclass c = kn_cls(env, fd.cls_slot, fd.cls_name_id);\n")
                    .append("    if (c == NULL) return;\n")
                    .append("    jfieldID fid = kn_fid(env, fd.fid_slot, c, fd.name_id, fd.desc_id, 0);\n")
                    .append("    if (fid != NULL) {\n")
                    .append("        switch (fd.type_tag) {\n")
                    .append("            case 1u: kn_vm_set_i(f, d, (*env)->GetBooleanField(env, obj, fid)); break;\n")
                    .append("            case 2u: kn_vm_set_i(f, d, (*env)->GetByteField(env, obj, fid)); break;\n")
                    .append("            case 3u: kn_vm_set_i(f, d, (*env)->GetCharField(env, obj, fid)); break;\n")
                    .append("            case 4u: kn_vm_set_i(f, d, (*env)->GetShortField(env, obj, fid)); break;\n")
                    .append("            case 5u: kn_vm_set_i(f, d, (*env)->GetIntField(env, obj, fid)); break;\n")
                    .append("            case 6u: kn_vm_set_j(f, d, (*env)->GetLongField(env, obj, fid)); break;\n")
                    .append("            case 7u: kn_vm_set_f(f, d, (*env)->GetFloatField(env, obj, fid)); break;\n")
                    .append("            case 8u: kn_vm_set_d(f, d, (*env)->GetDoubleField(env, obj, fid)); break;\n")
                    .append("            default: f->regs[d].l = (*env)->GetObjectField(env, obj, fid); f->is_ref[d]=1u; f->allocs++; break;\n")
                    .append("        }\n")
                    .append("    }\n")
                    .append("    kn_cls_rel(env, fd.cls_slot, c);\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_put_field(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t or_reg = (w0 >> 8) & 0xFFu, vr = (w0 >> 16) & 0xFFu, fi = kn_vm_fetch(f);\n")
                    .append("    jobject obj = f->regs[or_reg].l;\n")
                    .append("    if (obj == NULL) { kn_throw_id(f->env, ").append(this.npeSlot).append("u, ").append(this.npeNameId).append("u, 0xFFFFFFFFu); f->has_exc = 1u; return; }\n")
                    .append("    KnVmField fd = kn_vm_fields[fi]; JNIEnv *env = f->env;\n")
                    .append("    jclass c = kn_cls(env, fd.cls_slot, fd.cls_name_id);\n")
                    .append("    if (c == NULL) return;\n")
                    .append("    jfieldID fid = kn_fid(env, fd.fid_slot, c, fd.name_id, fd.desc_id, 0);\n")
                    .append("    if (fid != NULL) {\n")
                    .append("        switch (fd.type_tag) {\n")
                    .append("            case 1u: (*env)->SetBooleanField(env, obj, fid, (jboolean)(kn_vm_get_i(f, vr) & 1)); break;\n")
                    .append("            case 2u: (*env)->SetByteField(env, obj, fid, (jbyte)kn_vm_get_i(f, vr)); break;\n")
                    .append("            case 3u: (*env)->SetCharField(env, obj, fid, (jchar)kn_vm_get_i(f, vr)); break;\n")
                    .append("            case 4u: (*env)->SetShortField(env, obj, fid, (jshort)kn_vm_get_i(f, vr)); break;\n")
                    .append("            case 5u: (*env)->SetIntField(env, obj, fid, kn_vm_get_i(f, vr)); break;\n")
                    .append("            case 6u: (*env)->SetLongField(env, obj, fid, kn_vm_get_j(f, vr)); break;\n")
                    .append("            case 7u: (*env)->SetFloatField(env, obj, fid, kn_vm_get_f(f, vr)); break;\n")
                    .append("            case 8u: (*env)->SetDoubleField(env, obj, fid, kn_vm_get_d(f, vr)); break;\n")
                    .append("            default: (*env)->SetObjectField(env, obj, fid, f->regs[vr].l); break;\n")
                    .append("        }\n")
                    .append("    }\n")
                    .append("    kn_cls_rel(env, fd.cls_slot, c);\n")
                    .append("}\n")
                    .append("static void kn_vm_do_invoke(KnVmFrame *f, uint32_t d, uint32_t base, uint32_t ci) {\n")
                    .append("    KnVmCall cd = kn_vm_calls[ci]; JNIEnv *env = f->env;\n")
                    .append("    jobject recv = NULL;\n")
                    .append("    uint32_t first = base;\n")
                    .append("    if (cd.kind != 0u) {\n")
                    .append("        recv = f->regs[base].l;\n")
                    .append("        if (recv == NULL) { kn_throw_id(env, ").append(this.npeSlot).append("u, ").append(this.npeNameId).append("u, 0xFFFFFFFFu); f->has_exc = 1u; return; }\n")
                    .append("        first = base + 1u;\n")
                    .append("    }\n")
                    .append("    jvalue args[16];\n")
                    .append("    for (uint32_t i = 0; i < cd.argc; i++) {\n")
                    .append("        uint32_t t = (uint32_t)((cd.arg_types >> (i * 4u)) & 0xFu);\n")
                    .append("        switch (t) {\n")
                    .append("            case 1u: args[i].z = (jboolean)(kn_vm_get_i(f, first + i) & 1); break;\n")
                    .append("            case 2u: args[i].b = (jbyte)kn_vm_get_i(f, first + i); break;\n")
                    .append("            case 3u: args[i].c = (jchar)kn_vm_get_i(f, first + i); break;\n")
                    .append("            case 4u: args[i].s = (jshort)kn_vm_get_i(f, first + i); break;\n")
                    .append("            case 5u: args[i].i = kn_vm_get_i(f, first + i); break;\n")
                    .append("            case 6u: args[i].j = kn_vm_get_j(f, first + i); break;\n")
                    .append("            case 7u: args[i].f = kn_vm_get_f(f, first + i); break;\n")
                    .append("            case 8u: args[i].d = kn_vm_get_d(f, first + i); break;\n")
                    .append("            default: args[i].l = f->regs[first + i].l; break;\n")
                    .append("        }\n")
                    .append("    }\n")
                    .append("    jclass c = kn_cls(env, cd.cls_slot, cd.cls_name_id);\n")
                    .append("    if (c == NULL) return;\n")
                    .append("    jmethodID mid = kn_mid(env, cd.mid_slot, c, cd.name_id, cd.desc_id, cd.kind == 0u ? 1 : 0);\n")
                    .append("    if (mid != NULL) {\n")
                    .append("        if (cd.kind == 0u) {\n")
                    .append("            switch (cd.ret_kind) {\n")
                    .append("                case 0u: (*env)->CallStaticVoidMethodA(env, c, mid, args); break;\n")
                    .append("                case 1u: kn_vm_set_i(f, d, (*env)->CallStaticBooleanMethodA(env, c, mid, args)); break;\n")
                    .append("                case 2u: kn_vm_set_i(f, d, (*env)->CallStaticByteMethodA(env, c, mid, args)); break;\n")
                    .append("                case 3u: kn_vm_set_i(f, d, (*env)->CallStaticCharMethodA(env, c, mid, args)); break;\n")
                    .append("                case 4u: kn_vm_set_i(f, d, (*env)->CallStaticShortMethodA(env, c, mid, args)); break;\n")
                    .append("                case 5u: kn_vm_set_i(f, d, (*env)->CallStaticIntMethodA(env, c, mid, args)); break;\n")
                    .append("                case 6u: kn_vm_set_j(f, d, (*env)->CallStaticLongMethodA(env, c, mid, args)); break;\n")
                    .append("                case 7u: kn_vm_set_f(f, d, (*env)->CallStaticFloatMethodA(env, c, mid, args)); break;\n")
                    .append("                case 8u: kn_vm_set_d(f, d, (*env)->CallStaticDoubleMethodA(env, c, mid, args)); break;\n")
                    .append("                default: f->regs[d].l = (*env)->CallStaticObjectMethodA(env, c, mid, args); f->is_ref[d]=1u; f->allocs++; break;\n")
                    .append("            }\n")
                    .append("        } else if (cd.kind == 2u) {\n")
                    .append("            switch (cd.ret_kind) {\n")
                    .append("                case 0u: (*env)->CallNonvirtualVoidMethodA(env, recv, c, mid, args); break;\n")
                    .append("                case 1u: kn_vm_set_i(f, d, (*env)->CallNonvirtualBooleanMethodA(env, recv, c, mid, args)); break;\n")
                    .append("                case 2u: kn_vm_set_i(f, d, (*env)->CallNonvirtualByteMethodA(env, recv, c, mid, args)); break;\n")
                    .append("                case 3u: kn_vm_set_i(f, d, (*env)->CallNonvirtualCharMethodA(env, recv, c, mid, args)); break;\n")
                    .append("                case 4u: kn_vm_set_i(f, d, (*env)->CallNonvirtualShortMethodA(env, recv, c, mid, args)); break;\n")
                    .append("                case 5u: kn_vm_set_i(f, d, (*env)->CallNonvirtualIntMethodA(env, recv, c, mid, args)); break;\n")
                    .append("                case 6u: kn_vm_set_j(f, d, (*env)->CallNonvirtualLongMethodA(env, recv, c, mid, args)); break;\n")
                    .append("                case 7u: kn_vm_set_f(f, d, (*env)->CallNonvirtualFloatMethodA(env, recv, c, mid, args)); break;\n")
                    .append("                case 8u: kn_vm_set_d(f, d, (*env)->CallNonvirtualDoubleMethodA(env, recv, c, mid, args)); break;\n")
                    .append("                default: f->regs[d].l = (*env)->CallNonvirtualObjectMethodA(env, recv, c, mid, args); f->is_ref[d]=1u; f->allocs++; break;\n")
                    .append("            }\n")
                    .append("        } else {\n")
                    .append("            switch (cd.ret_kind) {\n")
                    .append("                case 0u: (*env)->CallVoidMethodA(env, recv, mid, args); break;\n")
                    .append("                case 1u: kn_vm_set_i(f, d, (*env)->CallBooleanMethodA(env, recv, mid, args)); break;\n")
                    .append("                case 2u: kn_vm_set_i(f, d, (*env)->CallByteMethodA(env, recv, mid, args)); break;\n")
                    .append("                case 3u: kn_vm_set_i(f, d, (*env)->CallCharMethodA(env, recv, mid, args)); break;\n")
                    .append("                case 4u: kn_vm_set_i(f, d, (*env)->CallShortMethodA(env, recv, mid, args)); break;\n")
                    .append("                case 5u: kn_vm_set_i(f, d, (*env)->CallIntMethodA(env, recv, mid, args)); break;\n")
                    .append("                case 6u: kn_vm_set_j(f, d, (*env)->CallLongMethodA(env, recv, mid, args)); break;\n")
                    .append("                case 7u: kn_vm_set_f(f, d, (*env)->CallFloatMethodA(env, recv, mid, args)); break;\n")
                    .append("                case 8u: kn_vm_set_d(f, d, (*env)->CallDoubleMethodA(env, recv, mid, args)); break;\n")
                    .append("                default: f->regs[d].l = (*env)->CallObjectMethodA(env, recv, mid, args); f->is_ref[d]=1u; f->allocs++; break;\n")
                    .append("            }\n")
                    .append("        }\n")
                    .append("    }\n")
                    .append("    kn_cls_rel(env, cd.cls_slot, c);\n")
                    .append("}\n");

            for (int al = 0; al < VmOp.INVOKE.aliases; al++) {
                out.append("static KN_VM_NOINLINE void ").append(handlerName(VmOp.INVOKE, al)).append("(KnVmFrame *f, uint32_t w0) {\n")
                        .append("    ").append(unpack(al, "d", "base", null)).append('\n')
                        .append("    f->noise ^= (uint32_t)kn_rt_shares[").append((al * 17 + 41) & 63).append("];\n")
                        .append("    kn_vm_do_invoke(f, d, base, kn_vm_fetch(f));\n")
                        .append("}\n");
            }

            out.append("static KN_VM_NOINLINE void kn_vm_h_checkcast(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t a = (w0 >> 8) & 0xFFu;\n")
                    .append("    uint32_t cslot = kn_vm_fetch(f), cname = kn_vm_fetch(f);\n")
                    .append("    jclass c = kn_cls(f->env, cslot, cname);\n")
                    .append("    if (f->regs[a].l != NULL && c != NULL && !(*f->env)->IsInstanceOf(f->env, f->regs[a].l, c)) {\n")
                    .append("        kn_cls_rel(f->env, cslot, c);\n")
                    .append("        kn_throw_id(f->env, ").append(this.cceSlot).append("u, ").append(this.cceNameId).append("u, 0xFFFFFFFFu);\n")
                    .append("        f->has_exc = 1u;\n")
                    .append("        return;\n")
                    .append("    }\n")
                    .append("    kn_cls_rel(f->env, cslot, c);\n")
                    .append("}\n")
                    .append("static KN_VM_NOINLINE void kn_vm_h_instanceof(KnVmFrame *f, uint32_t w0) {\n")
                    .append("    uint32_t d = (w0 >> 8) & 0xFFu, a = (w0 >> 16) & 0xFFu;\n")
                    .append("    uint32_t cslot = kn_vm_fetch(f), cname = kn_vm_fetch(f);\n")
                    .append("    jclass c = kn_cls(f->env, cslot, cname);\n")
                    .append("    kn_vm_set_i(f, d, (f->regs[a].l != NULL && c != NULL && (*f->env)->IsInstanceOf(f->env, f->regs[a].l, c)) ? 1 : 0);\n")
                    .append("    kn_cls_rel(f->env, cslot, c);\n")
                    .append("}\n");

            for (int al = 0; al < VmOp.ADD_MUL.aliases; al++) {
                String addE = al == 1 ? "kn_wb_add32(va, vb)" : (al == 2 ? "kn_mba2_add32(va, vb, f->cur_pc & 63u)" : "kn_mba_add32(va, vb, f->cur_pc & 63u)");
                String mulE = al == 1 ? "kn_mba2_mul32(s, vc, (f->cur_pc + 11u) & 63u)" : "kn_mba_mul32(s, vc, (f->cur_pc + 11u) & 63u)";
                out.append("static KN_VM_NOINLINE KN_OBF_ATTR void ").append(handlerName(VmOp.ADD_MUL, al)).append("(KnVmFrame *f, uint32_t w0) {\n")
                        .append("    ").append(unpack(al, "d", "a", "b")).append('\n')
                        .append("    uint32_t c = kn_vm_fetch(f) & 0xFFu;\n")
                        .append("    uint32_t va = (uint32_t)kn_vm_get_i(f, a), vb = (uint32_t)kn_vm_get_i(f, b), vc = (uint32_t)kn_vm_get_i(f, c);\n")
                        .append("    uint32_t s = ").append(addE).append(";\n")
                        .append("    kn_vm_set_i(f, d, (jint)").append(mulE).append(");\n")
                        .append("}\n");
            }
            for (int al = 0; al < VmOp.MUL_ADD.aliases; al++) {
                String mulE = al == 1 ? "kn_mba2_mul32(va, vb, f->cur_pc & 63u)" : "kn_mba_mul32(va, vb, f->cur_pc & 63u)";
                String addE = al == 1 ? "kn_wb_add32(p, vc)" : (al == 2 ? "kn_mba2_add32(p, vc, (f->cur_pc + 13u) & 63u)" : "kn_mba_add32(p, vc, (f->cur_pc + 13u) & 63u)");
                out.append("static KN_VM_NOINLINE KN_OBF_ATTR void ").append(handlerName(VmOp.MUL_ADD, al)).append("(KnVmFrame *f, uint32_t w0) {\n")
                        .append("    ").append(unpack(al, "d", "a", "b")).append('\n')
                        .append("    uint32_t c = kn_vm_fetch(f) & 0xFFu;\n")
                        .append("    uint32_t va = (uint32_t)kn_vm_get_i(f, a), vb = (uint32_t)kn_vm_get_i(f, b), vc = (uint32_t)kn_vm_get_i(f, c);\n")
                        .append("    uint32_t p = ").append(mulE).append(";\n")
                        .append("    kn_vm_set_i(f, d, (jint)").append(addE).append(");\n")
                        .append("}\n");
            }
            for (int al = 0; al < VmOp.ADD_XOR.aliases; al++) {
                out.append("static KN_VM_NOINLINE KN_OBF_ATTR void ").append(handlerName(VmOp.ADD_XOR, al)).append("(KnVmFrame *f, uint32_t w0) {\n")
                        .append("    ").append(unpack(al, "d", "a", "b")).append('\n')
                        .append("    uint32_t c = kn_vm_fetch(f) & 0xFFu;\n")
                        .append("    uint32_t ea = (uint32_t)(uint64_t)f->regs[a].j, ka = (uint32_t)f->reg_k[a];\n")
                        .append("    uint32_t eb = (uint32_t)(uint64_t)f->regs[b].j, kb = (uint32_t)f->reg_k[b];\n")
                        .append("    uint32_t ec = (uint32_t)(uint64_t)f->regs[c].j, kc = (uint32_t)f->reg_k[c];\n")
                        .append("    uint32_t km = (uint32_t)kn_vm_next_key(f, a ^ ").append(al * 3 + 1).append("u);\n")
                        .append("    uint32_t es = ").append(al == 1 ? "kn_wb_enc_add32(eb, kb, ea, ka, km)" : "kn_wb_enc_add32(ea, ka, eb, kb, km)").append(";\n")
                        .append("    uint64_t nk = kn_vm_next_key(f, d);\n")
                        .append("    uint32_t er = ").append(al == 2 ? "kn_wb_enc_xor32(ec, kc, es, km, (uint32_t)nk)" : "kn_wb_enc_xor32(es, km, ec, kc, (uint32_t)nk)").append(";\n")
                        .append("    kn_vm_store_enc_i(f, d, er, nk);\n")
                        .append("}\n");
            }
            for (int al = 0; al < VmOp.XOR_ROTL.aliases; al++) {
                String xorE0 = al == 1 ? "kn_wb_xor32(va, vb)" : (al == 2 ? "kn_mba2_xor32(va, vb, f->cur_pc & 63u)" : "kn_mba_xor32(va, vb, f->cur_pc & 63u)");
                String xorE1 = al == 1 ? "kn_wb_xor32(rt, vb)" : (al == 2 ? "kn_mba2_xor32(rt, vb, f->cur_pc & 63u)" : "kn_mba_xor32(rt, vb, f->cur_pc & 63u)");
                out.append("static KN_VM_NOINLINE KN_OBF_ATTR void ").append(handlerName(VmOp.XOR_ROTL, al)).append("(KnVmFrame *f, uint32_t w0) {\n")
                        .append("    ").append(unpack(al, "d", "a", "b")).append('\n')
                        .append("    uint32_t extra = kn_vm_fetch(f);\n")
                        .append("    uint32_t sh_reg = extra & 0xFFu;\n")
                        .append("    uint32_t mode = (extra >> 8) & 0xFFu;\n")
                        .append("    uint32_t sh = (uint32_t)kn_vm_get_i(f, sh_reg) & 31u;\n")
                        .append("    uint32_t va = (uint32_t)kn_vm_get_i(f, a), vb = (uint32_t)kn_vm_get_i(f, b);\n")
                        .append("    if (mode == 0u) {\n")
                        .append("        uint32_t xr = ").append(xorE0).append(";\n")
                        .append("        kn_vm_set_i(f, d, (jint)kn_rotl32(xr, sh));\n")
                        .append("    } else {\n")
                        .append("        uint32_t rt = kn_rotl32(va, sh);\n")
                        .append("        kn_vm_set_i(f, d, (jint)").append(xorE1).append(");\n")
                        .append("    }\n")
                        .append("}\n");
            }
            out.append('\n');
        }
    }

    private static final class VmInsn {
        VmOp op;
        int a;
        int b;
        int c;
        int[] extra;
        LabelNode jumpTarget;
        int jumpSlot = -1;
        int rkDeltaSlot = -1;
        LabelNode[] switchTargets;
        int[] switchKeys;
        LabelNode switchDefault;
        int jvmIndex;
        int liveLimit;

        VmInsn(VmOp op, int a, int b, int c, int jvmIndex, int... extra) {
            this.op = op;
            this.a = a;
            this.b = b;
            this.c = c;
            this.jvmIndex = jvmIndex;
            this.extra = extra != null ? extra : new int[0];
        }

        int wordLen() {
            if (this.op == VmOp.SWITCH_TBL) {
                return 1 + 4 + this.switchTargets.length * 2;
            }
            if (this.op == VmOp.SWITCH_LKP) {
                return 1 + 3 + this.switchTargets.length * 3;
            }
            return 1 + this.extra.length;
        }
    }

    private NativeVmTranslator() {
    }

    public static boolean canTranslate(MethodNode method) {
        if (!NativeMethodTranslator.canTranslate(method)) {
            return false;
        }
        int initLocals = ((method.access & Opcodes.ACC_STATIC) != 0 ? 0 : 1);
        for (Type t : Type.getArgumentTypes(method.desc)) {
            initLocals += t.getSize();
        }
        int localCount = Math.max(1, Math.max(method.maxLocals, initLocals));
        StackFlow.State[] states = StackFlow.analyze(method);
        int maxStack = 0;
        for (StackFlow.State st : states) {
            if (st != null && st.height() > maxStack) {
                maxStack = st.height();
            }
        }
        if (localCount + maxStack + 4 > 250) {
            return false;
        }
        for (AbstractInsnNode node : method.instructions) {
            int op = node.getOpcode();
            if (op < 0) continue;
            switch (op) {
                case Opcodes.INVOKEDYNAMIC:
                case Opcodes.MULTIANEWARRAY:
                case Opcodes.MONITORENTER:
                case Opcodes.MONITOREXIT:
                    return false;
                case Opcodes.LDC: {
                    Object cst = ((LdcInsnNode) node).cst;
                    if (cst instanceof org.objectweb.asm.ConstantDynamic) {
                        return false;
                    }
                    break;
                }
                case Opcodes.INVOKEVIRTUAL:
                case Opcodes.INVOKESPECIAL:
                case Opcodes.INVOKESTATIC:
                case Opcodes.INVOKEINTERFACE: {
                    MethodInsnNode call = (MethodInsnNode) node;
                    if (Type.getArgumentTypes(call.desc).length > 16) {
                        return false;
                    }
                    break;
                }
                default:
                    break;
            }
        }
        return true;
    }

    public static String translate(
            String functionName,
            String owner,
            MethodNode method,
            Options options,
            NativeMetaPool meta,
            VmContext vmCtx,
            StaticArrayHoister.MethodHoistMap hoistMap
    ) {
        if (!canTranslate(method) || vmCtx == null) {
            return null;
        }
        boolean isStatic = (method.access & Opcodes.ACC_STATIC) != 0;
        Type[] args = Type.getArgumentTypes(method.desc);
        Type ret = Type.getReturnType(method.desc);
        int initLocals = isStatic ? 0 : 1;
        for (Type t : args) {
            initLocals += t.getSize();
        }
        int localCount = Math.max(1, Math.max(method.maxLocals, initLocals));
        StackFlow.State[] states = StackFlow.analyze(method);
        int maxStack = 0;
        for (StackFlow.State st : states) {
            if (st != null && st.height() > maxStack) {
                maxStack = st.height();
            }
        }
        int regCount = localCount + maxStack + 4;
        int tempBase = localCount + maxStack;
        if (regCount > 255) {
            return null;
        }

        int size = method.instructions.size();
        Map<AbstractInsnNode, Integer> jvmIndexes = new IdentityHashMap<>(size * 2);
        for (int i = 0; i < size; i++) {
            jvmIndexes.put(method.instructions.get(i), i);
        }

        List<VmInsn> ir = new ArrayList<>(size * 2);
        Map<LabelNode, Integer> labelToIr = new IdentityHashMap<>();
        int[] jvmToFirstIr = new int[size + 1];
        for (int i = 0; i <= size; i++) {
            jvmToFirstIr[i] = -1;
        }

        boolean stringObf = options == null || options.isStringObfuscationEnabled();

        for (int i = 0; i < size; i++) {
            AbstractInsnNode node = method.instructions.get(i);
            jvmToFirstIr[i] = ir.size();
            if (node instanceof LabelNode ln) {
                labelToIr.put(ln, ir.size());
                continue;
            }
            int op = node.getOpcode();
            if (op < 0) continue;
            StackFlow.State sf = states[i];
            if (sf == null) continue;
            int before = sf.height();
            int after = StackFlow.step(node, sf).height();
            int top = localCount + after - 1;
            int s1 = localCount + before - 1;
            int s2 = localCount + before - 2;
            int s3 = localCount + before - 3;

            switch (op) {
                case Opcodes.NOP:
                    ir.add(new VmInsn(VmOp.NOP, 0, 0, 0, i));
                    break;
                case Opcodes.ACONST_NULL:
                    ir.add(new VmInsn(VmOp.LOAD_NULL, top, 0, 0, i));
                    break;
                case Opcodes.ICONST_M1:
                case Opcodes.ICONST_0:
                case Opcodes.ICONST_1:
                case Opcodes.ICONST_2:
                case Opcodes.ICONST_3:
                case Opcodes.ICONST_4:
                case Opcodes.ICONST_5:
                    ir.add(new VmInsn(VmOp.LOAD_I32, top, 0, 0, i, op - Opcodes.ICONST_0));
                    break;
                case Opcodes.BIPUSH:
                case Opcodes.SIPUSH:
                    ir.add(new VmInsn(VmOp.LOAD_I32, top, 0, 0, i, ((IntInsnNode) node).operand));
                    break;
                case Opcodes.LCONST_0:
                case Opcodes.LCONST_1: {
                    long lv = op - Opcodes.LCONST_0;
                    ir.add(new VmInsn(VmOp.LOAD_I64, top, 0, 0, i, (int) lv, (int) (lv >>> 32)));
                    break;
                }
                case Opcodes.FCONST_0:
                case Opcodes.FCONST_1:
                case Opcodes.FCONST_2:
                    ir.add(new VmInsn(VmOp.LOAD_F32, top, 0, 0, i, Float.floatToRawIntBits((float) (op - Opcodes.FCONST_0))));
                    break;
                case Opcodes.DCONST_0:
                case Opcodes.DCONST_1: {
                    long bits = Double.doubleToRawLongBits((double) (op - Opcodes.DCONST_0));
                    ir.add(new VmInsn(VmOp.LOAD_F64, top, 0, 0, i, (int) bits, (int) (bits >>> 32)));
                    break;
                }
                case Opcodes.LDC: {
                    Object cst = ((LdcInsnNode) node).cst;
                    if (cst instanceof Integer iv) {
                        ir.add(new VmInsn(VmOp.LOAD_I32, top, 0, 0, i, iv));
                    } else if (cst instanceof Long lv) {
                        ir.add(new VmInsn(VmOp.LOAD_I64, top, 0, 0, i, (int) (long) lv, (int) (lv >>> 32)));
                    } else if (cst instanceof Float fv) {
                        ir.add(new VmInsn(VmOp.LOAD_F32, top, 0, 0, i, Float.floatToRawIntBits(fv)));
                    } else if (cst instanceof Double dv) {
                        long bits = Double.doubleToRawLongBits(dv);
                        ir.add(new VmInsn(VmOp.LOAD_F64, top, 0, 0, i, (int) bits, (int) (bits >>> 32)));
                    } else if (cst instanceof String sv) {
                        int sid = vmCtx.addString(sv, stringObf);
                        ir.add(new VmInsn(VmOp.LOAD_STR, top, 0, 0, i, sid));
                    } else if (cst instanceof Type tv) {
                        emitLoadClassIr(ir, top, tv, i, meta);
                    } else {
                        return null;
                    }
                    break;
                }
                case Opcodes.ILOAD:
                case Opcodes.LLOAD:
                case Opcodes.FLOAD:
                case Opcodes.DLOAD:
                case Opcodes.ALOAD:
                    ir.add(new VmInsn(VmOp.MOV, top, ((VarInsnNode) node).var, 0, i));
                    break;
                case Opcodes.ISTORE:
                case Opcodes.FSTORE:
                case Opcodes.ASTORE:
                    ir.add(new VmInsn(VmOp.MOV, ((VarInsnNode) node).var, s1, 0, i));
                    break;
                case Opcodes.LSTORE:
                case Opcodes.DSTORE:
                    ir.add(new VmInsn(VmOp.MOV, ((VarInsnNode) node).var, s1, 1, i));
                    break;
                case Opcodes.POP:
                case Opcodes.POP2:
                    break;
                case Opcodes.DUP:
                case Opcodes.DUP_X1:
                case Opcodes.DUP_X2:
                case Opcodes.DUP2:
                case Opcodes.DUP2_X1:
                case Opcodes.DUP2_X2:
                case Opcodes.SWAP:
                    emitStackManipIr(ir, op, localCount, before, sf, tempBase, i);
                    break;
                case Opcodes.IADD: ir.add(new VmInsn(VmOp.ADD_I, s2, s2, s1, i)); break;
                case Opcodes.ISUB: ir.add(new VmInsn(VmOp.SUB_I, s2, s2, s1, i)); break;
                case Opcodes.IMUL: ir.add(new VmInsn(VmOp.MUL_I, s2, s2, s1, i)); break;
                case Opcodes.IDIV: ir.add(new VmInsn(VmOp.DIV_I, s2, s2, s1, i)); break;
                case Opcodes.IREM: ir.add(new VmInsn(VmOp.REM_I, s2, s2, s1, i)); break;
                case Opcodes.INEG: ir.add(new VmInsn(VmOp.NEG_I, s1, s1, 0, i)); break;
                case Opcodes.ISHL: ir.add(new VmInsn(VmOp.SHL_I, s2, s2, s1, i)); break;
                case Opcodes.ISHR: ir.add(new VmInsn(VmOp.SHR_I, s2, s2, s1, i)); break;
                case Opcodes.IUSHR: ir.add(new VmInsn(VmOp.USHR_I, s2, s2, s1, i)); break;
                case Opcodes.IAND: ir.add(new VmInsn(VmOp.AND_I, s2, s2, s1, i)); break;
                case Opcodes.IOR: ir.add(new VmInsn(VmOp.OR_I, s2, s2, s1, i)); break;
                case Opcodes.IXOR: ir.add(new VmInsn(VmOp.XOR_I, s2, s2, s1, i)); break;
                case Opcodes.IINC: {
                    IincInsnNode ii = (IincInsnNode) node;
                    ir.add(new VmInsn(VmOp.IINC, ii.var, 0, 0, i, ii.incr));
                    break;
                }
                case Opcodes.LADD: ir.add(new VmInsn(VmOp.ADD_L, s2, s2, s1, i)); break;
                case Opcodes.LSUB: ir.add(new VmInsn(VmOp.SUB_L, s2, s2, s1, i)); break;
                case Opcodes.LMUL: ir.add(new VmInsn(VmOp.MUL_L, s2, s2, s1, i)); break;
                case Opcodes.LDIV: ir.add(new VmInsn(VmOp.DIV_L, s2, s2, s1, i)); break;
                case Opcodes.LREM: ir.add(new VmInsn(VmOp.REM_L, s2, s2, s1, i)); break;
                case Opcodes.LNEG: ir.add(new VmInsn(VmOp.NEG_L, s1, s1, 0, i)); break;
                case Opcodes.LSHL: ir.add(new VmInsn(VmOp.SHL_L, s2, s2, s1, i)); break;
                case Opcodes.LSHR: ir.add(new VmInsn(VmOp.SHR_L, s2, s2, s1, i)); break;
                case Opcodes.LUSHR: ir.add(new VmInsn(VmOp.USHR_L, s2, s2, s1, i)); break;
                case Opcodes.LAND: ir.add(new VmInsn(VmOp.AND_L, s2, s2, s1, i)); break;
                case Opcodes.LOR: ir.add(new VmInsn(VmOp.OR_L, s2, s2, s1, i)); break;
                case Opcodes.LXOR: ir.add(new VmInsn(VmOp.XOR_L, s2, s2, s1, i)); break;
                case Opcodes.LCMP: ir.add(new VmInsn(VmOp.LCMP, s2, s2, s1, i)); break;
                case Opcodes.FADD: ir.add(new VmInsn(VmOp.ADD_F, s2, s2, s1, i)); break;
                case Opcodes.FSUB: ir.add(new VmInsn(VmOp.SUB_F, s2, s2, s1, i)); break;
                case Opcodes.FMUL: ir.add(new VmInsn(VmOp.MUL_F, s2, s2, s1, i)); break;
                case Opcodes.FDIV: ir.add(new VmInsn(VmOp.DIV_F, s2, s2, s1, i)); break;
                case Opcodes.FREM: ir.add(new VmInsn(VmOp.REM_F, s2, s2, s1, i)); break;
                case Opcodes.FNEG: ir.add(new VmInsn(VmOp.NEG_F, s1, s1, 0, i)); break;
                case Opcodes.FCMPL: ir.add(new VmInsn(VmOp.FCMP, s2, s2, s1, i, 0)); break;
                case Opcodes.FCMPG: ir.add(new VmInsn(VmOp.FCMP, s2, s2, s1, i, 1)); break;
                case Opcodes.DADD: ir.add(new VmInsn(VmOp.ADD_D, s2, s2, s1, i)); break;
                case Opcodes.DSUB: ir.add(new VmInsn(VmOp.SUB_D, s2, s2, s1, i)); break;
                case Opcodes.DMUL: ir.add(new VmInsn(VmOp.MUL_D, s2, s2, s1, i)); break;
                case Opcodes.DDIV: ir.add(new VmInsn(VmOp.DIV_D, s2, s2, s1, i)); break;
                case Opcodes.DREM: ir.add(new VmInsn(VmOp.REM_D, s2, s2, s1, i)); break;
                case Opcodes.DNEG: ir.add(new VmInsn(VmOp.NEG_D, s1, s1, 0, i)); break;
                case Opcodes.DCMPL: ir.add(new VmInsn(VmOp.DCMP, s2, s2, s1, i, 0)); break;
                case Opcodes.DCMPG: ir.add(new VmInsn(VmOp.DCMP, s2, s2, s1, i, 1)); break;
                case Opcodes.I2L: ir.add(new VmInsn(VmOp.CAST_PRIM, s1, s1, 0, i)); break;
                case Opcodes.I2F: ir.add(new VmInsn(VmOp.CAST_PRIM, s1, s1, 1, i)); break;
                case Opcodes.I2D: ir.add(new VmInsn(VmOp.CAST_PRIM, s1, s1, 2, i)); break;
                case Opcodes.L2I: ir.add(new VmInsn(VmOp.CAST_PRIM, s1, s1, 3, i)); break;
                case Opcodes.L2F: ir.add(new VmInsn(VmOp.CAST_PRIM, s1, s1, 4, i)); break;
                case Opcodes.L2D: ir.add(new VmInsn(VmOp.CAST_PRIM, s1, s1, 5, i)); break;
                case Opcodes.F2I: ir.add(new VmInsn(VmOp.CAST_PRIM, s1, s1, 6, i)); break;
                case Opcodes.F2L: ir.add(new VmInsn(VmOp.CAST_PRIM, s1, s1, 7, i)); break;
                case Opcodes.F2D: ir.add(new VmInsn(VmOp.CAST_PRIM, s1, s1, 8, i)); break;
                case Opcodes.D2I: ir.add(new VmInsn(VmOp.CAST_PRIM, s1, s1, 9, i)); break;
                case Opcodes.D2L: ir.add(new VmInsn(VmOp.CAST_PRIM, s1, s1, 10, i)); break;
                case Opcodes.D2F: ir.add(new VmInsn(VmOp.CAST_PRIM, s1, s1, 11, i)); break;
                case Opcodes.I2B: ir.add(new VmInsn(VmOp.CAST_PRIM, s1, s1, 12, i)); break;
                case Opcodes.I2C: ir.add(new VmInsn(VmOp.CAST_PRIM, s1, s1, 13, i)); break;
                case Opcodes.I2S: ir.add(new VmInsn(VmOp.CAST_PRIM, s1, s1, 14, i)); break;
                case Opcodes.ARRAYLENGTH: {
                    StaticArrayHoister.HoistSpec hs = hoistMap != null ? hoistMap.arrayLenSites.get(i) : null;
                    if (hs != null) {
                        ir.add(new VmInsn(VmOp.HOIST_LEN, s1, 0, 0, i, hs.hoistId));
                    } else {
                        ir.add(new VmInsn(VmOp.ARR_LEN, s1, s1, 0, i));
                    }
                    break;
                }
                case Opcodes.NEWARRAY:
                    ir.add(new VmInsn(VmOp.ARR_NEW_PRIM, s1, s1, ((IntInsnNode) node).operand, i));
                    break;
                case Opcodes.ANEWARRAY: {
                    String desc = ((TypeInsnNode) node).desc;
                    ir.add(new VmInsn(VmOp.ARR_NEW_OBJ, s1, s1, 0, i, meta.classSlot(desc), meta.internString(desc)));
                    break;
                }
                case Opcodes.IALOAD: {
                    StaticArrayHoister.HoistSpec hs = hoistMap != null ? hoistMap.arrayLoadSites.get(i) : null;
                    if (hs != null) {
                        ir.add(new VmInsn(VmOp.HOIST_LOAD_I, s2, s1, 0, i, hs.hoistId));
                    } else {
                        ir.add(new VmInsn(VmOp.ARR_LOAD_PRIM, s2, s2, s1, i, 0));
                    }
                    break;
                }
                case Opcodes.LALOAD: ir.add(new VmInsn(VmOp.ARR_LOAD_PRIM, s2, s2, s1, i, 1)); break;
                case Opcodes.FALOAD: ir.add(new VmInsn(VmOp.ARR_LOAD_PRIM, s2, s2, s1, i, 2)); break;
                case Opcodes.DALOAD: ir.add(new VmInsn(VmOp.ARR_LOAD_PRIM, s2, s2, s1, i, 3)); break;
                case Opcodes.BALOAD: {
                    StaticArrayHoister.HoistSpec hs = hoistMap != null ? hoistMap.arrayLoadSites.get(i) : null;
                    if (hs != null) {
                        ir.add(new VmInsn(VmOp.HOIST_LOAD_B, s2, s1, 0, i, hs.hoistId));
                    } else {
                        ir.add(new VmInsn(VmOp.ARR_LOAD_PRIM, s2, s2, s1, i, 4));
                    }
                    break;
                }
                case Opcodes.CALOAD: ir.add(new VmInsn(VmOp.ARR_LOAD_PRIM, s2, s2, s1, i, 5)); break;
                case Opcodes.SALOAD: ir.add(new VmInsn(VmOp.ARR_LOAD_PRIM, s2, s2, s1, i, 6)); break;
                case Opcodes.AALOAD: ir.add(new VmInsn(VmOp.ARR_LOAD_OBJ, s2, s2, s1, i)); break;
                case Opcodes.IASTORE: ir.add(new VmInsn(VmOp.ARR_STORE_PRIM, s3, s2, s1, i, 0)); break;
                case Opcodes.LASTORE: ir.add(new VmInsn(VmOp.ARR_STORE_PRIM, s3, s2, s1, i, 1)); break;
                case Opcodes.FASTORE: ir.add(new VmInsn(VmOp.ARR_STORE_PRIM, s3, s2, s1, i, 2)); break;
                case Opcodes.DASTORE: ir.add(new VmInsn(VmOp.ARR_STORE_PRIM, s3, s2, s1, i, 3)); break;
                case Opcodes.BASTORE: ir.add(new VmInsn(VmOp.ARR_STORE_PRIM, s3, s2, s1, i, 4)); break;
                case Opcodes.CASTORE: ir.add(new VmInsn(VmOp.ARR_STORE_PRIM, s3, s2, s1, i, 5)); break;
                case Opcodes.SASTORE: ir.add(new VmInsn(VmOp.ARR_STORE_PRIM, s3, s2, s1, i, 6)); break;
                case Opcodes.AASTORE: ir.add(new VmInsn(VmOp.ARR_STORE_OBJ, s3, s2, s1, i)); break;
                case Opcodes.GOTO: {
                    VmInsn j = new VmInsn(VmOp.JMP, localCount + after, 0, 0, i, 0, 0);
                    j.jumpTarget = ((JumpInsnNode) node).label;
                    j.jumpSlot = 0;
                    j.rkDeltaSlot = 1;
                    ir.add(j);
                    break;
                }
                case Opcodes.IFEQ:
                case Opcodes.IFNE:
                case Opcodes.IFLT:
                case Opcodes.IFGE:
                case Opcodes.IFGT:
                case Opcodes.IFLE: {
                    VmInsn br = new VmInsn(VmOp.IF_Z_BR, op - Opcodes.IFEQ, s1, localCount + after, i, 0, 0);
                    br.jumpTarget = ((JumpInsnNode) node).label;
                    br.jumpSlot = 0;
                    br.rkDeltaSlot = 1;
                    ir.add(br);
                    break;
                }
                case Opcodes.IF_ICMPEQ:
                case Opcodes.IF_ICMPNE:
                case Opcodes.IF_ICMPLT:
                case Opcodes.IF_ICMPGE:
                case Opcodes.IF_ICMPGT:
                case Opcodes.IF_ICMPLE: {
                    VmInsn br = new VmInsn(VmOp.ICMP_BR, op - Opcodes.IF_ICMPEQ, s2, s1, i, 0, 0, localCount + after);
                    br.jumpTarget = ((JumpInsnNode) node).label;
                    br.jumpSlot = 0;
                    br.rkDeltaSlot = 1;
                    vmCtx.fusedSuperCount++;
                    ir.add(br);
                    break;
                }
                case Opcodes.IF_ACMPEQ:
                case Opcodes.IF_ACMPNE: {
                    VmInsn br = new VmInsn(VmOp.ACMP_BR, op == Opcodes.IF_ACMPNE ? 1 : 0, s2, s1, i, 0, 0, localCount + after);
                    br.jumpTarget = ((JumpInsnNode) node).label;
                    br.jumpSlot = 0;
                    br.rkDeltaSlot = 1;
                    ir.add(br);
                    break;
                }
                case Opcodes.IFNULL:
                case Opcodes.IFNONNULL: {
                    VmInsn br = new VmInsn(VmOp.NULL_BR, op == Opcodes.IFNONNULL ? 1 : 0, s1, localCount + after, i, 0, 0);
                    br.jumpTarget = ((JumpInsnNode) node).label;
                    br.jumpSlot = 0;
                    br.rkDeltaSlot = 1;
                    ir.add(br);
                    break;
                }
                case Opcodes.TABLESWITCH: {
                    TableSwitchInsnNode ts = (TableSwitchInsnNode) node;
                    VmInsn sw = new VmInsn(VmOp.SWITCH_TBL, s1, localCount + after, 0, i);
                    sw.switchDefault = ts.dflt;
                    sw.switchTargets = ts.labels.toArray(new LabelNode[0]);
                    sw.switchKeys = new int[]{ts.min};
                    ir.add(sw);
                    break;
                }
                case Opcodes.LOOKUPSWITCH: {
                    LookupSwitchInsnNode ls = (LookupSwitchInsnNode) node;
                    VmInsn sw = new VmInsn(VmOp.SWITCH_LKP, s1, localCount + after, 0, i);
                    sw.switchDefault = ls.dflt;
                    sw.switchTargets = ls.labels.toArray(new LabelNode[0]);
                    sw.switchKeys = new int[ls.keys.size()];
                    for (int k = 0; k < ls.keys.size(); k++) {
                        sw.switchKeys[k] = ls.keys.get(k);
                    }
                    ir.add(sw);
                    break;
                }
                case Opcodes.IRETURN:
                case Opcodes.LRETURN:
                case Opcodes.FRETURN:
                case Opcodes.DRETURN:
                    ir.add(new VmInsn(VmOp.RET_PRIM, s1, 0, 0, i));
                    break;
                case Opcodes.ARETURN:
                    ir.add(new VmInsn(VmOp.RET_REF, s1, 0, 0, i));
                    break;
                case Opcodes.RETURN:
                    ir.add(new VmInsn(VmOp.RET_VOID, 0, 0, 0, i));
                    break;
                case Opcodes.ATHROW:
                    ir.add(new VmInsn(VmOp.THROW, s1, 0, 0, i));
                    break;
                case Opcodes.NEW: {
                    String desc = ((TypeInsnNode) node).desc;
                    ir.add(new VmInsn(VmOp.NEW_OBJ, top, 0, 0, i, meta.classSlot(desc), meta.internString(desc)));
                    break;
                }
                case Opcodes.GETSTATIC: {
                    StaticArrayHoister.HoistSpec hs = hoistMap != null ? hoistMap.getStaticSites.get(i) : null;
                    if (hs != null) {
                        ir.add(new VmInsn(VmOp.LOAD_NULL, top, 0, 0, i));
                    } else {
                        FieldInsnNode fi = (FieldInsnNode) node;
                        int fid = vmCtx.addFieldInfo(new FieldInfo(
                                meta.classSlot(fi.owner), meta.internString(fi.owner),
                                meta.fieldSlot(fi.owner, fi.name, fi.desc, true),
                                meta.internString(fi.name), meta.internString(fi.desc),
                                typeTag(fi.desc)));
                        ir.add(new VmInsn(VmOp.GET_STATIC, top, 0, 0, i, fid));
                    }
                    break;
                }
                case Opcodes.PUTSTATIC: {
                    FieldInsnNode fi = (FieldInsnNode) node;
                    int fid = vmCtx.addFieldInfo(new FieldInfo(
                            meta.classSlot(fi.owner), meta.internString(fi.owner),
                            meta.fieldSlot(fi.owner, fi.name, fi.desc, true),
                            meta.internString(fi.name), meta.internString(fi.desc),
                            typeTag(fi.desc)));
                    ir.add(new VmInsn(VmOp.PUT_STATIC, s1, 0, 0, i, fid));
                    break;
                }
                case Opcodes.GETFIELD: {
                    FieldInsnNode fi = (FieldInsnNode) node;
                    int fid = vmCtx.addFieldInfo(new FieldInfo(
                            meta.classSlot(fi.owner), meta.internString(fi.owner),
                            meta.fieldSlot(fi.owner, fi.name, fi.desc, false),
                            meta.internString(fi.name), meta.internString(fi.desc),
                            typeTag(fi.desc)));
                    ir.add(new VmInsn(VmOp.GET_FIELD, top, s1, 0, i, fid));
                    break;
                }
                case Opcodes.PUTFIELD: {
                    FieldInsnNode fi = (FieldInsnNode) node;
                    int fid = vmCtx.addFieldInfo(new FieldInfo(
                            meta.classSlot(fi.owner), meta.internString(fi.owner),
                            meta.fieldSlot(fi.owner, fi.name, fi.desc, false),
                            meta.internString(fi.name), meta.internString(fi.desc),
                            typeTag(fi.desc)));
                    ir.add(new VmInsn(VmOp.PUT_FIELD, s2, s1, 0, i, fid));
                    break;
                }
                case Opcodes.INVOKEVIRTUAL:
                case Opcodes.INVOKESPECIAL:
                case Opcodes.INVOKESTATIC:
                case Opcodes.INVOKEINTERFACE: {
                    MethodInsnNode call = (MethodInsnNode) node;
                    if (op == Opcodes.INVOKESTATIC
                            && "java/lang/Integer".equals(call.owner)
                            && "rotateLeft".equals(call.name)
                            && "(II)I".equals(call.desc)) {
                        VmInsn rot = new VmInsn(VmOp.XOR_ROTL, s2, s2, tempBase, i, s1 | (1 << 8));
                        ir.add(new VmInsn(VmOp.LOAD_I32, tempBase, 0, 0, i, 0));
                        ir.add(rot);
                        vmCtx.fusedSuperCount++;
                        break;
                    }
                    boolean isStaticCall = op == Opcodes.INVOKESTATIC;
                    Type[] cArgs = Type.getArgumentTypes(call.desc);
                    Type cRet = Type.getReturnType(call.desc);
                    int base = localCount + before - cArgs.length - (isStaticCall ? 0 : 1);
                    int dst = cRet.getSort() == Type.VOID ? 0 : (localCount + after - 1);
                    long argTypes = 0L;
                    for (int k = 0; k < cArgs.length; k++) {
                        argTypes |= ((long) typeTag(cArgs[k].getDescriptor())) << (k * 4);
                    }
                    int kind = isStaticCall ? 0 : (op == Opcodes.INVOKESPECIAL ? 2 : 1);
                    int cid = vmCtx.addCallInfo(new CallInfo(
                            meta.classSlot(call.owner), meta.internString(call.owner),
                            meta.methodSlot(call.owner, call.name, call.desc, isStaticCall),
                            meta.internString(call.name), meta.internString(call.desc),
                            kind, cArgs.length, retTag(cRet.getDescriptor()), argTypes));
                    ir.add(new VmInsn(VmOp.INVOKE, dst, base, 0, i, cid));
                    break;
                }
                case Opcodes.CHECKCAST: {
                    String desc = ((TypeInsnNode) node).desc;
                    if (!"java/lang/Object".equals(desc)) {
                        ir.add(new VmInsn(VmOp.CHECKCAST, s1, 0, 0, i, meta.classSlot(desc), meta.internString(desc)));
                    }
                    break;
                }
                case Opcodes.INSTANCEOF: {
                    String desc = ((TypeInsnNode) node).desc;
                    ir.add(new VmInsn(VmOp.INSTANCEOF, top, s1, 0, i, meta.classSlot(desc), meta.internString(desc)));
                    break;
                }
                default:
                    return null;
            }
        }
        jvmToFirstIr[size] = ir.size();
        if (ir.isEmpty()) {
            return null;
        }

        fuseSuperinstructions(ir, labelToIr, localCount, tempBase, vmCtx);

        int basePc = vmCtx.codeWords.size();
        int[] irWordOffset = new int[ir.size() + 1];
        int cursor = 0;
        for (int i = 0; i < ir.size(); i++) {
            irWordOffset[i] = cursor;
            cursor += ir.get(i).wordLen();
        }
        irWordOffset[ir.size()] = cursor;

        int methodSalt = meta.nextInt() | 1;
        int initRk = meta.nextInt();
        int[] irRk = new int[ir.size()];
        int[] w0Plain = new int[ir.size()];
        int rk = initRk;
        long rtKey = meta.runtimeXor();
        for (int i = 0; i < ir.size(); i++) {
            VmInsn ins = ir.get(i);
            irRk[i] = rk;
            int curPc = basePc + irWordOffset[i];
            int al = vmCtx.pickAliasIdx(ins.op);
            int opByte = vmCtx.opcodeFor(ins.op, al);
            int w0 = VmContext.packW0(opByte, al, ins.a, ins.b, ins.c);
            w0Plain[i] = w0;
            int wordFb0 = rk ^ methodSalt;
            int m0 = (int) meta.mix64(
                    rtKey ^ (methodSalt & 0xFFFFFFFFL) ^ ((long) curPc << 32) ^ (rk & 0xFFFFFFFFL)
                            ^ ((wordFb0 & 0xFFFFFFFFL) * meta.vmFbMul()));
            int w0Ct = w0 ^ m0;
            int shareLow = ((int) meta.expectedShare(curPc & 63)) & 0xFFFF;
            rk = Integer.rotateLeft(rk ^ w0Ct ^ methodSalt, meta.vmRkRot()) + shareLow;
        }

        int[] wordFbBox = new int[1];
        for (int i = 0; i < ir.size(); i++) {
            VmInsn ins = ir.get(i);
            int curPc = basePc + irWordOffset[i];
            int curRk = irRk[i];
            wordFbBox[0] = curRk ^ methodSalt;
            emitEncryptedWord(vmCtx, meta, curPc, curRk, methodSalt, rtKey, wordFbBox, w0Plain[i]);

            if (ins.op == VmOp.SWITCH_TBL) {
                int defIr = resolveLabelIr(labelToIr, ins.switchDefault, ir.size());
                int defPc = basePc + irWordOffset[defIr];
                int defDrk = irRk[Math.min(defIr, ir.size() - 1)] ^ curRk;
                emitEncryptedWord(vmCtx, meta, curPc + 1, curRk, methodSalt, rtKey, wordFbBox, ins.switchKeys[0]);
                emitEncryptedWord(vmCtx, meta, curPc + 2, curRk, methodSalt, rtKey, wordFbBox, ins.switchTargets.length);
                emitEncryptedWord(vmCtx, meta, curPc + 3, curRk, methodSalt, rtKey, wordFbBox, defPc);
                emitEncryptedWord(vmCtx, meta, curPc + 4, curRk, methodSalt, rtKey, wordFbBox, defDrk);
                for (int k = 0; k < ins.switchTargets.length; k++) {
                    int tIr = resolveLabelIr(labelToIr, ins.switchTargets[k], ir.size());
                    int tPc = basePc + irWordOffset[tIr];
                    int tDrk = irRk[Math.min(tIr, ir.size() - 1)] ^ curRk;
                    emitEncryptedWord(vmCtx, meta, curPc + 5 + k * 2, curRk, methodSalt, rtKey, wordFbBox, tPc);
                    emitEncryptedWord(vmCtx, meta, curPc + 6 + k * 2, curRk, methodSalt, rtKey, wordFbBox, tDrk);
                }
            } else if (ins.op == VmOp.SWITCH_LKP) {
                int defIr = resolveLabelIr(labelToIr, ins.switchDefault, ir.size());
                int defPc = basePc + irWordOffset[defIr];
                int defDrk = irRk[Math.min(defIr, ir.size() - 1)] ^ curRk;
                emitEncryptedWord(vmCtx, meta, curPc + 1, curRk, methodSalt, rtKey, wordFbBox, ins.switchTargets.length);
                emitEncryptedWord(vmCtx, meta, curPc + 2, curRk, methodSalt, rtKey, wordFbBox, defPc);
                emitEncryptedWord(vmCtx, meta, curPc + 3, curRk, methodSalt, rtKey, wordFbBox, defDrk);
                for (int k = 0; k < ins.switchTargets.length; k++) {
                    int tIr = resolveLabelIr(labelToIr, ins.switchTargets[k], ir.size());
                    int tPc = basePc + irWordOffset[tIr];
                    int tDrk = irRk[Math.min(tIr, ir.size() - 1)] ^ curRk;
                    emitEncryptedWord(vmCtx, meta, curPc + 4 + k * 3, curRk, methodSalt, rtKey, wordFbBox, ins.switchKeys[k]);
                    emitEncryptedWord(vmCtx, meta, curPc + 5 + k * 3, curRk, methodSalt, rtKey, wordFbBox, tPc);
                    emitEncryptedWord(vmCtx, meta, curPc + 6 + k * 3, curRk, methodSalt, rtKey, wordFbBox, tDrk);
                }
            } else {
                int[] words = ins.extra.clone();
                if (ins.jumpTarget != null) {
                    int tIr = resolveLabelIr(labelToIr, ins.jumpTarget, ir.size());
                    int tPc = basePc + irWordOffset[tIr];
                    int tDrk = irRk[Math.min(tIr, ir.size() - 1)] ^ curRk;
                    words[ins.jumpSlot] = tPc;
                    words[ins.rkDeltaSlot] = tDrk;
                }
                for (int k = 0; k < words.length; k++) {
                    emitEncryptedWord(vmCtx, meta, curPc + 1 + k, curRk, methodSalt, rtKey, wordFbBox, words[k]);
                }
            }
        }

        int endPc = vmCtx.codeWords.size();
        int exStart = vmCtx.exEntries.size();
        if (method.tryCatchBlocks != null) {
            for (TryCatchBlockNode tc : method.tryCatchBlocks) {
                Integer sJvm = jvmIndexes.get(tc.start);
                Integer eJvm = jvmIndexes.get(tc.end);
                Integer hIrObj = labelToIr.get(tc.handler);
                if (sJvm == null || eJvm == null || hIrObj == null) continue;
                int sIr = findFirstIrAtOrAfter(ir, sJvm, ir.size());
                int eIr = findFirstIrAtOrAfter(ir, eJvm, ir.size());
                int hIr = Math.min(hIrObj, ir.size() - 1);
                int sPc = basePc + irWordOffset[Math.min(sIr, ir.size())];
                int ePc = basePc + irWordOffset[Math.min(eIr, ir.size())];
                int hPc = basePc + irWordOffset[hIr];
                int cSlot = tc.type == null ? -1 : meta.classSlot(tc.type);
                int cName = tc.type == null ? -1 : meta.internString(tc.type);
                int hRkEnc = irRk[hIr] ^ (int) rtKey;
                vmCtx.exEntries.add(new ExEntry(sPc, ePc, hPc, cSlot, cName, localCount, hRkEnc));
            }
        }
        int exCount = vmCtx.exEntries.size() - exStart;
        int methodId = vmCtx.methods.size();
        vmCtx.methods.add(new MethodDesc(basePc, endPc, initRk ^ (int) rtKey, methodSalt, exStart, exCount));

        return emitWrapper(functionName, isStatic, method.desc, regCount, localCount, methodId);
    }

    private static int findFirstIrAtOrAfter(List<VmInsn> ir, int jvmIdx, int fallback) {
        for (int i = 0; i < ir.size(); i++) {
            if (ir.get(i).jvmIndex >= jvmIdx) {
                return i;
            }
        }
        return fallback;
    }

    private static int resolveLabelIr(Map<LabelNode, Integer> labelToIr, LabelNode label, int irSize) {
        Integer idx = labelToIr.get(label);
        if (idx == null || idx >= irSize) {
            return Math.max(0, irSize - 1);
        }
        return idx;
    }

    private static void emitEncryptedWord(
            VmContext vmCtx, NativeMetaPool meta, int pc, int rk, int methodSalt, long rtKey, int[] wordFbBox, int plainWord
    ) {
        int mask = (int) meta.mix64(
                rtKey ^ (methodSalt & 0xFFFFFFFFL) ^ ((long) pc << 32) ^ (rk & 0xFFFFFFFFL)
                        ^ ((wordFbBox[0] & 0xFFFFFFFFL) * meta.vmFbMul()));
        int cw = plainWord ^ mask;
        wordFbBox[0] = Integer.rotateLeft(wordFbBox[0] ^ cw, meta.vmFbRot()) + plainWord;
        vmCtx.codeWords.add(cw);
    }

    private static void fuseSuperinstructions(
            List<VmInsn> ir, Map<LabelNode, Integer> labelToIr, int localCount, int tempBase, VmContext vmCtx
    ) {
        boolean[] isTarget = new boolean[ir.size() + 1];
        for (Integer idx : labelToIr.values()) {
            if (idx >= 0 && idx <= ir.size()) {
                isTarget[idx] = true;
            }
        }

        int i = 0;
        while (i + 1 < ir.size()) {
            if (i + 2 < ir.size() && !isTarget[i + 1] && !isTarget[i + 2]) {
                VmInsn c0 = ir.get(i);
                VmInsn c1 = ir.get(i + 1);
                VmInsn c2 = ir.get(i + 2);
                if (c1.op == VmOp.MOV && c1.a >= localCount && c1.a != c0.a && c1.b != c0.a) {
                    if (c0.op == VmOp.ADD_I && c2.op == VmOp.MUL_I
                            && c0.a >= localCount && c2.a == c0.a && c2.b == c0.a && c2.c == c1.a) {
                        ir.set(i, new VmInsn(VmOp.ADD_MUL, c2.a, c0.b, c0.c, c0.jvmIndex, c1.b));
                        ir.set(i + 1, new VmInsn(VmOp.NOP, 0, 0, 0, c1.jvmIndex));
                        ir.set(i + 2, new VmInsn(VmOp.NOP, 0, 0, 0, c2.jvmIndex));
                        vmCtx.fusedSuperCount++;
                        i += 3;
                        continue;
                    }
                    if (c0.op == VmOp.MUL_I && c2.op == VmOp.ADD_I
                            && c0.a >= localCount && c2.a == c0.a && c2.b == c0.a && c2.c == c1.a) {
                        ir.set(i, new VmInsn(VmOp.MUL_ADD, c2.a, c0.b, c0.c, c0.jvmIndex, c1.b));
                        ir.set(i + 1, new VmInsn(VmOp.NOP, 0, 0, 0, c1.jvmIndex));
                        ir.set(i + 2, new VmInsn(VmOp.NOP, 0, 0, 0, c2.jvmIndex));
                        vmCtx.fusedSuperCount++;
                        i += 3;
                        continue;
                    }
                    if (c0.op == VmOp.ADD_I && c2.op == VmOp.XOR_I
                            && c0.a >= localCount && c2.a == c0.a && c2.b == c0.a && c2.c == c1.a) {
                        ir.set(i, new VmInsn(VmOp.ADD_XOR, c2.a, c0.b, c0.c, c0.jvmIndex, c1.b));
                        ir.set(i + 1, new VmInsn(VmOp.NOP, 0, 0, 0, c1.jvmIndex));
                        ir.set(i + 2, new VmInsn(VmOp.NOP, 0, 0, 0, c2.jvmIndex));
                        vmCtx.fusedSuperCount++;
                        i += 3;
                        continue;
                    }
                    if (c0.op == VmOp.XOR_ROTL && (c0.extra[0] >>> 8) == 1 && c0.c == tempBase
                            && c2.op == VmOp.XOR_I && c0.a >= localCount && c2.a == c0.a && c2.b == c0.a && c2.c == c1.a) {
                        int shReg = c0.extra[0] & 0xFF;
                        ir.set(i, new VmInsn(VmOp.XOR_ROTL, c2.a, c0.b, c1.b, c0.jvmIndex, shReg | (1 << 8)));
                        ir.set(i + 1, new VmInsn(VmOp.NOP, 0, 0, 0, c1.jvmIndex));
                        ir.set(i + 2, new VmInsn(VmOp.NOP, 0, 0, 0, c2.jvmIndex));
                        vmCtx.fusedSuperCount++;
                        i += 3;
                        continue;
                    }
                } else if (c1.op == VmOp.LOAD_I32 && c1.a >= localCount && c1.a != c0.a) {
                    if (c0.op == VmOp.ADD_I && c2.op == VmOp.MUL_I
                            && c0.a >= localCount && c2.a == c0.a && c2.b == c0.a && c2.c == c1.a) {
                        ir.set(i, new VmInsn(VmOp.LOAD_I32, tempBase, 0, 0, c1.jvmIndex, c1.extra[0]));
                        ir.set(i + 1, new VmInsn(VmOp.ADD_MUL, c2.a, c0.b, c0.c, c0.jvmIndex, tempBase));
                        ir.set(i + 2, new VmInsn(VmOp.NOP, 0, 0, 0, c2.jvmIndex));
                        vmCtx.fusedSuperCount++;
                        i += 3;
                        continue;
                    }
                    if (c0.op == VmOp.MUL_I && c2.op == VmOp.ADD_I
                            && c0.a >= localCount && c2.a == c0.a && c2.b == c0.a && c2.c == c1.a) {
                        ir.set(i, new VmInsn(VmOp.LOAD_I32, tempBase, 0, 0, c1.jvmIndex, c1.extra[0]));
                        ir.set(i + 1, new VmInsn(VmOp.MUL_ADD, c2.a, c0.b, c0.c, c0.jvmIndex, tempBase));
                        ir.set(i + 2, new VmInsn(VmOp.NOP, 0, 0, 0, c2.jvmIndex));
                        vmCtx.fusedSuperCount++;
                        i += 3;
                        continue;
                    }
                    if (c0.op == VmOp.ADD_I && c2.op == VmOp.XOR_I
                            && c0.a >= localCount && c2.a == c0.a && c2.b == c0.a && c2.c == c1.a) {
                        ir.set(i, new VmInsn(VmOp.LOAD_I32, tempBase, 0, 0, c1.jvmIndex, c1.extra[0]));
                        ir.set(i + 1, new VmInsn(VmOp.ADD_XOR, c2.a, c0.b, c0.c, c0.jvmIndex, tempBase));
                        ir.set(i + 2, new VmInsn(VmOp.NOP, 0, 0, 0, c2.jvmIndex));
                        vmCtx.fusedSuperCount++;
                        i += 3;
                        continue;
                    }
                }
            }
            if (isTarget[i + 1]) {
                i++;
                continue;
            }
            VmInsn cur = ir.get(i);
            VmInsn next = ir.get(i + 1);

            if (cur.op == VmOp.ADD_I && next.op == VmOp.MUL_I
                    && cur.a >= localCount && next.a == cur.a && next.b == cur.a) {
                VmInsn fused = new VmInsn(VmOp.ADD_MUL, next.a, cur.b, cur.c, cur.jvmIndex, next.c);
                ir.set(i, fused);
                ir.set(i + 1, new VmInsn(VmOp.NOP, 0, 0, 0, next.jvmIndex));
                vmCtx.fusedSuperCount++;
                i += 2;
                continue;
            }
            if (cur.op == VmOp.MUL_I && next.op == VmOp.ADD_I
                    && cur.a >= localCount && next.a == cur.a && next.b == cur.a) {
                VmInsn fused = new VmInsn(VmOp.MUL_ADD, next.a, cur.b, cur.c, cur.jvmIndex, next.c);
                ir.set(i, fused);
                ir.set(i + 1, new VmInsn(VmOp.NOP, 0, 0, 0, next.jvmIndex));
                vmCtx.fusedSuperCount++;
                i += 2;
                continue;
            }
            if (cur.op == VmOp.ADD_I && next.op == VmOp.XOR_I
                    && cur.a >= localCount && next.a == cur.a && next.b == cur.a) {
                VmInsn fused = new VmInsn(VmOp.ADD_XOR, next.a, cur.b, cur.c, cur.jvmIndex, next.c);
                ir.set(i, fused);
                ir.set(i + 1, new VmInsn(VmOp.NOP, 0, 0, 0, next.jvmIndex));
                vmCtx.fusedSuperCount++;
                i += 2;
                continue;
            }
            if (cur.op == VmOp.XOR_ROTL && (cur.extra[0] >>> 8) == 1 && cur.c == tempBase
                    && next.op == VmOp.XOR_I && cur.a >= localCount && next.a == cur.a && next.b == cur.a) {
                int shReg = cur.extra[0] & 0xFF;
                VmInsn fused = new VmInsn(VmOp.XOR_ROTL, next.a, cur.b, next.c, cur.jvmIndex, shReg | (1 << 8));
                ir.set(i, fused);
                ir.set(i + 1, new VmInsn(VmOp.NOP, 0, 0, 0, next.jvmIndex));
                vmCtx.fusedSuperCount++;
                i += 2;
                continue;
            }
            if (cur.op == VmOp.XOR_I && next.op == VmOp.XOR_ROTL && (next.extra[0] >>> 8) == 1 && next.c == tempBase
                    && cur.a >= localCount && next.a == cur.a && next.b == cur.a) {
                int shReg = next.extra[0] & 0xFF;
                VmInsn fused = new VmInsn(VmOp.XOR_ROTL, next.a, cur.b, cur.c, cur.jvmIndex, shReg);
                ir.set(i, fused);
                ir.set(i + 1, new VmInsn(VmOp.NOP, 0, 0, 0, next.jvmIndex));
                vmCtx.fusedSuperCount++;
                i += 2;
                continue;
            }
            i++;
        }
    }

    private static String emitWrapper(
            String functionName, boolean isStatic, String desc, int regCount, int localCount, int methodId
    ) {
        Type[] args = Type.getArgumentTypes(desc);
        Type ret = Type.getReturnType(desc);
        String retDesc = ret.getDescriptor();
        StringBuilder sb = new StringBuilder(512);
        sb.append("static KN_OBF_ATTR ").append(CType.declare(retDesc))
                .append(" JNICALL ").append(functionName).append("(JNIEnv *env, ")
                .append(isStatic ? "jclass clazz" : "jobject self");
        for (int i = 0; i < args.length; i++) {
            sb.append(", ").append(CType.declare(args[i].getDescriptor())).append(" arg").append(i);
        }
        sb.append(") {\n");
        sb.append("    (void)env; ").append(isStatic ? "(void)clazz;\n" : "(void)self;\n");
        sb.append("    if ((*env)->PushLocalFrame(env, 128) < 0) { ").append(CType.defaultReturn(retDesc)).append(" }\n");
        sb.append("    jvalue _regs[").append(regCount).append("];\n");
        sb.append("    uint64_t _reg_k[").append(regCount).append("];\n");
        sb.append("    uint8_t _is_ref[").append(regCount).append("];\n");
        sb.append("    memset(_regs, 0, sizeof(_regs));\n");
        sb.append("    memset(_reg_k, 0, sizeof(_reg_k));\n");
        sb.append("    memset(_is_ref, 0, sizeof(_is_ref));\n");
        int slot = 0;
        if (!isStatic) {
            sb.append("    _regs[0].l = self; _is_ref[0] = 1u;\n");
            slot = 1;
        }
        for (int i = 0; i < args.length; i++) {
            String d = args[i].getDescriptor();
            if (StackFlow.kind(d) == StackFlow.REF) {
                sb.append("    _regs[").append(slot).append("].l = arg").append(i).append("; _is_ref[").append(slot).append("] = 1u;\n");
            } else {
                switch (d.charAt(0)) {
                    case 'J':
                        sb.append("    _regs[").append(slot).append("].j = arg").append(i).append(";\n");
                        break;
                    case 'F':
                        sb.append("    { uint32_t _fb = 0u; memcpy(&_fb, &arg").append(i).append(", 4); _regs[").append(slot).append("].j = (jlong)(uint64_t)_fb; }\n");
                        break;
                    case 'D':
                        sb.append("    { uint64_t _db = 0ULL; memcpy(&_db, &arg").append(i).append(", 8); _regs[").append(slot).append("].j = (jlong)_db; }\n");
                        break;
                    default:
                        sb.append("    _regs[").append(slot).append("].j = (jlong)(uint64_t)(uint32_t)(jint)arg").append(i).append(";\n");
                        break;
                }
            }
            slot += args[i].getSize();
        }
        sb.append("    jvalue _rv = kn_vm_run(env, _regs, _reg_k, _is_ref, ").append(regCount)
                .append("u, ").append(localCount).append("u, ").append(methodId).append("u);\n");
        switch (retDesc.charAt(0)) {
            case 'V':
                sb.append("    (void)_rv; (*env)->PopLocalFrame(env, NULL); return;\n");
                break;
            case 'Z':
                sb.append("    (*env)->PopLocalFrame(env, NULL); return (jboolean)((uint32_t)_rv.j & 1u);\n");
                break;
            case 'B':
            case 'C':
            case 'S':
            case 'I':
                sb.append("    (*env)->PopLocalFrame(env, NULL); return (").append(CType.declare(retDesc)).append(")(jint)(uint32_t)_rv.j;\n");
                break;
            case 'J':
                sb.append("    (*env)->PopLocalFrame(env, NULL); return _rv.j;\n");
                break;
            case 'F':
                sb.append("    (*env)->PopLocalFrame(env, NULL); return kn_f((uint32_t)_rv.j);\n");
                break;
            case 'D':
                sb.append("    (*env)->PopLocalFrame(env, NULL); return kn_d((uint64_t)_rv.j);\n");
                break;
            default:
                sb.append("    return (").append(CType.declare(retDesc)).append(")kn_pop_ret(env, _rv.l);\n");
                break;
        }
        sb.append("}\n");
        return sb.toString();
    }

    private static void emitLoadClassIr(List<VmInsn> ir, int dst, Type tv, int jvmIdx, NativeMetaPool meta) {
        int sort = tv.getSort();
        if (sort >= Type.VOID && sort <= Type.DOUBLE) {
            String wrapper = switch (sort) {
                case Type.VOID -> "java/lang/Void";
                case Type.BOOLEAN -> "java/lang/Boolean";
                case Type.BYTE -> "java/lang/Byte";
                case Type.CHAR -> "java/lang/Character";
                case Type.SHORT -> "java/lang/Short";
                case Type.INT -> "java/lang/Integer";
                case Type.LONG -> "java/lang/Long";
                case Type.FLOAT -> "java/lang/Float";
                default -> "java/lang/Double";
            };
            ir.add(new VmInsn(
                    VmOp.LOAD_CLS, dst, 1, 0, jvmIdx,
                    meta.classSlot(wrapper), meta.internString(wrapper),
                    meta.fieldSlot(wrapper, "TYPE", "Ljava/lang/Class;", true),
                    meta.internString("TYPE"), meta.internString("Ljava/lang/Class;")
            ));
        } else {
            String name = sort == Type.ARRAY ? tv.getDescriptor() : tv.getInternalName();
            ir.add(new VmInsn(VmOp.LOAD_CLS, dst, 0, 0, jvmIdx, meta.classSlot(name), meta.internString(name)));
        }
    }

    private static void emitStackManipIr(
            List<VmInsn> ir, int opcode, int localCount, int before, StackFlow.State state, int tempBase, int jvmIdx
    ) {
        int consumed;
        int[] perm;
        int cat0 = state.category(0);
        switch (opcode) {
            case Opcodes.DUP -> { consumed = 1; perm = new int[]{0, 0}; }
            case Opcodes.DUP_X1 -> { consumed = 2; perm = new int[]{1, 0, 1}; }
            case Opcodes.DUP_X2 -> {
                if (state.category(1) == 2) { consumed = 2; perm = new int[]{1, 0, 1}; }
                else { consumed = 3; perm = new int[]{2, 0, 1, 2}; }
            }
            case Opcodes.DUP2 -> {
                if (cat0 == 2) { consumed = 1; perm = new int[]{0, 0}; }
                else { consumed = 2; perm = new int[]{0, 1, 0, 1}; }
            }
            case Opcodes.DUP2_X1 -> {
                if (cat0 == 2) { consumed = 2; perm = new int[]{1, 0, 1}; }
                else { consumed = 3; perm = new int[]{1, 2, 0, 1, 2}; }
            }
            case Opcodes.DUP2_X2 -> {
                if (cat0 == 2) {
                    if (state.category(1) == 2) { consumed = 2; perm = new int[]{1, 0, 1}; }
                    else { consumed = 3; perm = new int[]{2, 0, 1, 2}; }
                } else if (state.category(2) == 2) {
                    consumed = 3; perm = new int[]{1, 2, 0, 1, 2};
                } else {
                    consumed = 4; perm = new int[]{2, 3, 0, 1, 2, 3};
                }
            }
            default -> { consumed = 2; perm = new int[]{1, 0}; }
        }
        int base = localCount + before - consumed;
        for (int k = 0; k < consumed; k++) {
            ir.add(new VmInsn(VmOp.MOV, tempBase + k, base + k, 0, jvmIdx));
        }
        for (int k = 0; k < perm.length; k++) {
            ir.add(new VmInsn(VmOp.MOV, base + k, tempBase + perm[k], 0, jvmIdx));
        }
    }

    private static int typeTag(String desc) {
        return switch (desc.charAt(0)) {
            case 'Z' -> 1;
            case 'B' -> 2;
            case 'C' -> 3;
            case 'S' -> 4;
            case 'I' -> 5;
            case 'J' -> 6;
            case 'F' -> 7;
            case 'D' -> 8;
            default -> 9;
        };
    }

    private static int retTag(String desc) {
        return desc.charAt(0) == 'V' ? 0 : typeTag(desc);
    }
}
