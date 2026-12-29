package dev.kxwie.studios.kiwinative.translate;

import java.io.ByteArrayOutputStream;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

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

    private final long masterKey;
    private final long runtimeXor;
    private final int flowMask;
    private final SecureRandom rng;
    private final ByteArrayOutputStream encryptedBytes = new ByteArrayOutputStream(4096);
    private final Map<String, Integer> stringIds = new LinkedHashMap<>();
    private final List<Entry> entries = new ArrayList<>();
    private final Map<String, Integer> classSlots = new LinkedHashMap<>();
    private final Map<String, Integer> methodSlots = new LinkedHashMap<>();
    private final Map<String, Integer> fieldSlots = new LinkedHashMap<>();

    public NativeMetaPool() {
        this.rng = new SecureRandom();
        this.masterKey = this.rng.nextLong() | 1L;
        this.runtimeXor = this.rng.nextLong() | 1L;
        int fm;
        do {
            fm = this.rng.nextInt();
        } while (fm == 0);
        this.flowMask = fm;
    }

    public long runtimeXor() {
        return this.runtimeXor;
    }

    public int flowMask() {
        return this.flowMask;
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
            int mask = (int) (splitMix64(this.masterKey ^ nonce ^ ((long) id << 32) ^ (long) i) & 0xFFL);
            this.encryptedBytes.write((mutf8[i] & 0xFF) ^ mask);
        }
        this.entries.add(new Entry(offset, mutf8.length, nonce));
        this.stringIds.put(value, id);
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

    public static long splitMix64(long x) {
        x += 0x9E3779B97F4A7C15L;
        x = (x ^ (x >>> 30)) * 0xBF58476D1CE4E5B9L;
        x = (x ^ (x >>> 27)) * 0x94D049BB133111EBL;
        return x ^ (x >>> 31);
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

    public String emitC() {
        return emitC(true);
    }

    public String emitC(boolean isStaticLinkage) {
        String lk = isStaticLinkage ? "static " : "";
        byte[] bytes = this.encryptedBytes.toByteArray();
        int classCount = Math.max(1, this.classSlots.size());
        int methodCount = Math.max(1, this.methodSlots.size());
        int fieldCount = Math.max(1, this.fieldSlots.size());
        long storedMaster = this.masterKey ^ this.runtimeXor;

        StringBuilder out = new StringBuilder(Math.max(6144, bytes.length * 4 + 3072));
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
        out.append(lk).append("uint64_t kn_sm64(uint64_t x) {\n")
                .append("    x += 0x9E3779B97F4A7C15ULL;\n")
                .append("    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;\n")
                .append("    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;\n")
                .append("    return x ^ (x >> 31);\n")
                .append("}\n");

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
        out.append("static volatile uint64_t kn_rt_key = 0ULL;\n");
        out.append(lk).append("volatile uint32_t kn_flow_mask = 0u;\n");
        out.append(lk).append("uint64_t kn_rt_load(void) { return kn_u64_load(&kn_rt_key); }\n\n");

        out.append(lk).append("void kn_wipe(void *ptr, size_t n) {\n")
                .append("    volatile uint8_t *p = (volatile uint8_t *)ptr;\n")
                .append("    for (size_t i = 0; i < n; i++) p[i] = 0;\n")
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
                .append("    if (ns != NULL && ds != NULL) {\n")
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
                .append("    if (ns != NULL && ds != NULL) {\n")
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
}
