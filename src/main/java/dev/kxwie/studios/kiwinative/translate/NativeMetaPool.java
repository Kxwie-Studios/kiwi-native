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

    public String emitC() {
        byte[] bytes = this.encryptedBytes.toByteArray();
        int classCount = Math.max(1, this.classSlots.size());
        int methodCount = Math.max(1, this.methodSlots.size());
        int fieldCount = Math.max(1, this.fieldSlots.size());

        StringBuilder out = new StringBuilder(Math.max(4096, bytes.length * 4 + 2048));
        out.append("typedef struct { uint32_t off; uint32_t len; uint64_t nonce; } KnMeta;\n");
        out.append("static uint64_t kn_sm64(uint64_t x) {\n")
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

        out.append("static jclass kn_cc[").append(classCount).append("];\n");
        out.append("static jmethodID kn_mc[").append(methodCount).append("];\n");
        out.append("static jfieldID kn_fc[").append(fieldCount).append("];\n");
        out.append("static const uint64_t kn_mk = 0x").append(Long.toHexString(this.masterKey)).append("ULL;\n\n");

        out.append("static void kn_wipe(void *ptr, size_t n) {\n")
                .append("    volatile uint8_t *p = (volatile uint8_t *)ptr;\n")
                .append("    for (size_t i = 0; i < n; i++) p[i] = 0;\n")
                .append("}\n")
                .append("static char *kn_meta_dec(uint32_t id, char *sbuf, size_t scap, size_t *out_len) {\n")
                .append("    KnMeta m = kn_mt[id];\n")
                .append("    char *dst = (m.len + 1u <= scap) ? sbuf : (char *)malloc((size_t)m.len + 1u);\n")
                .append("    if (dst == NULL) return NULL;\n")
                .append("    for (uint32_t i = 0; i < m.len; i++) {\n")
                .append("        uint8_t k = (uint8_t)(kn_sm64(kn_mk ^ m.nonce ^ ((uint64_t)id << 32) ^ (uint64_t)i) & 0xFFu);\n")
                .append("        dst[i] = (char)(kn_mp[m.off + i] ^ k);\n")
                .append("    }\n")
                .append("    dst[m.len] = '\\0';\n")
                .append("    if (out_len != NULL) *out_len = (size_t)m.len;\n")
                .append("    return dst;\n")
                .append("}\n")
                .append("static void kn_meta_free(char *p, char *sbuf, size_t len) {\n")
                .append("    if (p == NULL) return;\n")
                .append("    kn_wipe(p, len + 1u);\n")
                .append("    if (p != sbuf) free(p);\n")
                .append("}\n")
                .append("static jclass kn_cls(JNIEnv *env, uint32_t slot, uint32_t name_id) {\n")
                .append("    if (kn_cc[slot] != NULL) return kn_cc[slot];\n")
                .append("    char sb[256]; size_t n = 0;\n")
                .append("    char *s = kn_meta_dec(name_id, sb, sizeof(sb), &n);\n")
                .append("    if (s == NULL) return NULL;\n")
                .append("    jclass local = (*env)->FindClass(env, s);\n")
                .append("    kn_meta_free(s, sb, n);\n")
                .append("    if (local == NULL) return NULL;\n")
                .append("    jclass global = (jclass)(*env)->NewGlobalRef(env, local);\n")
                .append("    (*env)->DeleteLocalRef(env, local);\n")
                .append("    if (global != NULL) kn_cc[slot] = global;\n")
                .append("    return global;\n")
                .append("}\n")
                .append("static jmethodID kn_mid(JNIEnv *env, uint32_t slot, jclass cls, uint32_t name_id, uint32_t desc_id, int is_static) {\n")
                .append("    if (kn_mc[slot] != NULL) return kn_mc[slot];\n")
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
                .append("    if (m != NULL) kn_mc[slot] = m;\n")
                .append("    return m;\n")
                .append("}\n")
                .append("static jfieldID kn_fid(JNIEnv *env, uint32_t slot, jclass cls, uint32_t name_id, uint32_t desc_id, int is_static) {\n")
                .append("    if (kn_fc[slot] != NULL) return kn_fc[slot];\n")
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
                .append("    if (f != NULL) kn_fc[slot] = f;\n")
                .append("    return f;\n")
                .append("}\n")
                .append("static void kn_throw(JNIEnv *env, uint32_t cls_slot, uint32_t cls_name_id, const char *msg) {\n")
                .append("    jclass c = kn_cls(env, cls_slot, cls_name_id);\n")
                .append("    if (c != NULL) (*env)->ThrowNew(env, c, msg != NULL ? msg : \"\");\n")
                .append("}\n\n");

        return out.toString();
    }
}
