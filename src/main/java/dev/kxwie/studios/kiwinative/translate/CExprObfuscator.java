package dev.kxwie.studios.kiwinative.translate;

public final class CExprObfuscator {
    private final NativeMetaPool meta;
    private final boolean constObf;
    private final boolean mbaObf;
    private int opSeq;

    public CExprObfuscator(NativeMetaPool meta, boolean constObf, boolean mbaObf) {
        this.meta = meta;
        this.constObf = constObf;
        this.mbaObf = mbaObf;
        this.opSeq = 0;
    }

    public boolean isConstObf() {
        return this.constObf;
    }

    public boolean isMbaObf() {
        return this.mbaObf;
    }

    public String synthU32(int target) {
        if (!this.constObf) {
            return Integer.toUnsignedString(target) + "u";
        }
        int k0 = (int) this.meta.expectedShare(this.meta.poly32S0());
        int k1 = ((int) this.meta.expectedShare(this.meta.poly32S1())) | 1;
        int k2 = ((int) this.meta.expectedShare(this.meta.poly32S2())) & ~1;
        int x = invertPoly32(target, k0, k1, k2);

        int s1 = this.meta.nextInt(64);
        int s2 = (s1 + 1 + this.meta.nextInt(62)) & 63;
        int s3 = (s2 + 1 + this.meta.nextInt(61)) & 63;
        if (s3 == s1) {
            s3 = (s3 + 1) & 63;
        }
        int a = this.meta.nextInt() | 1;
        int b = this.meta.nextInt() | 1;
        int v1 = (int) this.meta.expectedShare(s1);
        int v2 = (int) this.meta.expectedShare(s2);
        int v3 = (int) this.meta.expectedShare(s3);
        int encC = (x ^ v3) - (v1 * a + v2 * b);

        return "kn_poly_dec32((((uint32_t)kn_rt_shares[" + s1 + "] * " + Integer.toUnsignedString(a)
                + "u + (uint32_t)kn_rt_shares[" + s2 + "] * " + Integer.toUnsignedString(b)
                + "u + " + Integer.toUnsignedString(encC) + "u) ^ kn_bar32((uint32_t)kn_rt_shares[" + s3 + "])))";
    }

    public String synthI32(int target) {
        if (!this.constObf) {
            return target == Integer.MIN_VALUE ? "INT32_MIN" : Integer.toString(target);
        }
        return "(jint)" + synthU32(target);
    }

    public String synthU64(long target) {
        if (!this.constObf) {
            return "0x" + Long.toHexString(target) + "ULL";
        }
        long k0 = this.meta.expectedShare(this.meta.poly64S0());
        long k1 = this.meta.expectedShare(this.meta.poly64S1()) | 1L;
        long k2 = this.meta.expectedShare(this.meta.poly64S2()) & ~1L;
        long x = invertPoly64(target, k0, k1, k2);

        int s1 = this.meta.nextInt(64);
        int s2 = (s1 + 1 + this.meta.nextInt(62)) & 63;
        int s3 = (s2 + 1 + this.meta.nextInt(61)) & 63;
        if (s3 == s1) {
            s3 = (s3 + 1) & 63;
        }
        long a = this.meta.nextKey() | 1L;
        long b = this.meta.nextKey() | 1L;
        long v1 = this.meta.expectedShare(s1);
        long v2 = this.meta.expectedShare(s2);
        long v3 = this.meta.expectedShare(s3);
        long encC = (x ^ v3) - (v1 * a + v2 * b);

        return "kn_poly_dec64(((kn_rt_shares[" + s1 + "] * 0x" + Long.toHexString(a)
                + "ULL + kn_rt_shares[" + s2 + "] * 0x" + Long.toHexString(b)
                + "ULL + 0x" + Long.toHexString(encC) + "ULL) ^ kn_bar64(kn_rt_shares[" + s3 + "])))";
    }

    public String synthI64(long target) {
        if (!this.constObf) {
            return target == Long.MIN_VALUE ? "INT64_MIN" : (target + "LL");
        }
        return "(jlong)" + synthU64(target);
    }

    public String synthF32(float value) {
        int bits = Float.floatToRawIntBits(value);
        if (!this.constObf) {
            return "kn_f(0x" + Integer.toHexString(bits) + "u)";
        }
        return "kn_f(" + synthU32(bits) + ")";
    }

    public String synthF64(double value) {
        long bits = Double.doubleToRawLongBits(value);
        if (!this.constObf) {
            return "kn_d(0x" + Long.toHexString(bits) + "ULL)";
        }
        return "kn_d(" + synthU64(bits) + ")";
    }

    public String add32(String lhs, String rhs) {
        if (!this.mbaObf) {
            return "(jint)((uint32_t)(" + lhs + ") + (uint32_t)(" + rhs + "))";
        }
        int v = (this.opSeq++) % 3;
        if (v == 1) {
            return "(jint)kn_wb_add32((uint32_t)(" + lhs + "), (uint32_t)(" + rhs + "))";
        }
        String fn = (v == 0) ? "kn_mba_add32" : "kn_mba2_add32";
        return "(jint)" + fn + "((uint32_t)(" + lhs + "), (uint32_t)(" + rhs + "), " + this.meta.nextInt(64) + "u)";
    }

    public String sub32(String lhs, String rhs) {
        if (!this.mbaObf) {
            return "(jint)((uint32_t)(" + lhs + ") - (uint32_t)(" + rhs + "))";
        }
        int v = (this.opSeq++) % 3;
        if (v == 1) {
            return "(jint)kn_wb_sub32((uint32_t)(" + lhs + "), (uint32_t)(" + rhs + "))";
        }
        String fn = (v == 0) ? "kn_mba_sub32" : "kn_mba2_sub32";
        return "(jint)" + fn + "((uint32_t)(" + lhs + "), (uint32_t)(" + rhs + "), " + this.meta.nextInt(64) + "u)";
    }

    public String mul32(String lhs, String rhs) {
        if (!this.mbaObf) {
            return "(jint)((uint32_t)(" + lhs + ") * (uint32_t)(" + rhs + "))";
        }
        String fn = ((this.opSeq++) & 1) == 0 ? "kn_mba_mul32" : "kn_mba2_mul32";
        return "(jint)" + fn + "((uint32_t)(" + lhs + "), (uint32_t)(" + rhs + "), " + this.meta.nextInt(64) + "u)";
    }

    public String xor32(String lhs, String rhs) {
        if (!this.mbaObf) {
            return "(" + lhs + " ^ " + rhs + ")";
        }
        int v = (this.opSeq++) % 3;
        if (v == 1) {
            return "(jint)kn_wb_xor32((uint32_t)(" + lhs + "), (uint32_t)(" + rhs + "))";
        }
        String fn = (v == 0) ? "kn_mba_xor32" : "kn_mba2_xor32";
        return "(jint)" + fn + "((uint32_t)(" + lhs + "), (uint32_t)(" + rhs + "), " + this.meta.nextInt(64) + "u)";
    }

    public String and32(String lhs, String rhs) {
        if (!this.mbaObf) {
            return "(" + lhs + " & " + rhs + ")";
        }
        int v = (this.opSeq++) % 3;
        if (v == 1) {
            return "(jint)kn_wb_and32((uint32_t)(" + lhs + "), (uint32_t)(" + rhs + "))";
        }
        String fn = (v == 0) ? "kn_mba_and32" : "kn_mba2_and32";
        return "(jint)" + fn + "((uint32_t)(" + lhs + "), (uint32_t)(" + rhs + "), " + this.meta.nextInt(64) + "u)";
    }

    public String or32(String lhs, String rhs) {
        if (!this.mbaObf) {
            return "(" + lhs + " | " + rhs + ")";
        }
        int v = (this.opSeq++) % 3;
        if (v == 1) {
            return "(jint)kn_wb_or32((uint32_t)(" + lhs + "), (uint32_t)(" + rhs + "))";
        }
        String fn = (v == 0) ? "kn_mba_or32" : "kn_mba2_or32";
        return "(jint)" + fn + "((uint32_t)(" + lhs + "), (uint32_t)(" + rhs + "), " + this.meta.nextInt(64) + "u)";
    }

    public String neg32(String expr) {
        if (!this.mbaObf) {
            return "(jint)(0u - (uint32_t)(" + expr + "))";
        }
        return "(jint)kn_mba_neg32((uint32_t)(" + expr + "), " + this.meta.nextInt(64) + "u)";
    }

    public String add64(String lhs, String rhs) {
        if (!this.mbaObf) {
            return "(jlong)((uint64_t)(" + lhs + ") + (uint64_t)(" + rhs + "))";
        }
        String fn = ((this.opSeq++) & 1) == 0 ? "kn_mba_add64" : "kn_mba2_add64";
        return "(jlong)" + fn + "((uint64_t)(" + lhs + "), (uint64_t)(" + rhs + "), " + this.meta.nextInt(64) + "u)";
    }

    public String sub64(String lhs, String rhs) {
        if (!this.mbaObf) {
            return "(jlong)((uint64_t)(" + lhs + ") - (uint64_t)(" + rhs + "))";
        }
        String fn = ((this.opSeq++) & 1) == 0 ? "kn_mba_sub64" : "kn_mba2_sub64";
        return "(jlong)" + fn + "((uint64_t)(" + lhs + "), (uint64_t)(" + rhs + "), " + this.meta.nextInt(64) + "u)";
    }

    public String xor64(String lhs, String rhs) {
        if (!this.mbaObf) {
            return "(" + lhs + " ^ " + rhs + ")";
        }
        String fn = ((this.opSeq++) & 1) == 0 ? "kn_mba_xor64" : "kn_mba2_xor64";
        return "(jlong)" + fn + "((uint64_t)(" + lhs + "), (uint64_t)(" + rhs + "), " + this.meta.nextInt(64) + "u)";
    }

    public String cmp32(String lhs, String rhs, int cmpOp, String plainOp) {
        if (!this.mbaObf) {
            return "(" + lhs + " " + plainOp + " " + rhs + ")";
        }
        return "(kn_mba_cmp32(" + lhs + ", " + rhs + ", " + cmpOp + ", " + this.meta.nextInt(64) + "u) != 0)";
    }

    public static int invertPoly32(int target, int k0, int k1, int k2) {
        int x = target - k0;
        for (int i = 0; i < 6; i++) {
            int fx = k0 + x * (k1 + x * k2);
            int dfx = k1 + 2 * k2 * x;
            int inv = modInverse32(dfx);
            x = x - (fx - target) * inv;
        }
        int check = k0 + x * (k1 + x * k2);
        if (check != target) {
            throw new IllegalStateException("32-bit quadratic polynomial inversion failed");
        }
        return x;
    }

    public static long invertPoly64(long target, long k0, long k1, long k2) {
        long x = target - k0;
        for (int i = 0; i < 7; i++) {
            long fx = k0 + x * (k1 + x * k2);
            long dfx = k1 + 2L * k2 * x;
            long inv = modInverse64(dfx);
            x = x - (fx - target) * inv;
        }
        long check = k0 + x * (k1 + x * k2);
        if (check != target) {
            throw new IllegalStateException("64-bit quadratic polynomial inversion failed");
        }
        return x;
    }

    private static int modInverse32(int a) {
        int x = a;
        x *= 2 - a * x;
        x *= 2 - a * x;
        x *= 2 - a * x;
        x *= 2 - a * x;
        return x;
    }

    private static long modInverse64(long a) {
        long x = a;
        x *= 2L - a * x;
        x *= 2L - a * x;
        x *= 2L - a * x;
        x *= 2L - a * x;
        x *= 2L - a * x;
        return x;
    }
}
