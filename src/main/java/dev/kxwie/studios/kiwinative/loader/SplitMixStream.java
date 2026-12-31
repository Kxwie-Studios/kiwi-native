package dev.kxwie.studios.kiwinative.loader;

import java.io.IOException;
import java.io.InputStream;

final class SplitMixStream extends InputStream {
    private final InputStream delegate;
    private final long seed;
    private long pos;
    private long cachedBlk = -1L;
    private long cachedWord;
    private final byte[] one = new byte[1];

    SplitMixStream(InputStream delegate, long k0, long k1, long nonce) {
        this.delegate = delegate;
        this.seed = (k0 ^ k1) + nonce;
    }

    static long streamWeyl() {
        return 0x6B43A9B5D27F1E3DL;
    }

    static long streamMul1() {
        return 0xC49F3B27E15A8D63L;
    }

    static long streamMul2() {
        return 0x8E71D4A92C6B5F17L;
    }

    static long mix64(long x) {
        x += streamWeyl();
        x = (x ^ (x >>> 30)) * streamMul1();
        x = (x ^ (x >>> 27)) * streamMul2();
        return x ^ (x >>> 31);
    }

    private int keyByte(long offset) {
        long blk = offset >>> 3;
        if (blk != this.cachedBlk) {
            this.cachedBlk = blk;
            this.cachedWord = mix64(this.seed + blk * streamWeyl());
        }
        return (int) ((this.cachedWord >>> (((int) (offset & 7L)) << 3)) & 0xFFL);
    }

    @Override
    public int read() throws IOException {
        int n = this.read(this.one, 0, 1);
        return n == -1 ? -1 : (this.one[0] & 0xFF);
    }

    @Override
    public int read(byte[] buf, int off, int len) throws IOException {
        int n = this.delegate.read(buf, off, len);
        if (n <= 0) {
            return n;
        }
        long p = this.pos;
        for (int i = 0; i < n; i++) {
            buf[off + i] = (byte) ((buf[off + i] & 0xFF) ^ this.keyByte(p++));
        }
        this.pos = p;
        return n;
    }

    @Override
    public int available() throws IOException {
        return this.delegate.available();
    }

    @Override
    public void close() throws IOException {
        this.delegate.close();
    }
}
