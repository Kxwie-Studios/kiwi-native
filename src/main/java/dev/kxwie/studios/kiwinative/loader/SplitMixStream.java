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

    static long mix64(long x) {
        x += 0x9E3779B97F4A7C15L;
        x = (x ^ (x >>> 30)) * 0xBF58476D1CE4E5B9L;
        x = (x ^ (x >>> 27)) * 0x94D049BB133111EBL;
        return x ^ (x >>> 31);
    }

    private int keyByte(long offset) {
        long blk = offset >>> 3;
        if (blk != this.cachedBlk) {
            this.cachedBlk = blk;
            this.cachedWord = mix64(this.seed + blk * 0x9E3779B97F4A7C15L);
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
