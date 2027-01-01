package dev.kxwie.studios.kiwinative.loader;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.List;
import java.util.Locale;

public final class KiwiNativeLoader extends InputStream {
    private static int embeddedFlags() {
        return 3;
    }

    private static String payloadResource() {
        return "__KN_PAYLOAD__";
    }

    private static long k(int slot) {
        return (long) slot;
    }

    private static native void __knBoot(Class<?> target, long token, byte[] selfImage);

    public static native long __knGateP(int slot, long a0, long a1);

    public static native Object __knGateG(int slot, long[] prims, Object[] refs);

    public static void bind(Class<?> target, long token) {
        __knBoot(target, token, null);
    }

    public static void init() {
    }

    private DataInputStream in;
    private LzDictionary lz;
    private ByteBufferRangeSource rc;
    private LzmaDecoder lzma;
    private int uncompressedSize = 0;
    private boolean isLZMAChunk = false;
    private boolean needDictReset = true;
    private boolean needProps = true;
    private boolean endReached = false;
    private IOException exception = null;
    private final byte[] tempBuf = new byte[1];

    public KiwiNativeLoader(InputStream in) {
        this(in, 0x800000, null);
    }

    public KiwiNativeLoader(InputStream in, int dictSize, byte[] presetDict) {
        if (in == null) {
            throw new NullPointerException();
        }
        if (dictSize < 4096 || dictSize > 0x7FFFFFF0) {
            throw new IllegalArgumentException();
        }
        this.in = new DataInputStream(in);
        this.rc = new ByteBufferRangeSource();
        this.lz = new LzDictionary((dictSize + 15) & 0xFFFFFFF0, presetDict);
        if (presetDict != null && presetDict.length > 0) {
            this.needDictReset = false;
        }
    }

    @Override
    public int read() throws IOException {
        if (this.read(this.tempBuf, 0, 1) == -1) {
            return -1;
        }
        return this.tempBuf[0] & 0xFF;
    }

    @Override
    public int read(byte[] buf, int off, int len) throws IOException {
        if (off < 0 || len < 0 || off + len < 0 || off + len > buf.length) {
            throw new IndexOutOfBoundsException();
        }
        if (len == 0) {
            return 0;
        }
        if (this.in == null) {
            throw new IOException();
        }
        if (this.exception != null) {
            throw this.exception;
        }
        if (this.endReached) {
            return -1;
        }
        try {
            int size = 0;
            while (len > 0) {
                if (this.uncompressedSize == 0) {
                    this.decodeChunkHeader();
                    if (this.endReached) {
                        return size == 0 ? -1 : size;
                    }
                }
                int copySizeMax = Math.min(this.uncompressedSize, len);
                if (!this.isLZMAChunk) {
                    int n = Math.min(this.lz.size - this.lz.pos, copySizeMax);
                    this.in.readFully(this.lz.buf, this.lz.pos, n);
                    this.lz.pos += n;
                    if (this.lz.full < this.lz.pos) {
                        this.lz.full = this.lz.pos;
                    }
                } else {
                    if (this.lz.size - this.lz.pos <= copySizeMax) {
                        this.lz.limit = this.lz.size;
                    } else {
                        this.lz.limit = this.lz.pos + copySizeMax;
                    }
                    this.lzma.decode();
                }
                int copied = this.lz.pos - this.lz.start;
                if (this.lz.pos == this.lz.size) {
                    this.lz.pos = 0;
                }
                System.arraycopy(this.lz.buf, this.lz.start, buf, off, copied);
                this.lz.start = this.lz.pos;
                off += copied;
                len -= copied;
                size += copied;
                this.uncompressedSize -= copied;
                if (this.uncompressedSize == 0) {
                    if (this.rc.pos != this.rc.buf.length || this.rc.code != 0 || this.lz.pendingLen > 0) {
                        throw new IOException();
                    }
                }
            }
            return size;
        } catch (IOException e) {
            this.exception = e;
            throw e;
        }
    }

    private void decodeChunkHeader() throws IOException {
        int control = this.in.readUnsignedByte();
        if (control == 0) {
            this.endReached = true;
            this.releaseResources();
            return;
        }
        if (control >= 224 || control == 1) {
            this.needProps = true;
            this.needDictReset = false;
            this.lz.start = 0;
            this.lz.pos = 0;
            this.lz.full = 0;
            this.lz.limit = 0;
            this.lz.buf[this.lz.size - 1] = 0;
        } else if (this.needDictReset) {
            throw new IOException();
        }
        if (control >= 128) {
            this.isLZMAChunk = true;
            this.uncompressedSize = (control & 0x1F) << 16;
            this.uncompressedSize += this.in.readUnsignedShort() + 1;
            int compressedSize = this.in.readUnsignedShort() + 1;
            if (control >= 192) {
                this.needProps = false;
                this.decodeProps();
            } else {
                if (this.needProps) {
                    throw new IOException();
                }
                if (control >= 160) {
                    this.lzma.reset();
                }
            }
            if (compressedSize < 5) {
                throw new IOException();
            }
            if (this.in.readUnsignedByte() != 0) {
                throw new IOException();
            }
            this.rc.code = this.in.readInt();
            this.rc.range = -1;
            int remaining = compressedSize - 5;
            this.rc.pos = this.rc.buf.length - remaining;
            this.in.readFully(this.rc.buf, this.rc.pos, remaining);
        } else {
            if (control > 2) {
                throw new IOException();
            }
            this.isLZMAChunk = false;
            this.uncompressedSize = this.in.readUnsignedShort() + 1;
        }
    }

    private void decodeProps() throws IOException {
        int props = this.in.readUnsignedByte();
        if (props > 224) {
            throw new IOException();
        }
        int pb = props / 45;
        props -= pb * 9 * 5;
        int lp = props / 9;
        int lc = props - lp * 9;
        if (lc + lp > 4) {
            throw new IOException();
        }
        this.lzma = new LzmaDecoder(this.lz, this.rc, lc, lp, pb);
    }

    @Override
    public int available() throws IOException {
        if (this.in == null) {
            throw new IOException("E00");
        }
        if (this.exception != null) {
            throw this.exception;
        }
        return this.isLZMAChunk ? this.uncompressedSize : Math.min(this.uncompressedSize, this.in.available());
    }

    private void releaseResources() {
        this.lz = null;
        this.rc = null;
    }

    @Override
    public void close() throws IOException {
        if (this.in != null) {
            this.releaseResources();
            try {
                this.in.close();
            } finally {
                this.in = null;
            }
        }
    }

    private static long nameTag64() {
        String n = KiwiNativeLoader.class.getName();
        long h = SplitMixStream.s(0);
        for (int i = 0; i < n.length(); i++) {
            h = SplitMixStream.mix64(h ^ (n.charAt(i) & 0xFFFFL) ^ ((long) i << 16));
        }
        return h;
    }

    private static long siblingTag64() {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(readClassBytes(LzmaDecoder.class));
            md.update(readClassBytes(RangeDecoder.class));
            byte[] d = md.digest();
            long h = SplitMixStream.s(0);
            for (int i = 0; i < d.length; i += 8) {
                long w = 0L;
                for (int j = 0; j < 8; j++) {
                    w = (w << 8) | (d[i + j] & 0xFFL);
                }
                h = SplitMixStream.mix64(h ^ w ^ ((long) i << 24));
            }
            return h;
        } catch (NoSuchAlgorithmException e) {
            return 0L;
        }
    }

    private static String decodeLayout() {
        String encoded = KnLayout.embeddedLayoutData();
        if (encoded == null || encoded.isEmpty() || "__KN_LAYOUT__".equals(encoded)) {
            return null;
        }
        long key = (k(3) ^ nameTag64() ^ siblingTag64()) ^ k(4);
        byte[] raw = new byte[encoded.length()];
        for (int i = 0; i < encoded.length(); i++) {
            int c = encoded.charAt(i) - 0x0100;
            int mask = (int) (SplitMixStream.mix64(key + (long) i * SplitMixStream.s(0)) & 0xFFL);
            raw[i] = (byte) ((c ^ mask) & 0xFF);
        }
        return new String(raw, StandardCharsets.UTF_8);
    }

    private static byte[] readClassBytes(Class<?> cls) {
        InputStream in = cls.getResourceAsStream(cls.getSimpleName() + ".class");
        if (in == null) {
            ClassLoader cl = cls.getClassLoader();
            if (cl != null) {
                in = cl.getResourceAsStream(cls.getName().replace('.', '/') + ".class");
            }
        }
        if (in == null) {
            return new byte[0];
        }
        try (InputStream stream = in) {
            ByteArrayOutputStream out = new ByteArrayOutputStream(8192);
            byte[] buf = new byte[4096];
            int n;
            while ((n = stream.read(buf)) != -1) {
                out.write(buf, 0, n);
            }
            return out.toByteArray();
        } catch (IOException e) {
            return new byte[0];
        }
    }

    private static String platformKey(String os, String arch) {
        boolean x86 = arch.equals("x86_64") || arch.equals("amd64") || arch.equals("x64");
        boolean arm = arch.equals("aarch64") || arch.equals("arm64");
        if (os.contains("win") && x86) return "WINDOWS_X86_64";
        if (os.contains("win") && arm) return "WINDOWS_AARCH64";
        if ((os.contains("mac") || os.contains("darwin")) && x86) return "MACOS_X86_64";
        if ((os.contains("mac") || os.contains("darwin")) && arm) return "MACOS_AARCH64";
        if (os.contains("lin") && x86) return "LINUX_X86_64";
        if (os.contains("lin") && arm) return "LINUX_AARCH64";
        return null;
    }

    private static String extensionFor(String platform) {
        if (platform.startsWith("WINDOWS_")) return ".dll";
        if (platform.startsWith("MACOS_")) return ".dylib";
        return ".so";
    }

    private static int tagHash(String s, int len) {
        int h = 0x51C3A701;
        for (int i = 0; i < len; i++) {
            h = (h ^ s.charAt(i)) * 0x45D9F3B;
        }
        return h;
    }

    @SuppressWarnings("unchecked")
    private static boolean hasDebugAgent() {
        try {
            Class<?> mgmt = Class.forName("java.lang.management.ManagementFactory");
            Class<?> rtMxBean = Class.forName("java.lang.management.RuntimeMXBean");
            Method getMx = mgmt.getMethod("getRuntimeMXBean");
            Object bean = getMx.invoke(null);
            if (bean == null) return false;
            Method getArgs = rtMxBean.getMethod("getInputArguments");
            List<String> args = (List<String>) getArgs.invoke(bean);
            if (args == null) return false;
            for (String arg : args) {
                String lower = arg.toLowerCase(Locale.ROOT);
                int n = lower.length();
                if ((n >= 10 && tagHash(lower, 10) == 0xE9587B75)
                        || (n >= 10 && tagHash(lower, 10) == 0x33194C96)
                        || (n >= 9 && tagHash(lower, 9) == 0x7A27F93C)
                        || (n >= 9 && tagHash(lower, 9) == 0x481C7C88)
                        || (n == 7 && tagHash(lower, 7) == 0xA511D62B)) {
                    return true;
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static String toHex(byte[] digest) {
        char[] lut = "0123456789abcdef".toCharArray();
        char[] out = new char[digest.length * 2];
        for (int i = 0; i < digest.length; i++) {
            int b = digest[i] & 0xFF;
            out[i * 2] = lut[b >>> 4];
            out[i * 2 + 1] = lut[b & 0x0F];
        }
        return new String(out);
    }

    private static void restrictPosixPermissions(File file) {
        try {
            file.setReadable(false, false);
            file.setWritable(false, false);
            file.setExecutable(false, false);
            file.setReadable(true, true);
            file.setWritable(true, true);
            file.setExecutable(true, true);
        } catch (SecurityException ignored) {
        }
    }

    private static void cleanupStaleDirs(Path parent) {
        try {
            File pDir = parent.toFile();
            File[] children = pDir.listFiles();
            if (children == null) return;
            for (File child : children) {
                String n = child.getName();
                if (child.isDirectory() && n.startsWith("rt-")) {
                    File[] inner = child.listFiles();
                    boolean allGone = true;
                    if (inner != null) {
                        for (File f : inner) {
                            if (!f.delete()) {
                                allGone = false;
                            }
                        }
                    }
                    if (allGone) {
                        child.delete();
                    }
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private static File createExtractFile(String ext, Path parent) throws IOException {
        Files.createDirectories(parent);
        cleanupStaleDirs(parent);
        Path dir;
        try {
            dir = Files.createTempDirectory(
                    parent,
                    "rt-",
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
            );
        } catch (UnsupportedOperationException e) {
            dir = Files.createTempDirectory(parent, "rt-");
            restrictPosixPermissions(dir.toFile());
        }
        File dirFile = dir.toFile();
        dirFile.deleteOnExit();
        Path libPath;
        try {
            libPath = Files.createTempFile(
                    dir,
                    "lib-",
                    ext,
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
            );
        } catch (UnsupportedOperationException e) {
            libPath = Files.createTempFile(dir, "lib-", ext);
            restrictPosixPermissions(libPath.toFile());
        }
        return libPath.toFile();
    }

    private static void extractAndVerify(
            InputStream resourceStream, File file, long start, long end, String expectedSha256, boolean verifyIntegrity
    ) {
        MessageDigest sha256;
        try {
            sha256 = verifyIntegrity ? MessageDigest.getInstance("SHA-256") : null;
        } catch (NoSuchAlgorithmException e) {
            throw new UnsatisfiedLinkError("E01");
        }

        byte[] buffer = new byte[8192];
        InputStream decrypted = new SplitMixStream(
                resourceStream,
                k(0) ^ nameTag64() ^ siblingTag64(),
                k(1),
                k(2)
        );
        try (KiwiNativeLoader decoder = new KiwiNativeLoader(decrypted);
             FileOutputStream out = new FileOutputStream(file)) {
            long pos = 0L;
            while (pos < start) {
                long skipped = decoder.skip(start - pos);
                if (skipped <= 0L) {
                    throw new IOException("E02");
                }
                pos += skipped;
            }
            while (pos < end) {
                int n = decoder.read(buffer, 0, (int) Math.min(buffer.length, end - pos));
                if (n < 0) {
                    throw new IOException("E03");
                }
                out.write(buffer, 0, n);
                if (sha256 != null) {
                    sha256.update(buffer, 0, n);
                }
                pos += n;
            }
        } catch (IOException e) {
            file.delete();
            throw new UnsatisfiedLinkError("E04");
        }

        if (verifyIntegrity) {
            if (expectedSha256 == null || expectedSha256.length() != 64) {
                file.delete();
                throw new UnsatisfiedLinkError("E05");
            }
            String actual = toHex(sha256.digest());
            if (!expectedSha256.equalsIgnoreCase(actual)) {
                file.delete();
                throw new UnsatisfiedLinkError("E06");
            }
        }
    }

    static {
        int flags = embeddedFlags();
        boolean antiDebug = (flags & 1) != 0;
        boolean verifyIntegrity = (flags & 2) != 0;

        if (antiDebug && hasDebugAgent()) {
            throw new UnsatisfiedLinkError("E07");
        }

        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        String arch = System.getProperty("os.arch", "").toLowerCase(Locale.ROOT);
        String platform = platformKey(os, arch);
        if (platform == null) {
            throw new UnsatisfiedLinkError("E08");
        }

        String layout = decodeLayout();
        if (layout == null || layout.isEmpty()) {
            throw new UnsatisfiedLinkError("E09");
        }

        long start = -1L;
        long end = -1L;
        String expectedSha256 = null;
        for (String line : layout.split("\\R")) {
            String[] parts = line.trim().split("\\s+");
            if (parts.length >= 3 && parts[0].equals(platform)) {
                start = Long.parseLong(parts[1]);
                end = Long.parseLong(parts[2]);
                if (parts.length >= 4) {
                    expectedSha256 = parts[3];
                }
                break;
            }
        }

        if (start < 0L || end <= start) {
            throw new UnsatisfiedLinkError("E10");
        }

        String payloadPath = payloadResource();
        String ext = extensionFor(platform);
        boolean isWindows = platform.startsWith("WINDOWS_");
        boolean isLinux = platform.startsWith("LINUX_");

        Path[] parents;
        if (isLinux && Files.isDirectory(Path.of("/dev/shm")) && Files.isWritable(Path.of("/dev/shm"))) {
            parents = new Path[]{
                Path.of("/dev/shm"),
                new File(System.getProperty("java.io.tmpdir", ".")).toPath(),
                new File(System.getProperty("user.home", "."), ".cache/rt-lib").toPath()
            };
        } else {
            parents = new Path[]{
                new File(System.getProperty("java.io.tmpdir", ".")).toPath(),
                new File(System.getProperty("user.home", "."), ".cache/rt-lib").toPath()
            };
        }

        UnsatisfiedLinkError firstFailure = null;
        for (int attempt = 0; attempt < parents.length; attempt++) {
            InputStream resourceStream = KiwiNativeLoader.class.getResourceAsStream(payloadPath);
            if (resourceStream == null) {
                throw new UnsatisfiedLinkError("E11");
            }
            File file;
            try {
                file = createExtractFile(ext, parents[attempt]);
                file.deleteOnExit();
            } catch (IOException e) {
                try { resourceStream.close(); } catch (IOException ignored) {}
                if (attempt == parents.length - 1) {
                    throw new UnsatisfiedLinkError("E12");
                }
                continue;
            }
            extractAndVerify(resourceStream, file, start, end, expectedSha256, verifyIntegrity);
            try {
                System.load(file.getAbsolutePath());
                if (!isWindows) {
                    file.delete();
                    File parentDir = file.getParentFile();
                    if (parentDir != null) {
                        parentDir.delete();
                    }
                } else {
                    final File fRef = file;
                    final File dRef = file.getParentFile();
                    try {
                        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                            try {
                                fRef.delete();
                                if (dRef != null) {
                                    dRef.delete();
                                }
                            } catch (Throwable ignored) {
                            }
                        }));
                    } catch (Throwable ignored) {
                    }
                }
                firstFailure = null;
                break;
            } catch (UnsatisfiedLinkError err) {
                file.delete();
                firstFailure = err;
                if (isWindows) {
                    break;
                }
            }
        }
        if (firstFailure != null) {
            throw firstFailure;
        }
        __knBoot(null, k(5), readClassBytes(KiwiNativeLoader.class));
    }
}
