package dev.kxwie.studios.kiwinative;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.kxwie.studios.kiwinative.pipeline.Config;
import dev.kxwie.studios.kiwinative.pipeline.MethodMatcher;
import dev.kxwie.studios.kiwinative.pipeline.NativeCompiler;
import dev.kxwie.studios.kiwinative.pipeline.Options;
import dev.kxwie.studios.kiwinative.pipeline.Rewriter;
import dev.kxwie.studios.kiwinative.translate.CType;
import dev.kxwie.studios.kiwinative.translate.NativeMethodTranslator;
import dev.kxwie.studios.kiwinative.translate.StackFlow;
import dev.kxwie.studios.kiwinative.util.Platform;
import java.io.IOException;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;
import java.util.zip.ZipEntry;
import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.ConstantDynamic;
import org.objectweb.asm.Handle;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

class KiwiNativeTest {

    @Test
    void parsesXmlConfigurationAndProtectsFrameworkAnnotations() throws Exception {
        String xml = """
                <kiwi-native>
                    <options>
                        <stringObf>true</stringObf>
                        <flowObf>false</flowObf>
                        <nativeIntegrity>true</nativeIntegrity>
                        <antiDebug>false</antiDebug>
                        <fastCompile>true</fastCompile>
                    </options>
                    <targets>
                        <target>WINDOWS_X86_64</target>
                        <target>LINUX_X86_64</target>
                    </targets>
                    <include>
                        <match className="com/example/.*"/>
                    </include>
                    <exclude>
                        <match>
                            <className>com/example/Excluded</className>
                        </match>
                        <match className="com/example/App" methodName="skipMe" methodDesc="()V"/>
                    </exclude>
                </kiwi-native>
                """;
        Config cfg = Config.parseXml(xml);
        assertTrue(cfg.options().isStringObfuscationEnabled());
        assertFalse(cfg.options().isFlowObfuscationEnabled());
        assertTrue(cfg.options().isNativeIntegrityEnabled());
        assertFalse(cfg.options().isAntiDebugEnabled());
        assertTrue(cfg.options().isFastCompileEnabled());
        assertEquals(List.of(Platform.WINDOWS_X86_64, Platform.LINUX_X86_64), cfg.targets());

        ClassNode app = new ClassNode();
        app.name = "com/example/App";
        MethodNode ok = new MethodNode(Opcodes.ACC_PUBLIC, "compute", "(I)I", null, null);
        MethodNode skipped = new MethodNode(Opcodes.ACC_PUBLIC, "skipMe", "()V", null, null);
        assertTrue(cfg.isIncluded(app, ok));
        assertFalse(cfg.isIncluded(app, skipped));

        MethodMatcher arrayDesc = new MethodMatcher("com/example/Outer$Inner", "main", "([Ljava/lang/String;)V");
        assertTrue(arrayDesc.matches("com/example/Outer$Inner", "main", "([Ljava/lang/String;)V"));
        assertFalse(arrayDesc.matches("com/example/Outer$Inner", "main", "()V"));

        MethodMatcher regexDesc = new MethodMatcher("com/example/.*", ".*", "\\(I.*\\)V");
        assertTrue(regexDesc.matches("com/example/App", "f", "(ILjava/lang/String;)V"));
        MethodMatcher simpleRegexDesc = new MethodMatcher("com/example/.*", ".*", "(I.*)V");
        assertTrue(simpleRegexDesc.matches("com/example/App", "f", "(I)V") || !simpleRegexDesc.matches("com/example/App", "f", "(Z)V"));

        ClassNode excluded = new ClassNode();
        excluded.name = "com/example/Excluded";
        assertFalse(cfg.isIncluded(excluded, ok));

        ClassNode mixin = new ClassNode();
        mixin.name = "com/example/ClientMixin";
        mixin.invisibleAnnotations = List.of(new AnnotationNode("Lorg/spongepowered/asm/mixin/Mixin;"));
        assertFalse(cfg.isIncluded(mixin, ok));
    }

    @Test
    void rejectsXxeAndEnforcesIncludeAnnotationIsolation() throws Exception {
        String xxe = """
                <!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
                <kiwi-native><includeAnnotation>&xxe;</includeAnnotation></kiwi-native>
                """;
        assertThrows(IOException.class, () -> Config.parseXml(xxe));

        String annWithExcl = """
                <kiwi-native>
                    <includeAnnotation>com.example.Protect</includeAnnotation>
                    <exclude>
                        <match className="com/example/Service" methodName="excludedSecret"/>
                    </exclude>
                </kiwi-native>
                """;
        Config cfg = Config.parseXml(annWithExcl);
        ClassNode cls = new ClassNode();
        cls.name = "com/example/Service";
        MethodNode plain = new MethodNode(Opcodes.ACC_PUBLIC, "plain", "()V", null, null);
        MethodNode annotated = new MethodNode(Opcodes.ACC_PUBLIC, "secret", "()V", null, null);
        annotated.visibleAnnotations = List.of(new AnnotationNode("Lcom/example/Protect;"));
        MethodNode exclAnnotated = new MethodNode(Opcodes.ACC_PUBLIC, "excludedSecret", "()V", null, null);
        exclAnnotated.visibleAnnotations = List.of(new AnnotationNode("Lcom/example/Protect;"));
        assertFalse(cfg.isIncluded(cls, plain));
        assertTrue(cfg.isIncluded(cls, annotated));
        assertFalse(cfg.isIncluded(cls, exclAnnotated));
    }

    @Test
    void manglesJniSymbolsAndComputesStackFlowAccurately() {
        assertEquals("Java_com_example_Foo_1Bar__00024kiwiLoader",
                CType.loaderSymbol("com/example/Foo_Bar"));
        assertEquals("Java_com_example_Outer_00024Inner__00024kiwiLoader",
                CType.loaderSymbol("com/example/Outer$Inner"));

        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "calc", "(JI)J", null, null);
        mn.instructions.add(new VarInsnNode(Opcodes.LLOAD, 0));
        mn.instructions.add(new InsnNode(Opcodes.DUP2));
        mn.instructions.add(new InsnNode(Opcodes.LADD));
        mn.instructions.add(new InsnNode(Opcodes.LRETURN));

        StackFlow.State[] states = StackFlow.analyze(mn);
        assertEquals(0, states[0].height());
        assertEquals(1, states[1].height());
        assertEquals(2, states[1].category(0));
        assertEquals(2, states[2].height());
        assertEquals(1, states[3].height());
    }

    @Test
    void generatedCEmitsHardenedSemanticsAndObfuscatedStrings() {
        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "check", "(Ljava/lang/Object;I)Z", null, null);
        LabelNode start = new LabelNode();
        LabelNode end = new LabelNode();
        LabelNode handler = new LabelNode();
        mn.tryCatchBlocks.add(new TryCatchBlockNode(start, end, handler, "java/lang/ArithmeticException"));
        mn.instructions.add(start);
        mn.instructions.add(new LdcInsnNode("TOP_SECRET_MARKER_991"));
        mn.instructions.add(new InsnNode(Opcodes.POP));
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 1));
        mn.instructions.add(new InsnNode(Opcodes.ICONST_M1));
        mn.instructions.add(new InsnNode(Opcodes.IDIV));
        mn.instructions.add(new InsnNode(Opcodes.POP));
        mn.instructions.add(end);
        mn.instructions.add(new VarInsnNode(Opcodes.ALOAD, 0));
        mn.instructions.add(new TypeInsnNode(Opcodes.INSTANCEOF, "java/lang/String"));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        mn.instructions.add(handler);
        mn.instructions.add(new InsnNode(Opcodes.POP));
        mn.instructions.add(new InsnNode(Opcodes.ICONST_0));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));

        Options opts = new Options();
        opts.setStringObfuscationEnabled(true);
        opts.setFlowObfuscationEnabled(true);
        String c = NativeMethodTranslator.translate("kn_0_0", "app/Check", mn, opts);

        assertFalse(c.contains("TOP_SECRET_MARKER_991"));
        assertFalse(c.contains("java/lang/ArithmeticException"));
        assertFalse(c.contains("java/lang/String"));
        assertTrue(c.contains("kn_str_dec("));
        assertTrue(c.contains("kn_cls(env,"));
        assertTrue(c.contains("INT32_MIN"));
        assertTrue(c.contains("switch (_st ^ _sk)"));
        assertTrue(c.contains("kn_flow_mask"));
        assertTrue(c.contains("PushLocalFrame"));
        assertTrue(c.contains("!= NULL && _c != NULL && (*env)->IsInstanceOf"));
    }

    @Test
    void endToEndNativeCompilationExecutionAndTamperDetection(@TempDir Path tempDir) throws Exception {
        NativeCompiler compiler = NativeCompiler.detect(null);
        assertNotNull(compiler, "A local C compiler (zig, clang, gcc, or MSVC) is required for end-to-end native testing");

        Path inputJar = buildFixtureJar(tempDir);
        Path outputJar = tempDir.resolve("fixture-native.jar");

        Options options = new Options();
        options.setStringObfuscationEnabled(true);
        options.setFlowObfuscationEnabled(true);
        options.setNativeIntegrityEnabled(true);
        options.setAntiDebugEnabled(true);
        options.setFastCompileEnabled(true);

        Config config = new Config(
                options,
                List.of(Platform.currentHost()),
                null,
                null,
                List.of(new MethodMatcher("fixture/.*", null, null)),
                List.of(new MethodMatcher("fixture/ExcludedHelper", null, null))
        );

        Rewriter.RewriteSummary summary = Rewriter.rewrite(inputJar, outputJar, config, compiler);
        assertTrue(summary.nativizedClasses >= 2, "Expected at least 2 nativized classes");
        assertTrue(summary.nativizedMethods >= 14, "Expected at least 14 nativized methods, got " + summary.nativizedMethods);
        assertTrue(summary.rawPayloadBytes > 0);
        assertTrue(summary.compressedPayloadBytes > 0);

        verifyTransformedJarBytecode(outputJar, summary.payloadEntryPath, summary.loaderMethodName, summary.loaderClassPath);

        Map<String, Object> baseline = runFixtureSuite(inputJar);
        Map<String, Object> nativized = runFixtureSuite(outputJar);
        assertEquals(baseline.keySet(), nativized.keySet());
        for (String key : baseline.keySet()) {
            Object expected = baseline.get(key);
            Object actual = nativized.get(key);
            if (expected instanceof boolean[] eb && actual instanceof boolean[] ab) {
                assertArrayEquals(eb, ab, "Mismatch on " + key);
            } else if (expected instanceof byte[] eb && actual instanceof byte[] ab) {
                assertArrayEquals(eb, ab, "Mismatch on " + key);
            } else if (expected instanceof int[] ei && actual instanceof int[] ai) {
                assertArrayEquals(ei, ai, "Mismatch on " + key);
            } else {
                assertEquals(expected, actual, "Mismatch on " + key);
            }
        }

        Path tamperedJar = tamperPayloadByte(outputJar, summary.payloadEntryPath, tempDir.resolve("fixture-tampered.jar"));
        Throwable failure = assertThrows(Throwable.class, () -> runFixtureSuite(tamperedJar));
        Throwable root = failure;
        while (root.getCause() != null) {
            root = root.getCause();
        }
        assertTrue(root instanceof UnsatisfiedLinkError, "Expected UnsatisfiedLinkError, got: " + root);
        String msg = root.getMessage();
        assertNotNull(msg);
        assertTrue(msg.toLowerCase().contains("integrity")
                        || msg.toLowerCase().contains("sha-256")
                        || msg.toLowerCase().contains("extract"),
                "Unexpected tamper message: " + msg);

        Path cliXml = tempDir.resolve("cli-config.xml");
        Files.writeString(cliXml, """
                <kiwi-native>
                    <options>
                        <stringObf>true</stringObf>
                        <flowObf>true</flowObf>
                        <nativeIntegrity>true</nativeIntegrity>
                        <antiDebug>true</antiDebug>
                        <fastCompile>true</fastCompile>
                    </options>
                    <targets>
                        <target>%s</target>
                    </targets>
                    <include>
                        <match className="fixture/.*"/>
                    </include>
                    <exclude>
                        <match className="fixture/ExcludedHelper"/>
                    </exclude>
                </kiwi-native>
                """.formatted(Platform.currentHost().name()), StandardCharsets.UTF_8);
        Path cliOut = tempDir.resolve("fixture-cli.jar");
        assertEquals(0, KiwiNativeMain.run(new String[]{inputJar.toString(), cliOut.toString(), cliXml.toString()}));
        assertEquals(baseline.get("strings"), runFixtureSuite(cliOut).get("strings"));
        assertEquals(baseline.get("concat"), runFixtureSuite(cliOut).get("concat"));
        assertEquals(baseline.get("multiArr"), runFixtureSuite(cliOut).get("multiArr"));

        Path initCfg = tempDir.resolve("generated-config.xml");
        assertEquals(0, KiwiNativeMain.run(new String[]{"--init", initCfg.toString()}));
        assertTrue(Files.isRegularFile(initCfg));

        Path zeroCfgOut = tempDir.resolve("fixture-zero-cfg.jar");
        assertEquals(0, KiwiNativeMain.run(new String[]{inputJar.toString(), zeroCfgOut.toString()}));
        assertEquals(baseline.get("concat"), runFixtureSuite(zeroCfgOut).get("concat"));

        try (URLClassLoader dualLoader = new URLClassLoader(
                new URL[]{outputJar.toUri().toURL(), cliOut.toUri().toURL()},
                ClassLoader.getPlatformClassLoader())) {
            Class<?> h = Class.forName("fixture.NativeHarness", true, dualLoader);
            @SuppressWarnings("unchecked")
            Map<String, Object> dual = (Map<String, Object>) h.getMethod("runAll").invoke(null);
            assertEquals(baseline.get("strings"), dual.get("strings"));
        }

        String javaBin = Path.of(System.getProperty("java.home"), "bin",
                Platform.currentHost().name().startsWith("WINDOWS_") ? "java.exe" : "java").toString();
        Path probeSrc = tempDir.resolve("AntiDebugProbe.java");
        Files.writeString(probeSrc, """
                public class AntiDebugProbe {
                    public static void main(String[] args) throws Exception {
                        fixture.NativeHarness.runAll();
                    }
                }
                """, StandardCharsets.UTF_8);
        Path probeOut = Files.createDirectories(tempDir.resolve("probe-classes"));
        JavaCompiler jc = ToolProvider.getSystemJavaCompiler();
        assertEquals(0, jc.run(null, null, null,
                "-cp", outputJar.toString(), "-d", probeOut.toString(), probeSrc.toString()));
        ProcessBuilder pb = new ProcessBuilder(
                javaBin,
                "-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=127.0.0.1:0",
                "-cp", probeOut + java.io.File.pathSeparator + outputJar,
                "AntiDebugProbe"
        );
        pb.redirectErrorStream(true);
        Process child = pb.start();
        String childOut = new String(child.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        int childRc = child.waitFor();
        assertTrue(childRc != 0, "Expected antiDebug to reject -agentlib:jdwp child JVM, output:\n" + childOut);
        assertTrue(childOut.toLowerCase().contains("debug") || childOut.contains("UnsatisfiedLinkError"),
                "Expected debugger rejection error, got:\n" + childOut);
    }

    @Test
    void recognizesMsvcClExeAndRegexDotDescriptors(@TempDir Path tmp) throws Exception {
        Path fakeCl = Files.writeString(tmp.resolve("cl.exe"), "");
        NativeCompiler detected = NativeCompiler.detect(fakeCl);
        assertNotNull(detected);
        assertEquals(NativeCompiler.Kind.MSVC_CL, detected.kind());

        MethodMatcher dotDesc = new MethodMatcher("com/example/App", "f", "\\(Ljava.lang.String;\\)V");
        assertTrue(dotDesc.matches("com/example/App", "f", "(Ljava/lang/String;)V"));
        MethodMatcher literalDesc = new MethodMatcher("com/example/App", "f", "(Ljava/lang/String;)V");
        assertTrue(literalDesc.matches("com/example/App", "f", "(Ljava/lang/String;)V"));
        assertFalse(literalDesc.matches("com/example/App", "f", "(I)V"));
    }

    @Test
    void cliVersionAndHelpReturnZeroAndBadArgsReturnNonZero() {
        assertEquals(0, KiwiNativeMain.run(new String[]{"--version"}));
        assertEquals(0, KiwiNativeMain.run(new String[]{"--help"}));
        assertEquals(2, KiwiNativeMain.run(new String[]{}));
        assertEquals(2, KiwiNativeMain.run(new String[]{"--unknown-flag"}));
    }

    private static void verifyTransformedJarBytecode(Path outputJar, String payloadPath, String loaderMethod, String loaderClassPath) throws IOException {
        boolean hasPayload = false;
        boolean hasLoader = false;
        boolean fixtureNativeChecked = false;
        boolean excludedStayedJava = false;

        try (JarFile jar = new JarFile(outputJar.toFile())) {
            for (JarEntry entry : Collections.list(jar.entries())) {
                String name = entry.getName();
                assertFalse(name.endsWith("layout.txt"), "Plaintext layout.txt should not be emitted");
                assertFalse(name.endsWith("flags.txt"), "Plaintext flags.txt should not be emitted");
                if (payloadPath.equals(name)) {
                    hasPayload = true;
                    byte[] payload = jar.getInputStream(entry).readAllBytes();
                    String ascii = new String(payload, StandardCharsets.ISO_8859_1);
                    assertFalse(ascii.contains("KIWI_SECRET_TOKEN_7741"), "Plaintext string leaked into payload");
                    assertFalse(ascii.contains("java/lang/StringBuilder"), "Plaintext JNI class name leaked into payload");
                    assertFalse(ascii.contains("intEdgeCases"), "Plaintext JNINativeMethod name leaked into payload");
                } else if (loaderClassPath.equals(name)) {
                    hasLoader = true;
                } else if ("fixture/NativeHarness.class".equals(name)) {
                    ClassNode cn = new ClassNode();
                    new ClassReader(jar.getInputStream(entry).readAllBytes()).accept(cn, 0);
                    int nativeMethods = 0;
                    boolean hasRandomLoader = false;
                    for (MethodNode mn : cn.methods) {
                        if (loaderMethod.equals(mn.name)) {
                            hasRandomLoader = true;
                        }
                        if ("intEdgeCases".equals(mn.name)
                                || "booleanAndByteArrays".equals(mn.name)
                                || "stringConcatIndy".equals(mn.name)
                                || "multiDimArrays".equals(mn.name)) {
                            assertTrue((mn.access & Opcodes.ACC_NATIVE) != 0, mn.name + " should be native");
                            assertEquals(0, mn.instructions.size(), mn.name + " should have empty bytecode");
                            nativeMethods++;
                        }
                    }
                    assertEquals(4, nativeMethods);
                    assertTrue(hasRandomLoader, "Randomized native loader method missing");
                    fixtureNativeChecked = true;
                } else if ("fixture/ExcludedHelper.class".equals(name)) {
                    ClassNode cn = new ClassNode();
                    new ClassReader(jar.getInputStream(entry).readAllBytes()).accept(cn, 0);
                    for (MethodNode mn : cn.methods) {
                        if ("tag".equals(mn.name)) {
                            assertEquals(0, mn.access & Opcodes.ACC_NATIVE, "ExcludedHelper.tag must stay Java");
                            assertTrue(mn.instructions.size() > 0);
                            excludedStayedJava = true;
                        }
                    }
                }
            }
        }

        assertTrue(hasPayload, "Missing LZMA2 payload");
        assertTrue(hasLoader, "Missing embedded KiwiNativeLoader");
        assertTrue(fixtureNativeChecked, "NativeHarness was not nativized");
        assertTrue(excludedStayedJava, "ExcludedHelper should not have been nativized");
    }

    private static Map<String, Object> runFixtureSuite(Path jarPath) throws Exception {
        URL url = jarPath.toUri().toURL();
        try (URLClassLoader loader = new URLClassLoader(new URL[]{url}, ClassLoader.getPlatformClassLoader())) {
            Class<?> harness = Class.forName("fixture.NativeHarness", true, loader);
            Method runAll = harness.getMethod("runAll");
            @SuppressWarnings("unchecked")
            Map<String, Object> results = (Map<String, Object>) runAll.invoke(null);
            return results;
        }
    }

    private static Path tamperPayloadByte(Path sourceJar, String payloadEntryPath, Path targetJar) throws IOException {
        try (JarFile in = new JarFile(sourceJar.toFile());
             JarOutputStream out = new JarOutputStream(Files.newOutputStream(targetJar))) {
            for (JarEntry entry : Collections.list(in.entries())) {
                if (entry.isDirectory()) {
                    continue;
                }
                byte[] data = in.getInputStream(entry).readAllBytes();
                if (payloadEntryPath.equals(entry.getName()) && data.length > 8) {
                    data[data.length / 2] ^= (byte) 0x5A;
                }
                out.putNextEntry(new ZipEntry(entry.getName()));
                out.write(data);
                out.closeEntry();
            }
        }
        return targetJar;
    }

    private static Path buildFixtureJar(Path tempDir) throws IOException {
        Path srcDir = tempDir.resolve("src");
        Path classesDir = tempDir.resolve("classes");
        Files.createDirectories(srcDir.resolve("fixture"));
        Files.createDirectories(classesDir);

        Path modeFile = srcDir.resolve("fixture/Mode.java");
        Files.writeString(modeFile, """
                package fixture;
                public enum Mode {
                    ALPHA, BETA, GAMMA;
                    public static int weight(Mode m) {
                        if (m == ALPHA) return 10;
                        if (m == BETA) return 20;
                        return m != GAMMA ? -1 : 30;
                    }
                }
                """, StandardCharsets.UTF_8);

        Path excludedFile = srcDir.resolve("fixture/ExcludedHelper.java");
        Files.writeString(excludedFile, """
                package fixture;
                public final class ExcludedHelper {
                    public static String tag(int n) {
                        return "excluded:" + n;
                    }
                }
                """, StandardCharsets.UTF_8);

        Path counterFile = srcDir.resolve("fixture/SyncCounter.java");
        Files.writeString(counterFile, """
                package fixture;
                public final class SyncCounter {
                    private int value;
                    private final Object lock = new Object();

                    public SyncCounter(int start) {
                        this.value = start;
                    }

                    public synchronized int addSyncMethod(int delta) {
                        this.value += delta;
                        return this.value;
                    }

                    public int addSyncBlock(int delta) {
                        synchronized (this.lock) {
                            this.value += delta;
                            return this.value;
                        }
                    }
                }
                """, StandardCharsets.UTF_8);

        Path recordFile = srcDir.resolve("fixture/PointRec.java");
        Files.writeString(recordFile, """
                package fixture;
                public record PointRec(int x, int y, String tag) {
                    public int score() { return x * 10 + y + tag.length(); }
                }
                """, StandardCharsets.UTF_8);

        Path harnessFile = srcDir.resolve("fixture/NativeHarness.java");
        Files.writeString(harnessFile, """
                package fixture;
                import java.util.ArrayList;
                import java.util.LinkedHashMap;
                import java.util.List;
                import java.util.Map;
                import java.util.concurrent.Callable;
                import java.util.concurrent.ExecutorService;
                import java.util.concurrent.Executors;
                import java.util.concurrent.Future;
                import java.util.function.IntUnaryOperator;

                public final class NativeHarness {
                    private static final int STATIC_SEED;
                    static {
                        int acc = 1;
                        for (int i = 1; i <= 5; i++) {
                            acc *= i;
                        }
                        STATIC_SEED = acc;
                    }

                    public static int intEdgeCases() {
                        int overflow = Integer.MAX_VALUE + 1;
                        int divMin = Integer.MIN_VALUE / -1;
                        int remMin = Integer.MIN_VALUE % -1;
                        int negMin = -Integer.MIN_VALUE;
                        int ushr = (-1) >>> 24;
                        int shr = (-64) >> 2;
                        return overflow ^ divMin ^ remMin ^ negMin ^ ushr ^ shr ^ STATIC_SEED;
                    }

                    public static long longEdgeCases() {
                        long overflow = Long.MAX_VALUE + 1L;
                        long divMin = Long.MIN_VALUE / -1L;
                        long remMin = Long.MIN_VALUE % -1L;
                        long negMin = -Long.MIN_VALUE;
                        long ushr = (-1L) >>> 56;
                        return overflow ^ divMin ^ remMin ^ negMin ^ ushr;
                    }

                    public static int floatDoubleConversions() {
                        int a = (int) Float.NaN;
                        int b = (int) Float.POSITIVE_INFINITY;
                        int c = (int) Float.NEGATIVE_INFINITY;
                        int d = (int) Double.NaN;
                        long e = (long) Double.POSITIVE_INFINITY;
                        long f = (long) Double.NEGATIVE_INFINITY;
                        float r = 10.5f % 3.0f;
                        double dr = 10.5 % 3.0;
                        return a + (b == Integer.MAX_VALUE ? 1 : 0)
                                + (c == Integer.MIN_VALUE ? 2 : 0)
                                + d
                                + (e == Long.MAX_VALUE ? 4 : 0)
                                + (f == Long.MIN_VALUE ? 8 : 0)
                                + (r == 1.5f ? 16 : 0)
                                + (dr == 1.5 ? 32 : 0);
                    }

                    public static boolean[] booleanAndByteArrays() {
                        boolean[] flags = new boolean[4];
                        flags[0] = true;
                        flags[1] = false;
                        flags[2] = true;
                        flags[3] = !flags[0];
                        byte[] bytes = new byte[]{12, -5, 127, -128};
                        bytes[1] = (byte) (bytes[0] + bytes[1]);
                        return new boolean[]{
                            flags[0], flags[1], flags[2], flags[3],
                            bytes[1] == 7, bytes[3] == -128
                        };
                    }

                    public static String stringsAndUnicode() {
                        String secret = "KIWI_SECRET_TOKEN_7741";
                        String empty = "";
                        String unicode = "Salzburg-\\u00D6sterreich-\\u2605";
                        StringBuilder sb = new StringBuilder();
                        sb.append(secret.length()).append(':').append(empty.length()).append(':').append(unicode);
                        return sb.toString();
                    }

                    public static int instanceOfAndCast(Object o) {
                        int score = 0;
                        if (o instanceof String) {
                            score += 1;
                            String s = (String) o;
                            score += s.length();
                        }
                        if (null instanceof String) {
                            score += 100;
                        }
                        try {
                            Integer bad = (Integer) o;
                            score += bad == null ? 2 : 1000;
                        } catch (ClassCastException expected) {
                            score += 10;
                        }
                        return score;
                    }

                    public static int multiCatchDispatch(int mode) {
                        int code = 0;
                        try {
                            if (mode == 0) {
                                int z = 0;
                                code = 10 / z;
                            } else if (mode == 1) {
                                throw new IllegalArgumentException("bad");
                            } else if (mode == 2) {
                                RuntimeException n = null;
                                throw n;
                            } else {
                                code = 42;
                            }
                        } catch (ArithmeticException e) {
                            code = 101;
                        } catch (IllegalArgumentException e) {
                            code = 202;
                        } catch (NullPointerException e) {
                            code = 303;
                        } finally {
                            code += 1;
                        }
                        return code;
                    }

                    public static int switchAndRecursion(int n) {
                        int base;
                        switch (n) {
                            case 0: base = 1; break;
                            case 1: base = 2; break;
                            case 2: base = 4; break;
                            case 100: base = 99; break;
                            default: base = n + switchAndRecursion(n - 1); break;
                        }
                        return base;
                    }

                    public static int enumIdentityAndObjects() {
                        SyncCounter c = new SyncCounter(5);
                        int v1 = c.addSyncMethod(7);
                        int v2 = c.addSyncBlock(8);
                        return Mode.weight(Mode.ALPHA) + Mode.weight(Mode.BETA) + Mode.weight(Mode.GAMMA) + v1 + v2;
                    }

                    public static Class<?> returnBootstrapClass() {
                        return String.class;
                    }

                    public static String classLiteralAndExcluded() {
                        return int.class.getName() + "|" + String[].class.getName() + "|" + ExcludedHelper.tag(7) + "|" + returnBootstrapClass().getName();
                    }

                    public static String stringConcatIndy(String tag, int a, long b, boolean ok, char ch, double d) {
                        return "KIWI_SECRET_TOKEN_7741:" + tag + "=" + a + "/" + b + "/" + ok + "/" + ch + "/" + d;
                    }

                    public static int multiDimArrays() {
                        int[][] grid = new int[3][4];
                        int sum = 0;
                        for (int r = 0; r < 3; r++) {
                            for (int c = 0; c < 4; c++) {
                                grid[r][c] = (r + 1) * 10 + c;
                                sum += grid[r][c];
                            }
                        }
                        String[][] labels = new String[2][2];
                        labels[0][1] = "ok";
                        labels[1][0] = "go";
                        int negCaught = 0;
                        try {
                            int[][] bad = new int[0][-1];
                            negCaught = bad.length;
                        } catch (NegativeArraySizeException expected) {
                            negCaught = 77;
                        }
                        return sum + labels[0][1].length() + labels[1][0].length() + negCaught;
                    }

                    public static int negArrayGuards() {
                        int hits = 0;
                        try {
                            int[] bad = new int[-3];
                            hits += bad.length;
                        } catch (NegativeArraySizeException e) {
                            hits += 10;
                        }
                        try {
                            String[] bad2 = new String[-2];
                            hits += bad2.length;
                        } catch (NegativeArraySizeException e) {
                            hits += 20;
                        }
                        return hits;
                    }

                    public static boolean internedLiterals() {
                        String a = "KIWI_INTERN_LITERAL_V13";
                        String b = "KIWI_INTERN_LITERAL_V13";
                        return a == b && a == ("KIWI_INTERN_" + "LITERAL_V13").intern();
                    }

                    public static int heavyObjectLoop() {
                        int sum = 0;
                        for (int i = 0; i < 600; i++) {
                            String s = "item-" + i;
                            sum += s.length();
                        }
                        return sum;
                    }

                    public static String lambdasAndRecords() {
                        IntUnaryOperator scale = v -> v * 3 + 1;
                        PointRec p1 = new PointRec(scale.applyAsInt(2), 5, "ok");
                        PointRec p2 = new PointRec(7, 5, "ok");
                        return p1.equals(p2) + ":" + (p1.hashCode() == p2.hashCode()) + ":" + p1.score() + ":" + p1.toString();
                    }

                    public static int concurrentStress() throws Exception {
                        ExecutorService pool = Executors.newFixedThreadPool(8);
                        try {
                            List<Future<Integer>> futs = new ArrayList<>();
                            for (int t = 0; t < 16; t++) {
                                final int id = t;
                                Callable<Integer> task = () -> {
                                    int acc = 0;
                                    for (int i = 0; i < 20; i++) {
                                        acc += stringConcatIndy("t" + id, i, 1L, true, 'Z', 1.5).length();
                                    }
                                    return acc;
                                };
                                futs.add(pool.submit(task));
                            }
                            int total = 0;
                            for (Future<Integer> f : futs) {
                                total += f.get();
                            }
                            return total;
                        } finally {
                            pool.shutdown();
                        }
                    }

                    public static Map<String, Object> runAll() throws Exception {
                        Map<String, Object> out = new LinkedHashMap<>();
                        out.put("intEdge", intEdgeCases());
                        out.put("longEdge", longEdgeCases());
                        out.put("fpConv", floatDoubleConversions());
                        out.put("arrays", booleanAndByteArrays());
                        out.put("strings", stringsAndUnicode());
                        out.put("castStr", instanceOfAndCast("hello"));
                        out.put("castNull", instanceOfAndCast(null));
                        out.put("catch0", multiCatchDispatch(0));
                        out.put("catch1", multiCatchDispatch(1));
                        out.put("catch2", multiCatchDispatch(2));
                        out.put("catch3", multiCatchDispatch(3));
                        out.put("switchRec", switchAndRecursion(6) + switchAndRecursion(100));
                        out.put("enumSync", enumIdentityAndObjects());
                        out.put("clsExcl", classLiteralAndExcluded());
                        out.put("concat", stringConcatIndy("run", 42, 9999999999L, true, 'K', 2.5));
                        out.put("multiArr", multiDimArrays());
                        out.put("negArr", negArrayGuards());
                        out.put("intern", internedLiterals());
                        out.put("loop600", heavyObjectLoop());
                        out.put("lambdaRec", lambdasAndRecords());
                        out.put("concurrent", concurrentStress());
                        return out;
                    }
                }
                """, StandardCharsets.UTF_8);

        JavaCompiler javac = ToolProvider.getSystemJavaCompiler();
        assertNotNull(javac, "JDK compiler unavailable");
        DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
        List<Path> sources = List.of(modeFile, excludedFile, counterFile, recordFile, harnessFile);
        try (StandardJavaFileManager fm = javac.getStandardFileManager(diagnostics, null, StandardCharsets.UTF_8)) {
            Iterable<? extends JavaFileObject> units = fm.getJavaFileObjectsFromPaths(sources);
            List<String> opts = List.of("-d", classesDir.toString(), "--release", "17");
            Boolean ok = javac.getTask(null, fm, diagnostics, opts, null, units).call();
            if (!Boolean.TRUE.equals(ok)) {
                StringBuilder errs = new StringBuilder("Fixture javac failed:\n");
                for (Diagnostic<?> d : diagnostics.getDiagnostics()) {
                    errs.append(d).append('\n');
                }
                throw new IllegalStateException(errs.toString());
            }
        }

        Path jarPath = tempDir.resolve("fixture.jar");
        List<Path> classFiles = new ArrayList<>();
        try (var stream = Files.walk(classesDir)) {
            stream.filter(Files::isRegularFile).forEach(classFiles::add);
        }
        try (JarOutputStream jar = new JarOutputStream(Files.newOutputStream(jarPath))) {
            for (Path cls : classFiles) {
                String rel = classesDir.relativize(cls).toString().replace('\\', '/');
                jar.putNextEntry(new ZipEntry(rel));
                jar.write(Files.readAllBytes(cls));
                jar.closeEntry();
            }
        }
        return jarPath;
    }

    @Test
    void v15DynamicVersionSplitKeysWeakMetaEvictionAndLlvmPluginFlag(@TempDir Path tmp) throws Exception {
        String pom = Files.readString(Path.of("pom.xml"));
        String expectedVer = pom.substring(pom.indexOf("<version>") + 9, pom.indexOf("</version>")).trim();
        assertEquals(expectedVer, KiwiNativeInfo.VERSION);

        dev.kxwie.studios.kiwinative.translate.NativeMetaPool pool =
                new dev.kxwie.studios.kiwinative.translate.NativeMetaPool();
        pool.classSlot("java/lang/String");
        pool.classSlot("com/example/UserPlugin");
        pool.methodSlot("java/lang/String", "length", "()I", false);
        pool.methodSlot("com/example/UserPlugin", "run", "()V", false);
        String c = pool.emitC(true);
        assertTrue(c.contains("IsSameObject(env, (jweak)cached, NULL)"), "Dead jweak must be detected and evicted");
        assertTrue(c.contains("kn_mc_weak[slot]"), "Non-bootstrap jmethodID must not be globally cached");
        assertTrue(c.contains("kn_pop_ret"), "GlobalRef returns must be wrapped via kn_pop_ret");

        String singleSrc = Rewriter.emitSource(List.of(), pool, "$kn_test", new Options());
        assertFalse(
                singleSrc.contains("0x" + Long.toHexString(pool.runtimeXor()) + "ULL"),
                "runtimeXor must not appear verbatim in JNI_OnLoad"
        );
        assertFalse(
                singleSrc.contains("= " + Integer.toUnsignedString(pool.flowMask()) + "u"),
                "flowMask must not appear verbatim in JNI_OnLoad"
        );

        Options opts = new Options();
        Path fakePlugin = tmp.resolve("libkiwi_llvm.so");
        opts.setLlvmPlugin(fakePlugin);
        NativeCompiler clang = new NativeCompiler(NativeCompiler.Kind.CLANG, Path.of("clang"));
        List<String> cmd = clang.previewCompileCommand(
                tmp.resolve("a.c"),
                tmp.resolve("out.so"),
                Platform.LINUX_X86_64,
                opts,
                List.of(tmp)
        );
        assertTrue(cmd.stream().anyMatch(a -> a.startsWith("-fpass-plugin=")), "Clang command must include -fpass-plugin: " + cmd);

        Config parsed = Config.parseXml("<kiwi-native><options><llvmPlugin>" + fakePlugin + "</llvmPlugin></options></kiwi-native>");
        assertEquals(fakePlugin, parsed.options().llvmPlugin());
    }

    @Test
    void endToEndConstantDynamicAndCustomIndyInterop(@TempDir Path tempDir) throws Exception {
        NativeCompiler compiler = NativeCompiler.detect(null);
        assertNotNull(compiler);

        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
        String owner = "fixture/GuardStyleBox";
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER, owner, null, "java/lang/Object", null);

        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();

        MethodVisitor bsmCondy = cw.visitMethod(
                Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "decodeStr",
                "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/Class;Ljava/lang/String;I)Ljava/lang/String;",
                null,
                null
        );
        bsmCondy.visitCode();
        bsmCondy.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        bsmCondy.visitInsn(Opcodes.DUP);
        bsmCondy.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "()V", false);
        bsmCondy.visitVarInsn(Opcodes.ALOAD, 3);
        bsmCondy.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        bsmCondy.visitLdcInsn(":");
        bsmCondy.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        bsmCondy.visitVarInsn(Opcodes.ILOAD, 4);
        bsmCondy.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(I)Ljava/lang/StringBuilder;", false);
        bsmCondy.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        bsmCondy.visitInsn(Opcodes.ARETURN);
        bsmCondy.visitMaxs(0, 0);
        bsmCondy.visitEnd();

        MethodVisitor targetAdd = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "mulAdd", "(II)I", null, null);
        targetAdd.visitCode();
        targetAdd.visitVarInsn(Opcodes.ILOAD, 0);
        targetAdd.visitVarInsn(Opcodes.ILOAD, 1);
        targetAdd.visitInsn(Opcodes.IMUL);
        targetAdd.visitIntInsn(Opcodes.BIPUSH, 7);
        targetAdd.visitInsn(Opcodes.IADD);
        targetAdd.visitInsn(Opcodes.IRETURN);
        targetAdd.visitMaxs(0, 0);
        targetAdd.visitEnd();

        MethodVisitor bsmIndy = cw.visitMethod(
                Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "dispatch",
                "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/CallSite;",
                null,
                new String[]{"java/lang/Throwable"}
        );
        bsmIndy.visitCode();
        bsmIndy.visitTypeInsn(Opcodes.NEW, "java/lang/invoke/ConstantCallSite");
        bsmIndy.visitInsn(Opcodes.DUP);
        bsmIndy.visitVarInsn(Opcodes.ALOAD, 0);
        bsmIndy.visitLdcInsn(org.objectweb.asm.Type.getObjectType(owner));
        bsmIndy.visitLdcInsn("mulAdd");
        bsmIndy.visitVarInsn(Opcodes.ALOAD, 2);
        bsmIndy.visitMethodInsn(
                Opcodes.INVOKEVIRTUAL,
                "java/lang/invoke/MethodHandles$Lookup",
                "findStatic",
                "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;",
                false
        );
        bsmIndy.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/invoke/ConstantCallSite", "<init>", "(Ljava/lang/invoke/MethodHandle;)V", false);
        bsmIndy.visitInsn(Opcodes.ARETURN);
        bsmIndy.visitMaxs(0, 0);
        bsmIndy.visitEnd();

        Handle condyHandle = new Handle(
                Opcodes.H_INVOKESTATIC,
                owner,
                "decodeStr",
                "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/Class;Ljava/lang/String;I)Ljava/lang/String;",
                false
        );
        Handle indyHandle = new Handle(
                Opcodes.H_INVOKESTATIC,
                owner,
                "dispatch",
                "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/CallSite;",
                false
        );

        MethodVisitor run = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "compute", "(II)Ljava/lang/String;", null, null);
        run.visitCode();
        run.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        run.visitInsn(Opcodes.DUP);
        run.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "()V", false);
        run.visitLdcInsn(new ConstantDynamic("secret", "Ljava/lang/String;", condyHandle, "GUARD_OK", 42));
        run.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        run.visitLdcInsn("=");
        run.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        run.visitVarInsn(Opcodes.ILOAD, 0);
        run.visitVarInsn(Opcodes.ILOAD, 1);
        run.visitInvokeDynamicInsn("op", "(II)I", indyHandle);
        run.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(I)Ljava/lang/StringBuilder;", false);
        run.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        run.visitInsn(Opcodes.ARETURN);
        run.visitMaxs(0, 0);
        run.visitEnd();
        cw.visitEnd();

        Path inJar = tempDir.resolve("guard-style.jar");
        try (JarOutputStream jar = new JarOutputStream(Files.newOutputStream(inJar))) {
            jar.putNextEntry(new ZipEntry(owner + ".class"));
            jar.write(cw.toByteArray());
            jar.closeEntry();
        }
        Path outJar = tempDir.resolve("guard-style-native.jar");

        Options opts = new Options();
        opts.setStringObfuscationEnabled(true);
        opts.setFlowObfuscationEnabled(true);
        opts.setFastCompileEnabled(true);
        Config cfg = new Config(
                opts,
                List.of(Platform.currentHost()),
                null,
                null,
                List.of(new MethodMatcher("fixture/GuardStyleBox", "compute", null)),
                List.of()
        );
        Rewriter.RewriteSummary summary = Rewriter.rewrite(inJar, outJar, cfg, compiler);
        assertEquals(1, summary.nativizedMethods);

        try (URLClassLoader loader = new URLClassLoader(new URL[]{outJar.toUri().toURL()}, ClassLoader.getPlatformClassLoader())) {
            Class<?> cls = Class.forName("fixture.GuardStyleBox", true, loader);
            Method m = cls.getMethod("compute", int.class, int.class);
            assertEquals("GUARD_OK:42=43", m.invoke(null, 6, 6));
        }
    }
}
