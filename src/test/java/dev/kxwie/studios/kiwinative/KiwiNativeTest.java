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
import dev.kxwie.studios.kiwinative.translate.LoaderResources;
import dev.kxwie.studios.kiwinative.translate.NativeMetaPool;
import dev.kxwie.studios.kiwinative.translate.NativeMethodTranslator;
import dev.kxwie.studios.kiwinative.translate.StackFlow;
import dev.kxwie.studios.kiwinative.util.Platform;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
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
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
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
                        <constObf>true</constObf>
                        <mbaObf>false</mbaObf>
                        <hoistArrays>true</hoistArrays>
                        <vmObf>true</vmObf>
                        <nativeIntegrity>true</nativeIntegrity>
                        <antiDebug>false</antiDebug>
                        <fastCompile>true</fastCompile>
                        <llvmPreset>max</llvmPreset>
                        <llvmPasses>mba,cff</llvmPasses>
                        <llvmSeed>0x1234</llvmSeed>
                    </options>
                    <targets>
                        <target>WINDOWS_X86_64</target>
                        <target>LINUX_X86_64</target>
                    </targets>
                    <include>
                        <match className="com/example/.*"/>
                    </include>
                    <vmInclude>
                        <match className="com/example/App" methodName="compute"/>
                    </vmInclude>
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
        assertTrue(cfg.options().isConstObfuscationEnabled());
        assertFalse(cfg.options().isMbaObfuscationEnabled());
        assertTrue(cfg.options().isHoistArraysEnabled());
        assertTrue(cfg.options().isVmObfuscationEnabled());
        assertTrue(cfg.options().isNativeIntegrityEnabled());
        assertFalse(cfg.options().isAntiDebugEnabled());
        assertTrue(cfg.options().isFastCompileEnabled());
        assertEquals("max", cfg.options().llvmPreset());
        assertEquals("mba,cff", cfg.options().llvmPasses());
        assertEquals("0x1234", cfg.options().llvmSeed());
        assertEquals(List.of(Platform.WINDOWS_X86_64, Platform.LINUX_X86_64), cfg.targets());

        ClassNode app = new ClassNode();
        app.name = "com/example/App";
        MethodNode ok = new MethodNode(Opcodes.ACC_PUBLIC, "compute", "(I)I", null, null);
        MethodNode other = new MethodNode(Opcodes.ACC_PUBLIC, "other", "(I)I", null, null);
        MethodNode skipped = new MethodNode(Opcodes.ACC_PUBLIC, "skipMe", "()V", null, null);
        assertTrue(cfg.isIncluded(app, ok));
        assertFalse(cfg.isIncluded(app, skipped));
        assertTrue(cfg.isVmSelected(app, ok));
        assertFalse(cfg.isVmSelected(app, other));

        other.invisibleAnnotations = List.of(new AnnotationNode("Lcom/example/KiwiNativeVm;"));
        assertTrue(cfg.isVmSelected(app, other));

        MethodMatcher arrayDesc = new MethodMatcher("com/example/Outer$Inner", "main", "([Ljava/lang/String;)V");
        assertTrue(arrayDesc.matches("com/example/Outer$Inner", "main", "([Ljava/lang/String;)V"));
        assertFalse(arrayDesc.matches("com/example/Outer$Inner", "main", "()V"));

        MethodMatcher regexDesc = new MethodMatcher("com/example/.*", ".*", "\\(I.*\\)V");
        assertTrue(regexDesc.matches("com/example/App", "f", "(ILjava/lang/String;)V"));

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
    void generatedCEmitsHardenedV2SemanticsAndZeroPlaintextConstants() {
        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "check", "(Ljava/lang/Object;I)Z", null, null);
        LabelNode start = new LabelNode();
        LabelNode end = new LabelNode();
        LabelNode handler = new LabelNode();
        mn.tryCatchBlocks.add(new TryCatchBlockNode(start, end, handler, "java/lang/ArithmeticException"));
        mn.instructions.add(start);
        mn.instructions.add(new LdcInsnNode("TOP_SECRET_MARKER_991"));
        mn.instructions.add(new InsnNode(Opcodes.POP));
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 1));
        mn.instructions.add(new LdcInsnNode(0xA5C39147));
        mn.instructions.add(new InsnNode(Opcodes.IXOR));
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
        opts.setConstObfuscationEnabled(true);
        opts.setMbaObfuscationEnabled(true);
        String c = NativeMethodTranslator.translate("kn_0_0", "app/Check", mn, opts);

        assertFalse(c.contains("TOP_SECRET_MARKER_991"));
        assertFalse(c.contains("java/lang/ArithmeticException"));
        assertFalse(c.contains("java/lang/String"));
        assertFalse(c.contains("/ by zero"));
        assertFalse(c.contains("A5C39147"));
        assertFalse(c.contains("a5c39147"));
        assertFalse(c.contains(Integer.toString(0xA5C39147)));
        assertFalse(c.contains(Integer.toUnsignedString(0xA5C39147)));
        assertFalse(c.contains("switch (_st ^ _sk)"));
        assertTrue(c.contains("kn_str_dec("));
        assertTrue(c.contains("kn_cls(env,"));
        assertTrue(c.contains("kn_poly_dec32("));
        assertTrue(c.contains("kn_mba_xor32("));
        assertTrue(c.contains("kn_step_state("));
        assertTrue(c.contains("kn_bij32("));
        assertTrue(c.contains("kn_bij32_twin("));
        assertFalse(c.contains("kn_bij32_inv("));
        assertTrue(c.contains("kn_flow_mask"));
        assertTrue(c.contains("_pacc"));
        assertTrue(c.contains("kn_sbox_arx64("));
        assertTrue(c.contains("INT32_MIN"));
        assertTrue(c.contains("PushLocalFrame"));
        assertTrue(c.contains("!= NULL && _c != NULL && (*env)->IsInstanceOf"));

        NativeMetaPool meta = new NativeMetaPool();
        String rtC = meta.emitC(true);
        assertFalse(rtC.contains("9e3779b97f4a7c15"), "Native runtime must not emit textbook SplitMix64 gamma");
        assertFalse(rtC.contains("9E3779B97F4A7C15"), "Native runtime must not emit textbook SplitMix64 gamma");
        assertFalse(rtC.contains("bf58476d1ce4e5b9"), "Native runtime must not emit textbook SplitMix64 mul1");
        assertFalse(rtC.contains("BF58476D1CE4E5B9"), "Native runtime must not emit textbook SplitMix64 mul1");
        assertFalse(rtC.contains("94d049bb133111eb"), "Native runtime must not emit textbook SplitMix64 mul2");
        assertFalse(rtC.contains("94D049BB133111EB"), "Native runtime must not emit textbook SplitMix64 mul2");
        assertFalse(rtC.contains("9E3779B1"), "Native runtime must not emit textbook Murmur constant");
        assertFalse(rtC.contains("85EBCA6B"), "Native runtime must not emit textbook Murmur constant");
        assertTrue(rtC.contains("kn_wb_xor[256]"));
        assertTrue(rtC.contains("kn_wb_add[512]"));
        assertTrue(rtC.contains("kn_sbox_s0[256]"));
        assertTrue(rtC.contains("kn_sbox_s1[256]"));
        assertTrue(rtC.contains("kn_wb_enc_add32("));
        assertTrue(rtC.contains("kn_wb_enc_xor64("));
        assertTrue(rtC.contains("_ms[_si]"));
        assertTrue(rtC.contains("kn_mba2_add32"));
        assertTrue(rtC.contains("kn_bij32_twin"));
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
        options.setConstObfuscationEnabled(true);
        options.setMbaObfuscationEnabled(true);
        options.setHoistArraysEnabled(true);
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

        verifyTransformedJarBytecode(outputJar, summary);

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
        Throwable root = unwrap(failure);
        assertTrue(root instanceof UnsatisfiedLinkError, "Expected UnsatisfiedLinkError, got: " + root);
        String msg = root.getMessage();
        assertNotNull(msg);
        assertTrue(msg.startsWith("E"),
                "Unexpected tamper message: " + msg);

        Path patchedLoaderJar = patchLoaderFlags(outputJar, summary.loaderClassPath, summary.flagsMethodName, tempDir.resolve("fixture-loader-patched.jar"));
        Throwable loaderTamper = assertThrows(Throwable.class, () -> runFixtureSuite(patchedLoaderJar));
        Throwable loaderRoot = unwrap(loaderTamper);
        assertTrue(loaderRoot instanceof UnsatisfiedLinkError || loaderRoot instanceof ExceptionInInitializerError,
                "Expected patched KiwiNativeLoader.class to poison runtime handshake, got: " + loaderRoot);

        Path cliXml = tempDir.resolve("cli-config.xml");
        Files.writeString(cliXml, """
                <kiwi-native>
                    <options>
                        <stringObf>true</stringObf>
                        <flowObf>true</flowObf>
                        <constObf>true</constObf>
                        <mbaObf>true</mbaObf>
                        <hoistArrays>true</hoistArrays>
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
        String initText = Files.readString(initCfg, StandardCharsets.UTF_8);
        assertTrue(initText.contains("<constObf>true</constObf>"));
        assertTrue(initText.contains("<mbaObf>true</mbaObf>"));
        assertTrue(initText.contains("<hoistArrays>true</hoistArrays>"));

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
    void endToEndConstAndMbaObfuscationEliminatesPlaintextImmediatesInNativeBinary(@TempDir Path tempDir) throws Exception {
        NativeCompiler compiler = NativeCompiler.detect(null);
        assertNotNull(compiler);

        Path inJar = compileSingleClassJar(tempDir, "fixture/CipherConstBox.java", """
                package fixture;
                public final class CipherConstBox {
                    public static int mix32(int x, int y) {
                        int a = x ^ 0xA5C39147;
                        int b = (y + 0x7C41A93B) * 0x5BD1E995;
                        for (int r = 0; r < 6; r++) {
                            a = Integer.rotateLeft(a + b, 7) ^ 0xA5C39147;
                            b = (b ^ a) - 0x7C41A93B;
                        }
                        return a ^ b;
                    }

                    public static long mix64(long x) {
                        long v = x ^ 0xDEADBEEFCAFEBABEL;
                        v = (v + 0x517CC1B727220A95L) ^ (v >>> 29);
                        return v - 0xDEADBEEFCAFEBABEL;
                    }
                }
                """);
        Path outJar = tempDir.resolve("cipher-const-native.jar");

        Options opts = new Options();
        opts.setConstObfuscationEnabled(true);
        opts.setMbaObfuscationEnabled(true);
        opts.setFlowObfuscationEnabled(true);
        opts.setStringObfuscationEnabled(true);
        opts.setAntiDebugEnabled(false);
        opts.setFastCompileEnabled(false);

        Config cfg = new Config(
                opts,
                List.of(Platform.currentHost()),
                null,
                null,
                List.of(new MethodMatcher("fixture/CipherConstBox", null, null)),
                List.of()
        );
        Rewriter.RewriteSummary summary = Rewriter.rewrite(inJar, outJar, cfg, compiler);
        assertEquals(2, summary.nativizedMethods);

        byte[] rawPayload = readJarEntry(outJar, summary.payloadEntryPath);
        assertNotRawLzma2(rawPayload);

        byte[] nativeBin = summary.rawNativeConcat;
        assertFalse(containsIntBytes(nativeBin, 0xA5C39147), "Plaintext 0xA5C39147 leaked into native binary");
        assertFalse(containsIntBytes(nativeBin, 0x7C41A93B), "Plaintext 0x7C41A93B leaked into native binary");
        assertFalse(containsIntBytes(nativeBin, 0x5BD1E995), "Plaintext 0x5BD1E995 leaked into native binary");
        assertFalse(containsLongBytes(nativeBin, 0xDEADBEEFCAFEBABEL), "Plaintext 0xDEADBEEFCAFEBABEL leaked into native binary");
        assertFalse(containsLongBytes(nativeBin, 0x517CC1B727220A95L), "Plaintext 0x517CC1B727220A95L leaked into native binary");

        int expected32;
        long expected64;
        try (URLClassLoader baseCl = new URLClassLoader(new URL[]{inJar.toUri().toURL()}, ClassLoader.getPlatformClassLoader())) {
            Class<?> c = Class.forName("fixture.CipherConstBox", true, baseCl);
            expected32 = (int) c.getMethod("mix32", int.class, int.class).invoke(null, 0x1337C0DE, -987654321);
            expected64 = (long) c.getMethod("mix64", long.class).invoke(null, 0x0123456789ABCDEFL);
        }
        try (URLClassLoader natCl = new URLClassLoader(new URL[]{outJar.toUri().toURL()}, ClassLoader.getPlatformClassLoader())) {
            Class<?> c = Class.forName("fixture.CipherConstBox", true, natCl);
            assertEquals(expected32, c.getMethod("mix32", int.class, int.class).invoke(null, 0x1337C0DE, -987654321));
            assertEquals(expected64, c.getMethod("mix64", long.class).invoke(null, 0x0123456789ABCDEFL));
        }
    }

    @Test
    void endToEndNativeRegisterVmZeroPerClassExportsAndZeroPlaintextStrings(@TempDir Path tempDir) throws Exception {
        NativeCompiler compiler = NativeCompiler.detect(null);
        assertNotNull(compiler);

        Path inJar = compileSingleClassJar(tempDir, "fixture/VmKeygenBox.java", """
                package fixture;
                public final class VmKeygenBox {
                    public static int arxKeygen(int seed, int rounds) {
                        int a = seed ^ 0xA5C39147;
                        int b = (seed * 0x7C41A93B) + 17;
                        for (int i = 0; i < rounds; i++) {
                            a = Integer.rotateLeft(a ^ b, (i & 7) + 3);
                            b = ((a + b) * 33) ^ (i * 0x1020304);
                            if ((b & 3) == 0) {
                                a += (b >>> 5);
                            } else {
                                a -= (b << 2);
                            }
                        }
                        return a ^ b;
                    }

                    public static int vmSwitchCatchAndArray(int mode, int div) {
                        int[] buf = new int[4];
                        for (int i = 0; i < buf.length; i++) {
                            buf[i] = (i + 1) * 11;
                        }
                        int acc = 0;
                        switch (mode) {
                            case 1: acc = buf[0] + buf[2]; break;
                            case 2: acc = buf[1] * buf[3]; break;
                            case 99: acc = 777; break;
                            default: acc = -5; break;
                        }
                        try {
                            acc += 100 / div;
                        } catch (ArithmeticException e) {
                            acc += 5000;
                        }
                        return acc;
                    }

                    public static String vmObjectAndLoop() {
                        StringBuilder sb = new StringBuilder();
                        for (int i = 0; i < 80; i++) {
                            sb.append('k');
                        }
                        sb.append(':');
                        sb.append("VM_TOKEN_OK".length());
                        return sb.toString();
                    }

                    public static String vmFallbackConcat(int v) {
                        return "FALLBACK:" + v;
                    }
                }
                """);
        Path outJar = tempDir.resolve("vm-keygen-native.jar");

        Options opts = new Options();
        opts.setVmObfuscationEnabled(true);
        opts.setConstObfuscationEnabled(true);
        opts.setMbaObfuscationEnabled(true);
        opts.setFlowObfuscationEnabled(true);
        opts.setStringObfuscationEnabled(true);
        opts.setAntiDebugEnabled(false);
        opts.setFastCompileEnabled(false);

        Config cfg = new Config(
                opts,
                List.of(Platform.currentHost()),
                null,
                null,
                List.of(new MethodMatcher("fixture/VmKeygenBox", null, null)),
                List.of()
        );
        Rewriter.RewriteSummary summary = Rewriter.rewrite(inJar, outJar, cfg, compiler);
        assertEquals(4, summary.nativizedMethods);
        assertEquals(3, summary.vmMethods, "Expected 3 VM-compiled methods + 1 graceful fallback, got " + summary.vmMethods);

        byte[] nativeBin = summary.rawNativeConcat;
        String binAscii = new String(nativeBin, StandardCharsets.ISO_8859_1);
        assertFalse(binAscii.contains("RegisterNatives failed"), "Plaintext RegisterNatives failed leaked");
        assertFalse(binAscii.contains("java/lang/UnsatisfiedLinkError"), "Plaintext UnsatisfiedLinkError leaked");
        assertFalse(binAscii.contains("/ by zero"), "Plaintext / by zero leaked");
        assertFalse(binAscii.contains("VM_TOKEN_OK"), "Plaintext VM string leaked");
        assertFalse(containsIntBytes(nativeBin, 0xA5C39147), "Plaintext 0xA5C39147 leaked into VM bytecode");
        assertFalse(containsIntBytes(nativeBin, 0x7C41A93B), "Plaintext 0x7C41A93B leaked into VM bytecode");
        assertFalse(containsLongBytes(nativeBin, 0x9E3779B97F4A7C15L), "Textbook SplitMix64 gamma leaked into native binary");
        assertFalse(containsLongBytes(nativeBin, 0xBF58476D1CE4E5B9L), "Textbook SplitMix64 mul1 leaked into native binary");
        assertFalse(containsLongBytes(nativeBin, 0x94D049BB133111EBL), "Textbook SplitMix64 mul2 leaked into native binary");
        assertFalse(containsIntBytes(nativeBin, 0x9E3779B1), "Textbook Murmur constant leaked into native binary");
        assertFalse(containsIntBytes(nativeBin, 0x85EBCA6B), "Textbook Murmur constant leaked into native binary");

        if (Platform.currentHost().name().startsWith("WINDOWS_")) {
            List<String> exports = parsePeExportNames(nativeBin);
            assertTrue(exports.contains("JNI_OnLoad"), "Missing JNI_OnLoad export: " + exports);
            assertTrue(exports.size() <= 3, "Expected at most 3 DLL exports (JNI_OnLoad, JNI_OnUnload, single boot), got: " + exports);
            for (String exp : exports) {
                assertFalse(exp.contains("VmKeygenBox"), "Per-class export leaked: " + exp);
            }
        }

        int baseArx;
        int baseSw1;
        int baseSwZero;
        String baseObj;
        String baseFallback;
        try (URLClassLoader baseCl = new URLClassLoader(new URL[]{inJar.toUri().toURL()}, ClassLoader.getPlatformClassLoader())) {
            Class<?> c = Class.forName("fixture.VmKeygenBox", true, baseCl);
            baseArx = (int) c.getMethod("arxKeygen", int.class, int.class).invoke(null, 0x42424242, 24);
            baseSw1 = (int) c.getMethod("vmSwitchCatchAndArray", int.class, int.class).invoke(null, 2, 5);
            baseSwZero = (int) c.getMethod("vmSwitchCatchAndArray", int.class, int.class).invoke(null, 99, 0);
            baseObj = (String) c.getMethod("vmObjectAndLoop").invoke(null);
            baseFallback = (String) c.getMethod("vmFallbackConcat", int.class).invoke(null, 77);
        }
        try (URLClassLoader natCl = new URLClassLoader(new URL[]{outJar.toUri().toURL()}, ClassLoader.getPlatformClassLoader())) {
            Class<?> c = Class.forName("fixture.VmKeygenBox", true, natCl);
            assertEquals(baseArx, c.getMethod("arxKeygen", int.class, int.class).invoke(null, 0x42424242, 24));
            assertEquals(baseSw1, c.getMethod("vmSwitchCatchAndArray", int.class, int.class).invoke(null, 2, 5));
            assertEquals(baseSwZero, c.getMethod("vmSwitchCatchAndArray", int.class, int.class).invoke(null, 99, 0));
            assertEquals(baseObj, c.getMethod("vmObjectAndLoop").invoke(null));
            assertEquals(baseFallback, c.getMethod("vmFallbackConcat", int.class).invoke(null, 77));
        }
    }

    @Test
    void endToEndHoistedStaticArraysEliminatePlaintextTablesFromClassAndDll(@TempDir Path tempDir) throws Exception {
        NativeCompiler compiler = NativeCompiler.detect(null);
        assertNotNull(compiler);

        Path inJar = compileSingleClassJar(tempDir, "fixture/HoistedTableBox.java", """
                package fixture;
                public final class HoistedTableBox {
                    private static final int[] ROUND_MUL = {
                        0x13579BDF, 0x2468ACE1, 0x369CF258, 0x48D159E3
                    };
                    private static final byte[] FLAG_CT = {
                        0x4B, 0x69, 0x77, 0x69, 0x56, 0x32, 0x21, 0x7E
                    };
                    public static final int[] PUBLIC_KEPT = {10, 20, 30};

                    public static int computeTable(int seed) {
                        int acc = seed;
                        for (int i = 0; i < ROUND_MUL.length; i++) {
                            acc = (acc * ROUND_MUL[i]) ^ (FLAG_CT[i] & 0xFF);
                        }
                        for (int i = 0; i < FLAG_CT.length; i++) {
                            acc += FLAG_CT[i];
                        }
                        return acc + PUBLIC_KEPT[1];
                    }

                    public static int outOfBoundsCheck() {
                        try {
                            return ROUND_MUL[99];
                        } catch (ArrayIndexOutOfBoundsException e) {
                            return 4242;
                        }
                    }
                }
                """);
        Path outJar = tempDir.resolve("hoisted-table-native.jar");

        Options opts = new Options();
        opts.setHoistArraysEnabled(true);
        opts.setConstObfuscationEnabled(true);
        opts.setMbaObfuscationEnabled(true);
        opts.setFlowObfuscationEnabled(true);
        opts.setAntiDebugEnabled(false);

        Config cfg = new Config(
                opts,
                List.of(Platform.currentHost()),
                null,
                null,
                List.of(new MethodMatcher("fixture/HoistedTableBox", null, null)),
                List.of()
        );
        Rewriter.RewriteSummary summary = Rewriter.rewrite(inJar, outJar, cfg, compiler);
        assertEquals(2, summary.hoistedArrays, "Expected ROUND_MUL and FLAG_CT to be hoisted");

        byte[] transformedClass = readJarEntry(outJar, "fixture/HoistedTableBox.class");
        ClassNode cn = new ClassNode();
        new ClassReader(transformedClass).accept(cn, 0);
        List<String> fieldNames = new ArrayList<>();
        for (FieldNode f : cn.fields) {
            fieldNames.add(f.name);
        }
        assertFalse(fieldNames.contains("ROUND_MUL"), "ROUND_MUL field should be stripped from class");
        assertFalse(fieldNames.contains("FLAG_CT"), "FLAG_CT field should be stripped from class");
        assertTrue(fieldNames.contains("PUBLIC_KEPT"), "Public static array must stay on class");
        assertFalse(containsBytes(transformedClass, "KiwiV2!~".getBytes(StandardCharsets.ISO_8859_1)),
                "FLAG_CT plaintext leaked in class");

        byte[] nativeBin = summary.rawNativeConcat;
        assertFalse(containsIntBytes(nativeBin, 0x13579BDF), "Hoisted ROUND_MUL[0] leaked in DLL");
        assertFalse(containsIntBytes(nativeBin, 0x2468ACE1), "Hoisted ROUND_MUL[1] leaked in DLL");
        assertFalse(containsBytes(nativeBin, "KiwiV2!~".getBytes(StandardCharsets.ISO_8859_1)),
                "Hoisted FLAG_CT plaintext leaked in DLL");

        int baseCompute;
        int baseOob;
        try (URLClassLoader baseCl = new URLClassLoader(new URL[]{inJar.toUri().toURL()}, ClassLoader.getPlatformClassLoader())) {
            Class<?> c = Class.forName("fixture.HoistedTableBox", true, baseCl);
            baseCompute = (int) c.getMethod("computeTable", int.class).invoke(null, 1337);
            baseOob = (int) c.getMethod("outOfBoundsCheck").invoke(null);
        }
        try (URLClassLoader natCl = new URLClassLoader(new URL[]{outJar.toUri().toURL()}, ClassLoader.getPlatformClassLoader())) {
            Class<?> c = Class.forName("fixture.HoistedTableBox", true, natCl);
            assertEquals(baseCompute, c.getMethod("computeTable", int.class).invoke(null, 1337));
            assertEquals(baseOob, c.getMethod("outOfBoundsCheck").invoke(null));
        }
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

    @Test
    void v20DynamicVersionMultiFactorKeysAndLlvmPluginEnforcement(@TempDir Path tmp) throws Exception {
        String pom = Files.readString(Path.of("pom.xml"));
        String expectedVer = pom.substring(pom.indexOf("<version>") + 9, pom.indexOf("</version>")).trim();
        assertEquals(expectedVer, KiwiNativeInfo.VERSION);

        NativeMetaPool pool = new NativeMetaPool();
        pool.classSlot("java/lang/String");
        pool.classSlot("com/example/UserPlugin");
        pool.methodSlot("java/lang/String", "length", "()I", false);
        pool.methodSlot("com/example/UserPlugin", "run", "()V", false);
        String c = pool.emitC(true);
        assertTrue(c.contains("IsSameObject(env, (jweak)cached, NULL)"), "Dead jweak must be detected and evicted");
        assertTrue(c.contains("kn_mc_weak[slot]"), "Non-bootstrap jmethodID must not be globally cached");
        assertTrue(c.contains("kn_pop_ret"), "GlobalRef returns must be wrapped via kn_pop_ret");
        assertTrue(c.contains("kn_rt_shares[64]"), "Runtime share table missing");
        assertTrue(c.contains("kn_poison_apply"), "Silent-poison anti-debug handler missing");

        Options llvmOpts = new Options();
        Path fakePlugin = tmp.resolve("libkiwi_llvm.so");
        llvmOpts.setLlvmPlugin(fakePlugin);
        llvmOpts.setLlvmPreset("hardened");
        llvmOpts.setLlvmPasses("mba,cff");
        llvmOpts.setLlvmSeed("999");

        String singleSrc = Rewriter.emitSource(List.of(), pool, "$kn_test", llvmOpts);
        assertFalse(
                singleSrc.contains("0x" + Long.toHexString(pool.runtimeXor()) + "ULL"),
                "runtimeXor must not appear verbatim in generated source"
        );
        assertFalse(
                singleSrc.contains("= " + Integer.toUnsignedString(pool.flowMask()) + "u"),
                "flowMask must not appear verbatim in generated source"
        );
        assertTrue(singleSrc.contains("kn_rdata_hash"), "Whitebox rdata self-checksum missing");
        assertTrue(singleSrc.contains("kn_whitebox_mix"), "Multi-factor whitebox key derivation missing");
        assertTrue(singleSrc.contains("annotate(\"kiwi_obf\")"), "LLVM annotate attribute missing when plugin configured");

        NativeCompiler clang = new NativeCompiler(NativeCompiler.Kind.CLANG, Path.of("clang"));
        List<String> cmd = clang.previewCompileCommand(
                tmp.resolve("a.c"),
                tmp.resolve("out.so"),
                Platform.LINUX_X86_64,
                llvmOpts,
                List.of(tmp)
        );
        assertTrue(cmd.stream().anyMatch(a -> a.startsWith("-fpass-plugin=")), "Clang command must include -fpass-plugin: " + cmd);
        assertFalse(cmd.stream().anyMatch(a -> a.contains("-kiwi-preset")), "Must not pass unsupported -mllvm -kiwi-preset flag: " + cmd);
        Map<String, String> llvmEnv = clang.previewCompileEnv(llvmOpts);
        assertEquals("hardened", llvmEnv.get("KIWI_LLVM_PRESET"));
        assertEquals("mba,cff", llvmEnv.get("KIWI_LLVM_PASSES"));
        assertEquals("999", llvmEnv.get("KIWI_LLVM_SEED"));

        NativeCompiler msvc = new NativeCompiler(NativeCompiler.Kind.MSVC_VCVARS, Path.of("vcvars64.bat"));
        IllegalStateException msvcErr = assertThrows(
                IllegalStateException.class,
                () -> msvc.compile(tmp.resolve("a.c"), tmp, Platform.currentHost(), llvmOpts)
        );
        assertTrue(msvcErr.getMessage().contains("--llvm-plugin"), "MSVC must loudly reject --llvm-plugin");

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
        opts.setConstObfuscationEnabled(true);
        opts.setMbaObfuscationEnabled(true);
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

    private static Throwable unwrap(Throwable t) {
        Throwable root = t;
        while (root.getCause() != null) {
            root = root.getCause();
        }
        return root;
    }

    private static void verifyTransformedJarBytecode(Path outputJar, Rewriter.RewriteSummary summary) throws IOException {
        String payloadPath = summary.payloadEntryPath;
        String loaderClassPath = summary.loaderClassPath;
        String bindMethodName = summary.bindMethodName;
        boolean hasPayload = false;
        boolean hasLoader = false;
        boolean fixtureNativeChecked = false;
        boolean excludedStayedJava = false;
        String loaderInternal = loaderClassPath.substring(0, loaderClassPath.length() - 6);

        try (JarFile jar = new JarFile(outputJar.toFile())) {
            for (JarEntry entry : Collections.list(jar.entries())) {
                String name = entry.getName();
                assertFalse(name.endsWith("layout.txt"), "Plaintext layout.txt should not be emitted");
                assertFalse(name.endsWith("flags.txt"), "Plaintext flags.txt should not be emitted");
                assertFalse(name.contains("KiwiNativeLoader"), "Loader class name should be randomized: " + name);
                assertFalse(name.contains("SplitMixStream"), "Stream class name should be randomized: " + name);
                assertFalse(name.contains("KnLayout"), "Layout class name should be randomized: " + name);
                if (payloadPath.equals(name)) {
                    hasPayload = true;
                    byte[] payload = jar.getInputStream(entry).readAllBytes();
                    assertNotRawLzma2(payload);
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
                    boolean bindsViaLoader = false;
                    for (MethodNode mn : cn.methods) {
                        assertFalse(mn.name.startsWith("$kn_") && (mn.access & Opcodes.ACC_NATIVE) != 0,
                                "Per-class native loader export must not exist: " + mn.name);
                        if ("<clinit>".equals(mn.name)) {
                            for (AbstractInsnNode insn : mn.instructions) {
                                if (insn instanceof MethodInsnNode call
                                        && loaderInternal.equals(call.owner)
                                        && bindMethodName.equals(call.name)) {
                                    bindsViaLoader = true;
                                }
                            }
                        }
                        if ("intEdgeCases".equals(mn.name)
                                || "booleanAndByteArrays".equals(mn.name)
                                || "stringConcatIndy".equals(mn.name)
                                || "multiDimArrays".equals(mn.name)) {
                            assertEquals(0, mn.access & Opcodes.ACC_NATIVE, mn.name + " should route via multiplexed gateway, not ACC_NATIVE");
                            boolean delegatesToLoader = false;
                            for (AbstractInsnNode insn : mn.instructions) {
                                if (insn instanceof MethodInsnNode call && loaderInternal.equals(call.owner)) {
                                    delegatesToLoader = true;
                                }
                            }
                            assertTrue(delegatesToLoader, mn.name + " must delegate through relocated loader gateway");
                            nativeMethods++;
                        }
                    }
                    assertEquals(4, nativeMethods);
                    assertTrue(bindsViaLoader, "Class <clinit> must bind through relocated loader bind method");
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

        assertTrue(hasPayload, "Missing encrypted native payload");
        assertTrue(hasLoader, "Missing embedded relocated loader");
        assertTrue(fixtureNativeChecked, "NativeHarness was not nativized");
        assertTrue(excludedStayedJava, "ExcludedHelper should not have been nativized");
    }

    private static void assertNotRawLzma2(byte[] payload) {
        assertTrue(payload.length > 16);
        assertFalse(payload[0] == 0x5D && payload[1] == 0x00, "Payload looks like raw LZMA");
        assertThrows(IOException.class, () -> {
            try (var rawDecoder = new org.tukaani.xz.LZMA2InputStream(new ByteArrayInputStream(payload), 0x800000)) {
                byte[] out = rawDecoder.readAllBytes();
                if (out.length < 64 || (out[0] != 'M' && out[0] != 0x7F && out[0] != (byte) 0xCF && out[0] != (byte) 0xCE)) {
                    throw new IOException("Not a valid raw LZMA2 native binary");
                }
            }
        }, "Raw LZMA2 decompression of encrypted payload should fail");
    }

    private static byte[] readJarEntry(Path jarPath, String entryName) throws IOException {
        try (JarFile jar = new JarFile(jarPath.toFile())) {
            JarEntry e = jar.getJarEntry(entryName);
            assertNotNull(e, "Missing JAR entry " + entryName);
            return jar.getInputStream(e).readAllBytes();
        }
    }

    private static byte[] extractNativeBinary(Path jarPath, String payloadEntryPath, String loaderClassPath) throws IOException {
        byte[] loaderBytes = readJarEntry(jarPath, loaderClassPath);
        ClassNode cn = new ClassNode();
        new ClassReader(loaderBytes).accept(cn, 0);
        long k0 = extractStaticLong(cn, "payloadKey0");
        long k1 = extractStaticLong(cn, "payloadKey1");
        long nonce = extractStaticLong(cn, "payloadNonce");
        String streamPath = loaderClassPath.replace("KiwiNativeLoader.class", "SplitMixStream.class");
        byte[] streamBytes = readJarEntry(jarPath, streamPath);
        ClassNode scn = new ClassNode();
        new ClassReader(streamBytes).accept(scn, 0);
        long weyl = extractStaticLong(scn, "streamWeyl");
        long mul1 = extractStaticLong(scn, "streamMul1");
        long mul2 = extractStaticLong(scn, "streamMul2");
        byte[] enc = readJarEntry(jarPath, payloadEntryPath);
        byte[] lzma = LoaderResources.encryptPayload(enc, k0, k1, nonce, weyl, mul1, mul2);
        try (var dec = new org.tukaani.xz.LZMA2InputStream(new ByteArrayInputStream(lzma), 0x800000)) {
            return dec.readAllBytes();
        }
    }

    private static long extractStaticLong(ClassNode cn, String methodName) {
        for (MethodNode mn : cn.methods) {
            if (methodName.equals(mn.name) && "()J".equals(mn.desc)) {
                for (AbstractInsnNode n : mn.instructions) {
                    if (n instanceof LdcInsnNode ldc && ldc.cst instanceof Long v) {
                        return v;
                    }
                }
            }
        }
        throw new IllegalStateException("Missing static long method " + methodName);
    }

    private static boolean containsIntBytes(byte[] hay, int val) {
        byte[] le = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(val).array();
        byte[] be = ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(val).array();
        return containsBytes(hay, le) || containsBytes(hay, be);
    }

    private static boolean containsLongBytes(byte[] hay, long val) {
        byte[] le = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(val).array();
        byte[] be = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(val).array();
        return containsBytes(hay, le) || containsBytes(hay, be);
    }

    private static boolean containsBytes(byte[] hay, byte[] needle) {
        outer:
        for (int i = 0; i <= hay.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (hay[i + j] != needle[j]) continue outer;
            }
            return true;
        }
        return false;
    }

    private static List<String> parsePeExportNames(byte[] pe) {
        ByteBuffer bb = ByteBuffer.wrap(pe).order(ByteOrder.LITTLE_ENDIAN);
        int peOff = bb.getInt(0x3C);
        int numSections = bb.getShort(peOff + 6) & 0xFFFF;
        int optSize = bb.getShort(peOff + 20) & 0xFFFF;
        int optOff = peOff + 24;
        int magic = bb.getShort(optOff) & 0xFFFF;
        int ddOff = optOff + (magic == 0x20B ? 112 : 96);
        int exportRva = bb.getInt(ddOff);
        if (exportRva == 0) {
            return List.of();
        }
        int secOff = optOff + optSize;
        int exportFileOff = rvaToOffset(bb, secOff, numSections, exportRva);
        int numNames = bb.getInt(exportFileOff + 24);
        int namesRva = bb.getInt(exportFileOff + 32);
        int namesOff = rvaToOffset(bb, secOff, numSections, namesRva);
        List<String> names = new ArrayList<>(numNames);
        for (int i = 0; i < numNames; i++) {
            int nameRva = bb.getInt(namesOff + i * 4);
            int nameOff = rvaToOffset(bb, secOff, numSections, nameRva);
            int end = nameOff;
            while (end < pe.length && pe[end] != 0) {
                end++;
            }
            names.add(new String(pe, nameOff, end - nameOff, StandardCharsets.US_ASCII));
        }
        return names;
    }

    private static int rvaToOffset(ByteBuffer bb, int secOff, int numSections, int rva) {
        for (int i = 0; i < numSections; i++) {
            int s = secOff + i * 40;
            int vSize = bb.getInt(s + 8);
            int vAddr = bb.getInt(s + 12);
            int rawSize = bb.getInt(s + 16);
            int rawPtr = bb.getInt(s + 20);
            int span = Math.max(vSize, rawSize);
            if (rva >= vAddr && rva < vAddr + span) {
                return rawPtr + (rva - vAddr);
            }
        }
        throw new IllegalStateException("Unmapped PE RVA: 0x" + Integer.toHexString(rva));
    }

    private static Path patchLoaderFlags(Path sourceJar, String loaderClassPath, String flagsMethodName, Path targetJar) throws IOException {
        try (JarFile in = new JarFile(sourceJar.toFile());
             JarOutputStream out = new JarOutputStream(Files.newOutputStream(targetJar))) {
            for (JarEntry entry : Collections.list(in.entries())) {
                if (entry.isDirectory()) continue;
                byte[] data = in.getInputStream(entry).readAllBytes();
                if (loaderClassPath.equals(entry.getName())) {
                    ClassNode cn = new ClassNode();
                    new ClassReader(data).accept(cn, 0);
                    for (MethodNode mn : cn.methods) {
                        if (flagsMethodName.equals(mn.name) && "()I".equals(mn.desc)) {
                            InsnList body = new InsnList();
                            body.add(new InsnNode(Opcodes.ICONST_0));
                            body.add(new InsnNode(Opcodes.IRETURN));
                            mn.instructions = body;
                        }
                    }
                    ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
                    cn.accept(cw);
                    data = cw.toByteArray();
                }
                out.putNextEntry(new ZipEntry(entry.getName()));
                out.write(data);
                out.closeEntry();
            }
        }
        return targetJar;
    }

    private static Path compileSingleClassJar(Path tempDir, String relJavaPath, String source) throws IOException {
        Path work = Files.createTempDirectory(tempDir, "single-cls-");
        Path srcDir = work.resolve("src");
        Path clsDir = work.resolve("classes");
        Path srcFile = srcDir.resolve(relJavaPath);
        Files.createDirectories(srcFile.getParent());
        Files.createDirectories(clsDir);
        Files.writeString(srcFile, source, StandardCharsets.UTF_8);

        JavaCompiler javac = ToolProvider.getSystemJavaCompiler();
        assertNotNull(javac);
        DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
        try (StandardJavaFileManager fm = javac.getStandardFileManager(diagnostics, null, StandardCharsets.UTF_8)) {
            Iterable<? extends JavaFileObject> units = fm.getJavaFileObjectsFromPaths(List.of(srcFile));
            Boolean ok = javac.getTask(null, fm, diagnostics, List.of("-d", clsDir.toString(), "--release", "17"), null, units).call();
            if (!Boolean.TRUE.equals(ok)) {
                StringBuilder errs = new StringBuilder("javac failed:\n");
                for (Diagnostic<?> d : diagnostics.getDiagnostics()) {
                    errs.append(d).append('\n');
                }
                throw new IllegalStateException(errs.toString());
            }
        }

        Path jarPath = work.resolve("input.jar");
        List<Path> classFiles = new ArrayList<>();
        try (var stream = Files.walk(clsDir)) {
            stream.filter(Files::isRegularFile).forEach(classFiles::add);
        }
        try (JarOutputStream jar = new JarOutputStream(Files.newOutputStream(jarPath))) {
            for (Path cls : classFiles) {
                String rel = clsDir.relativize(cls).toString().replace('\\', '/');
                jar.putNextEntry(new ZipEntry(rel));
                jar.write(Files.readAllBytes(cls));
                jar.closeEntry();
            }
        }
        return jarPath;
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
}
