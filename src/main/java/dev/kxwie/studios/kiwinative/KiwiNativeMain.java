package dev.kxwie.studios.kiwinative;

import dev.kxwie.studios.kiwinative.pipeline.Config;
import dev.kxwie.studios.kiwinative.pipeline.MethodMatcher;
import dev.kxwie.studios.kiwinative.pipeline.NativeCompiler;
import dev.kxwie.studios.kiwinative.pipeline.Options;
import dev.kxwie.studios.kiwinative.pipeline.Rewriter;
import dev.kxwie.studios.kiwinative.util.Log;
import dev.kxwie.studios.kiwinative.util.Platform;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;

public final class KiwiNativeMain {
    private static final String USAGE =
            "Usage:\n"
            + "  java -jar kiwi-native-" + KiwiNativeInfo.VERSION + ".jar <input.jar> <output.jar> [config.xml] [--compiler=<path>] [--llvm-plugin=<path>] [--llvm-preset=<name>] [--llvm-passes=<list>] [--llvm-seed=<val>] [--vm-obf] [-debug]\n"
            + "  java -jar kiwi-native-" + KiwiNativeInfo.VERSION + ".jar --init [config.xml]";

    private KiwiNativeMain() {
    }

    public static void main(String[] args) {
        int code = run(args);
        if (code != 0) {
            System.exit(code);
        }
    }

    public static int run(String[] args) {
        if (args == null || args.length == 0) {
            System.err.println(USAGE);
            return 2;
        }

        List<String> positional = new ArrayList<>();
        Path explicitCompiler = null;
        Path llvmPlugin = null;
        String llvmPreset = null;
        String llvmPasses = null;
        String llvmSeed = null;
        boolean forceVmObf = false;
        boolean debug = false;
        boolean initConfig = false;

        for (String arg : args) {
            if ("-h".equals(arg) || "--help".equals(arg)) {
                System.out.println(KiwiNativeInfo.banner());
                System.out.println(USAGE);
                return 0;
            }
            if ("-V".equals(arg) || "--version".equals(arg)) {
                System.out.println(KiwiNativeInfo.banner());
                return 0;
            }
            if ("--init".equals(arg)) {
                initConfig = true;
            } else if ("-debug".equals(arg) || "--debug".equals(arg)) {
                debug = true;
            } else if ("--vm-obf".equals(arg)) {
                forceVmObf = true;
            } else if (arg.startsWith("--compiler=")) {
                explicitCompiler = Paths.get(arg.substring("--compiler=".length()));
            } else if (arg.startsWith("--llvm-plugin=")) {
                llvmPlugin = Paths.get(arg.substring("--llvm-plugin=".length()));
            } else if (arg.startsWith("--llvm-preset=")) {
                llvmPreset = arg.substring("--llvm-preset=".length());
            } else if (arg.startsWith("--llvm-passes=")) {
                llvmPasses = arg.substring("--llvm-passes=".length());
            } else if (arg.startsWith("--llvm-seed=")) {
                llvmSeed = arg.substring("--llvm-seed=".length());
            } else if (arg.startsWith("-")) {
                Log.error("Unknown option: " + arg);
                System.err.println(USAGE);
                return 2;
            } else {
                positional.add(arg);
            }
        }

        if (initConfig) {
            Path target = positional.isEmpty() ? Paths.get("config.xml") : Paths.get(positional.get(0));
            return writeDefaultConfig(target);
        }

        if (positional.size() < 2 || positional.size() > 3) {
            Log.error("Expected <input.jar> <output.jar> [config.xml].");
            System.err.println(USAGE);
            return 2;
        }

        Log.setDebug(debug);
        Log.info(KiwiNativeInfo.banner());

        Path input = Paths.get(positional.get(0)).toAbsolutePath().normalize();
        Path output = Paths.get(positional.get(1)).toAbsolutePath().normalize();
        Path configPath = positional.size() == 3
                ? Paths.get(positional.get(2)).toAbsolutePath().normalize()
                : null;

        if (!Files.isRegularFile(input) || !Files.isReadable(input)) {
            Log.error("Input JAR is not readable: " + input);
            return 1;
        }
        if (configPath != null && (!Files.isRegularFile(configPath) || !Files.isReadable(configPath))) {
            Log.error("Configuration file is not readable: " + configPath);
            return 1;
        }
        if (input.equals(output)) {
            Log.error("Input and output JAR must be different paths.");
            return 1;
        }

        try {
            Config config = configPath != null
                    ? Config.load(configPath)
                    : new Config(
                            new Options(),
                            List.of(Platform.currentHost()),
                            null,
                            null,
                            List.of(new MethodMatcher(".*", ".*", ".*")),
                            List.of()
                    );
            if (llvmPlugin != null) {
                config.options().setLlvmPlugin(llvmPlugin);
            }
            if (llvmPreset != null) {
                config.options().setLlvmPreset(llvmPreset);
            }
            if (llvmPasses != null) {
                config.options().setLlvmPasses(llvmPasses);
            }
            if (llvmSeed != null) {
                config.options().setLlvmSeed(llvmSeed);
            }
            if (forceVmObf) {
                config.options().setVmObfuscationEnabled(true);
            }

            NativeCompiler compiler = NativeCompiler.detect(explicitCompiler, config.options().llvmPlugin() != null);
            if (compiler == null) {
                Log.error("No usable C compiler found (install zig, Visual Studio Build Tools, clang, or gcc, or pass --compiler=<path>).");
                return 1;
            }

            Log.info("Compiler: " + compiler);
            backupExisting(output);
            Rewriter.RewriteSummary summary = Rewriter.rewrite(input, output, config, compiler);
            Log.info("Completed: " + summary.nativizedMethods + " method(s) in "
                    + summary.nativizedClasses + " class(es) -> " + output);
            return 0;
        } catch (Exception failure) {
            Log.error(failure.getMessage() != null ? failure.getMessage() : failure.toString());
            if (debug) {
                failure.printStackTrace(System.err);
            }
            return 1;
        }
    }

    private static int writeDefaultConfig(Path target) {
        String xml = "<kiwi-native>\n"
                + "    <options>\n"
                + "        <stringObf>true</stringObf>\n"
                + "        <flowObf>true</flowObf>\n"
                + "        <constObf>true</constObf>\n"
                + "        <mbaObf>true</mbaObf>\n"
                + "        <hoistArrays>true</hoistArrays>\n"
                + "        <vmObf>false</vmObf>\n"
                + "        <nativeIntegrity>true</nativeIntegrity>\n"
                + "        <antiDebug>true</antiDebug>\n"
                + "        <fastCompile>false</fastCompile>\n"
                + "    </options>\n"
                + "    <targets>\n"
                + "        <target>" + Platform.currentHost().name() + "</target>\n"
                + "    </targets>\n"
                + "    <include>\n"
                + "        <match>\n"
                + "            <className>.*</className>\n"
                + "            <methodName>.*</methodName>\n"
                + "            <methodDesc>.*</methodDesc>\n"
                + "        </match>\n"
                + "    </include>\n"
                + "    <exclude>\n"
                + "        <match>\n"
                + "            <className>.*\\$.*</className>\n"
                + "            <methodName>.*</methodName>\n"
                + "            <methodDesc>.*</methodDesc>\n"
                + "        </match>\n"
                + "    </exclude>\n"
                + "</kiwi-native>\n";
        try {
            Path parent = target.toAbsolutePath().normalize().getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            Files.writeString(target, xml, StandardCharsets.UTF_8);
            Log.info("Wrote default configuration to " + target.toAbsolutePath().normalize());
            return 0;
        } catch (IOException e) {
            Log.error("Failed to write configuration: " + e.getMessage());
            return 1;
        }
    }

    private static void backupExisting(Path output) throws IOException {
        if (!Files.exists(output)) {
            return;
        }
        Path backup = output.resolveSibling(output.getFileName() + ".BACKUP");
        Files.deleteIfExists(backup);
        Files.move(output, backup);
        Log.warn("Existing output moved to " + backup);
    }
}
