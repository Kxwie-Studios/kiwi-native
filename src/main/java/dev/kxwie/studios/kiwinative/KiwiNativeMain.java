package dev.kxwie.studios.kiwinative;

import dev.kxwie.studios.kiwinative.pipeline.Config;
import dev.kxwie.studios.kiwinative.pipeline.NativeCompiler;
import dev.kxwie.studios.kiwinative.pipeline.Rewriter;
import dev.kxwie.studios.kiwinative.util.Log;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;

public final class KiwiNativeMain {
    private static final String USAGE =
            "Usage: java -jar kiwi-native-1.0.0.jar <input.jar> <output.jar> <config.xml> [--compiler=<path>] [-debug]";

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
        boolean debug = false;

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
            if ("-debug".equals(arg) || "--debug".equals(arg)) {
                debug = true;
            } else if (arg.startsWith("--compiler=")) {
                explicitCompiler = Paths.get(arg.substring("--compiler=".length()));
            } else if (arg.startsWith("-")) {
                Log.error("Unknown option: " + arg);
                System.err.println(USAGE);
                return 2;
            } else {
                positional.add(arg);
            }
        }

        if (positional.size() != 3) {
            Log.error("Expected 3 positional arguments (<input.jar> <output.jar> <config.xml>).");
            System.err.println(USAGE);
            return 2;
        }

        Log.setDebug(debug);
        Log.info(KiwiNativeInfo.banner());

        Path input = Paths.get(positional.get(0)).toAbsolutePath().normalize();
        Path output = Paths.get(positional.get(1)).toAbsolutePath().normalize();
        Path configPath = Paths.get(positional.get(2)).toAbsolutePath().normalize();

        if (!Files.isRegularFile(input) || !Files.isReadable(input)) {
            Log.error("Input JAR is not readable: " + input);
            return 1;
        }
        if (!Files.isRegularFile(configPath) || !Files.isReadable(configPath)) {
            Log.error("Configuration file is not readable: " + configPath);
            return 1;
        }
        if (input.equals(output)) {
            Log.error("Input and output JAR must be different paths.");
            return 1;
        }

        NativeCompiler compiler = NativeCompiler.detect(explicitCompiler);
        if (compiler == null) {
            Log.error("No usable C compiler found (install zig, Visual Studio Build Tools, clang, or gcc, or pass --compiler=<path>).");
            return 1;
        }

        try {
            Log.info("Compiler: " + compiler);
            Config config = Config.load(configPath);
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
