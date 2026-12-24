# Changelog

## v1.1.0

### Added
- **Native `StringConcatFactory` (`invokedynamic`) transpilation**: Translates Java 9–25 `makeConcatWithConstants` and `makeConcat` string concatenations directly into C11 JNI `StringBuilder` sequences with rolling-XOR encryption on recipe string fragments (`stringObf=true`).
- **`MULTIANEWARRAY` support**: Added recursive C11 `kn_multianewarray` helper for multidimensional primitive and object arrays (`new int[3][4]`, `new String[2][2]`, etc.).
- **Zero-config CLI mode & `--init`**: Running `java -jar kiwi-native-1.1.0.jar input.jar output.jar` now compiles directly for the host platform with all protections enabled; `--init [config.xml]` scaffolds a host-targeted config file.
- **Hidden symbol visibility**: Passes `-fvisibility=hidden` on GCC, Clang, and Zig builds so only required `JNIEXPORT` `$kiwiLoader` entrypoints are exported.

## v1.0.0

- Initial **Kiwi Native** (`dev.kxwie.studios:kiwi-native`) release targeting JDK 17+ (built with Maven Wrapper and ASM 9.9.1).
- Transpiles JVM bytecode methods directly to native C JNI functions, compiles shared libraries, LZMA2-compresses payloads into the output JAR, and wires automatic `RegisterNatives` initialization through `KiwiNativeLoader`.
- Multi-backend native compiler driver supporting `zig cc` (6-target cross-compilation), MSVC `cl.exe` (auto-discovered via VS Build Tools), `clang`, and `gcc`.
- JVM-spec-exact C code generation: two's-complement unsigned wraparound arithmetic, `INT_MIN / -1` and `LONG_MIN / -1` division/remainder guards, NaN/saturation `F2I`/`F2L`/`D2I`/`D2L` helpers, `IsSameObject` reference comparisons, `null instanceof` handling, `boolean[]` + `byte[]` `BALOAD`/`BASTORE` dispatch, ordered typed `try-catch-finally` dispatch, and `clazz`-bound `RegisterNatives` for custom `URLClassLoader`s.
- Hardened rolling-XOR string obfuscation with stack scrubbing, opaque C control-flow guards, SHA-256 native library integrity verification in `KiwiNativeLoader`, prefix-matched `-javaagent` / `-agentlib:jdwp` anti-debug detection, and full XML `<include>`/`<exclude>`/annotation filtering.
- End-to-end JUnit 5 test suite compiling and executing real native shared libraries on Windows and Linux.
