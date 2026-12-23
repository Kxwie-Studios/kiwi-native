# Changelog

## v1.0.0

- Initial **Kiwi Native** (`dev.kxwie.studios:kiwi-native`) release targeting JDK 17+ (built with Maven Wrapper and ASM 9.9.1).
- Transpiles JVM bytecode methods directly to native C JNI functions, compiles shared libraries, LZMA2-compresses payloads into the output JAR, and wires automatic `RegisterNatives` initialization through `KiwiNativeLoader`.
- Multi-backend native compiler driver supporting `zig cc` (6-target cross-compilation), MSVC `cl.exe` (auto-discovered via VS Build Tools), `clang`, and `gcc`.
- JVM-spec-exact C code generation: two's-complement unsigned wraparound arithmetic, `INT_MIN / -1` and `LONG_MIN / -1` division/remainder guards, NaN/saturation `F2I`/`F2L`/`D2I`/`D2L` helpers, `IsSameObject` reference comparisons, `null instanceof` handling, `boolean[]` + `byte[]` `BALOAD`/`BASTORE` dispatch, ordered typed `try-catch-finally` dispatch, and `clazz`-bound `RegisterNatives` for custom `URLClassLoader`s.
- Hardened rolling-XOR string obfuscation with stack scrubbing, opaque C control-flow guards, SHA-256 native library integrity verification in `KiwiNativeLoader`, prefix-matched `-javaagent` / `-agentlib:jdwp` anti-debug detection, and full XML `<include>`/`<exclude>`/annotation filtering.
- End-to-end JUnit 5 test suite compiling and executing real native shared libraries on Windows and Linux.
