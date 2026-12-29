# Changelog

## v1.5.0

### Added
- **Clang/Zig `--llvm-plugin=<path>` chaining**: Added `--llvm-plugin=<path>` on the CLI and `<llvmPlugin>` in `config.xml` to forward `-fpass-plugin=<path>` to Clang/Zig backends, letting `kiwi-native` pipe generated C translation units directly through `kiwi-llvm` IR passes.
- **Dynamic build version (`KiwiNativeInfo`)**: Resolves `VERSION` from JAR `Implementation-Version` and Maven-filtered `kiwinative-version.properties` instead of a hardcoded string.
- **Release & cross-platform CI workflows**: Added `macos-15` native test coverage and a Zig cross-compile verification job to `ci.yml`, plus `.github/workflows/release.yml` to publish `kiwi-native-<ver>.jar` and `.sha256` on tag pushes.
- **ConstantDynamic + custom `invokedynamic` E2E test**: Added an ASM-generated `GuardStyleBox` interop test verifying `ConstantDynamic` string loading and custom `invokedynamic` dispatch under `-Xcheck:jni`.

### Fixed
- **Dead `jweak` eviction & non-bootstrap ID caching (`NativeMetaPool`)**: Checks `IsSameObject(env, cached, NULL)` on weak class slots, clears collected `jweak` entries via CAS + `DeleteWeakGlobalRef`, and stops caching `jmethodID`/`jfieldID` globally for non-bootstrap classes that can be unloaded with custom `ClassLoader`s.
- **JNI `PopLocalFrame` GlobalRef safety (`kn_pop_ret`)**: Wraps non-local `jobject` returns (such as cached `jclass` GlobalRefs) with `NewLocalRef` before `PopLocalFrame`, preventing undefined behavior under `-Xcheck:jni`.
- **POSIX temp extraction TOCTOU (`KiwiNativeLoader`)**: Switched native library extraction from `/tmp/kn-rt-*` predictability to `Files.createTempDirectory` + `Files.createTempFile` with owner-only `rwx------` POSIX permissions.
- **Split runtime keys in `JNI_OnLoad`**: Splits `runtimeXor` and `flowMask` across three volatile arithmetic/XOR shares so static disassembly of `JNI_OnLoad` never exposes either key as a single literal immediate.

## v1.4.0

### Added
- **Per-build relocated loader packages**: Relocates the embedded `KiwiNativeLoader` package per build so two independently nativized JARs can coexist in the same `URLClassLoader` without loader-class collisions.
- **Weak global class caching**: Uses `NewWeakGlobalRef` for non-bootstrap classes in `NativeMetaPool` so custom `ClassLoader`s can unload cleanly, with acquire/release CAS atomics across x64 and Windows ARM64.

## v1.3.0

### Added
- **Lock-Free Atomic `NativeMetaPool` & `JNI_OnUnload`**: replaced unsynchronized `kn_cc[]`/`kn_mc[]`/`kn_fc[]` caches with cross-compiler acquire/release atomics + CAS (`InterlockedCompareExchangePointer` on MSVC, `__atomic_*` on GCC/Clang/Zig) preventing duplicate `NewGlobalRef` leaks, and added `JNI_OnUnload` to release cached global references cleanly.
- **Runtime-Coupled Keys & `-O2`-Proof Flow Flattening**: derives `kn_rt_key` and `volatile uint32_t kn_flow_mask` inside `JNI_OnLoad` (coupled to `kn_native_debugger_present()`), preventing static key dumps and `-O2` constant-folding of flattened `switch (_st ^ _sk)` state machines.
- **`LambdaMetafactory`, Java `record` `ObjectMethods.bootstrap`, & `ConstantDynamic` Support**: generates private synthetic same-class bridge methods (`$kn_id_*`, `$kn_cd_*`) so methods containing lambdas, Java records, or `ConstantDynamic` / `Kiwi Guard` `invokedynamic` calls translate natively — unlocking end-to-end `Kiwi Guard v2.4.0 -> Kiwi Native v1.3.0` chaining.
- **Loop-Safe JNI Local-Ref Compaction (`kn_compact_frame`)**: wraps translated native methods in `PushLocalFrame`/`PopLocalFrame` and compacts live object references at loop backedges using exact `StackFlow` reference-slot masks, eliminating local-ref table overflows in large object-allocating loops under `-Xcheck:jni`.
- **Parallel Multi-TU Compilation & Batched `RegisterNatives`**: splits larger JARs across parallel C translation units (`kn_runtime.h`/`kn_runtime.c`/`kn_unit_*.c`, MSVC `/MP`), registers methods per class in a single batched `RegisterNatives` call, pins Zig Linux targets to glibc `2.17` (`x86_64-linux-gnu.2.17`, `aarch64-linux-gnu.2.17`), switches MSVC builds to static CRT (`/MT`), fixes Windows ARM64 `vswhere` discovery, and restricts extracted POSIX temp files/directories to owner-only permissions.

### Fixed
- Added `< 0` `NegativeArraySizeException` checks before `NEWARRAY` and `ANEWARRAY`.
- Interned `LDC` string literals via `kn_intern` so JLS §3.10.5 string-literal identity (`"a" == "a"`) holds across Java and native code.

## v1.2.0

### Added
- **Encrypted JNI metadata pool & cached handles (`NativeMetaPool`)**: Encrypts all `FindClass`, `GetMethodID`, `GetFieldID`, `MULTIANEWARRAY`, and `JNINativeMethod` registration strings in Modified UTF-8 using a per-build SplitMix64 keystream, decodes & wipes on stack, caches `jclass`/`jmethodID`/`jfieldID` globally, and randomizes native loader method names (`$kn_<hex>`) and payload resource paths.
- **C-level basic-block control-flow flattening**: Replaces the single prologue guard in `flowObf` with a shuffled state-machine dispatcher (`switch (_st ^ _sk)`) using randomized 32-bit state tokens across basic blocks, plus SplitMix64 per-literal string encryption (`kn_str_dec`).
- **Tamper-resistant loader & native `JNI_OnLoad` anti-debug**: Embeds SHA-256 layout digests, policy flags, and randomized payload path directly into `KiwiNativeLoader` bytecode via ASM (removing plaintext `layout.txt`/`flags.txt`), fails closed on missing digests, checks OS debuggers inside `JNI_OnLoad` (`IsDebuggerPresent`/`CheckRemoteDebuggerPresent`, Linux `TracerPid`, macOS `P_TRACED`), and blocks `-agentpath`/`-agentlib` via reflection (compatible with minimal `jlink` runtimes).
- **Portable cross-compile `jni_md.h` shim**: Generates target-agnostic `<stdint.h>` `jni_md.h` headers for all 6 Zig targets, adds MSVC `/utf-8` & ARM64 `vcvarsarm64.bat`, fixes macOS `-Wl,-x` stripping, and unlinks POSIX `.so`/`.dylib` files immediately after `System.load`.

### Fixed
- Added `LDC` to `mayThrow()`, checked `ExceptionCheck` across catch dispatch / `kn_baload` / `kn_bastore` / string concat, added `EnsureLocalCapacity(128)`, and checked `FindClass != NULL` in `kn_throw`.
- Pre-validated all `MULTIANEWARRAY` dimensions (`new int[0][-1]` now throws `NegativeArraySizeException`), masked `boolean` `& 1` on field stores and call arguments, emitted `INT32_MIN` in switch cases, rejected signature-polymorphic `MethodHandle`/`VarHandle` calls and non-primitive `StringConcatFactory` BSM constants, cleared `ACC_STRICT`, skipped Multi-Release `META-INF/versions/*` duplicates, enforced `<exclude>` after `<includeAnnotation>`, and preserved regex method descriptors in `MethodMatcher`.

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
