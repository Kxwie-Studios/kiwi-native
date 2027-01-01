# Changelog

## v2.4.0

### Added
- **Multiplexed native gateways (`ClassNativizer`, `Rewriter`, `KiwiNativeLoader`, `LoaderResources`)**: Replaced per-method `ACC_NATIVE` stubs on business classes with two renamed single-entry native gateways (`__knGateP` for primitive 2-arg calls and `__knGateG` for general calls) hosted on the relocated loader class. Dynamic `RegisterNatives` hooks now observe zero exposed business method names (`0` exposed natives across all five build modes).
- **Windows `JNIEnv` vtable validation (`Rewriter`)**: Added `kn_check_jni_table` using `GetModuleHandleExA` to verify `JNIEnv` function pointers resolve inside the host JVM module before completing native registration.
- **Automatic temp extraction cleanup (`KiwiNativeLoader`)**: Added `cleanupStaleDirs` on startup to reap stale `rt-*` temp directories and registered a Windows shutdown hook alongside immediate POSIX unlink so no leftover native libraries remain on disk after exit.

### Changed
- **Byte-budgeted multi-TU compilation and annotated `kiwi-llvm` scoping (`Rewriter`, `NativeCompiler`, `NativeVmTranslator`)**: Bin-packs `--llvm-plugin` translation units to 128 KiB per unit, passes `KIWI_LLVM_MODE=annotated` while omitting redundant `KN_OBF_ATTR` on encoded-domain VM leaf handlers, and applies `light` LLVM preset overrides to `kn_runtime.c` and large (`> 320 KiB` total / `> 192 KiB` per-unit) pre-obfuscated inputs. Shrinks the `Kiwi Guard -> Kiwi Native -> kiwi-llvm` 3-layer chain output to `1.14 MB` (`0/31` Z3 cracks, `0/11` SiMBA/Quad collapses, `0` leaks).

### Fixed
- **`StackWalker` translation guard and multi-TU class array linkage (`NativeMethodTranslator`, `Rewriter`)**: Guarded `StackWalker` call sites during native translation and hoisted `kn_cls_n` to file scope so pre-obfuscated `Kiwi Guard` classes with stack-frame probes chain cleanly into `Kiwi Native` + `kiwi-llvm`.

## v2.3.0

### Changed
- **Sibling-bytecode key binding and array-bounced loader key tables (`KiwiNativeLoader`, `SplitMixStream`, `LoaderResources`, `Rewriter`)**: Replaced all 0-argument `()J` key getters in `KiwiNativeLoader` and `SplitMixStream` with indexed `(I)J` array-bounced 3-share tables, and hashed the remapped `LzmaDecoder.class` and `RangeDecoder.class` bytecode (`siblingTag64`) directly alongside `nameTag64` into both `payloadKey0` and `layoutKey0`. Automated structure-aware static JVM bytecode unpackers now fail across all five build modes (`jni_c11`, `jni_vm`, `jni_antidebug`, `jni_vm_llvm`, and the 3-layer chain), and 1-byte tampering of either the payload or layout resource is rejected at load time.
- **Scrubbed loader diagnostics and hashed agent checks (`KiwiNativeLoader`)**: Replaced English loader error strings with short `"E00"`-`"E12"` status codes and replaced literal debug-agent flag substrings (`-javaagent`, `-agentpath`, `-agentlib`, `-xrunjdwp`, `-xdebug`) with 32-bit `tagHash` checks, dropping static JAR framework and diagnostic leaks to zero.

## v2.2.0

### Changed
- **2-share S-box SPN opaque predicates (`NativeMetaPool`)**: Replaced degree-3 Rivest polynomial `kn_bij32` / `kn_bij32_twin` predicates with a 2-round 2-share 256-byte S-box SPN bijection (`kn_bij_spn32`) backed by `kn_sbox_s0`/`kn_sbox_s1` so Z3 bitvector solvers cannot collapse native opaque guards statically.
- **Per-build SplitMix stream constants (`SplitMixStream`, `KiwiNativeLoader`, `LoaderResources`, `Rewriter`)**: Replaced fixed SplitMix64 golden-ratio and multiplier literals in the loader stream cipher with per-build bytecode-patched random constants.

### Fixed
- **Clang `kiwi-llvm` plugin invocation (`NativeCompiler`)**: Removed invalid `-mllvm -kiwi-preset/-kiwi-passes/-kiwi-seed` flags when forwarding `--llvm-plugin` and passed `KIWI_LLVM_PRESET`, `KIWI_LLVM_PASSES`, and `KIWI_LLVM_SEED` strictly through the compiler environment, fixing end-to-end `jni_vm_llvm` builds on Clang 23.
- **Plaintext string field scrubbing (`ClassNativizer`)**: Scrubs `private static final String` `ConstantValue` attributes from nativized classes when `stringObf` is active and no remaining Java bytecode reads the field, dropping plaintext secret leaks in output JARs to zero.
- **64-bit native registration loop indexing (`Rewriter`)**: Widened the bootstrap `kn_fn_rel` registration loop index to `size_t` to avoid redundant 32-bit wrap checks in generated code.

## v2.1.0

### Added
- **2-share 256-byte `.rdata` S-box and `kn_sbox_arx64` (`NativeMetaPool`, `Rewriter`)**: Emits per-build Fisher-Yates masked S-box shares (`kn_sbox_s0[256]`, `kn_sbox_s1[256]`) hashed directly into `kn_rdata_hash` and paired with a 64-bit ARX + dual-S-box round helper (`kn_sbox_arx64`) exported cleanly across multi-TU builds.
- **Input-entangled `_pacc` CFF evolution (`CNonlinearFlowObfuscator`, `NativeMethodTranslator`)**: Seeds a 64-bit `_pacc` accumulator from live integer/long JNI arguments through 4 rounds of `kn_sbox_arx64`, masking `_st ^ (uint32_t)_pacc` and advancing `_pacc` on every transition, branchless step, and decoy path.
- **Zero-unmasking encoded-domain VM ALU (`NativeMetaPool`, `NativeVmTranslator`)**: Added `kn_wb_enc_xor32/64`, `kn_wb_enc_and32/64`, `kn_wb_enc_or32/64`, `kn_wb_enc_add32/64`, and `kn_wb_enc_sub32/64` operating directly on masked pairs `(ea, ka, eb, kb, knew)` without materializing plaintext operands or results in registers. Added input-entangled `uint64_t sacc` to `KnVmFrame`, per-step `kn_vm_next_key`, and routed all aliases of `ADD_I`, `SUB_I`, `XOR_I`, `AND_I`, `OR_I`, `IINC`, `ADD_L`, `SUB_L`, `XOR_L`, `AND_L`, `OR_L`, and `ADD_XOR` through encoded-domain nibble evaluation with distinct blinded-mask variants per alias.
- **Aliased volatile scratchpad bounces in C MBA (`NativeMetaPool`)**: Added a 4-slot volatile stack scratchpad `_ms[(bz ^ slotSalt) & 3]` XOR-masked with a per-build mask at the midpoint of synthesized 32-bit and 64-bit 3-variable MBA helpers to break pure-SSA linear MBA simplifiers.

### Fixed
- **macOS CI runner**: Updated `.github/workflows/ci-macos.yml` from `macos-14` to `macos-15`.

## v2.0.0

### Added
- **Zero-plaintext immediate synthesis, truth-table 3-var MBA, and whitebox nibble T-boxes (`constObf`, `mbaObf`)**: Synthesizes integer, long, float, and double immediates at runtime from a 64-entry volatile share table (`kn_rt_shares`) using invertible quadratic polynomials (`kn_poly_dec32`, `kn_poly_dec64`) and cross-compiler opaque barriers (`kn_bar32`, `kn_bar64`). Synthesizes two independent per-build 3-variable linear MBA sets (`kn_mba_*`, `kn_mba2_*`) mixing live `kn_rt_shares` slots, pairs them with 1.25 KiB of `.rdata` 4-bit whitebox nibble T-boxes (`kn_wb_xor`, `kn_wb_and`, `kn_wb_or`, `kn_wb_add`) masked by runtime shares and hashed into `kn_rdata_hash`, and replaces all textbook SplitMix64/Murmur/FNV constants with per-build randomized multipliers and shifts.
- **Coupled nonlinear control-flow flattening (`CNonlinearFlowObfuscator`)**: Replaces the static `switch (_st ^ _sk)` dispatcher with a coupled `(_st, _rk)` rolling-key state machine, branchless conditional transitions, asymmetric degree-3 Rivest disguised-twin opaque guards (`kn_bij32` vs `kn_bij32_twin`), PIC-safe XOR-masked computed-goto dispatch on GCC/Clang/Zig, and 4-hub switch dispatch with decoy cases on MSVC.
- **Embedded per-build native register VM (`vmObf`, `<vmInclude>`, `@KiwiNativeVm`)**: Compiles eligible methods into a per-build shuffled register ISA with encoded-domain rolling-key registers (`reg_k`), CBC-ARX ciphertext feedback in `kn_vm_fetch` and `f.rk`, distinct `noinline` C handler functions and operand bit-packing per opcode alias (zero duplicate handler addresses in `kn_vm_rel`, rotating across `kn_mba_*`, whitebox T-boxes, and `kn_mba2_*`), auto-fused superinstructions (`ADD_MUL`, `MUL_ADD`, `ADD_XOR`, `XOR_ROTL`, `ICMP_BR`), VM exception tables, and `-Xcheck:jni`-safe reference compaction. Unsupported instructions fall back automatically to obfuscated C transpilation.
- **Single-bootstrap registration and relocation-free function tables**: Removes all per-class `Java_*_$kn_*` exports so the compiled library exports only `JNI_OnLoad`, `JNI_OnUnload`, and one randomized bootstrap method on the relocated `KiwiNativeLoader`. Stores native method addresses as XOR-masked relative offsets from `kn_fn_anchor` and moves remaining error strings (`RegisterNatives failed`, `UnsatisfiedLinkError`, `/ by zero`) into `NativeMetaPool`.
- **Multi-factor key derivation and silent-poison anti-debug**: Derives `kn_rt_key`, `kn_flow_mask`, and `kn_rt_shares` from a `.rdata` self-checksum over metadata, VM bytecode, and hoisted tables combined with a loader bytecode handshake during bootstrap. When `antiDebug` is enabled, lightweight OS/debugger probes (PEB `BeingDebugged`/`NtGlobalFlag`, `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, hardware debug registers `Dr0..Dr3`, module/map scans for JDWP/instrument/Frida, Linux `TracerPid`, macOS `P_TRACED`) silently fold tamper bits into runtime keys instead of failing once at load time.
- **Encrypted native payload and native-resident static arrays (`hoistArrays`)**: Encrypts the LZMA2 archive (`META-INF/.kn_*.bin`) with a per-build SplitMix64-CTR stream cipher, encrypts the layout descriptor in a separate relocated helper class (`KnLayout`), prefers `/dev/shm` on Linux when writable, and hoists read-only private `static final int[]`/`byte[]` constant tables into encrypted native `.rdata`.
- **Explicit `kiwi-llvm` orchestration**: Adds `--llvm-preset`, `--llvm-passes`, `--llvm-seed`, and `<llvmPreset>`/`<llvmPasses>`/`<llvmSeed>`, emits `__attribute__((annotate("kiwi_obf")))` on generated native and VM functions when an LLVM plugin is set, prefers Clang or Zig automatically when `--llvm-plugin` is supplied, and fails loudly if MSVC is forced alongside an LLVM plugin.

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
- **`LambdaMetafactory`, Java `record` `ObjectMethods.bootstrap`, & `ConstantDynamic` Support**: generates private synthetic same-class bridge methods (`$kn_id_*`, `$kn_cd_*`) so methods containing lambdas, Java records, or `ConstantDynamic` / `Kiwi Guard` `invokedynamic` calls translate natively, unlocking end-to-end `Kiwi Guard v2.4.0 -> Kiwi Native v1.3.0` chaining.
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
- **Native `StringConcatFactory` (`invokedynamic`) transpilation**: Translates Java 9-25 `makeConcatWithConstants` and `makeConcat` string concatenations directly into C11 JNI `StringBuilder` sequences with rolling-XOR encryption on recipe string fragments (`stringObf=true`).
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
