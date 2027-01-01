<div align="center">
  <img src="./logo.svg" width="80" height="80" alt="Kiwi Native logo" />
  <h1>Kiwi Native</h1>
  <p><strong>Java-to-Native (JNI) compiler for JDK 17+ built on ASM 9</strong></p>
  <p>
    <a href="https://github.com/Kxwie-Studios/kiwi-native/releases/latest"><img src="https://img.shields.io/github/v/release/Kxwie-Studios/kiwi-native?style=flat-square" alt="Release" /></a>
    <a href="https://github.com/Kxwie-Studios/kiwi-native/actions"><img src="https://img.shields.io/github/actions/workflow/status/Kxwie-Studios/kiwi-native/ci.yml?branch=main&style=flat-square" alt="CI" /></a>
    <a href="#requirements"><img src="https://img.shields.io/badge/Java-17%2B-informational?style=flat-square" alt="Java 17+" /></a>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square" alt="License: MIT" /></a>
  </p>
  <p>
    Compiles selected JVM methods into parallel C11 JNI translation units or an embedded per-build native register VM, builds stripped shared libraries with Zig, MSVC, Clang, or GCC, packs the encrypted LZMA2 payload into the JAR, and strips the original bytecode. Tested under <code>-Xcheck:jni</code> on JDK 17 and 21.
  </p>
  <p>
    <a href="https://github.com/Kxwie-Studios/kiwi-native/releases/latest">Releases</a> ·
    <a href="./CHANGELOG.md">Changelog</a> ·
    <a href="./SECURITY.md">Security</a> ·
    <a href="https://github.com/Kxwie-Studios/kiwi-guard">Kiwi Guard</a>
  </p>
</div>

## Features

- **Bytecode-to-C JNI transpiler**: Translates JVM control flow, switches, Java 17+ `invokedynamic` (`StringConcatFactory` directly in C, plus `LambdaMetafactory`, Java `record` `ObjectMethods.bootstrap`, `ConstantDynamic`, and Kiwi Guard indys via same-class synthetic bridges), `MULTIANEWARRAY`, primitive and object arrays (`boolean[]`, `byte[]`, `< 0` `NegativeArraySizeException`), interned `LDC` strings, loop-safe JNI local-ref compaction (`kn_compact_frame`), field and method dispatch, ordered `try-catch-finally` dispatch, `synchronized` monitors, and JVM-exact arithmetic (`INT_MIN / -1`, two's-complement wraparound, NaN/saturation float conversions, `IsSameObject` identity, and `null instanceof`).
- **Constant synthesis, aliased-memory C MBA, and hoisted static arrays**: Replaces integer, long, float, and double immediates with runtime quadratic-polynomial synthesis over `kn_rt_shares[64]` (`constObf`), lowers integer/long arithmetic, bitwise operations, and comparisons to 3-variable MBA with volatile indexed 4-slot stack scratchpad bounces (`_ms[_si]`) pinned by cross-compiler opaque barriers (`mbaObf`), and hoists private read-only `static final int[]`/`byte[]` tables out of JVM classes into encrypted native `.rdata` (`hoistArrays`).
- **Input-entangled flow flattening and encoded-domain register VM**: Protects C control flow with a rolling-key `(_st, _rk)` state machine coupled to an input-entangled 64-bit `_pacc` path accumulator stepped through a 2-share masked 256-byte `.rdata` S-box-ARX round function (`kn_sbox_arx64`), branchless conditional state transitions, XOR-masked computed-goto dispatch on GCC/Clang/Zig, and multi-hub switch dispatch with decoys on MSVC (`flowObf`). Optional `<vmObf>true</vmObf>` (or `<vmInclude>` / `@KiwiNativeVm`) compiles eligible methods into a per-build randomized register VM whose `ADD`/`SUB`/`XOR`/`AND`/`OR`/`IINC`/`ADD_XOR` aliases compute directly in encoded domain through nibble whitebox helpers (`kn_wb_enc_*`) keyed by an input-entangled `sacc` accumulator without materializing plaintext operands or results in registers.
- **Single-bootstrap native loader, multiplexed gateways, and multi-factor keys**: Exports only `JNI_OnLoad`, `JNI_OnUnload`, and one randomized bootstrap entry on the relocated `KiwiNativeLoader` class (zero per-class `Java_*_$kn_*` exports), routing native calls through two renamed single-entry loader gateways so `RegisterNatives` exposes zero business method names. Derives `kn_rt_key`, `kn_flow_mask`, and `kn_rt_shares` from a `.rdata` self-checksum plus a loader class bytecode handshake, binds payload and layout SplitMix64-CTR keys to both the relocated class name and SHA-256 digests of sibling decoder classes via array-bounced `(I)J` key tables, validates Windows `JNIEnv` vtable pointers via `GetModuleHandleExA`, cleans up temp extraction directories automatically, verifies SHA-256 digests (`nativeIntegrity`) with scrubbed `"E00"`-`"E12"` codes, and folds hashed debug-agent and OS debugger probes silently into runtime keys (`antiDebug`).
- **Byte-budgeted multi-TU compiler backend and `kiwi-llvm` integration**: Auto-detects `zig cc` (6-target cross-compilation with glibc `2.17` Linux floors via a portable `<stdint.h>` `jni_md.h` shim), MSVC `cl.exe` / `vcvars64.bat` (static `/MT`, `/MP`, `/utf-8`, ARM64 `vswhere`), `clang`, or `gcc` (`-fvisibility=hidden` + stripped binaries). Supply `--llvm-plugin=<path>` (with optional `--llvm-preset`, `--llvm-passes`, `--llvm-seed`) to bin-pack 128 KiB C units under `KIWI_LLVM_MODE=annotated` and pipe generated functions through [Kiwi LLVM](https://github.com/Kxwie-Studios/kiwi-llvm).
- **Custom ClassLoader safe**: Binds `RegisterNatives` to the initializing `jclass` and caches non-bootstrap classes via `NewWeakGlobalRef` with dead-weak eviction, keeping nativized JARs safe inside custom `URLClassLoader`s and plugin loaders.

## Requirements

- JDK 17 or newer (with JNI headers under `$JAVA_HOME/include`)
- One native C compiler on `PATH` (or via `KIWI_NATIVE_COMPILER` / `--compiler=<path>`): `zig` (recommended for cross-compilation), `cl.exe` (Visual Studio Build Tools), `clang`, or `gcc`

## Building

```bash
# Linux / macOS
./mvnw package

# Windows
.\mvnw.cmd package
```

This runs the unit and end-to-end native compilation and execution test suite and outputs `target/kiwi-native-2.4.0.jar`.

## Usage

```bash
# Quick zero-config mode (targets current host platform with full protections)
java -jar kiwi-native-2.4.0.jar input.jar output.jar

# With custom XML configuration and optional flags
java -jar kiwi-native-2.4.0.jar input.jar output.jar config.xml [--compiler=<path>] [--llvm-plugin=<path>] [--llvm-preset=<name>] [--llvm-passes=<list>] [--llvm-seed=<val>] [--vm-obf] [-debug]

# Generate a starter config.xml for the current host platform
java -jar kiwi-native-2.4.0.jar --init [config.xml]
```

### Configuration (`config.xml`)

```xml
<kiwi-native>
    <options>
        <stringObf>true</stringObf>
        <flowObf>true</flowObf>
        <constObf>true</constObf>
        <mbaObf>true</mbaObf>
        <hoistArrays>true</hoistArrays>
        <vmObf>false</vmObf>
        <nativeIntegrity>true</nativeIntegrity>
        <antiDebug>true</antiDebug>
        <fastCompile>false</fastCompile>
    </options>
    <targets>
        <target>WINDOWS_X86_64</target>
    </targets>
    <include>
        <match>
            <className>.*</className>
            <methodName>.*</methodName>
            <methodDesc>.*</methodDesc>
        </match>
    </include>
    <exclude>
        <match>
            <className>.*\$.*</className>
            <methodName>.*</methodName>
            <methodDesc>.*</methodDesc>
        </match>
    </exclude>
</kiwi-native>
```

Supported `<target>` values: `WINDOWS_X86_64`, `WINDOWS_AARCH64`, `LINUX_X86_64`, `LINUX_AARCH64`, `MACOS_X86_64`, `MACOS_AARCH64` (multi-target cross-compilation requires `zig`).

## License

MIT, see [LICENSE](LICENSE).
