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
    Compiles selected JVM methods into parallel C11 JNI translation units, builds stripped shared libraries via Zig, MSVC, Clang, or GCC, packs the LZMA2 payload into the JAR, and removes the original bytecode. Tested under <code>-Xcheck:jni</code> on JDK 17 and 21.
  </p>
  <p>
    <a href="https://github.com/Kxwie-Studios/kiwi-native/releases/latest">Releases</a> ·
    <a href="./CHANGELOG.md">Changelog</a> ·
    <a href="./SECURITY.md">Security</a> ·
    <a href="https://github.com/Kxwie-Studios/kiwi-guard">Kiwi Guard</a>
  </p>
</div>

## Features

- **Bytecode-to-C JNI transpiler**: Translates JVM control flow, switches, Java 17+ `invokedynamic` (`StringConcatFactory` directly in C, plus `LambdaMetafactory`, Java `record` `ObjectMethods.bootstrap`, `ConstantDynamic`, and `Kiwi Guard` indys via same-class synthetic bridges), `MULTIANEWARRAY` multidimensional arrays, primitive/object arrays (`boolean[]`, `byte[]`, `< 0` `NegativeArraySizeException`), interned `LDC` strings, loop-safe JNI local-ref compaction (`kn_compact_frame`), field/method dispatch, exceptions (`try-catch-finally` with ordered type matching), `synchronized` monitors, and JVM-exact arithmetic (`INT_MIN / -1`, two's-complement wraparound, NaN/saturation float conversions, `IsSameObject` identity, and `null instanceof`).
- **Lock-free atomic metadata pool & split runtime keys**: Packs all `FindClass`, `GetMethodID`, `GetFieldID`, `MULTIANEWARRAY`, and batched `JNINativeMethod` strings as SplitMix64-encrypted Modified UTF-8 (`kn_meta_dec` with volatile stack scrubbing and 3-share `JNI_OnLoad`-derived `kn_rt_key`), caches non-bootstrap classes via `NewWeakGlobalRef` with dead-weak eviction (and avoids globally caching unloadable non-bootstrap `jmethodID`/`jfieldID`), wraps non-local returns via `kn_pop_ret` before `PopLocalFrame`, and relocates the embedded loader package plus native loader method and payload path per build so multiple nativized JARs never collide on the same classpath.
- **Native protection layers & `kiwi-llvm` chaining**: Runtime-keyed `-O2`-proof basic-block C control-flow flattening (`flowObf` via split `volatile kn_flow_mask`), `kn_rt_key`-coupled SplitMix64 UTF-16 string encryption with stack scrubbing (`stringObf`), bytecode-embedded fail-closed SHA-256 verification (`nativeIntegrity`), OS-level `JNI_OnLoad` anti-debug (`IsDebuggerPresent`/`CheckRemoteDebuggerPresent` on Windows, `TracerPid` on Linux, `P_TRACED` on macOS) + JDK 17+ `RuntimeMXBean` `-javaagent`/`-agentpath`/`-agentlib`/`-Xrunjdwp` blocking (`antiDebug`), and `--llvm-plugin=<path>` / `<llvmPlugin>` to pass `-fpass-plugin=<path>` (for chaining with [Kiwi LLVM](https://github.com/Kxwie-Studios/kiwi-llvm)).
- **Parallel multi-TU compiler backend**: Auto-detects `zig cc` (cross-compiles all 6 targets with glibc `2.17` Linux floors via a portable `<stdint.h>` `jni_md.h` shim), MSVC `cl.exe` / `vcvars64.bat` (static `/MT` CRT, `/MP` parallel compilation, `/utf-8`, ARM64 `vswhere`), `clang`, or `gcc` (`-fvisibility=hidden` + stripped binaries), or pass `--compiler=<path>` / `KIWI_NATIVE_COMPILER`.
- **Custom ClassLoader safe**: Binds `RegisterNatives` directly to the initializing `jclass`, keeping nativized JARs compatible with custom `URLClassLoader`s and plugin/mod loaders.
- **Granular XML targeting**: Filter classes and methods via regex `<include>` / `<exclude>` rules and `<includeAnnotation>` / `<excludeAnnotation>`.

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

This runs the unit and end-to-end native compilation/execution test suite under `-Xcheck:jni` and outputs `target/kiwi-native-1.5.0.jar`.

## Usage

```bash
# Quick zero-config mode (targets current host platform with full protections)
java -jar kiwi-native-1.5.0.jar input.jar output.jar

# With custom XML configuration (and optional Clang/Zig LLVM obfuscation pass plugin)
java -jar kiwi-native-1.5.0.jar input.jar output.jar config.xml [--compiler=<path>] [--llvm-plugin=<path>] [-debug]

# Generate a starter config.xml for the current host platform
java -jar kiwi-native-1.5.0.jar --init [config.xml]
```

### Configuration (`config.xml`)

```xml
<kiwi-native>
    <options>
        <stringObf>true</stringObf>
        <flowObf>true</flowObf>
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
