# Kiwi Native

**Java-to-Native (JNI) obfuscator & compiler** for JDK 17+ built on ASM 9.

[![CI](https://img.shields.io/github/actions/workflow/status/Kxwie-Studios/kiwi-native/ci.yml?branch=main&style=flat-square)](https://github.com/Kxwie-Studios/kiwi-native/actions)
[![Release](https://img.shields.io/github/v/release/Kxwie-Studios/kiwi-native?style=flat-square)](https://github.com/Kxwie-Studios/kiwi-native/releases/latest)
[![Java 17+](https://img.shields.io/badge/Java-17%2B-informational?style=flat-square)](#requirements)
[![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square)](./LICENSE)

Transpiles selected JVM bytecode methods into native C JNI implementations, compiles them into stripped shared libraries (`.dll` / `.so` / `.dylib`) via Zig, MSVC, Clang, or GCC, LZMA2-compresses the native payload into the output JAR, and strips original bytecode bodies from protected classes.

Prebuilt shaded JARs are available on [Releases](https://github.com/Kxwie-Studios/kiwi-native/releases/latest). See [CHANGELOG.md](./CHANGELOG.md) and [SECURITY.md](./SECURITY.md). Pairs with [Kiwi Guard](https://github.com/Kxwie-Studios/kiwi-guard).

## Features

- **Bytecode-to-C JNI transpiler**: Translates JVM control flow, switches, Java 17+ `invokedynamic` `StringConcatFactory` concatenations (with encrypted recipe fragments), `MULTIANEWARRAY` multidimensional arrays, primitive/object arrays (`boolean[]`, `byte[]`), field/method dispatch, exceptions (`try-catch-finally` with ordered type matching), `synchronized` monitors, and JVM-exact arithmetic (`INT_MIN / -1`, two's-complement wraparound, NaN/saturation float conversions, `IsSameObject` identity, and `null instanceof`).
- **Encrypted metadata & cached JNI handles**: Packs all `FindClass`, `GetMethodID`, `GetFieldID`, `MULTIANEWARRAY`, and `JNINativeMethod` strings as SplitMix64-encrypted Modified UTF-8 (`kn_meta_dec` with volatile stack scrubbing), caches resolved `jclass`/`jmethodID`/`jfieldID` handles, and randomizes per-build native loader methods and payload paths.
- **Native protection layers**: Basic-block C control-flow flattening (`flowObf`), SplitMix64 UTF-16 string encryption with stack scrubbing (`stringObf`), bytecode-embedded fail-closed SHA-256 verification (`nativeIntegrity`), and OS-level `JNI_OnLoad` anti-debug (`IsDebuggerPresent`/`CheckRemoteDebuggerPresent` on Windows, `TracerPid` on Linux, `P_TRACED` on macOS) + JVM `-javaagent`/`-agentpath`/`-agentlib` blocking (`antiDebug`).
- **Multi-compiler backend**: Auto-detects `zig cc` (cross-compiles all 6 targets via a portable `<stdint.h>` `jni_md.h` shim), MSVC `cl.exe` (via VS Build Tools with `/utf-8`), `clang`, or `gcc` (`-fvisibility=hidden` + stripped binaries) — or pass `--compiler=<path>` / `KIWI_NATIVE_COMPILER`.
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

This runs the unit and end-to-end native compilation/execution test suite under `-Xcheck:jni` and outputs `target/kiwi-native-1.2.0.jar`.

## Usage

```bash
# Quick zero-config mode (targets current host platform with full protections)
java -jar kiwi-native-1.2.0.jar input.jar output.jar

# With custom XML configuration
java -jar kiwi-native-1.2.0.jar input.jar output.jar config.xml [--compiler=<path>] [-debug]

# Generate a starter config.xml for the current host platform
java -jar kiwi-native-1.2.0.jar --init [config.xml]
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

MIT — see [LICENSE](LICENSE).
