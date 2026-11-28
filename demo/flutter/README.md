# Flutter Android AOT fixture

The original allocation example in `lib/main.dart` is used to verify that the MCP adapter can recover pseudo-Dart from a real Flutter release. `allocationRemainder` checks input, caps reserved items and computes the remaining stock. The widget calls it during initial rendering and after each reservation, so it is present in the compiled app. The Android package is `org.mcp.mcp_flutter_demo`.

Build from the root of MCP with PowerShell.

```powershell
& .\scripts\build-flutter-demo.ps1
```

The result is `demo/flutter/out/flutter-arm64.apk`, a release AOT build signed with the local development key for fixture use. The tested tools are Flutter 3.44.8, Dart 3.12.2, JDK 17 and an Android SDK with Gradle dependencies cached. Run `flutter pub get` from this directory before the script if the cache is empty.
