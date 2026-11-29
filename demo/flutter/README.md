# Flutter Android AOT fixture

Use this original Flutter release to exercise the built-in Android readers, packaged Flutter asset decoding and the optional Jadart adapter. The original app source lives in `lib/main.dart`. `allocationRemainder` checks input, caps reserved items and computes the remaining stock. The widget calls it during initial rendering and after each reservation, so it is present in the compiled app. The Android package is `org.mcp.mcp_flutter_demo`.

Build from the repository root. Use Flutter 3.44.8, Dart 3.12.2, JDK 17, Android SDK platform 36, and NDK 28.2.13676358.

```bash
bash scripts/build-flutter-demo.sh
```

On Windows, cache the dependencies with `flutter pub get` from `demo/flutter` before building.

```powershell
& .\scripts\build-flutter-demo.ps1
```

The result is `demo/flutter/out/flutter-arm64.apk`, a release AOT build signed with the local development key for fixture use.


Run `android-apk-mcp unpack demo/flutter/out/flutter-arm64.apk --out projects` to browse
the Android classes and compiled resources. The launcher icon has multiple density
variants and the launch theme includes a night configuration. The offline Flutter
view also reports the assets that the APK declares. For the separate AOT recovery
workflow with Jadart configured, run `android-apk-mcp analyze-apks demo/flutter/out/flutter-arm64.apk`.
