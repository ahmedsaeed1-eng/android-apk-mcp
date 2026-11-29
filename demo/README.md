# Android demo APKs

This Java app is an original, local fixture for testing Android bytecode reconstruction, component navigation and release comparisons. It shows a sample counter and stores the count across Activity recreation. Version 2 adds an About screen.

Build both releases from the project root using JDK 17 and Android SDK build-tools 36.0.0 with platform 35 installed.

```bash
bash scripts/build-demo.sh
```

Set `ANDROID_HOME` if the Bash script cannot find the Android SDK. For Windows, use:

```powershell
& .\scripts\build-demo.ps1
```

Pass `-SdkRoot` if the Android SDK is installed in a location the script cannot find. It accepts `-BuildToolsVersion` and `-CompileSdk` for other installed SDK versions.

| APK | Package | Version name and code | Manifest difference |
| --- | --- | --- | --- |
| `demo/out/demo-v1.apk` | `org.mcp.demo` | `1.0`, `1` | One launcher activity |
| `demo/out/demo-v2.apk` | `org.mcp.demo` | `2.0`, `2` | Adds `android.permission.VIBRATE` and a non-exported About activity |

Both APKs contain the binary Android manifest and compiled `classes.dex`. The build signs both with the same temporary demo certificate and verifies their signatures. Each new build creates a fresh certificate, so build outputs are interchangeable for package analysis and comparison.

After building, run `android-apk-mcp unpack demo/out/demo-v2.apk --out projects` and
open the returned `index.html`. Select the launcher component to find `MainActivity`.
Look up `updateCount` in the call-site index and compare its callers with
`demo/src/org/mcp/demo/MainActivity.java`.
