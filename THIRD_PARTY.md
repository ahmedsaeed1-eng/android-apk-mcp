# Third-party components

| Component | Role | Source |
| --- | --- | --- |
| MCP Python SDK | MCP protocol and stdio transport | [MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk) |
| JADX | Optional DEX analysis engine | [Official CLI distribution v1.5.6](https://github.com/skylot/jadx/releases/tag/v1.5.6) |
| Apktool | Optional Smali disassembly engine | [Official release v3.0.3](https://github.com/iBotPeaches/Apktool/releases/tag/v3.0.3) |
| Jadart | Optional Flutter AOT analysis engine | [Pinned Python source](https://github.com/IR0NBYTE/Jadart/tree/ad51958555a3aea1c65315eaa883f30effccc40a/framework) |
| Capstone | Disassembly dependency of Jadart | [Capstone package](https://pypi.org/project/capstone/) |
| Android SDK Platform Tools | Optional ADB import | [Android Platform Tools](https://developer.android.com/tools/releases/platform-tools) |
| Flutter application template | Android project scaffold and launcher icons in the sample app | [Flutter license](demo/flutter/FLUTTER-LICENSE) |

The portable exporter uses the built-in DEX and Android resource readers and works with a regular Python installation of this package. The separate analysis jobs can call the engines above. Install those engines and Android platform tools or build the example APKs for the workflows that use them.

The Bash installer verifies the JADX release archive before extracting its bundled JAR. Both setup scripts use the same Jadart commit. The Bash installer checks that Capstone can load its ARM64 backend and that the selected engines are available. For the installation commands and supported overrides, see [Optional analysis engines](README.md#optional-analysis-engines).
