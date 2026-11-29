# Third-party components

| Component | Role | Source |
| --- | --- | --- |
| MCP Python SDK | MCP protocol and stdio transport | [MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk) |
| pyelftools | Read matching ELF/DWARF debug information for native crash diagnostics | [pyelftools](https://github.com/eliben/pyelftools) |
| JADX | Optional DEX analysis engine | [Official CLI distribution v1.5.6](https://github.com/skylot/jadx/releases/tag/v1.5.6) |
| Apktool | Optional Smali disassembly engine | [Official release v3.0.3](https://github.com/iBotPeaches/Apktool/releases/tag/v3.0.3) |
| Jadart | Optional Flutter AOT analysis engine | [Pinned Python source](https://github.com/IR0NBYTE/Jadart/tree/ad51958555a3aea1c65315eaa883f30effccc40a/framework) |
| Capstone | Disassembly dependency of Jadart | [Capstone package](https://pypi.org/project/capstone/) |
| uv | Downloads a compatible Python when the source installer needs one | [Astral uv releases](https://github.com/astral-sh/uv/releases) |
| jdk4py | Provides a private Java runtime when the system has no compatible Java | [jdk4py wheels](https://pypi.org/project/jdk4py/) |
| Android SDK Platform Tools | Optional ADB import | [Android Platform Tools](https://developer.android.com/tools/releases/platform-tools) |
| Flutter application template | Android project scaffold and launcher icons in the sample app | [Flutter license](demo/flutter/FLUTTER-LICENSE) |

The portable exporter uses the built-in DEX and Android resource readers. The full installer retrieves the engine archives and creates a private environment for Jadart and Capstone. Release pins and integrity checks live in the bootstrap scripts and the managed engine modules. The Google Platform Tools download includes its notice and is subject to the [Android SDK terms](https://developer.android.com/studio/terms). The sample APK build uses its own Android and Flutter SDKs.

See [installation and overrides](README.md#install) for first-use downloads, the per-user cache and offline operation.
