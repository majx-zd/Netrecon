# Third-party software

NetRecon's own code is under the [MIT license](LICENSE). It uses the libraries below. None of them is copied into this repository: NuGet downloads them when you build. If you distribute a built exe or APK, include their license texts with it.

| Library | License | Used by |
|---|---|---|
| [Avalonia](https://github.com/AvaloniaUI/Avalonia) | MIT | desktop, Android |
| [Inter font](https://github.com/rsms/inter) (in Avalonia.Fonts.Inter) | SIL OFL 1.1 | desktop, Android |
| [CommunityToolkit.Mvvm](https://github.com/CommunityToolkit/dotnet) | MIT | desktop, Android |
| [SkiaSharp and HarfBuzzSharp](https://github.com/mono/SkiaSharp) | MIT (Skia: BSD-3-Clause, HarfBuzz: Old MIT) | desktop, Android |
| [ANGLE](https://chromium.googlesource.com/angle/angle) (in Avalonia.Angle.Windows.Natives) | BSD-3-Clause | desktop |
| [SSH.NET](https://github.com/sshnet/SSH.NET) | MIT | desktop, Android |
| [BouncyCastle](https://github.com/bcgit/bc-csharp) | MIT | desktop, Android |
| [MailKit and MimeKit](https://github.com/jstedfast/MailKit) | MIT | desktop |
| [DiffPlex](https://github.com/mmanela/diffplex) | Apache-2.0 | desktop |
| [.NET runtime and libraries](https://github.com/dotnet/runtime) | MIT | desktop, Android |
| [AndroidX Core bindings](https://github.com/dotnet/android-libraries) | MIT (AndroidX: Apache-2.0) | Android |

## Not included

- **MAC address vendor list.** `tools/fetch_oui.py` and `netrecon.exe --update-oui` download it from the [IEEE Registration Authority](https://standards-oui.ieee.org/).
- **Npcap.** Optional, installed by the user from [npcap.com](https://npcap.com). It has its own license, which does not allow bundling it with other software without permission.
