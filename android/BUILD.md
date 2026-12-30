# Building NetRecon for Android

The stack is .NET 9 + Avalonia 11.3, with a C# port of the engine. Projects:

- `NetRecon.Core` (net9.0) is the scanner, audit, analysis and report. It is a C# port of the C++ engine (in sync with 1.0.12).
  `Rules.g.cs` is generated from the engine's audit.cpp. The report template is the desktop one.
- `NetRecon.UI` (net9.0) is the Avalonia phone UI. Controls and theme come from the desktop app.
- `NetRecon.Android` (net9.0-android) is the activity and Android services (network info, sharing, export).
- `test/NetRecon.Cli` runs the engine on Linux/Windows. `test/lab.sh` starts a loopback lab with vulnerable services.
- `test/NetRecon.Preview` renders phone-size screenshots of every page headlessly.

## With Visual Studio or the normal Android SDK

    dotnet workload install android
    dotnet build NetRecon.Android -c Release

The APK is in `NetRecon.Android/bin/Release/net9.0-android/io.github.majxzd.netrecon-Signed.apk`.
It is signed with the debug key. For the Play Store, sign it with your own keystore
(`AndroidKeyStore`, `AndroidSigningKeyStore`, ... properties).

## Testing the engine without a phone

    sudo bash test/lab.sh
    dotnet run --project test/NetRecon.Cli -c Release -- --no-internet --vpn "Radmin VPN=26.10.0.0/8"
