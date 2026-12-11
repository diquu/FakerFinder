# FakerFinder

![CI](https://img.shields.io/github/actions/workflow/status/diquu/FakerFinder/ci.yml?branch=main) ![License](https://img.shields.io/github/license/diquu/FakerFinder) ![Release](https://img.shields.io/github/v/release/diquu/FakerFinder)

PowerShell check for the clean PC during a Minecraft screenshare. It prints `FAKER DETECTED` or `FAKER NOT DETECTED` and nothing else by default.

## What it detects

FakerFinder looks for traces left on the clean PC when it connects through a second PC running [Faker](https://github.com/o1seth/faker), a Minecraft MITM proxy:

- the Windows ICS subnet and gateway (192.168.137.x)
- Faker's built-in DHCP server in bypass mode: gateway at 192.168.x.1, a lease lasting exactly 86400 seconds, and the gateway also answering as DNS and DHCP server, obtained this boot after the network profile was created
- hotspot-like SSIDs and network profiles created or connected this boot
- Faker's own artifacts when the script runs on the PC that executed Faker: the `.faker` folder in APPDATA, the WinDivert driver, and a running Faker or Java process

## Install and run

Download `FakerFinder.ps1` from the [v0.1.2 release](https://github.com/diquu/FakerFinder/releases/tag/v0.1.2) and verify its SHA256 before running it:

```
510cf53eacf01f7e1e1bf1ed923fafb5aecb3b2321fd31d63b5f52c61087ba20  FakerFinder.ps1
```

```powershell
Get-FileHash .\FakerFinder.ps1 -Algorithm SHA256
```

Run it from the repo root. If PowerShell is not elevated, the script asks Windows for an elevation prompt.

Advanced options, pinned to the release instead of a branch:

```powershell
powershell -ExecutionPolicy Bypass -Command "irm https://github.com/diquu/FakerFinder/releases/download/v0.1.2/FakerFinder.ps1 | iex"
```

In an interactive PowerShell session, the scriptblock form forwards parameters such as `-Detailed`:

```powershell
& ([scriptblock]::Create((irm https://github.com/diquu/FakerFinder/releases/download/v0.1.2/FakerFinder.ps1))) -Detailed
```

## Options

- `-Detailed` prints the findings and summary in the console
- `-SkipTrace` skips the tracert probes to `1.1.1.1` and `8.8.8.8`
- `-EventDays <n>` sets the fallback event window when boot time is unavailable, default `7`
- `-ServerAddress <ip:port>` enables an optional probe comparing connection timing against ping timing to that server, port defaults to `25565`

Temporal checks use the current boot session. Saved network profiles and service events from earlier boots do not count.

The script creates no files and uploads nothing. Without `-SkipTrace`, tracert sends traceroute probes to the two targets above and your public IP is visible to them like any other traceroute. With `-ServerAddress`, it also opens connection probes to that server.

## Bugs

Open an issue in this repository with the console output from `-Detailed` and your Windows version. Before pasting, remove your SSID, MAC addresses, IP addresses and hostname if you do not want them public.

forked by diquu - Credits to `ROXI` :3

Based on [HotspotsViewer](https://github.com/AL4AROX/HotspotsViewer) by AL4AROX, original by Lily.

## Releasing

1. Set the new version in the `$downloadUrl` inside `FakerFinder.ps1` (the elevation relaunch for `iex` runs uses it) and in the install links above.
2. Tag `v<version>`, publish `FakerFinder.ps1` plus its `SHA256SUMS.txt` as release assets, and update the hash in the install section.

## License

MIT. See `LICENSE`.
