```powershell
powershell -ExecutionPolicy bypass -command "irm https://raw.githubusercontent.com/diquu/FakerFinder/refs/heads/main/FakerFinder.ps1 | iex"
```

# FakerFinder

PowerShell check for the clean PC during a Minecraft screenshare. It prints `FAKER DETECTED` or `FAKER NOT DETECTED` and nothing else by default.

Run it from the repo root. If PowerShell is not elevated, the script asks Windows for an elevation prompt.

## Options

- `-Detailed` prints the findings and summary in the console
- `-SkipTrace` skips the tracert probes to `1.1.1.1` and `8.8.8.8`
- `-EventDays <n>` sets the fallback event window when boot time is unavailable, default `7`
- `-ServerAddress <ip:port>` enables an optional probe comparing connection timing against ping timing to that server, port defaults to `25565`

Temporal checks use the current boot session. Saved network profiles and service events from earlier boots do not count.

The script creates no files and uploads nothing. Without `-SkipTrace`, tracert sends traceroute probes to the two targets above and your public IP is visible to them like any other traceroute. With `-ServerAddress`, it also opens connection probes to that server.

## Bugs

Open an issue in this repository with the console output from `-Detailed` and your Windows version.

forked by diquu - Credits to `ROXI` :3

Based on [HotspotsViewer](https://github.com/AL4AROX/HotspotsViewer) by AL4AROX, original by Lily.
