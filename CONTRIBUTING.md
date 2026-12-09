# Contributing

CI runs two gates: a parse check with the PowerShell parser, and PSScriptAnalyzer with the settings in `PSScriptAnalyzerSettings.psd1`. Both must pass.

Test script changes on Windows with `-Detailed`, and redact SSID, MAC addresses, IP addresses and hostname before pasting any output. Keep a pull request to one change.
