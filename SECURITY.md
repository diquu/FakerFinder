# Security

FakerFinder.ps1 creates no files and uploads nothing by itself. Without `-SkipTrace` it sends tracert probes to 1.1.1.1 and 8.8.8.8. With `-ServerAddress` it opens connection probes to that server.

Detailed output can contain your SSID, MAC addresses, IP addresses and hostname. Do not paste it in public without removing those first.

To report a problem, open an issue with the word security in the title, without proof-of-concept code. Include your Windows version, the flags you used, and what went wrong.
