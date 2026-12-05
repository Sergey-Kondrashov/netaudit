# NetAudit

A small command-line tool that **inventories** a network and runs a basic **security audit** on what it finds. Written in C# / .NET 8 with no third-party runtime dependencies.

It answers two questions an IT support person asks all the time:

1. *What is on this network?* (inventory: IP, MAC, hostname, vendor, open services)
2. *Is anything here risky or different from last time?* (audit: insecure services, drift against a saved baseline)

> **Only scan networks you own or have written permission to test.** By default the tool refuses anything outside private address space (10/8, 172.16/12, 192.168/16, loopback, link-local) unless you pass `--i-am-authorized`.

## Quick start

```bash
dotnet run --project src/NetAudit.Cli -- scan 192.168.1.0/24 --save inventory.json --html report.html
```

Later, compare with the saved scan to spot new devices and services:

```bash
dotnet run --project src/NetAudit.Cli -- scan 192.168.1.0/24 --baseline inventory.json
```

The process exits with code `2` when there are high-severity findings, so it can be used in a scheduled job.

Example output:

```
IP            MAC                Hostname   Vendor        Open ports
------------  -----------------  ---------  ------------  ----------
192.168.1.1   AA:BB:CC:DD:EE:01  router     -             80,443
192.168.1.23  B8:27:EB:12:34:56  -          Raspberry Pi  22,23

Audit: 2 finding(s)
  [HIGH  ] 192.168.1.23   Telnet is open (port 23)  (NET001)
           -> Telnet sends logins unencrypted. Disable it and use SSH instead.
  [LOW   ] 192.168.1.1    Web interface on HTTP only (port 80)  (NET004)
```

## How it works

```
CidrRange ──► HostDiscovery ──► ArpTable + OuiLookup ──► PortScanner ──► Inventory
                (ICMP + TCP)     (MAC, vendor)            (connect +       │
                                                           banner grab)    ▼
                                                  AuditEngine (IAuditRule ×N) ──► Findings
                                                                                     │
                                                          ConsoleReport / HtmlReport / JSON
```

- **Discovery** treats a host as alive if it answers ICMP *or* a TCP probe. A refused connection (RST) counts too, because it proves a machine is there; this matters since Windows drops ping by default.
- **Port scanning** uses plain TCP connects, so it needs no admin rights and works on Windows, Linux and macOS. A shared semaphore caps concurrent sockets for the whole scan.
- **MAC addresses** come from the OS ARP cache, which the discovery step fills. This only works for hosts on the same subnet. Randomised (locally administered) MACs are detected and not matched to a vendor.
- **Banners** are untrusted network input. They are reduced to printable ASCII, length-limited, and HTML-encoded in reports.
- **Audit rules** are small classes implementing `IAuditRule`. Adding a rule means adding a class and one line in `AuditEngine.CreateDefault()`.
- **Baseline comparison** identifies a device by MAC (falling back to IP), so a DHCP address change is not reported as a new device.

## Audit rules

| Id | Severity | What it checks |
|----|----------|----------------|
| NET001 | High / Medium | Telnet (23), FTP (21): credentials in clear text |
| NET002 | Medium / Low | RDP, VNC, WinRM, SMB reachable |
| NET003 | High / Medium | Database ports exposed (Redis, MongoDB, Elasticsearch, SQL Server, MySQL, PostgreSQL) |
| NET004 | Low | Web interface on HTTP with no HTTPS |
| NET005 | High | SSH protocol version 1 |
| DEV001 | Info | Device with no hostname and no known vendor |
| DEV002 | Medium | New device compared with the baseline |
| DEV003 | Info | Device from the baseline did not respond |
| DEV004 | Medium | New open port compared with the baseline |

## Options

```
netaudit scan <network> [--ports common|22,80|1-1024] [--timeout ms] [--concurrency n]
                        [--baseline file] [--save file] [--html file] [--oui file]
                        [--max-hosts n] [--i-am-authorized]
```

The built-in vendor table is intentionally tiny. For full coverage, convert the IEEE OUI registry to lines of `AABBCC,Vendor Name` and pass it with `--oui`.

## Limitations

- IPv4 only. TCP only (no UDP services such as SNMP or NTP).
- No TLS inspection, so HTTPS services are not fingerprinted.
- A full-connect scan is noisy in firewall logs and slower than a SYN scan; that was a deliberate trade for portability.
- It reports what is *reachable*. It does not test for specific vulnerabilities.
- Hosts that block every probed port and ICMP will not be discovered.

## Development

```bash
dotnet build
dotnet test
```

Layout: `src/NetAudit.Core` (library), `src/NetAudit.Cli` (command line), `tests/NetAudit.Tests` (xUnit).

## License

MIT
