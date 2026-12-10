# Security Policy

## Supported Versions

Only the latest commit on the `main` branch of `Zektopic/Pingtester-script` is supported with security updates.

## Reporting a Vulnerability

If you discover a security vulnerability in this project (for example, an SSRF bypass, command/argument injection, log injection, or dependency vulnerability), please **do not** open a public GitHub issue.

Instead, report it privately via **GitHub Security Advisories** on the `Zektopic/Pingtester-script` repository (**Security** tab → **Report a vulnerability**).

Please include:
- A clear description of the vulnerability and affected function or flag.
- Minimal reproduction steps or a proof-of-concept input.
- The Python version and operating system used.

We will acknowledge receipt and work on a fix as promptly as possible.

## Security Design Notes

- **Default SSRF Blocklist**: `is_reachable()` blocks non-global, loopback, link-local, multicast, unspecified, reserved, CGNAT, site-local, and IPv4-embedded IPv6 addresses (`::ffff:0:0/96`, 6to4, Teredo, NAT64, SIIT, ISATAP) by default.
- **Explicit Private-LAN Opt-In**: Passing `--allow-private` (or `allow_private=True`) only permits RFC 1918 IPv4 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) and RFC 4193 IPv6 ULA (`fc00::/7`) addresses; loopback, link-local, multicast, reserved, and tunnel-wrapped ranges remain blocked.
- **Subprocess & Input Hardening**: The `ping` binary is resolved from trusted system paths without `shell=True`, `--` terminates options before the IP operand, inputs are length/type/range-bounded, and logs escape untrusted strings via `repr()`.
- **Authorized Use Only**: Only scan networks you own or have explicit authorization to test.
