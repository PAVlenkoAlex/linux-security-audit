# Linux Security Audit

A lightweight, read-only Bash script for auditing the security configuration of Ubuntu and Debian servers. 

> **Note:** This script **does not modify** any system settings or files. It only inspects configurations and generates a local text report.

## What It Checks
1. **SSH Security:** Password authentication, root login policy, empty passwords, X11 forwarding, and config syntax.
2. **Firewall & Network:** UFW status, default incoming policies, and services listening on external interfaces (`ss`).
3. **Docker Security:** Published container ports and exposed Docker API sockets (`2375`/`2376`).
4. **Web & Env Exposure:** Leftover `.env` files in `/var/www` and optional external HTTP checks for exposed `.env` or `.git/config` files.
5. **User Accounts:** Accounts with interactive shells and duplicate `UID 0` (root) users.
6. **Intrusion & Logs:** Recent failed SSH login attempts and Fail2ban status.
7. **Updates & Kernel:** Pending `apt` updates and IPv4/IPv6 forwarding settings.

## Usage

Make the script executable and run it with `sudo`:

```bash
chmod +x linux-security-audit.sh
sudo ./linux-security-audit.sh
```

To include external web exposure checks for a specific domain, pass it as an argument:

```bash
sudo ./linux-security-audit.sh example.com
```

## Output
The script prints a color-free, structured summary (`[PASS]`, `[WARN]`, `[FAIL]`, `[INFO]`) to the terminal and saves a full report to the current directory as:
`linux-security-audit-<hostname>-<timestamp>.txt`
