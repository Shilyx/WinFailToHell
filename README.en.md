# WinFailToHell

[简体中文](./README.md) | **English**

**Requires Windows 10 or later.** Earlier Windows versions cannot start the application, including its service and command-line modes.

Open `src/WinFailToHell_vc2022.sln` in Visual Studio 2022 and build the project. Place the EXE in a permanent directory that only administrators and SYSTEM can modify. The service runs as LocalSystem from that path.

## Getting started

1. Enable failure auditing for **Audit Logon** in local or domain policy. In Event Viewer, verify that the Windows Security log contains events with ID 4625 and a source IP address.
2. Double-click the EXE, approve the elevation prompt, and open **防护规则** (Protection rules). If you manage the computer over Remote Desktop, first add your management IP address as it appears in the log to **可信 IP** (Trusted IPs). Separate addresses with commas or spaces. CIDR ranges are unsupported.
3. Save the rules and select **临时运行** (Run temporarily) to try them. **Temporary mode enforces real blocks.** Close the window to stop it. For continuous protection, reopen the EXE and select **安装并启动** (Install and start). Once the service is running, you can close the window without stopping protection.
4. The overview shows the last scan, the account and source IP of the latest failed logon, and active blocks with their remaining time. To reverse an accidental block, use the local console to add the source to Trusted IPs and save, or stop the service.

## Rules

- By default, the monitor checks every 10 seconds and counts failures per source IP over a rolling 10-minute window. Accounts without individual rules share a counter. The fifth failure triggers a 60-minute block and clears the counters for that IP. Failures during a block do not extend it.
- No username list is required. Except for accounts with individual rules, all failures from the same source IP count together, even when every attempt uses a different or nonexistent username. Leave the account rules empty to count all usernames together per source IP.
- Enter one account rule per line, such as `Administrator=1` or `backup=3`. Each listed account has its own counter per IP. Matching ignores case, domain prefixes, and UPN suffixes. Only failed logons count.
- The LAN multiplier defaults to 0, which exempts LAN addresses. Set it to 1 to use the public IP thresholds, or 2 through 100 to multiply all thresholds, including individual account rules. LAN addresses include private and link-local IPv4 addresses, IPv6 unique local addresses, and IPv6 link-local addresses. The monitor ignores loopback, unspecified, multicast, and invalid addresses. IPv4-mapped IPv6 addresses share counters with their IPv4 equivalents.
- The monitor counts Security event 4625 only for logon types 3, 8, and 10 with a valid source IP. On startup and after a rule change, it reads back through the available log for the counting window plus the block duration. Saving wakes the running monitor so it can recalculate blocks and update filters without a restart. Missing or cleared events cannot be recovered.
- A dynamic Windows Filtering Platform (WFP) session blocks all inbound IP traffic from the source without creating Windows Defender Firewall rules. This also affects other users sharing the same NAT address. Stopping the monitor releases its filters. Restarting it can reinstate blocks based on log history.

## Administration

Settings are stored in the 64-bit registry view under `HKLM\SOFTWARE\WinFailToHell\Settings`. The adjacent `Runtime` key holds the status summary. Uninstalling the service preserves the settings. The service and temporary monitor cannot run at the same time.

Command-line options include `-i` (install and start), `-u` (stop and uninstall), `-install`, `-start`, `-stop`, `-uninstall`, `-t` (run temporarily), and `-d` / `-debug` (run in the background).

To build the offline tests, run `g++ -std=c++14 -static tests/PolicyTests.cpp -o PolicyTests.exe -lws2_32` from the repository root. Then run `PolicyTests.exe`. The tests do not access system logs, services, or WFP.
