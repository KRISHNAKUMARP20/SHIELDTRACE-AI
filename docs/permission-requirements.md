# SHIELDTRACE AI - Platform Permissions & OS Limitation Matrix

A critical design requirement of SHIELDTRACE AI is to operate strictly within verifiable operating system capabilities, avoiding fake telemetry, unrealistic promises (such as arbitrary kernel hooking on non-rooted Android), or artificial success responses.

---

## 1. Operating System Permission & Access Limitations

### 1.1 Android (API Level 26 through 34+)

| Feature | Permitted Implementation | Strict OS Limitation / Barrier | Architecture Mitigation |
| :--- | :--- | :--- | :--- |
| **Full File System Scan** | Scoped Storage (`READ_MEDIA_*`, `MANAGE_EXTERNAL_STORAGE` on authorized enterprise builds) | Android 11+ completely isolates `/data/data/<package_id>` private sandbox directories. No app can inspect another app's private files without root. | Clearly define scans to cover external shared storage, downloads, media, and sideloaded APK paths. Mark internal sandboxes as OS-isolated by platform policy. |
| **Application Inventory** | `QUERY_ALL_PACKAGES` (or targeted `<queries>` tags) | Google Play Store strictly restricts `QUERY_ALL_PACKAGES` declaration unless categorized as an approved antivirus application. | Support standalone APK/enterprise deployment declaration while offering fallback `<queries>` intent probes. |
| **Network & Content Filtering** | Local `VpnService` interface | Android does not permit arbitrary packet injection or raw socket interception without VPN or root privileges. Only one active VPN can run at a time. | Implement local DNS loopback resolver via `VpnService` (127.0.0.1:5353) to sinkhole malicious domains without routing full user payloads off-device. |
| **Real-time URL Protection** | `AccessibilityService` (URL bar detection) or `VpnService` | Browser URL bars can only be read via Accessibility API or VPN DNS queries; Accessibility is strictly governed and causes user experience latency if abused. | Use lightweight `AccessibilityService` dedicated strictly to browser address bars combined with DNS-level domain blocking via `VpnService`. |
| **SMS Phishing Analysis** | `RECEIVE_SMS` / Notification Listener Service | Direct SMS reading permission is heavily restricted by Google Play policies. | Use `NotificationListenerService` to parse incoming text preview alerts for phishing URLs with explicit runtime user consent. |

---

### 1.2 Windows (Windows 10, Windows 11, Windows Server)

| Feature | Permitted Implementation | Strict OS Limitation / Barrier | Architecture Mitigation |
| :--- | :--- | :--- | :--- |
| **Real-Time File Monitoring** | `FileSystemWatcher` & Win32 `ReadDirectoryChangesW` | User-mode file monitors can miss bursts under heavy I/O if the Win32 buffer overflows. Full kernel interception requires an ELAM/WHQL signed minifilter driver. | Utilize managed multi-threaded ring buffers with dedicated worker threads for I/O tracking in user-mode; offer optional Windows Service mode. |
| **Network Inspection & Blocking** | Windows Filtering Platform (WFP) & Windows Firewall API via `netsh` / COM | Non-administrator user accounts cannot modify global firewall rules or bind to raw sockets (`Promiscuous mode`). | Architecture splits agent into a high-privileged Windows Service (`ShieldTrace.AgentService` as `LocalSystem`) and a user-mode UI tray app (`ShieldTrace.Desktop`). |
| **System Process Scanning** | Win32 Toolhelp32 / Process Snapshotting | Protected Processes (PPL) and processes running under distinct security descriptors cannot be inspected or terminated without `SeDebugPrivilege`. | Request `SeDebugPrivilege` exclusively from the background Windows Service and handle `Access Denied` cleanly on PPL processes without crashing. |

---

### 1.3 Linux (Debian, Ubuntu, Parrot OS, Kali)

| Feature | Permitted Implementation | Strict OS Limitation / Barrier | Architecture Mitigation |
| :--- | :--- | :--- | :--- |
| **File System Events** | `inotify` / `fanotify` API | `inotify` watches are directory-bound and limited by `fs.inotify.max_user_watches`; `fanotify` requires `CAP_SYS_ADMIN` capability. | Configure sensible recursive directory trees (Downloads, Desktop, `/tmp`, `/var/tmp`) and verify `CAP_SYS_ADMIN` before activating `fanotify` access. |
| **ClamAV Integration** | UNIX domain socket (`clamd.ctl`) or `clamscan` CLI fallback | The `clamav-daemon` service may not be running or the unprivileged user may lack access permissions to the socket. | Automatically check socket presence at `/var/run/clamav/clamd.ctl` and `/run/clamav/clamd.ctl`. Gracefully fall back to local hash/YARA rules if daemon is absent. |
| **Traffic Filtering** | `iptables` / `nftables` or local DNS proxy (`dnsmasq` / `systemd-resolved`) | Modifying packet filters requires `sudo` / `CAP_NET_ADMIN`. | Deploy systemd service running under dedicated system user with minimal `setcap 'cap_net_admin=+ep'` or rely on local loopback DNS sinkholing. |

---

## 2. Privacy & Data Handling Guarantee
1. **Hashing Over Content**: Files are never transmitted over the wire if a cryptographic hash (SHA-256) matches a known good or known bad signature.
2. **Explicit Consent for Quarantine Upload**: Only when an unrecognized suspicious file warrants deep AI sandbox analysis does the agent prompt the user for explicit transmission consent.
3. **Zero Plaintext Credentials**: All device-to-backend authentication tokens rely on short-lived JWTs signed with RS256/Ed25519, backed by OS hardware keychains (Android Keystore, Windows DPAPI / Credential Locker, Linux Secret Service / Keyring).
