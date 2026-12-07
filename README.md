# CyberPatriot Scripts

Owner: WifiStudios  
Head Coders: unknownentity57, Suo644

## Rules
- Do not copy these and claim they are yours.
- Only use these on authorized CyberPatriot systems or practice images.
- CyberPatriot bans AI use during competition sessions, but scripts created ahead of time are allowed.
- Always review the competition README / scoring before making changes.

## Scripts

### Linux (`linux/`)

| Script | Description | Usage |
|--------|-------------|-------|
| `audit.sh` | Interactive Linux audit + optional hardening. Checks users, SSH, firewall, sysctl, suspicious files, processes, and cron. Asks before making any changes. | `sudo bash linux/audit.sh` |
| `harden.sh` | Full menu-driven Linux hardening script. Handles users, services, firewall, sysctl, password policies, backups, and more. Makes real changes. | `sudo bash linux/harden.sh` |
| `malware-scan.sh` | Installs (if needed) and runs rkhunter for a malware scan. | `sudo bash linux/malware-scan.sh` |
| `old-account-detector.sh` | Finds inactive local user accounts (default: idle > 90 days). | `./linux/old-account-detector.sh` or `./linux/old-account-detector.sh 180` |
| `system-management.sh` | Lists installed packages, shows users/admins, updates the system, and enables the firewall. | `sudo bash linux/system-management.sh` |

### Windows (`windows/`)

| Script | Description | Usage |
|--------|-------------|-------|
| `system-management.ps1` | Lists installed apps, shows admins/users, checks for updates, and enables the firewall. | Run as Administrator in PowerShell |

### Docs (`docs/`)

- `helpful-commands.txt` — Quick reference of common useful commands.

## Quick Start
1. Clone the repo.
2. Pick the script you need for the OS you're working on.
3. Run with the appropriate privileges (sudo / Administrator).
4. For hardening scripts, always check the competition image requirements first.

## Notes
- Older audit versions have been removed to reduce clutter. The current `linux/audit.sh` is the recommended interactive version.
- Scripts are intended for CyberPatriot practice and competition preparation only.
