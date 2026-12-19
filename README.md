# ForensicRef

Multi-platform forensic artifacts reference for Windows, Linux, and macOS. Browse, search, and explore **75+ artifacts** with collection commands, MITRE ATT&CK mappings, **17 investigation playbooks**, and forensic analysis guides.

![ForensicRef](https://img.shields.io/badge/Artifacts-75+-blue)
![Playbooks](https://img.shields.io/badge/Playbooks-17-green)
![Guides](https://img.shields.io/badge/Guides-4-orange)
![MITRE](https://img.shields.io/badge/MITRE%20ATT%26CK-Mapped-red)
![Platforms](https://img.shields.io/badge/Platforms-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)

## Features

- **75+ forensic artifacts** across Windows, Linux, and macOS
- **17 investigation playbooks** with step-by-step workflows
- **4 forensic guides** (Memory Analysis, Timeline, Disk Imaging, Log Analysis)
- **8 correlation sets** to cross-reference artifacts for stronger evidence
- **MITRE ATT&CK index** with per-technique artifact mapping
- **Full-text search** across names, paths, tools, evidence, and techniques
- **Collection commands** with KAPE (`.\kape.exe`), PowerShell, and CMD tabs
- **Bookmarks** to save favorite artifacts (localStorage)
- **Cheatsheet mode** compact table view for quick reference
- **Statistics dashboard** with category and MITRE coverage charts
- **Export** cheatsheets, bookmarks, and playbooks to Markdown or CSV
- **Keyboard navigation** (`j`/`k` scroll, `Enter` open, `/` or `Ctrl+K` search, `Esc` close)
- **i18n** English/French interface toggle
- **Dark/Light theme** neutral monochrome design
- **PWA** installable for offline use
- **JSON API** at `api/artifacts.json` for integration with other tools

## Artifacts

### Windows

| Category | Count | Examples |
|----------|-------|---------|
| Execution | 6 | Prefetch, Amcache, ShimCache, UserAssist, BAM/DAM, SRUM |
| File System | 4 | $MFT, USN Journal, Recycle Bin, Volume Shadow Copies |
| Registry | 4 | NTUSER.DAT, SAM, SYSTEM, SOFTWARE |
| Event Logs | 11 | Security, Sysmon, PowerShell, WER, ETW, AppLocker, Defender |
| Network | 3 | Network Profiles, Firewall Logs, DNS Cache |
| User Activity | 9 | Shellbags, Jump Lists, Browser History, RDP Bitmap Cache, Clipboard |
| Persistence | 5 | Run Keys, Scheduled Tasks, Services, WMI, Startup Folders |

### Linux

| Category | Count | Examples |
|----------|-------|---------|
| Linux | 10 | auth.log, bash_history, crontab, syslog, auditd, Docker, SELinux/AppArmor |

### macOS

| Category | Count | Examples |
|----------|-------|---------|
| macOS | 10 | FSEvents, plist, TCC.db, Quarantine, Spotlight, Safari, Keychain, MRT/XProtect |

## Playbooks

| Playbook | Focus |
|----------|-------|
| Ransomware Response | Encryption detection, IOC identification, recovery |
| Credential Theft | LSASS dumping, DCSync, pass-the-hash |
| Data Exfiltration | Staging, USB, cloud upload, DNS tunneling |
| Malware Persistence | Registry, tasks, services, WMI, startup |
| Lateral Movement | RDP, PsExec, WMI, SMB, SSH pivoting |
| Initial Access | Phishing, exploit, drive-by, supply chain |
| Privilege Escalation | Token manipulation, UAC bypass, kernel exploits |
| Insider Threat | Data staging, USB, cloud uploads, print activity |
| Supply Chain Attack | Trojanized updates, software integrity |
| Web Shell Detection | Web shell files, server process spawning |
| Phishing Analysis | Email delivery, payload execution |
| Living-off-the-Land | certutil, bitsadmin, mshta, rundll32 |
| Cryptomining Detection | Mining processes, pool connections |
| Domain Controller Compromise | DCSync, NTDS.dit, Golden Ticket |
| Cloud Account Takeover | OAuth theft, API abuse, cloud pivot |
| Rootkit Investigation | Hidden processes, kernel hooks, bootkits |
| Business Email Compromise | Account takeover, inbox rules, fraud |

## Guides

| Guide | Content |
|-------|---------|
| Memory Analysis | Volatility 3 usage, process analysis, code injection detection |
| Timeline Analysis | Plaso/log2timeline, super timeline creation, timestamp analysis |
| Disk Imaging & Acquisition | Write blockers, FTK Imager, dd, cloud acquisition |
| Log Analysis Techniques | Windows Event Logs, Linux logs, Sigma rules, correlation |

## Usage

No build step required. Open `index.html` in a browser:

```bash
# Local
open index.html

# Or serve with Python
python3 -m http.server 8080
```

## Deploy to GitHub Pages

1. Push to GitHub
2. Go to **Settings > Pages**
3. Set source to **Deploy from a branch** > `master` > `/ (root)`
4. Access at `https://<username>.github.io/ForensicRef/`

## JSON API

All data is available at `api/artifacts.json` (v4.0):

```json
{
  "info": { "artifact_count": 75, "playbook_count": 17, "guide_count": 4 },
  "artifacts": [...],
  "playbooks": [...],
  "correlations": [...],
  "guides": [...]
}
```

Regenerate with:
```bash
node scripts/export-json.js
```

## Per-Artifact Information

Each artifact includes:

- **Description** — What the artifact is and what it records
- **Location** — File paths and registry keys
- **Format** — Data format (binary, SQLite, registry hive, etc.)
- **Parsing Tools** — Tools to extract and analyze the artifact
- **Evidence** — What information can be extracted
- **Collection Commands** — Ready-to-use KAPE (`.\kape.exe`), PowerShell, and CMD commands
- **MITRE ATT&CK** — Relevant technique IDs (clickable)
- **Investigation Questions** — Questions the artifact can answer
- **Notes** — Caveats, limitations, and analyst tips

## Adding Artifacts

Edit `js/data.js` and add an entry to the `ARTIFACTS` array:

```javascript
{
  id: "artifact-id",
  name: "Artifact Name",
  category: "Category",
  description: "...",
  paths: ["C:\\path\\to\\artifact"],
  format: "...",
  tools: ["Tool1", "Tool2"],
  evidence: ["Evidence item 1", "Evidence item 2"],
  collection: {
    kape: ".\\kape.exe --tsource C: --tdest .\\output --target TargetName",
    powershell: "PowerShell command",
    cmd: "CMD command"
  },
  mitre: ["T1234"],
  questions: ["Investigation question?"],
  notes: "Optional notes"
}
```

## Credits

- [Eric Zimmerman](https://ericzimmerman.github.io/) — KAPE, MFTECmd, EvtxECmd, and forensic tools
- [SANS DFIR](https://www.sans.org/digital-forensics-incident-response/) — Forensic methodology
- [MITRE ATT&CK](https://attack.mitre.org/) — Technique framework
