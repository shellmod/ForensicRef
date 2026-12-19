# ForensicRef

Interactive web reference for Windows forensic artifacts. Browse, search, and explore artifacts by category with collection commands and MITRE ATT&CK mappings.

Inspired by [DFIRHub](https://github.com/LasCC/DFIRHub).

## Features

- **30+ Windows forensic artifacts** organized by category
- **Full-text search** across names, paths, tools, evidence, and techniques
- **Collection commands** with KAPE, PowerShell, and CMD tabs
- **MITRE ATT&CK mapping** per artifact
- **Investigation questions** to guide analysis
- **Parser tool references** for each artifact
- **Dark theme** optimized for analyst workflows
- **Keyboard shortcut**: press `/` to focus search, `Escape` to close details

## Categories

| Category | Artifacts |
|----------|-----------|
| **Execution** | Prefetch, Amcache, ShimCache, UserAssist, BAM/DAM, SRUM |
| **File System** | $MFT, USN Journal, Recycle Bin |
| **Registry** | NTUSER.DAT, SAM, SYSTEM, SOFTWARE |
| **Event Logs** | Security, System, PowerShell, Sysmon, Task Scheduler, RDP |
| **Network** | Network Profiles, Firewall Logs, DNS Cache |
| **User Activity** | Shellbags, Jump Lists, LNK Files, USB Devices, Browser History |
| **Persistence** | Run Keys, Scheduled Tasks, Services, WMI, Startup Folders |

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
2. Go to Settings > Pages
3. Set source to "Deploy from a branch" > `master` > `/ (root)`
4. Access at `https://<username>.github.io/ForensicRef/`

## Per-Artifact Information

Each artifact page includes:

- **Description** - What the artifact is and what it records
- **Location** - File paths and registry keys
- **Format** - Data format (binary, SQLite, registry hive, etc.)
- **Parsing Tools** - Tools to extract and analyze the artifact
- **Evidence** - What information can be extracted
- **Collection Commands** - Ready-to-use KAPE, PowerShell, and CMD commands
- **MITRE ATT&CK** - Relevant technique IDs
- **Investigation Questions** - Questions the artifact can answer
- **Notes** - Caveats, limitations, and analyst tips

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
    kape: "kape command",
    powershell: "PowerShell command",
    cmd: "CMD command"
  },
  mitre: ["T1234"],
  questions: ["Investigation question?"],
  notes: "Optional notes"
}
```

## Credits

- [Eric Zimmerman](https://ericzimmerman.github.io/) - KAPE, MFTECmd, EvtxECmd, and many forensic tools
- [SANS DFIR](https://www.sans.org/digital-forensics-incident-response/) - Forensic methodology
- [MITRE ATT&CK](https://attack.mitre.org/) - Technique framework
- [DFIRHub](https://github.com/LasCC/DFIRHub) - Inspiration
