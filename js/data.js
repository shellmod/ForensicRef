const ARTIFACTS = [
  // ===================== EXECUTION =====================
  {
    id: "prefetch",
    name: "Prefetch",
    category: "Execution",
    description: "Windows Prefetch files record application execution to speed up subsequent launches. Each .pf file contains the executable name, run count, last 8 run times, and files/directories referenced during the first 10 seconds of execution.",
    paths: [
      "C:\\Windows\\Prefetch\\*.pf"
    ],
    format: "Compressed binary (Windows 10+: MAM compression)",
    tools: ["PECmd (Eric Zimmerman)", "WinPrefetchView (NirSoft)", "prefetch-parser"],
    evidence: [
      "Application execution proof",
      "Run count (number of times executed)",
      "Last 8 execution timestamps (Win8+)",
      "Files and directories accessed during launch",
      "Volume information and serial numbers"
    ],
    collection: {
      kape: "kape --tsource C: --tdest .\\output --target Prefetch",
      powershell: "Copy-Item 'C:\\Windows\\Prefetch\\*.pf' -Destination .\\collected\\",
      cmd: "copy C:\\Windows\\Prefetch\\*.pf .\\collected\\"
    },
    mitre: ["T1059", "T1204"],
    questions: [
      "Was a specific program executed on this system?",
      "How many times was it executed?",
      "When was the last time it ran?",
      "What files did the application access?"
    ],
    notes: "Prefetch is disabled on SSDs in some Windows 10 configurations. Check EnablePrefetcher registry value. Limited to 1024 entries on Win10+."
  },
  {
    id: "amcache",
    name: "Amcache.hve",
    category: "Execution",
    description: "Registry hive that tracks application execution and installation. Records SHA1 hashes, file paths, sizes, publisher information, and compilation timestamps. Critical for proving file existence even after deletion.",
    paths: [
      "C:\\Windows\\AppCompat\\Programs\\Amcache.hve"
    ],
    format: "Registry hive",
    tools: ["AmcacheParser (Eric Zimmerman)", "Registry Explorer", "RegRipper"],
    evidence: [
      "SHA1 hash of executed/installed files",
      "Full file path at time of execution",
      "File size and compilation timestamp (PE TimeDateStamp)",
      "Publisher and product information",
      "First execution timestamp",
      "Associated program install information"
    ],
    collection: {
      kape: "kape --tsource C: --tdest .\\output --target Amcache",
      powershell: "reg save HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\AppCompatFlags\\Amcache .\\Amcache.hve",
      cmd: "copy C:\\Windows\\AppCompat\\Programs\\Amcache.hve .\\collected\\"
    },
    mitre: ["T1059", "T1204", "T1036"],
    questions: [
      "What is the SHA1 hash of the executed file?",
      "When was the file first seen on the system?",
      "What was the full path of the binary?",
      "Was the file signed by a known publisher?"
    ],
    notes: "Amcache replaced RecentFileCache.bcf starting with Windows 8. The hive is locked during runtime - use raw copy or volume shadow copy for acquisition."
  },
  {
    id: "shimcache",
    name: "ShimCache (AppCompatCache)",
    category: "Execution",
    description: "Application Compatibility Cache stored in the SYSTEM registry hive. Records file path, size, and last modification time for executables that were shimmed by the Application Compatibility framework. Entry does NOT guarantee execution (Windows 10+).",
    paths: [
      "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCompatCache\\AppCompatCache"
    ],
    format: "Binary blob in registry",
    tools: ["AppCompatCacheParser (Eric Zimmerman)", "ShimCacheParser", "RegRipper"],
    evidence: [
      "Full file path of shimmed executables",
      "File last modification timestamp",
      "File size",
      "Execution flag (pre-Windows 10 only)",
      "Cache entry position (insertion order)"
    ],
    collection: {
      kape: "kape --tsource C: --tdest .\\output --target RegistryHives",
      powershell: "reg save HKLM\\SYSTEM .\\SYSTEM.hve",
      cmd: "reg save HKLM\\SYSTEM .\\SYSTEM.hve"
    },
    mitre: ["T1059", "T1036"],
    questions: [
      "Was a file present on disk at some point?",
      "When was the file last modified?",
      "What is the insertion order of entries?"
    ],
    notes: "On Windows 10+, an entry in ShimCache does NOT prove execution - only that the file was accessed (e.g., directory listing). Cache is written to registry on shutdown only."
  },
  {
    id: "userassist",
    name: "UserAssist",
    category: "Execution",
    description: "Tracks programs launched via Windows Explorer (GUI). Stored per-user in NTUSER.DAT with ROT13-encoded program paths. Records run count, focus time, and last execution timestamp.",
    paths: [
      "NTUSER.DAT\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\{GUID}\\Count"
    ],
    format: "Registry values (ROT13 encoded names, binary data)",
    tools: ["Registry Explorer (Eric Zimmerman)", "UserAssist (Didier Stevens)", "RegRipper"],
    evidence: [
      "Program path (ROT13 encoded)",
      "Run count",
      "Last execution timestamp",
      "Focus time and focus count",
      "Associated shortcut/link file"
    ],
    collection: {
      kape: "kape --tsource C: --tdest .\\output --target RegistryHivesUser",
      powershell: "reg save HKU\\<SID>\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist .\\UserAssist.hve",
      cmd: "reg export HKU\\<SID>\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist .\\UserAssist.reg"
    },
    mitre: ["T1204"],
    questions: [
      "What programs did this user launch via Explorer?",
      "How many times was a program launched?",
      "When was the last time the user ran it?",
      "How long did the user focus on the application?"
    ],
    notes: "Only tracks programs launched through Explorer shell (GUI). Command-line and programmatic execution is NOT recorded. GUID {CEBFF5CD...} = executables, {F4E57C4B...} = shortcuts."
  },
  {
    id: "bam",
    name: "BAM / DAM",
    category: "Execution",
    description: "Background Activity Moderator (BAM) and Desktop Activity Moderator (DAM) track executable paths and last execution times. Available on Windows 10 1709+ and provides reliable execution timestamps per user.",
    paths: [
      "SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings\\<SID>",
      "SYSTEM\\CurrentControlSet\\Services\\dam\\State\\UserSettings\\<SID>"
    ],
    format: "Registry values (binary FILETIME)",
    tools: ["Registry Explorer (Eric Zimmerman)", "RegRipper", "BAMParser"],
    evidence: [
      "Full path of executed binary",
      "Last execution timestamp (UTC)",
      "Associated user SID"
    ],
    collection: {
      kape: "kape --tsource C: --tdest .\\output --target RegistryHives",
      powershell: "reg save HKLM\\SYSTEM .\\SYSTEM.hve",
      cmd: "reg save HKLM\\SYSTEM .\\SYSTEM.hve"
    },
    mitre: ["T1059"],
    questions: [
      "When did a specific user last execute a program?",
      "What programs has this user run recently?"
    ],
    notes: "BAM data is cleared periodically (typically after ~7 days of entries). Only available on Windows 10 1709+. Provides per-user execution evidence."
  },
  {
    id: "srum",
    name: "SRUM (System Resource Usage Monitor)",
    category: "Execution",
    description: "Tracks per-application resource usage including network bytes sent/received, CPU cycles, and foreground/background time. Data is stored in an ESE database and can go back 30-60 days.",
    paths: [
      "C:\\Windows\\System32\\sru\\SRUDB.dat"
    ],
    format: "ESE database (Extensible Storage Engine)",
    tools: ["SrumECmd (Eric Zimmerman)", "srum-dump", "ese2csv"],
    evidence: [
      "Application name and path",
      "Network bytes sent and received per app",
      "CPU time (foreground and background)",
      "User SID associated with the application",
      "Timestamps of resource usage (hourly buckets)"
    ],
    collection: {
      kape: "kape --tsource C: --tdest .\\output --target SRUM",
      powershell: "esentutl.exe /y C:\\Windows\\System32\\sru\\SRUDB.dat /d .\\SRUDB.dat",
      cmd: "esentutl.exe /y C:\\Windows\\System32\\sru\\SRUDB.dat /d .\\SRUDB.dat"
    },
    mitre: ["T1041", "T1071"],
    questions: [
      "How much data did a specific application send/receive?",
      "What applications used the network?",
      "When was the application actively used?",
      "Which user ran the application?"
    ],
    notes: "SRUDB.dat is locked during runtime - use esentutl /y or raw copy for acquisition. Cross-reference with SOFTWARE hive for SID-to-application mapping. Data persists across reboots."
  },

  // ===================== FILE SYSTEM =====================
  {
    id: "mft",
    name: "$MFT (Master File Table)",
    category: "File System",
    description: "NTFS Master File Table contains a record for every file and directory on the volume. Stores $STANDARD_INFORMATION and $FILE_NAME timestamps, file size, parent directory reference, and attributes.",
    paths: [
      "\\$MFT (root of NTFS volume)"
    ],
    format: "Binary (1024-byte records)",
    tools: ["MFTECmd (Eric Zimmerman)", "analyzeMFT", "MFT2CSV"],
    evidence: [
      "File/directory existence (including deleted files)",
      "Four timestamps: Created, Modified, MFT Modified, Accessed",
      "$STANDARD_INFORMATION vs $FILE_NAME timestamps (timestomp detection)",
      "File size (logical and physical)",
      "Parent directory reference",
      "Resident file data (< ~700 bytes)"
    ],
    collection: {
      kape: "kape --tsource C: --tdest .\\output --target MFT",
      powershell: "[Requires raw disk access - use FTK Imager or KAPE]",
      cmd: "icat \\\\.\\C: 0 > .\\$MFT"
    },
    mitre: ["T1070.004", "T1070.006"],
    questions: [
      "Did a file ever exist on this volume?",
      "Was a file timestomped ($SI vs $FN mismatch)?",
      "When was a file created, modified, or deleted?",
      "What was the file's original directory location?"
    ],
    notes: "Requires raw disk access or specialized tools. $FILE_NAME timestamps are set by the kernel and are harder to tamper with than $STANDARD_INFORMATION timestamps."
  },
  {
    id: "usn-journal",
    name: "USN Journal ($UsnJrnl)",
    category: "File System",
    description: "NTFS Change Journal records every change to files and directories on the volume. Provides a chronological log of file creation, deletion, rename, and data changes with timestamps.",
    paths: [
      "\\$Extend\\$UsnJrnl:$J (journal data)",
      "\\$Extend\\$UsnJrnl:$Max (journal metadata)"
    ],
    format: "Binary (USN_RECORD_V2/V3 structures)",
    tools: ["MFTECmd (Eric Zimmerman)", "NTFS Log Tracker", "usn.py"],
    evidence: [
      "File creation, deletion, rename events",
      "Data overwrite and truncation events",
      "Security descriptor changes",
      "Timestamps of each change",
      "Parent directory reference",
      "File attributes at time of change"
    ],
    collection: {
      kape: "kape --tsource C: --tdest .\\output --target UsnJrnl",
      powershell: "fsutil usn readjournal C: csv > .\\usn_journal.csv",
      cmd: "fsutil usn readjournal C: csv > .\\usn_journal.csv"
    },
    mitre: ["T1070.004", "T1070"],
    questions: [
      "What files were recently created or deleted?",
      "Was a file renamed to hide its identity?",
      "When exactly was a file modified?",
      "What directory operations occurred?"
    ],
    notes: "Journal size is configurable (default ~32MB). Old entries are overwritten when the journal wraps. Can be deliberately deleted by attackers (fsutil usn deletejournal)."
  },
  {
    id: "recycle-bin",
    name: "Recycle Bin ($Recycle.Bin)",
    category: "File System",
    description: "When a file is deleted via Explorer, it is moved to the Recycle Bin. The $I file contains original path and deletion timestamp; the $R file contains the actual file data.",
    paths: [
      "C:\\$Recycle.Bin\\<SID>\\$I<id> (metadata)",
      "C:\\$Recycle.Bin\\<SID>\\$R<id> (file data)"
    ],
    format: "$I: binary header (version, size, deletion time, original path). $R: original file content",
    tools: ["RBCmd (Eric Zimmerman)", "Rifiuti2", "manual parsing"],
    evidence: [
      "Original file path before deletion",
      "Deletion timestamp",
      "Original file size",
      "Actual file content (recoverable)",
      "User SID who deleted the file"
    ],
    collection: {
      kape: "kape --tsource C: --tdest .\\output --target RecycleBin",
      powershell: "Get-ChildItem 'C:\\$Recycle.Bin' -Recurse -Force",
      cmd: "dir /a /s C:\\$Recycle.Bin"
    },
    mitre: ["T1070.004"],
    questions: [
      "What files did the user delete?",
      "When were the files deleted?",
      "What was the original location?",
      "Can the deleted file be recovered?"
    ],
    notes: "Files deleted with Shift+Delete or via command line bypass the Recycle Bin. Each user SID has a separate folder. $I/$R naming convention started with Windows Vista."
  },

  // ===================== REGISTRY =====================
  {
    id: "ntuser",
    name: "NTUSER.DAT",
    category: "Registry",
    description: "Per-user registry hive loaded as HKCU when the user logs on. Contains user preferences, recently accessed files, typed URLs, run history, and application settings.",
    paths: [
      "C:\\Users\\<username>\\NTUSER.DAT",
      "C:\\Users\\<username>\\AppData\\Local\\Microsoft\\Windows\\UsrClass.dat (HKCU\\Software\\Classes)"
    ],
    format: "Registry hive (binary)",
    tools: ["Registry Explorer (Eric Zimmerman)", "RegRipper", "RECmd"],
    evidence: [
      "Recent documents (RecentDocs MRU)",
      "Typed paths in Explorer (TypedPaths)",
      "Run dialog history (RunMRU)",
      "UserAssist (GUI program execution)",
      "Mounted devices and network drives",
      "Last written timestamps on keys"
    ],
    collection: {
      kape: "kape --tsource C: --tdest .\\output --target RegistryHivesUser",
      powershell: "Copy-Item 'C:\\Users\\*\\NTUSER.DAT' -Destination .\\collected\\",
      cmd: "reg save HKU\\<SID> .\\NTUSER_<user>.hve"
    },
    mitre: ["T1552", "T1012"],
    questions: [
      "What files did the user recently open?",
      "What paths did the user type in Explorer?",
      "What programs did the user run?",
      "What network shares did the user connect to?"
    ],
    notes: "NTUSER.DAT is locked when the user is logged in. Use raw copy or volume shadow copies. UsrClass.dat contains shellbags and COM class registrations."
  },
  {
    id: "sam",
    name: "SAM (Security Account Manager)",
    category: "Registry",
    description: "Contains local user account information including usernames, RIDs, group memberships, password policy, and account metadata. Password hashes are stored here (NT hash).",
    paths: [
      "C:\\Windows\\System32\\config\\SAM",
      "HKLM\\SAM"
    ],
    format: "Registry hive (binary)",
    tools: ["Registry Explorer (Eric Zimmerman)", "RegRipper", "secretsdump.py (Impacket)", "mimikatz"],
    evidence: [
      "Local user accounts and RIDs",
      "Account creation timestamps",
      "Last login and password change timestamps",
      "Account enabled/disabled status",
      "Group memberships",
      "Login count and failed login count"
    ],
    collection: {
      kape: "kape --tsource C: --tdest .\\output --target RegistryHives",
      powershell: "reg save HKLM\\SAM .\\SAM.hve",
      cmd: "reg save HKLM\\SAM .\\SAM.hve"
    },
    mitre: ["T1003.002", "T1136"],
    questions: [
      "What local accounts exist?",
      "When was an account created?",
      "When did the user last log in?",
      "Were any new accounts created by an attacker?"
    ],
    notes: "SAM is always locked during runtime. Use reg save (requires SYSTEM privileges), raw copy, or volume shadow copy. Correlate with Security event logs for full picture."
  },
  {
    id: "system-hive",
    name: "SYSTEM Hive",
    category: "Registry",
    description: "Contains hardware configuration, service entries, driver information, mounted devices, network interfaces, and the computer name. Essential for understanding system configuration at the time of acquisition.",
    paths: [
      "C:\\Windows\\System32\\config\\SYSTEM",
      "HKLM\\SYSTEM"
    ],
    format: "Registry hive (binary)",
    tools: ["Registry Explorer (Eric Zimmerman)", "RegRipper", "RECmd"],
    evidence: [
      "Computer name and timezone",
      "Services and drivers (with start type)",
      "Mounted devices and USB history",
      "Network interface configuration",
      "Current and available control sets",
      "ShimCache / AppCompatCache entries",
      "BAM/DAM execution data"
    ],
    collection: {
      kape: "kape --tsource C: --tdest .\\output --target RegistryHives",
      powershell: "reg save HKLM\\SYSTEM .\\SYSTEM.hve",
      cmd: "reg save HKLM\\SYSTEM .\\SYSTEM.hve"
    },
    mitre: ["T1012", "T1082"],
    questions: [
      "What is the system timezone?",
      "What USB devices were connected?",
      "What services are configured?",
      "What is the CurrentControlSet?"
    ],
    notes: "CurrentControlSet is a symbolic link determined at boot. Check Select\\Current to identify which ControlSet is active."
  },
  {
    id: "software-hive",
    name: "SOFTWARE Hive",
    category: "Registry",
    description: "Machine-wide software configuration including installed programs, OS version, networking configuration, run keys, and application-specific settings.",
    paths: [
      "C:\\Windows\\System32\\config\\SOFTWARE",
      "HKLM\\SOFTWARE"
    ],
    format: "Registry hive (binary)",
    tools: ["Registry Explorer (Eric Zimmerman)", "RegRipper", "RECmd"],
    evidence: [
      "Installed programs and versions",
      "OS version and install date",
      "Machine-wide Run/RunOnce autostart entries",
      "Network profiles and connection history",
      "Windows Defender exclusions",
      "RDP configuration and history"
    ],
    collection: {
      kape: "kape --tsource C: --tdest .\\output --target RegistryHives",
      powershell: "reg save HKLM\\SOFTWARE .\\SOFTWARE.hve",
      cmd: "reg save HKLM\\SOFTWARE .\\SOFTWARE.hve"
    },
    mitre: ["T1012", "T1082", "T1547.001"],
    questions: [
      "What software is installed?",
      "When was the OS installed?",
      "Are there suspicious autostart entries?",
      "What are the Windows Defender exclusions?"
    ],
    notes: "SOFTWARE hive can be very large (100MB+). Contains Amcache pointer and network profile data including first/last connection times."
  },

  // ===================== EVENT LOGS =====================
  {
    id: "evtx-security",
    name: "Security Event Log",
    category: "Event Logs",
    description: "Primary Windows audit log. Records authentication events, process creation (4688), privilege use, object access, policy changes, and account management. The most critical log for forensic investigations.",
    paths: [
      "C:\\Windows\\System32\\winevt\\Logs\\Security.evtx"
    ],
    format: "EVTX (Binary XML)",
    tools: ["EvtxECmd (Eric Zimmerman)", "Event Log Explorer", "Get-WinEvent", "evtx_dump"],
    evidence: [
      "4624/4625 - Logon success/failure (type, source IP, account)",
      "4688 - Process creation (command line, parent PID, user)",
      "4720/4726 - Account created/deleted",
      "4672 - Special privilege logon (admin)",
      "4648 - Explicit credentials logon (runas)",
      "1102 - Audit log cleared",
      "4697 - Service installed"
    ],
    collection: {
      kape: "kape --tsource C: --tdest .\\output --target EventLogs",
      powershell: "Copy-Item 'C:\\Windows\\System32\\winevt\\Logs\\Security.evtx' .\\collected\\",
      cmd: "wevtutil epl Security .\\Security.evtx"
    },
    mitre: ["T1078", "T1059", "T1136", "T1070.001"],
    questions: [
      "Who logged into the system and when?",
      "What processes were created?",
      "Were any accounts created or modified?",
      "Was the audit log cleared?",
      "Were explicit credentials used (lateral movement)?"
    ],
    notes: "Process command line logging requires GPO: Computer Config > Admin Templates > System > Audit Process Creation > Include command line. Event 4688 is essential for investigation but not enabled by default."
  },
  {
    id: "evtx-system",
    name: "System Event Log",
    category: "Event Logs",
    description: "Records system-level events including service state changes, driver loading, system time changes, and shutdown/startup events.",
    paths: [
      "C:\\Windows\\System32\\winevt\\Logs\\System.evtx"
    ],
    format: "EVTX (Binary XML)",
    tools: ["EvtxECmd (Eric Zimmerman)", "Event Log Explorer", "Get-WinEvent"],
    evidence: [
      "7045 - New service installed",
      "7036 - Service started/stopped",
      "7040 - Service start type changed",
      "6005/6006 - Event Log service started/stopped (boot/shutdown)",
      "1 - System time changed",
      "41 - Unexpected shutdown (kernel power)"
    ],
    collection: {
      kape: "kape --tsource C: --tdest .\\output --target EventLogs",
      powershell: "Copy-Item 'C:\\Windows\\System32\\winevt\\Logs\\System.evtx' .\\collected\\",
      cmd: "wevtutil epl System .\\System.evtx"
    },
    mitre: ["T1543.003", "T1569.002"],
    questions: [
      "Were any new services installed?",
      "When was the system last booted/shutdown?",
      "Was the system time changed?",
      "Were any services stopped or modified?"
    ],
    notes: "Event 7045 (new service) is critical for detecting persistence. Cross-reference with Security 4697 for service installations."
  },
  {
    id: "evtx-powershell",
    name: "PowerShell Event Logs",
    category: "Event Logs",
    description: "PowerShell operational and script block logs capture cmdlet execution, script content, and pipeline execution. Script Block Logging (Event 4104) captures the full text of executed scripts, including deobfuscated content.",
    paths: [
      "C:\\Windows\\System32\\winevt\\Logs\\Microsoft-Windows-PowerShell%4Operational.evtx",
      "C:\\Windows\\System32\\winevt\\Logs\\Windows PowerShell.evtx"
    ],
    format: "EVTX (Binary XML)",
    tools: ["EvtxECmd (Eric Zimmerman)", "Get-WinEvent", "PSReadLine history"],
    evidence: [
      "4104 - Script Block Logging (full script text, deobfuscated)",
      "4103 - Module/pipeline logging",
      "400/403 - Engine start/stop (classic log)",
      "800 - Pipeline execution (classic log)",
      "Command line parameters and arguments"
    ],
    collection: {
      kape: "kape --tsource C: --tdest .\\output --target EventLogs",
      powershell: "Copy-Item 'C:\\Windows\\System32\\winevt\\Logs\\*PowerShell*' .\\collected\\",
      cmd: "wevtutil epl Microsoft-Windows-PowerShell/Operational .\\PowerShell_Operational.evtx"
    },
    mitre: ["T1059.001", "T1027"],
    questions: [
      "What PowerShell scripts were executed?",
      "Was PowerShell used for downloading or encoding?",
      "What cmdlets were invoked?",
      "Was there obfuscated PowerShell activity?"
    ],
    notes: "Script Block Logging must be enabled via GPO. When enabled, it automatically deobfuscates scripts, making it invaluable for detecting encoded/obfuscated payloads."
  },
  {
    id: "evtx-sysmon",
    name: "Sysmon Event Log",
    category: "Event Logs",
    description: "Microsoft Sysinternals System Monitor provides detailed process creation, network connection, file creation, registry modification, and other system activity logging. Requires Sysmon to be installed.",
    paths: [
      "C:\\Windows\\System32\\winevt\\Logs\\Microsoft-Windows-Sysmon%4Operational.evtx"
    ],
    format: "EVTX (Binary XML)",
    tools: ["EvtxECmd (Eric Zimmerman)", "Get-WinEvent", "Sysmon View"],
    evidence: [
      "Event 1 - Process creation (full command line, hashes, parent process)",
      "Event 3 - Network connection (src/dst IP, port, process)",
      "Event 7 - Image loaded (DLL loading with hashes)",
      "Event 8 - CreateRemoteThread (injection detection)",
      "Event 10 - ProcessAccess (credential dumping detection)",
      "Event 11 - File created",
      "Event 13 - Registry value set",
      "Event 22 - DNS query"
    ],
    collection: {
      kape: "kape --tsource C: --tdest .\\output --target EventLogs",
      powershell: "Copy-Item 'C:\\Windows\\System32\\winevt\\Logs\\*Sysmon*' .\\collected\\",
      cmd: "wevtutil epl Microsoft-Windows-Sysmon/Operational .\\Sysmon.evtx"
    },
    mitre: ["T1055", "T1003", "T1071"],
    questions: [
      "What processes were created with what command lines?",
      "What network connections were made by processes?",
      "Were any DLLs loaded from unusual locations?",
      "Was CreateRemoteThread used (injection)?",
      "What DNS queries were made?"
    ],
    notes: "Sysmon must be installed and configured. Quality of logging depends entirely on the Sysmon configuration (XML rules). SwiftOnSecurity and olafhartong configs are good starting points."
  },
  {
    id: "evtx-taskscheduler",
    name: "Task Scheduler Event Log",
    category: "Event Logs",
    description: "Records scheduled task creation, modification, execution, and deletion. Critical for detecting persistence mechanisms using scheduled tasks.",
    paths: [
      "C:\\Windows\\System32\\winevt\\Logs\\Microsoft-Windows-TaskScheduler%4Operational.evtx"
    ],
    format: "EVTX (Binary XML)",
    tools: ["EvtxECmd (Eric Zimmerman)", "Get-WinEvent"],
    evidence: [
      "106 - Task registered (created)",
      "140 - Task updated",
      "141 - Task removed",
      "200/201 - Task executed / completed",
      "Task name, action, trigger, and user context"
    ],
    collection: {
      kape: "kape --tsource C: --tdest .\\output --target EventLogs",
      powershell: "Copy-Item 'C:\\Windows\\System32\\winevt\\Logs\\*TaskScheduler*' .\\collected\\",
      cmd: "wevtutil epl Microsoft-Windows-TaskScheduler/Operational .\\TaskScheduler.evtx"
    },
    mitre: ["T1053.005"],
    questions: [
      "Were any scheduled tasks created?",
      "When was a task last executed?",
      "Was a task created by a suspicious user?",
      "Were any tasks deleted (covering tracks)?"
    ],
    notes: "Security Event 4698 also records task creation with more detail. Cross-reference both sources. Task XML files are stored in C:\\Windows\\System32\\Tasks\\."
  },
  {
    id: "evtx-rdp",
    name: "RDP Event Logs",
    category: "Event Logs",
    description: "Multiple event logs capture Remote Desktop Protocol activity including connection attempts, successful logons, session reconnects, and disconnects.",
    paths: [
      "C:\\Windows\\System32\\winevt\\Logs\\Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational.evtx",
      "C:\\Windows\\System32\\winevt\\Logs\\Microsoft-Windows-TerminalServices-RemoteConnectionManager%4Operational.evtx",
      "C:\\Windows\\System32\\winevt\\Logs\\Microsoft-Windows-RemoteDesktopServices-RdpCoreTS%4Operational.evtx"
    ],
    format: "EVTX (Binary XML)",
    tools: ["EvtxECmd (Eric Zimmerman)", "Get-WinEvent", "RDP Event Log Analyzer"],
    evidence: [
      "21 - Session logon succeeded (source IP)",
      "22 - Shell start notification received",
      "24 - Session disconnected",
      "25 - Session reconnection succeeded",
      "1149 - User authentication succeeded (RemoteConnectionManager)",
      "131 - Connection attempts (source IP)"
    ],
    collection: {
      kape: "kape --tsource C: --tdest .\\output --target EventLogs",
      powershell: "Copy-Item 'C:\\Windows\\System32\\winevt\\Logs\\*TerminalServices*' .\\collected\\",
      cmd: "wevtutil epl Microsoft-Windows-TerminalServices-LocalSessionManager/Operational .\\RDP_Local.evtx"
    },
    mitre: ["T1021.001"],
    questions: [
      "Who connected via RDP and from where?",
      "When were RDP sessions established?",
      "Were there failed RDP connection attempts?",
      "Was there lateral movement via RDP?"
    ],
    notes: "Cross-reference with Security 4624 (Type 10 = RemoteInteractive) and 4778/4779 (session reconnect/disconnect). Source IP is logged in event 1149 and 21."
  },

  // ===================== NETWORK =====================
  {
    id: "network-profiles",
    name: "Network Profiles",
    category: "Network",
    description: "Windows stores information about every network the system has connected to, including first and last connection timestamps, network type, and gateway MAC address.",
    paths: [
      "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles",
      "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Signatures"
    ],
    format: "Registry values",
    tools: ["Registry Explorer (Eric Zimmerman)", "RegRipper", "RECmd"],
    evidence: [
      "Network name (SSID for WiFi)",
      "First connection timestamp",
      "Last connection timestamp",
      "Network category (Public/Private/Domain)",
      "Gateway MAC address",
      "DNS suffix"
    ],
    collection: {
      kape: "kape --tsource C: --tdest .\\output --target RegistryHives",
      powershell: "reg save HKLM\\SOFTWARE .\\SOFTWARE.hve",
      cmd: "reg save HKLM\\SOFTWARE .\\SOFTWARE.hve"
    },
    mitre: ["T1016"],
    questions: [
      "What networks has this system connected to?",
      "When did the system first/last connect to a network?",
      "Was the system on a suspicious WiFi network?",
      "What is the gateway MAC address?"
    ],
    notes: "Gateway MAC address can be used to geolocate the system using Wigle.net or similar services. Network profiles persist even after the network is forgotten."
  },
  {
    id: "firewall-logs",
    name: "Windows Firewall Logs",
    category: "Network",
    description: "Windows Firewall can log allowed and dropped connections. When enabled, provides a record of all network communication including source/destination IPs, ports, and protocols.",
    paths: [
      "C:\\Windows\\System32\\LogFiles\\Firewall\\pfirewall.log"
    ],
    format: "Space-delimited text (W3C Extended Log Format)",
    tools: ["Any text editor", "Log Parser", "PowerShell"],
    evidence: [
      "Timestamp of connection",
      "Action (ALLOW/DROP)",
      "Protocol (TCP/UDP/ICMP)",
      "Source and destination IP addresses",
      "Source and destination ports",
      "Packet size and TCP flags"
    ],
    collection: {
      kape: "kape --tsource C: --tdest .\\output --target FirewallLogs",
      powershell: "Copy-Item 'C:\\Windows\\System32\\LogFiles\\Firewall\\pfirewall.log' .\\collected\\",
      cmd: "copy C:\\Windows\\System32\\LogFiles\\Firewall\\pfirewall.log .\\collected\\"
    },
    mitre: ["T1071", "T1049"],
    questions: [
      "What connections were allowed/blocked?",
      "What external IPs did the system communicate with?",
      "Were connections made on unusual ports?",
      "Was there evidence of port scanning?"
    ],
    notes: "Firewall logging is NOT enabled by default. Must be enabled via: netsh advfirewall set allprofiles logging filename C:\\Windows\\System32\\LogFiles\\Firewall\\pfirewall.log"
  },
  {
    id: "dns-cache",
    name: "DNS Client Cache",
    category: "Network",
    description: "Windows DNS client cache stores recently resolved domain names. Volatile (memory only) but can be captured from a live system to show recent network activity.",
    paths: [
      "[Memory - volatile]"
    ],
    format: "In-memory cache",
    tools: ["ipconfig /displaydns", "Get-DnsClientCache", "Volatility"],
    evidence: [
      "Resolved domain names",
      "IP addresses returned",
      "Record type (A, AAAA, CNAME, etc.)",
      "TTL remaining"
    ],
    collection: {
      kape: "N/A (volatile - must be captured live)",
      powershell: "Get-DnsClientCache | Export-Csv .\\dns_cache.csv",
      cmd: "ipconfig /displaydns > .\\dns_cache.txt"
    },
    mitre: ["T1071.004", "T1568"],
    questions: [
      "What domains did the system recently resolve?",
      "Are there suspicious C2 domains in the cache?",
      "Are there DGA-like domain patterns?"
    ],
    notes: "DNS cache is volatile - cleared on reboot or ipconfig /flushdns. Must be collected from a live system. Sysmon Event 22 provides persistent DNS query logging."
  },

  // ===================== USER ACTIVITY =====================
  {
    id: "shellbags",
    name: "Shellbags",
    category: "User Activity",
    description: "Windows Explorer stores folder view preferences (window size, position, sort order, view type) for every folder a user has browsed. Persists even after folder deletion, proving the user accessed the directory.",
    paths: [
      "NTUSER.DAT\\Software\\Microsoft\\Windows\\Shell\\BagMRU",
      "NTUSER.DAT\\Software\\Microsoft\\Windows\\Shell\\Bags",
      "UsrClass.dat\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU",
      "UsrClass.dat\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\Bags"
    ],
    format: "Registry values (binary structures)",
    tools: ["ShellBags Explorer (Eric Zimmerman)", "SBECmd", "RegRipper"],
    evidence: [
      "Full path of browsed directories",
      "First and last interaction timestamps",
      "Network shares and remote paths accessed",
      "Removable device paths",
      "Deleted folder paths (persists after deletion)"
    ],
    collection: {
      kape: "kape --tsource C: --tdest .\\output --target RegistryHivesUser",
      powershell: "Copy-Item 'C:\\Users\\*\\AppData\\Local\\Microsoft\\Windows\\UsrClass.dat' .\\collected\\",
      cmd: "reg save HKU\\<SID>_Classes .\\UsrClass.hve"
    },
    mitre: ["T1083"],
    questions: [
      "What folders did the user browse?",
      "Did the user access a specific network share?",
      "Did the user browse a folder that no longer exists?",
      "What removable devices did the user explore?"
    ],
    notes: "Shellbags persist even after the folder is deleted. Desktop and zip file browsing also create shellbag entries. Critical for proving directory access."
  },
  {
    id: "jumplists",
    name: "Jump Lists",
    category: "User Activity",
    description: "Jump Lists provide a per-application record of recently and frequently accessed files. Automatic Jump Lists are maintained by the system; custom Jump Lists are pinned by the user.",
    paths: [
      "C:\\Users\\<user>\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\AutomaticDestinations\\*.automaticDestinations-ms",
      "C:\\Users\\<user>\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\CustomDestinations\\*.customDestinations-ms"
    ],
    format: "OLE Compound File (Automatic) / Binary (Custom)",
    tools: ["JLECmd (Eric Zimmerman)", "JumpListExplorer", "JumpList Parser"],
    evidence: [
      "Files opened by specific applications",
      "Full file paths (including network paths)",
      "File access timestamps",
      "Application identification (AppID in filename)",
      "Pinned items (user-intentional access)"
    ],
    collection: {
      kape: "kape --tsource C: --tdest .\\output --target JumpLists",
      powershell: "Copy-Item 'C:\\Users\\*\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\AutomaticDestinations\\*' .\\collected\\",
      cmd: "copy \"C:\\Users\\%USERNAME%\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\AutomaticDestinations\\*\" .\\collected\\"
    },
    mitre: ["T1083"],
    questions: [
      "What files did the user recently open in a specific application?",
      "Did the user access files on a network share?",
      "What applications were used to open specific file types?"
    ],
    notes: "AppID in the filename identifies the application (e.g., 1b4dd67f29cb1962 = Notepad). Eric Zimmerman maintains a list of known AppIDs."
  },
  {
    id: "lnk-files",
    name: "LNK (Shortcut) Files",
    category: "User Activity",
    description: "Windows shortcut files (.lnk) are created when a user opens a file. The LNK file stores the target path, timestamps, file size, volume information, and sometimes the MAC address of the target machine.",
    paths: [
      "C:\\Users\\<user>\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\*.lnk",
      "C:\\Users\\<user>\\Desktop\\*.lnk"
    ],
    format: "MS-SHLLINK binary format",
    tools: ["LECmd (Eric Zimmerman)", "LNK Parser", "exiftool"],
    evidence: [
      "Target file path (full path)",
      "Target file MAC timestamps",
      "Target file size",
      "Volume name, type, and serial number",
      "Network share path (if remote)",
      "Machine identifier (NetBIOS name or MAC address)"
    ],
    collection: {
      kape: "kape --tsource C: --tdest .\\output --target LnkFiles",
      powershell: "Get-ChildItem 'C:\\Users\\*\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\*.lnk' -Force",
      cmd: "dir /a C:\\Users\\%USERNAME%\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\*.lnk"
    },
    mitre: ["T1204"],
    questions: [
      "What files did the user open?",
      "Was the file on a local or network path?",
      "What drive/volume hosted the target file?",
      "Can we identify the source machine?"
    ],
    notes: "LNK files persist after the target file is deleted. They can reveal files accessed from USB drives and network shares. Machine ID in the LNK can help trace lateral movement."
  },
  {
    id: "usb-devices",
    name: "USB Device History",
    category: "User Activity",
    description: "Windows records detailed information about every USB device ever connected, including serial numbers, first/last connection times, volume labels, and drive letters assigned.",
    paths: [
      "SYSTEM\\CurrentControlSet\\Enum\\USBSTOR",
      "SYSTEM\\CurrentControlSet\\Enum\\USB",
      "SYSTEM\\MountedDevices",
      "SOFTWARE\\Microsoft\\Windows Portable Devices\\Devices",
      "NTUSER.DAT\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2",
      "C:\\Windows\\inf\\setupapi.dev.log"
    ],
    format: "Registry values + setup log",
    tools: ["USBDeview (NirSoft)", "Registry Explorer (Eric Zimmerman)", "RegRipper"],
    evidence: [
      "Device vendor, product, and serial number",
      "First connection timestamp (setupapi.dev.log)",
      "Last connection and removal timestamps",
      "Drive letter assigned",
      "Volume label and serial number",
      "User who mounted the device (MountPoints2)"
    ],
    collection: {
      kape: "kape --tsource C: --tdest .\\output --target USBDevices",
      powershell: "reg save HKLM\\SYSTEM .\\SYSTEM.hve; Copy-Item 'C:\\Windows\\inf\\setupapi.dev.log' .\\collected\\",
      cmd: "reg save HKLM\\SYSTEM .\\SYSTEM.hve"
    },
    mitre: ["T1052", "T1091"],
    questions: [
      "What USB storage devices were connected?",
      "When was a device first/last connected?",
      "What drive letter was assigned?",
      "Which user mounted the device?"
    ],
    notes: "setupapi.dev.log contains the first-connection timestamp with high precision. Cross-reference USBSTOR, MountedDevices, and MountPoints2 for complete picture. USB device serial numbers can link devices across machines."
  },
  {
    id: "browser-history",
    name: "Browser History & Downloads",
    category: "User Activity",
    description: "Web browsers store browsing history, downloads, cookies, cached pages, and form data in local databases. Chrome, Edge, and Firefox use SQLite databases.",
    paths: [
      "C:\\Users\\<user>\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\History",
      "C:\\Users\\<user>\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\History",
      "C:\\Users\\<user>\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\<profile>\\places.sqlite",
      "C:\\Users\\<user>\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Downloads"
    ],
    format: "SQLite databases",
    tools: ["Hindsight (Chrome)", "DB Browser for SQLite", "BrowsingHistoryView (NirSoft)", "KAPE Browser module"],
    evidence: [
      "URLs visited with timestamps",
      "Page titles and visit counts",
      "File downloads (URL, path, timestamp, size)",
      "Search queries (via URL parameters)",
      "Cookies and cached credentials",
      "Form autofill data"
    ],
    collection: {
      kape: "kape --tsource C: --tdest .\\output --target ChromeHistory,EdgeHistory,FirefoxHistory",
      powershell: "Copy-Item 'C:\\Users\\*\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\History' .\\collected\\",
      cmd: "copy \"C:\\Users\\%USERNAME%\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\History\" .\\collected\\"
    },
    mitre: ["T1189", "T1204"],
    questions: [
      "What websites did the user visit?",
      "Did the user download any malicious files?",
      "What did the user search for?",
      "Was a drive-by download initiated?"
    ],
    notes: "Browser databases are locked while the browser is running. Copy from volume shadow or use raw copy. Chrome History is SQLite - query 'urls' and 'downloads' tables."
  },

  // ===================== PERSISTENCE =====================
  {
    id: "run-keys",
    name: "Registry Run Keys",
    category: "Persistence",
    description: "Registry Run and RunOnce keys cause programs to execute when a user logs on (HKCU) or when any user logs on (HKLM). One of the most common persistence mechanisms.",
    paths: [
      "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
      "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
      "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
      "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
      "HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run"
    ],
    format: "Registry values (REG_SZ, REG_EXPAND_SZ)",
    tools: ["Autoruns (Sysinternals)", "Registry Explorer", "RegRipper"],
    evidence: [
      "Program path configured to auto-start",
      "Command line arguments",
      "Per-user vs machine-wide scope",
      "Registry key last write timestamp"
    ],
    collection: {
      kape: "kape --tsource C: --tdest .\\output --target RegistryHives",
      powershell: "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run'",
      cmd: "reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"
    },
    mitre: ["T1547.001"],
    questions: [
      "What programs are configured to auto-start?",
      "Are there suspicious entries pointing to Temp or AppData?",
      "When was the Run key last modified?",
      "Is the autostart binary signed?"
    ],
    notes: "Check both HKLM and HKCU, including WOW6432Node for 32-bit entries on 64-bit systems. RunOnce keys are deleted after execution. Last write time on the key indicates when the value was added/modified."
  },
  {
    id: "scheduled-tasks",
    name: "Scheduled Tasks",
    category: "Persistence",
    description: "Windows Task Scheduler allows programs to run on a schedule, at logon, or in response to events. Task definitions are stored as XML files and registered in the Task Scheduler service.",
    paths: [
      "C:\\Windows\\System32\\Tasks\\*",
      "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tasks",
      "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree"
    ],
    format: "XML files + registry entries",
    tools: ["Autoruns (Sysinternals)", "schtasks.exe", "Get-ScheduledTask"],
    evidence: [
      "Task name and description",
      "Actions (command, arguments, working directory)",
      "Triggers (schedule, logon, event-based)",
      "Security context (user account, privilege level)",
      "Creation and last run timestamps",
      "Task XML file modification timestamps"
    ],
    collection: {
      kape: "kape --tsource C: --tdest .\\output --target ScheduledTasks",
      powershell: "Get-ScheduledTask | Export-Csv .\\tasks.csv; Copy-Item 'C:\\Windows\\System32\\Tasks\\*' .\\collected\\ -Recurse",
      cmd: "schtasks /query /fo CSV /v > .\\tasks.csv"
    },
    mitre: ["T1053.005"],
    questions: [
      "Were any suspicious scheduled tasks created?",
      "What actions do the tasks perform?",
      "When was the task created?",
      "Does the task run as SYSTEM?"
    ],
    notes: "Task XML files in C:\\Windows\\System32\\Tasks\\ contain the full task definition. Registry TaskCache\\Tasks has binary execution data. Cross-reference with event log 4698 (Security) and 106 (TaskScheduler)."
  },
  {
    id: "services",
    name: "Windows Services",
    category: "Persistence",
    description: "Windows services are programs that run in the background. Service configurations are stored in the SYSTEM registry hive. Attackers commonly create or modify services for persistence.",
    paths: [
      "SYSTEM\\CurrentControlSet\\Services\\*"
    ],
    format: "Registry keys and values",
    tools: ["Autoruns (Sysinternals)", "Registry Explorer", "sc.exe", "Get-Service"],
    evidence: [
      "Service binary path (ImagePath)",
      "Start type (Auto, Manual, Disabled, Boot)",
      "Service account (LocalSystem, user account)",
      "Service DLL (ServiceDll parameter)",
      "Display name and description",
      "Registry key last write timestamp"
    ],
    collection: {
      kape: "kape --tsource C: --tdest .\\output --target RegistryHives",
      powershell: "Get-Service | Select-Object Name,DisplayName,Status,StartType | Export-Csv .\\services.csv",
      cmd: "sc query type= all state= all > .\\services.txt"
    },
    mitre: ["T1543.003", "T1569.002"],
    questions: [
      "Were any new services created?",
      "Do any services have suspicious binary paths?",
      "Are there services running from user-writable directories?",
      "Were any service configurations modified?"
    ],
    notes: "Pay attention to services with ImagePath pointing to Temp, AppData, or user directories. ServiceDll values can be used for DLL-based persistence (svchost -k). Check Security event 4697 and System event 7045."
  },
  {
    id: "wmi-persistence",
    name: "WMI Event Subscriptions",
    category: "Persistence",
    description: "WMI permanent event subscriptions create a persistent trigger that survives reboots. Consists of an EventFilter (trigger), EventConsumer (action), and FilterToConsumerBinding (link).",
    paths: [
      "C:\\Windows\\System32\\wbem\\Repository\\OBJECTS.DATA",
      "C:\\Windows\\System32\\wbem\\Repository\\INDEX.BTR"
    ],
    format: "WMI Repository (binary)",
    tools: ["Get-WMIObject", "wmic", "Autoruns (Sysinternals)", "PyWMIPersistenceFinder"],
    evidence: [
      "Event filter query (trigger condition)",
      "Consumer type and action (CommandLine, ActiveScript, LogFile)",
      "Binding between filter and consumer",
      "WMI repository modification timestamps"
    ],
    collection: {
      kape: "kape --tsource C: --tdest .\\output --target WMI",
      powershell: "Get-WMIObject -Namespace root\\subscription -Class __EventFilter; Get-WMIObject -Namespace root\\subscription -Class __EventConsumer; Get-WMIObject -Namespace root\\subscription -Class __FilterToConsumerBinding",
      cmd: "wmic /namespace:\\\\root\\subscription path __EventFilter get /format:list"
    },
    mitre: ["T1546.003"],
    questions: [
      "Are there any WMI event subscriptions?",
      "What triggers the subscription?",
      "What action does the consumer perform?",
      "When was the subscription created?"
    ],
    notes: "WMI persistence is stealthy and often missed. CommandLineEventConsumer and ActiveScriptEventConsumer are the most dangerous types. Check Sysmon Event 19/20/21 for WMI activity."
  },
  {
    id: "startup-folders",
    name: "Startup Folders",
    category: "Persistence",
    description: "Programs placed in Startup folders execute when the associated user (or any user) logs on. Simple but effective persistence mechanism.",
    paths: [
      "C:\\Users\\<user>\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
      "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp"
    ],
    format: "Files (executables, shortcuts, scripts)",
    tools: ["Autoruns (Sysinternals)", "dir / Get-ChildItem"],
    evidence: [
      "Files in startup directory",
      "File creation and modification timestamps",
      "Shortcut (LNK) targets",
      "Script contents"
    ],
    collection: {
      kape: "kape --tsource C: --tdest .\\output --target StartupFolders",
      powershell: "Get-ChildItem 'C:\\Users\\*\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup' -Force",
      cmd: "dir \"C:\\Users\\%USERNAME%\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\""
    },
    mitre: ["T1547.001"],
    questions: [
      "Are there unexpected files in the Startup folder?",
      "When were the files placed there?",
      "Do shortcut files point to suspicious locations?"
    ],
    notes: "Check both per-user and all-users Startup folders. LNK files in Startup folders should be analyzed for their target path. Files can be hidden with Hidden+System attributes."
  }
];

const CATEGORIES = [
  { id: "Execution", icon: "\u25B6", description: "Evidence of program execution" },
  { id: "File System", icon: "\uD83D\uDCC1", description: "NTFS structures and file metadata" },
  { id: "Registry", icon: "\uD83D\uDDC3", description: "Windows registry hives" },
  { id: "Event Logs", icon: "\uD83D\uDCCB", description: "Windows event log channels" },
  { id: "Network", icon: "\uD83C\uDF10", description: "Network activity and connections" },
  { id: "User Activity", icon: "\uD83D\uDC64", description: "User actions and file access" },
  { id: "Persistence", icon: "\uD83D\uDD12", description: "Autostart and persistence mechanisms" }
];
