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
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target Prefetch",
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
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target Amcache",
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
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target RegistryHives",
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
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target RegistryHivesUser",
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
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target RegistryHives",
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
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target SRUM",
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
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target '$MFT'",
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
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target '$J'",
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
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target '$Recycle.Bin'",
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
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target RegistryHivesUser",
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
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target RegistryHives",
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
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target RegistryHives",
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
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target RegistryHives",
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
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target EventLogs",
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
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target EventLogs",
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
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target EventLogs",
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
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target EventLogs",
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
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target EventLogs",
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
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target EventLogs",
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
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target RegistryHives",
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
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target WindowsFirewall",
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
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target RegistryHivesUser",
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
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target JumpLists",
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
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target LnkFiles",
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
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target USBDevicesLogs",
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
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target Chrome,Edge,Firefox",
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
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target RegistryHives",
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
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target ScheduledTasks",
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
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target RegistryHives",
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
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target WMI",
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
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target StartupFolders",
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
  },
  {
    id: "bits-jobs",
    name: "BITS Jobs",
    category: "Persistence",
    description: "Background Intelligent Transfer Service (BITS) allows asynchronous file transfers that persist across reboots. Attackers abuse BITS jobs for persistence and file download, as transfers continue even after the creating process exits.",
    paths: [
      "C:\\ProgramData\\Microsoft\\Network\\Downloader\\qmgr0.dat",
      "C:\\ProgramData\\Microsoft\\Network\\Downloader\\qmgr1.dat"
    ],
    format: "ESE database (qmgr*.dat) + BITS API",
    tools: ["bitsadmin.exe", "Get-BitsTransfer", "BitsParser", "ANSSI-FR/bits_parser"],
    evidence: [
      "Job name, description, and owner SID",
      "Source URL and destination path",
      "Job creation and modification timestamps",
      "Notification command line (SetNotifyCmdLine persistence)",
      "Job state (queued, transferring, error, complete)",
      "Bytes transferred"
    ],
    collection: {
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target BITS",
      powershell: "Get-BitsTransfer -AllUsers | Format-List *",
      cmd: "bitsadmin /list /allusers /verbose"
    },
    mitre: ["T1197"],
    questions: [
      "Are there suspicious BITS jobs with notification commands?",
      "What files were downloaded and from where?",
      "Are there BITS jobs owned by unusual users?",
      "Do any jobs have SetNotifyCmdLine configured (persistence)?"
    ],
    notes: "BITS jobs with SetNotifyCmdLine are a stealthy persistence mechanism - the command runs when the job completes or errors. Jobs can persist for up to 90 days. The qmgr database survives reboots."
  },
  {
    id: "appinit-dlls",
    name: "AppInit_DLLs",
    category: "Persistence",
    description: "Registry values that cause DLLs to be loaded into every user-mode process that links to User32.dll. Commonly abused for DLL injection persistence. Disabled by default on Windows 8+ with Secure Boot.",
    paths: [
      "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows\\AppInit_DLLs",
      "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows\\LoadAppInit_DLLs",
      "HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Windows\\AppInit_DLLs"
    ],
    format: "Registry values (REG_SZ)",
    tools: ["Autoruns (Sysinternals)", "Registry Explorer", "RegRipper"],
    evidence: [
      "DLL paths loaded into every process",
      "LoadAppInit_DLLs enable flag (0 or 1)",
      "32-bit vs 64-bit DLL entries (WOW6432Node)",
      "Registry key last write timestamp"
    ],
    collection: {
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target RegistryHives",
      powershell: "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows' | Select AppInit_DLLs, LoadAppInit_DLLs",
      cmd: "reg query \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows\" /v AppInit_DLLs"
    },
    mitre: ["T1546.010"],
    questions: [
      "Are there any DLLs configured in AppInit_DLLs?",
      "Is LoadAppInit_DLLs enabled?",
      "Do the DLL paths point to legitimate locations?",
      "Are the referenced DLLs signed?"
    ],
    notes: "On Windows 8+ with Secure Boot, AppInit_DLLs is disabled unless LoadAppInit_DLLs=1 and RequireSignedAppInit_DLLs=0. Check both native and WOW6432Node keys."
  },
  {
    id: "com-hijacking",
    name: "COM Object Hijacking",
    category: "Persistence",
    description: "COM (Component Object Model) hijacking abuses the Windows COM object lookup order. By placing a malicious DLL in HKCU\\CLSID, it shadows the legitimate HKLM registration and loads attacker code when the COM object is instantiated.",
    paths: [
      "HKCU\\Software\\Classes\\CLSID\\{GUID}\\InprocServer32",
      "HKCU\\Software\\Classes\\CLSID\\{GUID}\\LocalServer32",
      "HKLM\\SOFTWARE\\Classes\\CLSID\\{GUID}\\InprocServer32",
      "HKCU\\Software\\Classes\\CLSID\\{GUID}\\TreatAs"
    ],
    format: "Registry values (REG_SZ, REG_EXPAND_SZ)",
    tools: ["Autoruns (Sysinternals)", "Registry Explorer", "COMHijackToolkit"],
    evidence: [
      "HKCU CLSID entries overriding HKLM (hijacking indicator)",
      "InprocServer32 DLL paths pointing to unusual locations",
      "TreatAs redirects pointing to different CLSIDs",
      "Known hijacked CLSIDs (MMC, Explorer, TaskScheduler)"
    ],
    collection: {
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target RegistryHivesUser",
      powershell: "Get-ChildItem 'HKCU:\\Software\\Classes\\CLSID' -ErrorAction SilentlyContinue | ForEach { Get-ItemProperty \"$($_.PSPath)\\InprocServer32\" -ErrorAction SilentlyContinue }",
      cmd: "reg query HKCU\\Software\\Classes\\CLSID /s /f InprocServer32"
    },
    mitre: ["T1546.015"],
    questions: [
      "Are there HKCU CLSID entries shadowing HKLM?",
      "Do any InprocServer32 entries point to non-standard paths?",
      "Are there TreatAs redirects in HKCU?",
      "Are the referenced DLLs digitally signed?"
    ],
    notes: "COM hijacking is very stealthy - triggers when any application uses the hijacked COM object. Well-known targets: {BCDE0395-E52F-467C-8E3D-C4579291692E} (MMDeviceEnumerator), {4590F811-1D3A-11D0-891F-00AA004B2E24} (WBEM Locator)."
  },
  {
    id: "ifeo",
    name: "Image File Execution Options (IFEO)",
    category: "Persistence",
    description: "IFEO registry key allows setting a debugger for any executable. Attackers abuse this to intercept program execution - when the target runs, the debugger (malicious binary) is launched instead with the original process as an argument.",
    paths: [
      "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\<exe>\\Debugger",
      "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\<exe>\\GlobalFlag",
      "HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\<exe>\\Debugger"
    ],
    format: "Registry values (REG_SZ)",
    tools: ["Autoruns (Sysinternals)", "Registry Explorer", "RegRipper"],
    evidence: [
      "Debugger value set for executables (hijack indicator)",
      "GlobalFlag modifications (silent process exit monitoring)",
      "Target executable names with IFEO entries",
      "Registry key last write timestamp"
    ],
    collection: {
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target RegistryHives",
      powershell: "Get-ChildItem 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options' | ForEach { Get-ItemProperty $_.PSPath -Name Debugger -ErrorAction SilentlyContinue }",
      cmd: "reg query \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\" /s /v Debugger"
    },
    mitre: ["T1546.012"],
    questions: [
      "Are there IFEO Debugger entries for common executables?",
      "Is the Debugger path pointing to a legitimate debugger?",
      "Are accessibility tool executables being intercepted (sethc.exe, utilman.exe)?",
      "Are there GlobalFlag entries for SilentProcessExit monitoring?"
    ],
    notes: "Classic attack: setting Debugger for sethc.exe (Sticky Keys) or utilman.exe to get a SYSTEM shell from the login screen. Also abused via SilentProcessExit MonitorProcess for stealthy persistence."
  },
  {
    id: "print-spooler",
    name: "Print Spooler / Print Monitors",
    category: "Persistence",
    description: "The Windows Print Spooler service loads DLLs registered as print monitors and print processors. Attackers can register a malicious DLL as a print monitor for SYSTEM-level persistence.",
    paths: [
      "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Print\\Monitors\\<name>\\Driver",
      "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Print\\Environments\\Windows x64\\Print Processors\\<name>\\Driver",
      "C:\\Windows\\System32\\spool\\drivers\\*",
      "C:\\Windows\\System32\\spool\\prtprocs\\*"
    ],
    format: "Registry values + DLL files",
    tools: ["Autoruns (Sysinternals)", "Registry Explorer", "RegRipper"],
    evidence: [
      "Custom print monitor DLLs",
      "Print processor DLLs in non-standard locations",
      "Registry key last write timestamps",
      "Unsigned DLLs in spool directories"
    ],
    collection: {
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target RegistryHives",
      powershell: "Get-ChildItem 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Print\\Monitors' | ForEach { Get-ItemProperty $_.PSPath }",
      cmd: "reg query HKLM\\SYSTEM\\CurrentControlSet\\Control\\Print\\Monitors /s"
    },
    mitre: ["T1547.010", "T1547.012"],
    questions: [
      "Are there non-default print monitors registered?",
      "Do monitor DLL paths point to expected System32 locations?",
      "Are there unsigned DLLs in the spool directories?",
      "Were print monitor registry keys recently modified?"
    ],
    notes: "Print monitor DLLs are loaded by spoolsv.exe (runs as SYSTEM). Default monitors include: Local Port, Standard TCP/IP Port, USB Monitor, WSD Port. Any others are suspicious."
  },

  // ===================== FILE SYSTEM (additional) =====================
  {
    id: "logfile",
    name: "$LogFile (NTFS Transaction Log)",
    category: "File System",
    description: "NTFS transaction log that records all metadata changes to the file system for crash recovery. Contains redo and undo operations for every MFT change, providing a detailed history of file system operations.",
    paths: [
      "\\$LogFile (root of NTFS volume)"
    ],
    format: "Binary (NTFS log records with redo/undo pairs)",
    tools: ["NTFS Log Tracker", "LogFileParser", "TransactionLogParser"],
    evidence: [
      "File creation, deletion, and rename operations",
      "Attribute modifications (timestamps, flags)",
      "Directory index updates ($I30 changes)",
      "Data stream modifications",
      "Security descriptor changes",
      "Chronological ordering of all MFT operations"
    ],
    collection: {
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target '$LogFile'",
      powershell: "[Requires raw disk access - use FTK Imager or KAPE]",
      cmd: "icat \\\\.\\C: 2 > .\\$LogFile"
    },
    mitre: ["T1070.004", "T1070.006"],
    questions: [
      "What file operations occurred in a specific time window?",
      "Were files created then quickly deleted?",
      "Was file metadata modified (potential timestomping)?",
      "What was the sequence of operations during an incident?"
    ],
    notes: "$LogFile is typically 64MB and wraps around, overwriting old entries. Combined with $MFT and $UsnJrnl, provides the most complete picture of file system activity. Requires raw disk access."
  },
  {
    id: "zone-identifier",
    name: "Zone.Identifier ADS",
    category: "File System",
    description: "When a file is downloaded from the internet or received via email, Windows attaches a Zone.Identifier Alternate Data Stream (ADS) marking it as from an untrusted zone (Mark of the Web). Contains the source URL and referrer.",
    paths: [
      "<file>:Zone.Identifier:$DATA"
    ],
    format: "Text (INI-style key=value pairs in ADS)",
    tools: ["streams.exe (Sysinternals)", "Get-Content -Stream", "dir /r"],
    evidence: [
      "ZoneId (3 = Internet, 4 = Restricted)",
      "HostUrl - the URL the file was downloaded from",
      "ReferrerUrl - the page that linked to the download",
      "AppZoneId - application that downloaded the file"
    ],
    collection: {
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target 'Zone.Identifier'",
      powershell: "Get-Item 'C:\\Users\\*\\Downloads\\*' | ForEach { Get-Content $_.FullName -Stream Zone.Identifier -ErrorAction SilentlyContinue }",
      cmd: "dir /r C:\\Users\\%USERNAME%\\Downloads\\"
    },
    mitre: ["T1553.005", "T1204"],
    questions: [
      "Where was a file downloaded from?",
      "What website referred the download?",
      "Was the Mark of the Web stripped (bypassed)?",
      "Which application downloaded the file?"
    ],
    notes: "Attackers may strip Zone.Identifier to bypass SmartScreen and macro protections. Absence of MOTW on a downloaded file is itself suspicious. Check with: Get-Content file.exe -Stream Zone.Identifier"
  },
  {
    id: "thumbcache",
    name: "Thumbcache",
    category: "File System",
    description: "Windows caches thumbnail images for files browsed in Explorer. Thumbnails persist even after the original file is deleted, providing evidence that a file existed and was viewed.",
    paths: [
      "C:\\Users\\<user>\\AppData\\Local\\Microsoft\\Windows\\Explorer\\thumbcache_*.db",
      "C:\\Users\\<user>\\AppData\\Local\\Microsoft\\Windows\\Explorer\\iconcache_*.db"
    ],
    format: "Binary database (Windows Thumbnail Cache format)",
    tools: ["Thumbcache Viewer", "Thumbs Viewer", "thumbcache_viewer_cmd"],
    evidence: [
      "Thumbnail images of viewed files (even deleted files)",
      "Cache entry IDs (can be correlated with $I30)",
      "Image dimensions and format",
      "Evidence that specific images/documents were on disk"
    ],
    collection: {
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target ThumbCache",
      powershell: "Copy-Item 'C:\\Users\\*\\AppData\\Local\\Microsoft\\Windows\\Explorer\\thumbcache_*.db' .\\collected\\",
      cmd: "copy \"C:\\Users\\%USERNAME%\\AppData\\Local\\Microsoft\\Windows\\Explorer\\thumbcache_*.db\" .\\collected\\"
    },
    mitre: ["T1083"],
    questions: [
      "Were specific images or documents viewed by the user?",
      "Are there thumbnails for files that no longer exist?",
      "What type of content was accessed?"
    ],
    notes: "Multiple cache files exist for different thumbnail sizes (32, 96, 256, 1024, etc.). Thumbnails.db (deprecated) may still exist on removable media. Correlate with Shellbags for access timestamps."
  },
  {
    id: "windows-search",
    name: "Windows.edb (Search Index)",
    category: "File System",
    description: "Windows Search indexes file content, metadata, emails, and other data sources into an ESE database. Contains parsed content from documents, emails, and file properties even after the originals are deleted.",
    paths: [
      "C:\\ProgramData\\Microsoft\\Search\\Data\\Applications\\Windows\\Windows.edb"
    ],
    format: "ESE database (Extensible Storage Engine)",
    tools: ["WinSearchDBAnalyzer", "ese2csv", "ESEDatabaseView (NirSoft)"],
    evidence: [
      "Indexed file paths and properties",
      "File content snippets and metadata",
      "Email content and headers (Outlook integration)",
      "File timestamps and sizes from indexing",
      "Evidence of deleted files still in the index",
      "OneNote and other application data"
    ],
    collection: {
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target 'Windows.edb'",
      powershell: "esentutl.exe /y 'C:\\ProgramData\\Microsoft\\Search\\Data\\Applications\\Windows\\Windows.edb' /d .\\Windows.edb",
      cmd: "esentutl.exe /y \"C:\\ProgramData\\Microsoft\\Search\\Data\\Applications\\Windows\\Windows.edb\" /d .\\Windows.edb"
    },
    mitre: ["T1005"],
    questions: [
      "What files were indexed on the system?",
      "Are there references to files that no longer exist?",
      "What email content was indexed?",
      "What documents contained specific keywords?"
    ],
    notes: "Windows.edb can be very large (GB+). It is locked during runtime - use esentutl /y for offline copy. The index may contain content snippets from deleted files, making it valuable for data recovery investigations."
  },
  {
    id: "boot-config",
    name: "Boot Configuration Data (BCD)",
    category: "File System",
    description: "BCD store contains boot configuration including boot entries, recovery settings, and boot flags. Attackers may modify BCD to disable recovery, enable boot debugging, or add malicious boot entries.",
    paths: [
      "C:\\Boot\\BCD",
      "\\EFI\\Microsoft\\Boot\\BCD (UEFI systems)",
      "HKLM\\BCD00000000"
    ],
    format: "Registry hive (binary)",
    tools: ["bcdedit.exe", "Registry Explorer", "BCD-Edit GUI"],
    evidence: [
      "Boot entries and operating system loaders",
      "Recovery enabled/disabled status",
      "Boot debugging configuration",
      "Safe mode settings",
      "Integrity checks disabled (testsigning)",
      "Custom boot entries (potential bootkits)"
    ],
    collection: {
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target BootConfiguration",
      powershell: "bcdedit /enum all > .\\bcd_config.txt; Copy-Item 'C:\\Boot\\BCD' .\\collected\\",
      cmd: "bcdedit /enum all > .\\bcd_config.txt"
    },
    mitre: ["T1542", "T1490"],
    questions: [
      "Has recovery been disabled (bcdedit /set recoveryenabled No)?",
      "Is test signing enabled (unsigned drivers)?",
      "Are there suspicious boot entries?",
      "Has boot integrity checking been disabled?"
    ],
    notes: "Ransomware commonly runs: bcdedit /set {default} recoveryenabled No and bcdedit /set {default} bootstatuspolicy ignoreallfailures. Check for these modifications."
  },
  {
    id: "sccm-logs",
    name: "SCCM / MECM Client Logs",
    category: "File System",
    description: "System Center Configuration Manager (SCCM/MECM) client logs record software deployments, inventory scans, patch installations, and remote actions. Provides a history of managed software changes on endpoints.",
    paths: [
      "C:\\Windows\\CCM\\Logs\\*",
      "C:\\Windows\\ccmsetup\\Logs\\*",
      "C:\\Windows\\SysWOW64\\CCM\\Logs\\*"
    ],
    format: "Text log files (.log, CMTrace format)",
    tools: ["CMTrace", "OneTrace", "PowerShell", "SCCM Log Viewer"],
    evidence: [
      "Software deployments and installations",
      "Package downloads and execution",
      "Inventory collection records",
      "Remote control sessions",
      "Patch and update installation history",
      "Policy evaluation and compliance status"
    ],
    collection: {
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target SCCM",
      powershell: "Copy-Item 'C:\\Windows\\CCM\\Logs\\*' -Destination .\\collected\\ -Recurse",
      cmd: "xcopy C:\\Windows\\CCM\\Logs .\\collected\\CCMLogs /s /e"
    },
    mitre: ["T1072", "T1021"],
    questions: [
      "What software was deployed to this endpoint?",
      "Were there remote control sessions?",
      "What packages were downloaded and from where?",
      "Was SCCM used as a lateral movement vector?"
    ],
    notes: "Key logs: execmgr.log (execution), AppDiscovery.log (app detection), CAS.log (content access), PolicyAgent.log (policy). SCCM can be abused for lateral movement via application deployment."
  },
  {
    id: "wmi-repository",
    name: "WMI Repository",
    category: "File System",
    description: "The WMI repository stores all WMI class definitions, instances, and event subscriptions. Contains evidence of WMI-based persistence, lateral movement, and reconnaissance activities.",
    paths: [
      "C:\\Windows\\System32\\wbem\\Repository\\OBJECTS.DATA",
      "C:\\Windows\\System32\\wbem\\Repository\\INDEX.BTR",
      "C:\\Windows\\System32\\wbem\\Repository\\MAPPING*.MAP"
    ],
    format: "Binary (WMI internal database format)",
    tools: ["PyWMIPersistenceFinder", "python-cim", "WMI Explorer", "flare-wmi"],
    evidence: [
      "WMI event subscriptions (persistence)",
      "WMI class definitions (custom classes for data storage)",
      "Event filter queries and consumer actions",
      "Namespace permissions and security",
      "Repository modification timestamps"
    ],
    collection: {
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target WMI",
      powershell: "Copy-Item 'C:\\Windows\\System32\\wbem\\Repository\\*' -Destination .\\collected\\WMI\\",
      cmd: "xcopy C:\\Windows\\System32\\wbem\\Repository .\\collected\\WMI /s /e"
    },
    mitre: ["T1546.003", "T1047"],
    questions: [
      "Are there malicious WMI event subscriptions?",
      "Were custom WMI classes created to store data?",
      "What event filters and consumers are configured?",
      "Has the WMI repository been recently modified?"
    ],
    notes: "FLARE team's python-cim can parse the raw WMI repository offline. WMI repository corruption can indicate anti-forensic tampering. Check for CommandLineEventConsumer and ActiveScriptEventConsumer."
  },

  // ===================== LINUX =====================
  {
    id: "bash-history",
    name: "Bash History",
    category: "Linux",
    description: "Bash shell command history records all commands typed by a user. Stored per-user in the home directory. Critical for understanding attacker actions on compromised Linux systems.",
    paths: [
      "/home/<user>/.bash_history",
      "/root/.bash_history",
      "/home/<user>/.zsh_history",
      "/home/<user>/.python_history"
    ],
    format: "Plain text (one command per line, optionally with timestamps)",
    tools: ["cat", "less", "grep", "bash forensics scripts"],
    evidence: [
      "Commands executed by the user",
      "Timestamps (if HISTTIMEFORMAT is set)",
      "Downloaded files and URLs accessed",
      "Reconnaissance commands (whoami, id, uname, ifconfig)",
      "Lateral movement commands (ssh, scp)",
      "Data exfiltration commands (curl, wget, nc)"
    ],
    collection: {
      kape: "N/A (Linux artifact)",
      powershell: "N/A",
      cmd: "cp /home/*/.bash_history ./collected/ && cp /root/.bash_history ./collected/"
    },
    mitre: ["T1552.003", "T1059.004"],
    questions: [
      "What commands did the attacker run?",
      "Were any tools downloaded?",
      "Was there lateral movement (ssh, scp)?",
      "Was data exfiltrated (curl, wget, nc)?"
    ],
    notes: "Attackers often clear history: unset HISTFILE, history -c, > ~/.bash_history, or export HISTSIZE=0. Check if .bash_history is suspiciously empty or missing. HISTTIMEFORMAT enables timestamps."
  },
  {
    id: "auth-log",
    name: "Authentication Logs",
    category: "Linux",
    description: "Linux authentication logs record login attempts (SSH, sudo, su), PAM events, and user authentication activities. Primary source for detecting unauthorized access and brute force attacks.",
    paths: [
      "/var/log/auth.log (Debian/Ubuntu)",
      "/var/log/secure (RHEL/CentOS)",
      "/var/log/faillog",
      "/var/log/lastlog",
      "/var/log/btmp (failed logins)",
      "/var/log/wtmp (successful logins)"
    ],
    format: "Syslog text format (auth.log) / Binary (wtmp, btmp, lastlog)",
    tools: ["last", "lastb", "lastlog", "utmpdump", "aureport", "journalctl"],
    evidence: [
      "SSH login attempts (success and failure)",
      "Source IP addresses of logins",
      "sudo command usage",
      "su (switch user) activity",
      "PAM authentication events",
      "Account lockouts and failures"
    ],
    collection: {
      kape: "N/A (Linux artifact)",
      powershell: "N/A",
      cmd: "cp /var/log/auth.log* ./collected/ && cp /var/log/wtmp ./collected/ && cp /var/log/btmp ./collected/"
    },
    mitre: ["T1078", "T1110", "T1021.004"],
    questions: [
      "Who logged in and from where?",
      "Were there brute force attempts?",
      "Was sudo used to escalate privileges?",
      "Were there logins from unusual IP addresses?"
    ],
    notes: "Use 'last -f /var/log/wtmp' for login history, 'lastb -f /var/log/btmp' for failed attempts. Logs are rotated by logrotate - check auth.log.1, auth.log.2.gz etc. On systemd: journalctl -u sshd."
  },
  {
    id: "crontab",
    name: "Cron Jobs",
    category: "Linux",
    description: "Cron is the Linux task scheduler. Crontab files define scheduled commands per-user and system-wide. Commonly abused for persistence by adding reverse shells or downloading/executing payloads on a schedule.",
    paths: [
      "/var/spool/cron/crontabs/<user> (Debian/Ubuntu)",
      "/var/spool/cron/<user> (RHEL/CentOS)",
      "/etc/crontab",
      "/etc/cron.d/*",
      "/etc/cron.daily/*",
      "/etc/cron.hourly/*",
      "/etc/cron.weekly/*",
      "/etc/cron.monthly/*"
    ],
    format: "Plain text (cron schedule format)",
    tools: ["crontab -l", "cat", "find", "auditd"],
    evidence: [
      "Scheduled commands and scripts",
      "Execution frequency and timing",
      "User context for each cron job",
      "Scripts referenced by cron entries",
      "File modification timestamps on crontab files"
    ],
    collection: {
      kape: "N/A (Linux artifact)",
      powershell: "N/A",
      cmd: "crontab -l -u root > ./collected/root_crontab.txt && cp -r /etc/cron.* ./collected/ && cp -r /var/spool/cron/ ./collected/"
    },
    mitre: ["T1053.003"],
    questions: [
      "Are there suspicious cron jobs?",
      "Do any entries download and execute scripts from the internet?",
      "Are there reverse shell commands in cron?",
      "Were crontab files recently modified?"
    ],
    notes: "Check for base64-encoded commands, pipes to bash/sh, curl/wget calls, and netcat reverse shells in cron entries. Anacron (/etc/anacrontab) runs missed jobs on systems that aren't always on."
  },
  {
    id: "syslog",
    name: "Syslog / Journal",
    category: "Linux",
    description: "Central system logging facility recording kernel messages, service status, application events, and system errors. Systemd journal (journald) provides structured binary logging on modern distributions.",
    paths: [
      "/var/log/syslog (Debian/Ubuntu)",
      "/var/log/messages (RHEL/CentOS)",
      "/var/log/kern.log",
      "/var/log/daemon.log",
      "/run/log/journal/ (systemd journal, volatile)",
      "/var/log/journal/ (systemd journal, persistent)"
    ],
    format: "Syslog text format / systemd journal (binary)",
    tools: ["journalctl", "cat", "grep", "rsyslog", "syslog-ng"],
    evidence: [
      "Kernel messages (module loading, errors)",
      "Service start/stop events",
      "Network interface changes",
      "Mount/unmount operations",
      "Application errors and warnings",
      "Firewall (iptables/nftables) log entries"
    ],
    collection: {
      kape: "N/A (Linux artifact)",
      powershell: "N/A",
      cmd: "cp /var/log/syslog* ./collected/ && cp /var/log/messages* ./collected/ && journalctl --since '7 days ago' > ./collected/journal.txt"
    },
    mitre: ["T1070.002", "T1562.001"],
    questions: [
      "Were there suspicious kernel module loads?",
      "Were services unexpectedly stopped?",
      "Were firewall rules modified?",
      "Were logs tampered with or cleared?"
    ],
    notes: "Use 'journalctl -p err' for errors, 'journalctl -u <service>' for specific services, 'journalctl --since/--until' for time ranges. Check for log gaps that may indicate tampering."
  },
  {
    id: "linux-persistence",
    name: "Linux Persistence Mechanisms",
    category: "Linux",
    description: "Beyond cron, Linux has multiple persistence mechanisms including systemd services/timers, init scripts, shell profile scripts, SSH authorized keys, and kernel module autoloading.",
    paths: [
      "/etc/systemd/system/*.service",
      "/home/<user>/.ssh/authorized_keys",
      "/etc/profile.d/*.sh",
      "/home/<user>/.bashrc",
      "/home/<user>/.profile",
      "/etc/rc.local",
      "/etc/init.d/*",
      "/etc/modules-load.d/*.conf",
      "/etc/ld.so.preload"
    ],
    format: "Various (systemd unit files, shell scripts, text config)",
    tools: ["systemctl", "find", "chkrootkit", "rkhunter", "auditd"],
    evidence: [
      "Custom systemd services and timers",
      "SSH authorized keys (unauthorized access)",
      "Shell profile backdoors (.bashrc, .profile)",
      "rc.local commands (legacy init persistence)",
      "ld.so.preload entries (shared library injection)",
      "Kernel module autoloading configuration"
    ],
    collection: {
      kape: "N/A (Linux artifact)",
      powershell: "N/A",
      cmd: "systemctl list-unit-files --type=service > ./collected/services.txt && cp /home/*/.ssh/authorized_keys ./collected/ && cat /etc/ld.so.preload > ./collected/ld_preload.txt 2>/dev/null"
    },
    mitre: ["T1543.002", "T1098.004", "T1546.004"],
    questions: [
      "Are there unauthorized SSH keys?",
      "Were custom systemd services created?",
      "Are there backdoors in shell profiles?",
      "Is ld.so.preload being used for library injection?"
    ],
    notes: "ld.so.preload is the Linux equivalent of AppInit_DLLs - any library listed here is loaded into every process. Check /etc/ld.so.preload and LD_PRELOAD environment variable. Rootkits often use kernel modules in /etc/modules-load.d/."
  },
  {
    id: "linux-network",
    name: "Linux Network Artifacts",
    category: "Linux",
    description: "Linux network forensic artifacts include connection logs, firewall rules, DNS resolver configuration, hosts file modifications, and network service configurations.",
    paths: [
      "/var/log/ufw.log (Ubuntu firewall)",
      "/etc/hosts",
      "/etc/resolv.conf",
      "/etc/iptables/rules.v4",
      "/proc/net/tcp (live connections)",
      "/var/log/apache2/access.log",
      "/var/log/nginx/access.log"
    ],
    format: "Text (various formats)",
    tools: ["ss", "netstat", "iptables -L", "ufw status", "tcpdump", "lsof -i"],
    evidence: [
      "Active and historical network connections",
      "Firewall rules (allow/deny)",
      "DNS resolver configuration changes",
      "Hosts file poisoning entries",
      "Web server access logs (source IPs, requests)",
      "Network service configurations"
    ],
    collection: {
      kape: "N/A (Linux artifact)",
      powershell: "N/A",
      cmd: "ss -tulpn > ./collected/connections.txt && cp /etc/hosts ./collected/ && iptables-save > ./collected/iptables.txt && cp /var/log/ufw.log ./collected/"
    },
    mitre: ["T1049", "T1562.004"],
    questions: [
      "What network connections are active?",
      "Were firewall rules modified?",
      "Was the hosts file tampered with?",
      "Were web servers used for C2 or data staging?"
    ],
    notes: "Use 'ss -tulpn' for listening sockets with PIDs. /proc/net/tcp provides raw socket data on live systems. Check for unexpected LISTEN ports and established connections to external IPs."
  },

  // ===================== macOS =====================
  {
    id: "macos-unified-log",
    name: "Unified Log (macOS)",
    category: "macOS",
    description: "Apple's Unified Logging System replaces traditional syslog. Records system, application, and user events with high granularity. Stored in a compressed binary format with structured metadata.",
    paths: [
      "/var/db/diagnostics/Persist/*.tracev3",
      "/var/db/diagnostics/Special/*.tracev3",
      "/var/db/diagnostics/Signpost/*.tracev3",
      "/var/db/uuidtext/"
    ],
    format: "Binary (tracev3 compressed format)",
    tools: ["log show (macOS CLI)", "Unified Log Parser (Mandiant)", "macos-UnifiedLogs (Crowdstrike)", "logarchive"],
    evidence: [
      "Process execution with full command lines",
      "Network connections and DNS queries",
      "File system operations",
      "User authentication events",
      "Application launch and quit events",
      "Bluetooth and WiFi connections"
    ],
    collection: {
      kape: "N/A (macOS artifact)",
      powershell: "N/A",
      cmd: "log collect --output ./collected/system_logs.logarchive && log show --style syslog --last 7d > ./collected/unified_log.txt"
    },
    mitre: ["T1070.002"],
    questions: [
      "What processes were executed?",
      "What network connections were made?",
      "When did the user authenticate?",
      "What applications were launched?"
    ],
    notes: "Unified logs have three persistence levels: memory (lost on reboot), persist (days-weeks), and special (long-term). Use 'log show --predicate' for filtered queries. 'log collect' creates a portable archive."
  },
  {
    id: "macos-plist",
    name: "Property Lists (plist)",
    category: "macOS",
    description: "macOS uses property list files extensively for application preferences, system configuration, launch agents/daemons, and persistence mechanisms. Available in XML, binary, and JSON formats.",
    paths: [
      "/Library/LaunchAgents/*.plist",
      "/Library/LaunchDaemons/*.plist",
      "~/Library/LaunchAgents/*.plist",
      "~/Library/Preferences/*.plist",
      "/System/Library/LaunchDaemons/*.plist"
    ],
    format: "XML, Binary plist, or JSON",
    tools: ["plutil", "defaults read", "PlistBuddy", "plistlib (Python)"],
    evidence: [
      "Launch agents and daemons (persistence)",
      "Program paths and arguments",
      "Run conditions (RunAtLoad, KeepAlive, StartInterval)",
      "Application preferences and history",
      "User account configurations"
    ],
    collection: {
      kape: "N/A (macOS artifact)",
      powershell: "N/A",
      cmd: "cp /Library/LaunchAgents/*.plist ./collected/ && cp /Library/LaunchDaemons/*.plist ./collected/ && cp ~/Library/LaunchAgents/*.plist ./collected/"
    },
    mitre: ["T1543.001", "T1543.004"],
    questions: [
      "Are there suspicious LaunchAgents or LaunchDaemons?",
      "Do any plist entries reference unusual paths?",
      "Are there hidden or recently created persistence plists?",
      "What programs are configured to run at load?"
    ],
    notes: "LaunchDaemons run as root, LaunchAgents run as the user. Key suspicious indicators: RunAtLoad=true with ProgramArguments pointing to /tmp or user directories. Use 'plutil -convert xml1' to read binary plists."
  },
  {
    id: "macos-fsevents",
    name: "FSEvents (File System Events)",
    category: "macOS",
    description: "macOS FSEvents logs record every file system change (creation, deletion, modification, rename) on every mounted volume. Stored in compressed binary files in .fseventsd directories. Provides months of file system history.",
    paths: [
      "/.fseventsd/*",
      "/System/Volumes/Data/.fseventsd/*"
    ],
    format: "Compressed binary (gzip with custom header)",
    tools: ["FSEventsParser (G-C Partners)", "mac_apt", "Crowdstrike AutoMacTC"],
    evidence: [
      "File and directory creation events",
      "File modifications and content changes",
      "File and directory deletions",
      "File renames and moves",
      "Symbolic link operations",
      "Mount/unmount events"
    ],
    collection: {
      kape: "N/A (macOS artifact)",
      powershell: "N/A",
      cmd: "cp -r /.fseventsd ./collected/fseventsd"
    },
    mitre: ["T1070.004"],
    questions: [
      "What files were created or modified in a time window?",
      "Were files deleted to cover tracks?",
      "What happened on removable media?",
      "Were application bundles modified?"
    ],
    notes: "FSEvents files are numbered sequentially and compressed. They can go back months depending on disk activity. Event IDs can be correlated across multiple volumes. .fseventsd/fseventsd-uuid marks a new event stream."
  },
  {
    id: "macos-quarantine",
    name: "Quarantine Events (macOS)",
    category: "macOS",
    description: "Similar to Windows Zone.Identifier, macOS marks downloaded files with quarantine extended attributes (com.apple.quarantine) and logs download events in a SQLite database. Records the source URL and downloading application.",
    paths: [
      "~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2 (SQLite)",
      "File extended attribute: com.apple.quarantine"
    ],
    format: "SQLite database + extended attributes",
    tools: ["sqlite3", "xattr", "mac_apt", "Crowdstrike AutoMacTC"],
    evidence: [
      "Downloaded file URLs",
      "Download timestamps",
      "Downloading application (browser, email client)",
      "Quarantine agent bundle ID",
      "Whether the file was opened despite the quarantine warning"
    ],
    collection: {
      kape: "N/A (macOS artifact)",
      powershell: "N/A",
      cmd: "cp ~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2 ./collected/ && xattr -l <file>"
    },
    mitre: ["T1553.005", "T1204"],
    questions: [
      "What files were downloaded and from where?",
      "What application was used for the download?",
      "Did the user bypass the Gatekeeper warning?",
      "When were suspicious files downloaded?"
    ],
    notes: "The QuarantineEventsV2 database persists download history even after files are deleted. Use: sqlite3 QuarantineEventsV2 'SELECT datetime(LSQuarantineTimeStamp+978307200,\"unixepoch\"), LSQuarantineDataURLString, LSQuarantineOriginURLString FROM LSQuarantineEvent ORDER BY LSQuarantineTimeStamp DESC'"
  },
  {
    id: "macos-tcc",
    name: "TCC Database (macOS)",
    category: "macOS",
    description: "Transparency, Consent, and Control (TCC) database tracks which applications have been granted access to protected resources like camera, microphone, screen recording, full disk access, and accessibility features.",
    paths: [
      "~/Library/Application Support/com.apple.TCC/TCC.db (user)",
      "/Library/Application Support/com.apple.TCC/TCC.db (system)"
    ],
    format: "SQLite database",
    tools: ["sqlite3", "tccutil", "mac_apt"],
    evidence: [
      "Applications with Full Disk Access",
      "Screen recording permissions",
      "Camera and microphone access grants",
      "Accessibility permissions (used by keyloggers)",
      "Permission grant timestamps",
      "Whether permissions were user-granted or programmatically set"
    ],
    collection: {
      kape: "N/A (macOS artifact)",
      powershell: "N/A",
      cmd: "cp ~/Library/Application\\ Support/com.apple.TCC/TCC.db ./collected/TCC_user.db && cp /Library/Application\\ Support/com.apple.TCC/TCC.db ./collected/TCC_system.db"
    },
    mitre: ["T1548", "T1056.001"],
    questions: [
      "What applications have Full Disk Access?",
      "Were accessibility permissions granted to unknown apps?",
      "Is screen recording enabled for suspicious applications?",
      "Were TCC permissions programmatically injected?"
    ],
    notes: "Malware often needs TCC permissions for keylogging (Accessibility) or screen capture (Screen Recording). TCC database manipulation has been used to bypass macOS security. Check for recently granted permissions to unsigned applications."
  },

  // ===================== USER ACTIVITY (additional) =====================
  {
    id: "rdp-bitmap-cache",
    name: "RDP Bitmap Cache",
    category: "User Activity",
    description: "Remote Desktop Protocol caches bitmap images of remote sessions locally. These cached tiles can be reassembled to reconstruct screenshots of what the user saw on the remote system, even after the session ends.",
    paths: [
      "C:\\Users\\<user>\\AppData\\Local\\Microsoft\\Terminal Server Client\\Cache\\bcache*.bmc",
      "C:\\Users\\<user>\\AppData\\Local\\Microsoft\\Terminal Server Client\\Cache\\cache*.bin"
    ],
    format: "Binary bitmap cache (BMC format)",
    tools: ["bmc-tools (ANSSI)", "RDP Bitmap Cache Parser", "BMCViewer"],
    evidence: [
      "Visual fragments of remote desktop sessions",
      "Screenshots of applications used on remote systems",
      "Text visible on remote screens (passwords, documents)",
      "Evidence of remote system interaction"
    ],
    collection: {
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target RDPCache",
      powershell: "Copy-Item 'C:\\Users\\*\\AppData\\Local\\Microsoft\\Terminal Server Client\\Cache\\*' -Destination .\\collected\\",
      cmd: "xcopy \"%USERPROFILE%\\AppData\\Local\\Microsoft\\Terminal Server Client\\Cache\" .\\collected\\ /s"
    },
    mitre: ["T1021.001"],
    questions: [
      "What was visible on the remote desktop during the session?",
      "Were sensitive documents or credentials visible?",
      "What applications were used on the remote system?",
      "Can screenshots be reconstructed from cache tiles?"
    ],
    notes: "Use ANSSI's bmc-tools to extract bitmap tiles from cache files. Tiles are 64x64 pixels and can be reassembled into partial screenshots. Cache persists across sessions and survives reboots."
  },
  {
    id: "activities-cache",
    name: "ActivitiesCache.db (Timeline)",
    category: "User Activity",
    description: "Windows Timeline (Activity History) stores a SQLite database of user activities including application usage, file access, browsing history, and cross-device activities synced via Microsoft account.",
    paths: [
      "C:\\Users\\<user>\\AppData\\Local\\ConnectedDevicesPlatform\\<account>\\ActivitiesCache.db"
    ],
    format: "SQLite database",
    tools: ["WxTCmd (Eric Zimmerman)", "DB Browser for SQLite", "ActivitiesCache Parser"],
    evidence: [
      "Application usage with timestamps",
      "Files and URLs accessed",
      "Activity duration and focus time",
      "Device name and platform (cross-device sync)",
      "Clipboard content synced across devices",
      "Application display text and descriptions"
    ],
    collection: {
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target ActivitiesCache",
      powershell: "Copy-Item 'C:\\Users\\*\\AppData\\Local\\ConnectedDevicesPlatform\\*\\ActivitiesCache.db' -Destination .\\collected\\",
      cmd: "for /d %u in (C:\\Users\\*) do xcopy \"%u\\AppData\\Local\\ConnectedDevicesPlatform\\*\\ActivitiesCache.db\" .\\collected\\ /s"
    },
    mitre: ["T1083", "T1005"],
    questions: [
      "What applications were used and when?",
      "What files were opened by the user?",
      "Was the account active on other devices?",
      "What was the user doing during a specific time window?"
    ],
    notes: "Timeline was introduced in Windows 10 1803. Even if the UI feature is disabled, the database may still be populated. Cross-device sync via Microsoft account can reveal activity on other machines."
  },
  {
    id: "clipboard-history",
    name: "Clipboard History",
    category: "User Activity",
    description: "Windows 10+ Clipboard History stores copied items (text, images, HTML) persistently. Can reveal passwords, commands, and sensitive data that was copied to the clipboard.",
    paths: [
      "C:\\Users\\<user>\\AppData\\Local\\Microsoft\\Windows\\Clipboard\\",
      "HKCU\\Software\\Microsoft\\Clipboard\\"
    ],
    format: "JSON files + Binary data",
    tools: ["ClipboardHistoryViewer", "PowerShell", "Manual JSON parsing"],
    evidence: [
      "Text copied to clipboard (including passwords)",
      "Images copied to clipboard",
      "HTML content copied from browsers",
      "Timestamps of copy operations",
      "Pinned clipboard items"
    ],
    collection: {
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target CloudStorage_All",
      powershell: "Get-Clipboard -Format Text; Copy-Item 'C:\\Users\\*\\AppData\\Local\\Microsoft\\Windows\\Clipboard\\*' -Destination .\\collected\\ -Recurse",
      cmd: "xcopy \"%USERPROFILE%\\AppData\\Local\\Microsoft\\Windows\\Clipboard\" .\\collected\\Clipboard /s /e"
    },
    mitre: ["T1115"],
    questions: [
      "Were passwords or credentials copied to clipboard?",
      "What text was recently copied?",
      "Were commands or scripts copied before execution?",
      "Is clipboard sync enabled across devices?"
    ],
    notes: "Clipboard History requires Win+V to enable. When enabled with cloud sync, clipboard content is shared across devices signed into the same Microsoft account. Check registry for EnableClipboardHistory and EnableCloudClipboard values."
  },

  // ===================== EVENT LOGS (additional) =====================
  {
    id: "defender-logs",
    name: "Windows Defender Logs",
    category: "Event Logs",
    description: "Microsoft Defender Antivirus logs record threat detections, scan results, real-time protection events, exclusions, and tamper protection status. Critical for understanding if malware was detected and what action was taken.",
    paths: [
      "C:\\Windows\\System32\\winevt\\Logs\\Microsoft-Windows-Windows Defender%4Operational.evtx",
      "C:\\ProgramData\\Microsoft\\Windows Defender\\Support\\MPLog-*.log",
      "C:\\ProgramData\\Microsoft\\Windows Defender\\Scans\\History\\"
    ],
    format: "EVTX (Event Log) + Text logs + Binary detection history",
    tools: ["Event Viewer", "EvtxExplorer", "Get-MpThreatDetection", "MPLogParser"],
    evidence: [
      "Threat detections with malware names and paths (Event 1116/1117)",
      "Real-time protection state changes (Event 5001/5004)",
      "Exclusions added (Event 5007) - often abused by attackers",
      "Tamper protection events",
      "Scan start/completion and results",
      "Definition update history"
    ],
    collection: {
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target WindowsDefender",
      powershell: "Get-MpThreatDetection | Format-List *; Copy-Item 'C:\\ProgramData\\Microsoft\\Windows Defender\\Support\\MPLog-*' -Destination .\\collected\\",
      cmd: "wevtutil epl \"Microsoft-Windows-Windows Defender/Operational\" .\\collected\\Defender.evtx"
    },
    mitre: ["T1562.001", "T1027"],
    questions: [
      "Were threats detected? What was the detection name?",
      "Was real-time protection disabled?",
      "Were exclusions added (attacker evasion)?",
      "Was tamper protection triggered?",
      "Did Defender quarantine or allow the threat?"
    ],
    notes: "Key Event IDs: 1116 (detection), 1117 (action taken), 5001 (RTP disabled), 5007 (config change/exclusion). Attackers commonly add exclusions via Set-MpPreference -ExclusionPath. Check MPLog files for detailed scan and detection data."
  },
  {
    id: "powershell-transcripts",
    name: "PowerShell Transcripts",
    category: "Event Logs",
    description: "PowerShell transcript logging records complete input/output of PowerShell sessions to text files. When enabled, provides a full record of all commands typed and output displayed, including timestamps and user context.",
    paths: [
      "C:\\Users\\<user>\\Documents\\PowerShell_transcript.*.txt (default)",
      "C:\\PSTranscripts\\*.txt (common custom location)",
      "Configured via: HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\Transcription"
    ],
    format: "Plain text (timestamped command/output log)",
    tools: ["Notepad", "PowerShell", "grep/findstr", "SIEM integration"],
    evidence: [
      "Complete command input and output",
      "Session start/stop timestamps",
      "User and machine context",
      "Working directory for each command",
      "Decoded versions of encoded commands"
    ],
    collection: {
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target PowerShellTranscripts",
      powershell: "Get-ChildItem 'C:\\Users\\*\\Documents\\PowerShell_transcript*' -Recurse | Copy-Item -Destination .\\collected\\",
      cmd: "dir /s /b C:\\Users\\*\\Documents\\PowerShell_transcript*.txt > .\\collected\\transcript_list.txt"
    },
    mitre: ["T1059.001"],
    questions: [
      "What PowerShell commands were executed?",
      "Were encoded commands decoded in transcripts?",
      "What was the output of reconnaissance commands?",
      "Were credentials or tokens visible in output?"
    ],
    notes: "Enable via GPO: Administrative Templates > Windows Components > PowerShell > Turn on PowerShell Transcription. Set OutputDirectory to a central share. Transcripts capture decoded commands even when -EncodedCommand is used."
  },
  {
    id: "group-policy-logs",
    name: "Group Policy Logs",
    category: "Event Logs",
    description: "Group Policy operational logs record policy application, changes, and errors. Can reveal GPO-based attacks, policy modifications for persistence, and lateral movement via Group Policy deployment.",
    paths: [
      "C:\\Windows\\System32\\winevt\\Logs\\Microsoft-Windows-GroupPolicy%4Operational.evtx",
      "C:\\Windows\\debug\\UserMode\\gpsvc.log",
      "C:\\Windows\\System32\\GroupPolicy\\",
      "\\\\<domain>\\SYSVOL\\<domain>\\Policies\\"
    ],
    format: "EVTX (Event Log) + Text debug logs",
    tools: ["Event Viewer", "gpresult", "DVCP (Domain Viewer for Computer Policies)"],
    evidence: [
      "GPO application and processing times",
      "Policy changes and new GPOs applied",
      "Failed policy applications (errors)",
      "Scheduled task deployment via GPO",
      "Software installation via GPO",
      "Logon/startup script execution via GPO"
    ],
    collection: {
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target GroupPolicy",
      powershell: "gpresult /H .\\collected\\gpresult.html; Copy-Item 'C:\\Windows\\System32\\GroupPolicy\\*' -Destination .\\collected\\GP\\ -Recurse",
      cmd: "gpresult /H .\\collected\\gpresult.html && wevtutil epl \"Microsoft-Windows-GroupPolicy/Operational\" .\\collected\\GroupPolicy.evtx"
    },
    mitre: ["T1484.001", "T1072"],
    questions: [
      "Were new GPOs applied recently?",
      "Were scripts or tasks deployed via GPO?",
      "Were GPO-based persistence mechanisms installed?",
      "Were policy changes made to weaken security?"
    ],
    notes: "GPO abuse is a powerful domain-wide attack. Check for: new scheduled tasks in GPO, startup scripts, software deployment, and security policy weakening (password policy, audit policy). SYSVOL contains the GPO templates."
  },

  // ===================== REGISTRY (additional) =====================
  {
    id: "credential-manager",
    name: "Credential Manager / DPAPI",
    category: "Registry",
    description: "Windows Credential Manager stores saved passwords for websites, network resources, and applications. Credentials are encrypted using DPAPI (Data Protection API) with keys derived from the user's password.",
    paths: [
      "C:\\Users\\<user>\\AppData\\Local\\Microsoft\\Credentials\\*",
      "C:\\Users\\<user>\\AppData\\Roaming\\Microsoft\\Credentials\\*",
      "C:\\Users\\<user>\\AppData\\Roaming\\Microsoft\\Protect\\<SID>\\* (DPAPI master keys)",
      "C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Microsoft\\Credentials\\*"
    ],
    format: "Binary (DPAPI-encrypted credential blobs)",
    tools: ["mimikatz (dpapi module)", "SharpDPAPI", "DPAPImk2john", "Credential File View (NirSoft)"],
    evidence: [
      "Saved passwords for websites and applications",
      "Network resource credentials (SMB, RDP)",
      "Windows Vault entries",
      "DPAPI master key metadata (creation dates, SIDs)",
      "Domain backup key usage (domain-wide decryption)"
    ],
    collection: {
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target DPAPI",
      powershell: "cmdkey /list; Copy-Item 'C:\\Users\\*\\AppData\\*\\Microsoft\\Credentials\\*' -Destination .\\collected\\ -Recurse",
      cmd: "cmdkey /list > .\\collected\\credentials.txt && dir /s C:\\Users\\*\\AppData\\*\\Microsoft\\Credentials\\"
    },
    mitre: ["T1555.004", "T1003.004"],
    questions: [
      "What credentials are stored in Credential Manager?",
      "Were DPAPI master keys accessed or exported?",
      "Was the domain backup key used to decrypt credentials?",
      "Were credentials harvested by an attacker?"
    ],
    notes: "Attackers use mimikatz 'dpapi::cred' to decrypt stored credentials if they have the user's password or DPAPI master key. Domain admins can decrypt any user's credentials using the domain DPAPI backup key."
  },

  // ===================== FILE SYSTEM (additional) =====================
  {
    id: "volume-shadow-copies",
    name: "Volume Shadow Copies (VSS)",
    category: "File System",
    description: "Volume Shadow Copy Service creates point-in-time snapshots of volumes. Shadows contain previous versions of files, registry hives, and system state. Attackers delete them; forensicators recover evidence from them.",
    paths: [
      "\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy<N>\\",
      "System Restore Points"
    ],
    format: "Copy-on-write volume snapshots",
    tools: ["vssadmin", "vshadow", "ShadowExplorer", "Arsenal Image Mounter"],
    evidence: [
      "Previous versions of files (before encryption/deletion)",
      "Registry hive snapshots (prior system state)",
      "Deleted files recoverable from shadow copies",
      "Event logs from before clearing",
      "Pre-attack system configuration"
    ],
    collection: {
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target VSS",
      powershell: "vssadmin list shadows; (Get-WmiObject Win32_ShadowCopy).DeviceObject | ForEach { cmd /c mklink /d C:\\VSS_$([guid]::NewGuid().ToString().Substring(0,8)) $_ }",
      cmd: "vssadmin list shadows"
    },
    mitre: ["T1490", "T1006"],
    questions: [
      "Are there shadow copies available?",
      "Were shadow copies deleted (ransomware indicator)?",
      "Can pre-attack file versions be recovered?",
      "Do shadow copies contain cleared event logs?"
    ],
    notes: "Ransomware commonly runs: vssadmin delete shadows /all /quiet. Check for Event ID 7036 (VSS service state) and process creation events for vssadmin.exe or wmic shadowcopy delete. Shadow copies can be mounted read-only for analysis."
  },
  {
    id: "pagefile",
    name: "pagefile.sys / hiberfil.sys",
    category: "File System",
    description: "The Windows page file (pagefile.sys) contains memory pages swapped to disk, and the hibernation file (hiberfil.sys) contains a compressed RAM dump from the last hibernation. Both can contain fragments of processes, passwords, and decrypted data.",
    paths: [
      "C:\\pagefile.sys",
      "C:\\hiberfil.sys",
      "C:\\swapfile.sys (UWP apps)"
    ],
    format: "Binary (raw memory pages / compressed RAM dump)",
    tools: ["Volatility (hibernation)", "strings", "bulk_extractor", "Hibernation Recon"],
    evidence: [
      "Process memory fragments swapped to disk",
      "Cleartext passwords and encryption keys",
      "Chat messages and email content",
      "URLs and web content",
      "Command line arguments from running processes",
      "Full RAM snapshot (hibernation file)"
    ],
    collection: {
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target Pagefile",
      powershell: "[Requires raw disk access - use FTK Imager]",
      cmd: "[Locked during runtime - acquire from forensic image or FTK Imager]"
    },
    mitre: ["T1005"],
    questions: [
      "Are there cleartext credentials in the page file?",
      "Can process memory be recovered?",
      "Does the hibernation file contain a usable RAM dump?",
      "Are there artifacts of deleted processes?"
    ],
    notes: "pagefile.sys is locked during runtime - must be acquired from a forensic image or via raw disk access. hiberfil.sys can be decompressed and analyzed with Volatility as a memory image. Use bulk_extractor for automated credential and artifact extraction."
  },

  // ===================== LINUX (additional) =====================
  {
    id: "auditd-logs",
    name: "Auditd Logs",
    category: "Linux",
    description: "The Linux Audit Framework (auditd) provides detailed kernel-level auditing of system calls, file access, authentication, and security-relevant events. Far more granular than syslog, it records who did what, when, and to which objects.",
    paths: [
      "/var/log/audit/audit.log",
      "/var/log/audit/audit.log.1",
      "/etc/audit/auditd.conf",
      "/etc/audit/rules.d/*.rules"
    ],
    format: "Key-value text format (one event per line)",
    tools: ["ausearch", "aureport", "auditctl", "go-audit", "laurel"],
    evidence: [
      "System call traces (execve, open, connect, etc.)",
      "File access and permission changes",
      "User authentication events",
      "Process execution with full arguments",
      "Network socket operations",
      "SELinux/AppArmor denials",
      "Privilege escalation attempts"
    ],
    collection: {
      kape: "N/A (Linux artifact)",
      powershell: "N/A",
      cmd: "cp /var/log/audit/audit.log* ./collected/ && auditctl -l > ./collected/audit_rules.txt && aureport --summary > ./collected/audit_summary.txt"
    },
    mitre: ["T1562.001", "T1059.004"],
    questions: [
      "What processes were executed (ausearch -sc execve)?",
      "Were sensitive files accessed?",
      "Were audit rules modified or disabled?",
      "Were there privilege escalation attempts?",
      "What network connections were made?"
    ],
    notes: "Key aureport commands: aureport -au (auth), aureport -x (executables), aureport -f (files), aureport --anomaly. Use ausearch -k <key> to filter by rule keys. Auditd can be configured to watch specific files, directories, and system calls."
  },
  {
    id: "docker-logs",
    name: "Docker / Container Logs",
    category: "Linux",
    description: "Docker daemon logs, container logs, and container metadata provide forensic evidence of containerized application activity, container creation/destruction, image pulls, and runtime behavior.",
    paths: [
      "/var/lib/docker/containers/<id>/<id>-json.log",
      "/var/lib/docker/image/",
      "/var/lib/docker/overlay2/",
      "/var/log/docker.log (or journalctl -u docker)"
    ],
    format: "JSON logs + Binary image layers + Overlay filesystem",
    tools: ["docker logs", "docker inspect", "docker history", "dive", "container-diff"],
    evidence: [
      "Container stdout/stderr output",
      "Container creation metadata (image, command, env vars)",
      "Image pull history and layer contents",
      "Network configuration and port mappings",
      "Volume mounts and data access",
      "Container start/stop/restart events"
    ],
    collection: {
      kape: "N/A (Linux artifact)",
      powershell: "N/A",
      cmd: "docker ps -a > ./collected/containers.txt && docker images > ./collected/images.txt && cp -r /var/lib/docker/containers/ ./collected/docker_containers/"
    },
    mitre: ["T1610", "T1612"],
    questions: [
      "What containers were running during the incident?",
      "Were containers created for cryptomining or C2?",
      "What images were pulled and from where?",
      "Were sensitive host paths mounted into containers?",
      "Were container escape techniques used?"
    ],
    notes: "Check for: privileged containers (--privileged), host network mode, sensitive mount points (/etc, /var/run/docker.sock), unusual images. Container escape indicators: nsenter, chroot, mount of host filesystem. Docker socket access = root on host."
  },

  // ===================== macOS (additional) =====================
  {
    id: "macos-spotlight",
    name: "Spotlight Metadata",
    category: "macOS",
    description: "Spotlight indexes file content and metadata for search. The Spotlight database contains file attributes, content snippets, and timestamps even for files that have been deleted, providing evidence of past file existence.",
    paths: [
      "/.Spotlight-V100/Store-V2/<UUID>/",
      "/System/Volumes/Data/.Spotlight-V100/",
      "Per-file: mdls <file> (extended attributes)"
    ],
    format: "Binary database (Spotlight store format)",
    tools: ["mdfind", "mdls", "spotlight_parser (mac_apt)", "Crowdstrike AutoMacTC"],
    evidence: [
      "File metadata (name, size, type, dates)",
      "Content snippets indexed from documents",
      "kMDItemWhereFroms (download source URL)",
      "kMDItemLastUsedDate (last opened)",
      "File existence proof (even after deletion)",
      "Application bundle information"
    ],
    collection: {
      kape: "N/A (macOS artifact)",
      powershell: "N/A",
      cmd: "mdfind 'kMDItemContentType == \"com.apple.application-bundle\"' > ./collected/apps.txt && mdls -name kMDItemWhereFroms -name kMDItemLastUsedDate <file>"
    },
    mitre: ["T1083", "T1005"],
    questions: [
      "What files existed on the system?",
      "Where were files downloaded from (kMDItemWhereFroms)?",
      "When was a file last opened?",
      "Are there records of deleted files in the Spotlight index?"
    ],
    notes: "kMDItemWhereFroms contains both the download URL and the referring page URL - similar to Windows Zone.Identifier. Use 'mdls' to query individual file metadata. Spotlight store persists indexed metadata after file deletion."
  },
  {
    id: "macos-safari",
    name: "Safari History & Downloads",
    category: "macOS",
    description: "Safari stores browsing history, downloads, bookmarks, and cached data in SQLite databases and plists. The downloads database includes file paths, download URLs, and whether files were opened.",
    paths: [
      "~/Library/Safari/History.db",
      "~/Library/Safari/Downloads.plist",
      "~/Library/Safari/Bookmarks.plist",
      "~/Library/Safari/LastSession.plist",
      "~/Library/Caches/com.apple.Safari/Cache.db"
    ],
    format: "SQLite database + Property lists",
    tools: ["sqlite3", "plutil", "mac_apt", "Crowdstrike AutoMacTC", "BrowsingHistoryView"],
    evidence: [
      "URLs visited with timestamps",
      "Page titles and visit counts",
      "Download URLs, file paths, and sizes",
      "Whether downloaded files were opened",
      "Bookmarked sites",
      "Last browsing session tabs"
    ],
    collection: {
      kape: "N/A (macOS artifact)",
      powershell: "N/A",
      cmd: "cp ~/Library/Safari/History.db ./collected/ && cp ~/Library/Safari/Downloads.plist ./collected/"
    },
    mitre: ["T1204", "T1189"],
    questions: [
      "What websites were visited?",
      "What files were downloaded and from where?",
      "Were downloaded files opened?",
      "What was the user's last browsing session?"
    ],
    notes: "Safari History.db query: SELECT h.visit_time + 978307200 as timestamp, i.url, h.title FROM history_visits h JOIN history_items i ON h.history_item = i.id ORDER BY h.visit_time DESC. visit_time uses Mac Absolute Time (seconds since 2001-01-01)."
  },
  {
    id: "macos-keychain",
    name: "Keychain",
    category: "macOS",
    description: "macOS Keychain stores passwords, certificates, encryption keys, and secure notes. Multiple keychains exist per user (login, local items, System). Analyzing keychain metadata reveals what credentials were stored and accessed.",
    paths: [
      "~/Library/Keychains/login.keychain-db",
      "~/Library/Keychains/<UUID>/keychain-2.db (local items)",
      "/Library/Keychains/System.keychain"
    ],
    format: "SQLite database (keychain-2.db) / Binary (legacy .keychain-db)",
    tools: ["security (macOS CLI)", "chainbreaker", "keychaindump", "KeychainParser"],
    evidence: [
      "Stored website and application passwords",
      "WiFi network credentials",
      "Certificate and key metadata",
      "Secure note contents",
      "Password creation and modification dates",
      "Access control lists (which apps can read which entries)"
    ],
    collection: {
      kape: "N/A (macOS artifact)",
      powershell: "N/A",
      cmd: "security dump-keychain -d login.keychain-db > ./collected/keychain_dump.txt 2>&1 && cp ~/Library/Keychains/login.keychain-db ./collected/"
    },
    mitre: ["T1555.001", "T1552.001"],
    questions: [
      "What credentials are stored in the keychain?",
      "Were keychain items recently added or modified?",
      "Which applications have access to specific passwords?",
      "Were keychain credentials dumped by an attacker?"
    ],
    notes: "The login keychain is unlocked when the user logs in. 'security dump-keychain -d' requires the keychain password or user interaction. chainbreaker can extract entries from an unlocked keychain or with the master key. Local Items keychain requires the user's password."
  },

  // ===================== EVENT LOGS (additional batch 2) =====================
  {
    id: "wer-logs",
    name: "Windows Error Reporting (WER)",
    category: "Event Logs",
    description: "WER captures crash reports and application fault data. Crash dumps from exploited applications or malware contain process memory at the time of the crash, potentially including injected code, decrypted payloads, and stack traces.",
    paths: [
      "C:\\ProgramData\\Microsoft\\Windows\\WER\\ReportArchive\\*",
      "C:\\ProgramData\\Microsoft\\Windows\\WER\\ReportQueue\\*",
      "C:\\Users\\<user>\\AppData\\Local\\Microsoft\\Windows\\WER\\ReportArchive\\*",
      "C:\\Users\\<user>\\AppData\\Local\\CrashDumps\\*.dmp"
    ],
    format: "WER report metadata (INI) + Minidump/Fulldump (.dmp)",
    tools: ["WinDbg", "WER Report Viewer", "Volatility (minidump)", "strings"],
    evidence: [
      "Crashing process name and path",
      "Exception code and faulting module",
      "Process memory at crash time (minidump)",
      "Application version and loaded modules",
      "Crash timestamp and frequency"
    ],
    collection: {
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target WER",
      powershell: "Copy-Item 'C:\\ProgramData\\Microsoft\\Windows\\WER\\ReportArchive\\*' -Destination .\\collected\\WER\\ -Recurse",
      cmd: "xcopy C:\\ProgramData\\Microsoft\\Windows\\WER\\ReportArchive .\\collected\\WER /s /e"
    },
    mitre: ["T1203", "T1055"],
    questions: [
      "Did an exploited application crash?",
      "Can injected code be recovered from crash dumps?",
      "What module caused the crash (exploitation indicator)?",
      "Are there repeated crashes suggesting exploitation attempts?"
    ],
    notes: "WER crash dumps may contain decrypted malware payloads, injected shellcode, or credentials that were in process memory. Report.wer files in ReportArchive contain metadata including the faulting module and exception code."
  },
  {
    id: "etw-traces",
    name: "ETW Traces",
    category: "Event Logs",
    description: "Event Tracing for Windows (ETW) is a high-performance kernel-level tracing facility. ETW traces capture detailed system events including network activity, file I/O, process creation, and registry access with nanosecond precision.",
    paths: [
      "C:\\Windows\\System32\\LogFiles\\WMI\\*.etl",
      "C:\\Windows\\System32\\WDI\\LogFiles\\*.etl",
      "C:\\ProgramData\\Microsoft\\Diagnosis\\ETLLogs\\*"
    ],
    format: "Binary (ETL - Event Trace Log)",
    tools: ["xperf", "tracerpt", "ETL Parser", "SilkETW", "EtwExplorer"],
    evidence: [
      "Network connections with timestamps",
      "DNS query resolution details",
      "Process creation with command lines",
      "File and registry operations",
      "Threat Intelligence provider events",
      "AMSI events (script content)"
    ],
    collection: {
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target ETW",
      powershell: "Copy-Item 'C:\\Windows\\System32\\LogFiles\\WMI\\*.etl' -Destination .\\collected\\ETW\\",
      cmd: "xcopy C:\\Windows\\System32\\LogFiles\\WMI\\*.etl .\\collected\\ETW\\"
    },
    mitre: ["T1562.006"],
    questions: [
      "What network connections were made?",
      "What DNS queries were resolved?",
      "Were ETW providers tampered with (evasion)?",
      "Can process activity be reconstructed from ETW?"
    ],
    notes: "Attackers may patch ETW to evade detection (T1562.006). Check for EtwEventWrite patches in ntdll.dll. SilkETW can be used to consume ETW events in real-time for threat detection."
  },
  {
    id: "applocker-logs",
    name: "AppLocker Logs",
    category: "Event Logs",
    description: "AppLocker application control logs record allowed and blocked application executions. Provides evidence of which executables, scripts, DLLs, and packaged apps were permitted or denied on the system.",
    paths: [
      "C:\\Windows\\System32\\winevt\\Logs\\Microsoft-Windows-AppLocker%4EXE and DLL.evtx",
      "C:\\Windows\\System32\\winevt\\Logs\\Microsoft-Windows-AppLocker%4MSI and Script.evtx",
      "C:\\Windows\\System32\\winevt\\Logs\\Microsoft-Windows-AppLocker%4Packaged app-Deployment.evtx"
    ],
    format: "EVTX (Event Log)",
    tools: ["Event Viewer", "Get-AppLockerPolicy", "EvtxExplorer"],
    evidence: [
      "Allowed executable runs (Event 8002)",
      "Blocked executable attempts (Event 8004)",
      "Script execution allows/blocks",
      "DLL loading events",
      "Policy audit and enforcement mode"
    ],
    collection: {
      kape: ".\\kape.exe --tsource C: --tdest .\\output --target AppLocker",
      powershell: "Get-WinEvent -LogName 'Microsoft-Windows-AppLocker/EXE and DLL' -MaxEvents 100 | Format-List *",
      cmd: "wevtutil epl \"Microsoft-Windows-AppLocker/EXE and DLL\" .\\collected\\AppLocker_ExeDll.evtx"
    },
    mitre: ["T1218", "T1059"],
    questions: [
      "Were unauthorized applications blocked?",
      "Were LOLBins used to bypass AppLocker?",
      "Is AppLocker in audit or enforcement mode?",
      "What scripts were allowed or denied?"
    ],
    notes: "Event 8002 = allowed, 8003 = would have been blocked (audit mode), 8004 = blocked. AppLocker can be bypassed via LOLBins (mshta, regsvr32, rundll32) unless rules are comprehensive. Check if AppLocker is in Audit vs Enforce mode."
  },

  // ===================== LINUX (additional batch 2) =====================
  {
    id: "selinux-apparmor",
    name: "SELinux / AppArmor Logs",
    category: "Linux",
    description: "Mandatory Access Control (MAC) frameworks that restrict process capabilities beyond traditional Unix permissions. Denial logs reveal processes attempting unauthorized operations, often indicating exploitation or misconfiguration.",
    paths: [
      "/var/log/audit/audit.log (SELinux denials via auditd)",
      "/var/log/syslog (AppArmor denials)",
      "/var/log/kern.log (AppArmor denials)",
      "/etc/selinux/config",
      "/etc/apparmor.d/*"
    ],
    format: "Syslog text / audit log key-value format",
    tools: ["ausearch -m avc", "sealert", "aa-status", "aa-logprof", "audit2why"],
    evidence: [
      "Access denials (AVC messages for SELinux)",
      "AppArmor DENIED operations",
      "Process context and target resource",
      "Policy mode (enforcing/permissive/complain)",
      "Profile violations by application"
    ],
    collection: {
      kape: "N/A (Linux artifact)",
      powershell: "N/A",
      cmd: "ausearch -m avc > ./collected/selinux_denials.txt 2>/dev/null; grep -i apparmor /var/log/syslog > ./collected/apparmor.txt 2>/dev/null; sestatus > ./collected/selinux_status.txt 2>/dev/null; aa-status > ./collected/apparmor_status.txt 2>/dev/null"
    },
    mitre: ["T1562.001", "T1068"],
    questions: [
      "Were there access denials indicating exploitation?",
      "Was SELinux/AppArmor disabled or set to permissive?",
      "What processes violated security policies?",
      "Were MAC policies modified by an attacker?"
    ],
    notes: "Check for 'setenforce 0' in bash history (disabling SELinux). AppArmor profiles in /etc/apparmor.d/ can be set to 'complain' mode (log but don't block). Both frameworks being disabled is a strong post-exploitation indicator."
  },

  // ===================== macOS (additional batch 2) =====================
  {
    id: "macos-launchctl",
    name: "launchctl Jobs",
    category: "macOS",
    description: "launchctl manages LaunchAgents and LaunchDaemons at runtime. Analyzing loaded jobs reveals active persistence mechanisms, their configuration, and runtime state. launchctl can also show dynamically registered services not visible on disk.",
    paths: [
      "launchctl list (runtime state)",
      "/Library/LaunchAgents/*.plist",
      "/Library/LaunchDaemons/*.plist",
      "~/Library/LaunchAgents/*.plist",
      "/System/Library/LaunchDaemons/*.plist"
    ],
    format: "Runtime service listing + plist files",
    tools: ["launchctl", "plutil", "KnockKnock (Objective-See)", "PersistenceSniper"],
    evidence: [
      "Currently loaded jobs and their PID",
      "Job labels and program paths",
      "Exit status codes (last run result)",
      "Dynamically registered services (not on disk)",
      "Disabled/overridden jobs"
    ],
    collection: {
      kape: "N/A (macOS artifact)",
      powershell: "N/A",
      cmd: "launchctl list > ./collected/launchctl_list.txt && launchctl dumpstate > ./collected/launchctl_state.txt 2>&1"
    },
    mitre: ["T1543.001", "T1543.004"],
    questions: [
      "What jobs are currently loaded?",
      "Are there suspicious labels or program paths?",
      "Are there dynamically registered services not on disk?",
      "What is the exit status of suspicious jobs?"
    ],
    notes: "launchctl dumpstate provides comprehensive service information. Compare loaded jobs against files on disk to find dynamically registered services. KnockKnock from Objective-See scans all persistence locations automatically."
  },
  {
    id: "macos-mrt",
    name: "MRT / XProtect Logs",
    category: "macOS",
    description: "Malware Removal Tool (MRT) and XProtect are Apple's built-in malware protection. XProtect scans downloaded files, while MRT periodically scans for and removes known malware. Logs reveal detection and remediation events.",
    paths: [
      "/var/log/system.log (MRT entries)",
      "/Library/Apple/System/Library/CoreServices/XProtect.bundle/",
      "/Library/Apple/System/Library/CoreServices/MRT.app/",
      "~/Library/Logs/DiagnosticReports/MRT_*.diag"
    ],
    format: "System log entries + diagnostic reports",
    tools: ["log show --predicate", "Console.app", "spctl", "syspolicyd"],
    evidence: [
      "Malware detections by XProtect",
      "MRT scan and remediation events",
      "XProtect signature version and updates",
      "Gatekeeper assessments (allowed/blocked apps)",
      "Notarization check results"
    ],
    collection: {
      kape: "N/A (macOS artifact)",
      powershell: "N/A",
      cmd: "log show --predicate 'subsystem == \"com.apple.xprotect\"' --last 30d > ./collected/xprotect.txt && spctl --assess --verbose <app_path>"
    },
    mitre: ["T1562.001", "T1553.001"],
    questions: [
      "Were malware detections logged by XProtect?",
      "Did MRT remove any malware?",
      "Were Gatekeeper checks bypassed?",
      "Is XProtect up to date with latest signatures?"
    ],
    notes: "XProtect YARA rules are in XProtect.bundle/Contents/Resources/XProtect.yara. Check for apps with quarantine attributes removed (xattr -d com.apple.quarantine). spctl --assess checks Gatekeeper status for an app."
  }
];

const CATEGORIES = [
  { id: "Execution", icon: "\u25B6", description: "Evidence of program execution" },
  { id: "File System", icon: "\uD83D\uDCC1", description: "NTFS structures and file metadata" },
  { id: "Registry", icon: "\uD83D\uDDC3", description: "Windows registry hives" },
  { id: "Event Logs", icon: "\uD83D\uDCCB", description: "Windows event log channels" },
  { id: "Network", icon: "\uD83C\uDF10", description: "Network activity and connections" },
  { id: "User Activity", icon: "\uD83D\uDC64", description: "User actions and file access" },
  { id: "Persistence", icon: "\uD83D\uDD12", description: "Autostart and persistence mechanisms" },
  { id: "Linux", icon: "\uD83D\uDC27", description: "Linux system forensic artifacts" },
  { id: "macOS", icon: "\uD83C\uDF4E", description: "macOS forensic artifacts and databases" }
];

const PLAYBOOKS = [
  {
    id: "ransomware",
    name: "Ransomware Investigation",
    icon: "\uD83D\uDD12",
    description: "Investigate a ransomware incident: identify initial access, lateral movement, encryption timeline, and data exfiltration.",
    steps: [
      { title: "Determine initial access vector", artifacts: ["security-events", "powershell-events", "prefetch", "browser-history"], description: "Check for phishing (email logs, browser downloads), exploit activity, or RDP brute force." },
      { title: "Identify malware execution", artifacts: ["prefetch", "amcache", "shimcache", "userassist", "bam-dam"], description: "Find evidence of ransomware binary execution, dropper scripts, and encoded PowerShell." },
      { title: "Check persistence mechanisms", artifacts: ["run-keys", "scheduled-tasks", "services", "wmi-subscriptions", "bits-jobs"], description: "Ransomware often installs persistence to survive reboots during encryption." },
      { title: "Analyze lateral movement", artifacts: ["security-events", "rdp-events", "network-profiles"], description: "Look for Event ID 4624 type 3/10, RDP connections, PsExec/SMB activity." },
      { title: "Determine encryption timeline", artifacts: ["usn-journal", "mft", "logfile"], description: "File system artifacts show mass file modifications during encryption." },
      { title: "Check for data exfiltration", artifacts: ["firewall-logs", "dns-cache", "browser-history", "srum"], description: "Many ransomware groups exfiltrate data before encryption (double extortion)." },
      { title: "Assess anti-forensic activity", artifacts: ["security-events", "system-events", "prefetch"], description: "Check for shadow copy deletion (vssadmin), log clearing, Prefetch wiping." },
      { title: "Check recovery options", artifacts: ["boot-config"], description: "Verify if recovery was disabled (bcdedit), check for remaining shadow copies." }
    ],
    mitre: ["T1486", "T1490", "T1059", "T1021", "T1048"]
  },
  {
    id: "lateral-movement",
    name: "Lateral Movement Analysis",
    icon: "\u2194\uFE0F",
    description: "Track attacker movement between systems using authentication logs, remote execution artifacts, and network connections.",
    steps: [
      { title: "Analyze authentication events", artifacts: ["security-events", "auth-log"], description: "Event ID 4624/4625 (Windows), auth.log/secure (Linux). Focus on Type 3 (network), Type 10 (RDP)." },
      { title: "Check remote desktop activity", artifacts: ["rdp-events", "bam-dam"], description: "RDP connection logs, bitmap cache, BAM entries for mstsc.exe." },
      { title: "Identify remote execution tools", artifacts: ["prefetch", "amcache", "shimcache", "security-events"], description: "Look for PsExec, WMIC, WinRM, PowerShell remoting artifacts." },
      { title: "Review network connections", artifacts: ["firewall-logs", "network-profiles", "dns-cache"], description: "Identify connections between internal systems, unusual ports." },
      { title: "Check credential access", artifacts: ["security-events", "sam-hive", "ntuser-dat"], description: "Event ID 4648 (explicit creds), 4672 (special privileges), SAM database access." },
      { title: "Analyze SSH activity (Linux)", artifacts: ["auth-log", "bash-history", "linux-persistence"], description: "SSH key usage, authorized_keys modifications, ssh/scp commands in history." },
      { title: "Check scheduled tasks and services", artifacts: ["scheduled-tasks", "services", "task-scheduler-events"], description: "Remote task creation and service installation are common lateral movement methods." }
    ],
    mitre: ["T1021", "T1021.001", "T1021.004", "T1047", "T1059.001", "T1570"]
  },
  {
    id: "data-exfiltration",
    name: "Data Exfiltration Investigation",
    icon: "\uD83D\uDCE4",
    description: "Investigate potential data theft: identify what data was accessed, how it was staged, and exfiltration channels used.",
    steps: [
      { title: "Identify accessed files", artifacts: ["shellbags", "jump-lists", "lnk-files", "ntuser-dat", "usn-journal"], description: "Shellbags, Jump Lists, and LNK files show which folders and files were accessed." },
      { title: "Check USB device history", artifacts: ["usb-devices"], description: "Review USB storage device connections: timestamps, device IDs, volume serials." },
      { title: "Analyze archive creation", artifacts: ["prefetch", "usn-journal", "mft"], description: "Look for 7z.exe, rar.exe, zip activity. Check USN Journal for .zip/.rar creation." },
      { title: "Review network transfers", artifacts: ["firewall-logs", "srum", "dns-cache"], description: "SRUM tracks bytes sent/received per application. Check for large outbound transfers." },
      { title: "Check cloud upload activity", artifacts: ["browser-history", "prefetch", "dns-cache"], description: "Look for cloud storage access (Drive, Dropbox, Mega), file sharing sites." },
      { title: "Analyze DNS for covert channels", artifacts: ["dns-cache", "sysmon-events"], description: "DNS tunneling uses high-volume TXT queries or long subdomain labels." },
      { title: "Check email exfiltration", artifacts: ["browser-history", "windows-search", "prefetch"], description: "Webmail access, Outlook activity, Windows Search index for email content." }
    ],
    mitre: ["T1041", "T1048", "T1052", "T1567", "T1071"]
  },
  {
    id: "credential-theft",
    name: "Credential Theft Investigation",
    icon: "\uD83D\uDD11",
    description: "Investigate credential harvesting: identify tools used, credentials accessed, and accounts compromised.",
    steps: [
      { title: "Check for credential dumping tools", artifacts: ["prefetch", "amcache", "shimcache", "sysmon-events"], description: "Look for mimikatz, procdump, comsvcs.dll, sekurlsa. Check Prefetch and Amcache." },
      { title: "Analyze LSASS access", artifacts: ["sysmon-events", "security-events"], description: "Sysmon Event ID 10 (ProcessAccess) targeting lsass.exe. Security Event 4656." },
      { title: "Check SAM/SYSTEM access", artifacts: ["sam-hive", "system-hive", "security-events"], description: "Direct SAM hive access, reg save commands, shadow copy extraction." },
      { title: "Review NTDS.dit access", artifacts: ["security-events", "system-events", "usn-journal"], description: "DCSync (Event 4662), ntdsutil, shadow copy of NTDS.dit." },
      { title: "Analyze Kerberos activity", artifacts: ["security-events"], description: "Event 4769 (TGS requests) for Kerberoasting, 4768 for AS-REP roasting." },
      { title: "Check cached credentials", artifacts: ["ntuser-dat", "security-events"], description: "Windows Credential Manager, cached domain logons, vault entries." },
      { title: "Review SSH keys (Linux/macOS)", artifacts: ["linux-persistence", "bash-history"], description: "Unauthorized keys in authorized_keys, ssh-keygen in history, .ssh directory changes." }
    ],
    mitre: ["T1003", "T1003.001", "T1003.002", "T1003.003", "T1558", "T1552"]
  },
  {
    id: "persistence-hunt",
    name: "Persistence Hunting",
    icon: "\uD83D\uDEE1\uFE0F",
    description: "Systematically hunt for persistence mechanisms across all common locations on Windows, Linux, and macOS.",
    steps: [
      { title: "Check registry autostart locations", artifacts: ["run-keys", "ntuser-dat", "software-hive"], description: "Run/RunOnce keys, Winlogon, Explorer Shell extensions, AppInit_DLLs." },
      { title: "Review scheduled tasks", artifacts: ["scheduled-tasks", "task-scheduler-events"], description: "Look for tasks with suspicious actions, encoded commands, or unusual schedules." },
      { title: "Analyze services", artifacts: ["services", "system-hive", "system-events"], description: "New service installations, modified service binaries, service failures." },
      { title: "Check WMI persistence", artifacts: ["wmi-subscriptions", "wmi-repository", "sysmon-events"], description: "Event subscriptions with CommandLineEventConsumer or ActiveScriptEventConsumer." },
      { title: "Review COM hijacking", artifacts: ["com-hijacking", "ntuser-dat"], description: "HKCU CLSID entries shadowing HKLM, InprocServer32 pointing to unusual paths." },
      { title: "Check BITS jobs and IFEO", artifacts: ["bits-jobs", "ifeo"], description: "BITS SetNotifyCmdLine persistence, IFEO Debugger hijacking." },
      { title: "Analyze startup folders", artifacts: ["startup-folders", "lnk-files"], description: "Files in per-user and all-users Startup folders." },
      { title: "Check Linux persistence", artifacts: ["crontab", "linux-persistence", "syslog"], description: "Cron jobs, systemd services, shell profiles, authorized_keys, ld.so.preload." },
      { title: "Check macOS persistence", artifacts: ["macos-plist", "macos-tcc"], description: "LaunchAgents, LaunchDaemons, Login Items, TCC permissions." }
    ],
    mitre: ["T1547", "T1053", "T1543", "T1546", "T1197", "T1574"]
  },
  {
    id: "malware-execution",
    name: "Malware Execution Analysis",
    icon: "\u2699\uFE0F",
    description: "Trace malware execution from delivery to payload: identify the binary, its behavior, and impact.",
    steps: [
      { title: "Identify the delivery method", artifacts: ["zone-identifier", "macos-quarantine", "browser-history", "security-events"], description: "Zone.Identifier shows download URL. Check email, browser downloads, USB." },
      { title: "Confirm execution", artifacts: ["prefetch", "amcache", "shimcache", "userassist", "bam-dam"], description: "Multiple execution artifacts provide corroboration and timeline." },
      { title: "Analyze process behavior", artifacts: ["sysmon-events", "powershell-events", "security-events"], description: "Sysmon Event 1 (create), 3 (network), 7 (image load), 11 (file create)." },
      { title: "Check file system impact", artifacts: ["usn-journal", "mft", "logfile", "thumbcache"], description: "Files created, modified, or deleted by the malware." },
      { title: "Review network activity", artifacts: ["firewall-logs", "dns-cache", "srum", "network-profiles"], description: "C2 connections, DNS queries, data transfer volumes." },
      { title: "Identify persistence installed", artifacts: ["run-keys", "scheduled-tasks", "services", "wmi-subscriptions", "bits-jobs"], description: "What persistence mechanisms did the malware install?" },
      { title: "Check for defense evasion", artifacts: ["sysmon-events", "security-events", "prefetch"], description: "Log clearing, timestomping, disabling security tools, process injection." },
      { title: "Search for related artifacts", artifacts: ["windows-search", "recycle-bin", "sccm-logs"], description: "Deleted files in Recycle Bin, indexed content, deployment logs." }
    ],
    mitre: ["T1204", "T1059", "T1055", "T1562", "T1070"]
  },
  {
    id: "account-compromise",
    name: "Account Compromise Investigation",
    icon: "\uD83D\uDC64",
    description: "Investigate compromised user accounts: determine scope, timeline, and actions taken with stolen credentials.",
    steps: [
      { title: "Analyze login activity", artifacts: ["security-events", "auth-log", "rdp-events"], description: "Event 4624/4625 for login patterns, source IPs, login types. Check for impossible travel." },
      { title: "Review failed login attempts", artifacts: ["security-events", "auth-log"], description: "Event 4625 for brute force patterns. Check lockout events (4740)." },
      { title: "Check privilege escalation", artifacts: ["security-events", "sysmon-events"], description: "Event 4672 (special privileges), 4648 (explicit credentials), UAC bypass indicators." },
      { title: "Identify actions performed", artifacts: ["powershell-events", "bash-history", "prefetch", "userassist"], description: "What commands and programs were run under the compromised account?" },
      { title: "Review file access", artifacts: ["shellbags", "jump-lists", "lnk-files", "ntuser-dat"], description: "What files and folders were accessed? Check for data staging." },
      { title: "Check for new accounts", artifacts: ["security-events", "sam-hive", "auth-log"], description: "Event 4720 (account created), 4728/4732 (group membership). New Linux users." },
      { title: "Analyze email/cloud access", artifacts: ["browser-history", "dns-cache"], description: "Webmail access, cloud console logins, OAuth token usage." }
    ],
    mitre: ["T1078", "T1110", "T1136", "T1098"]
  },
  {
    id: "insider-threat",
    name: "Insider Threat Investigation",
    icon: "\uD83D\uDC64",
    description: "Investigate potential insider threats: data theft by employees, unauthorized access, policy violations, and evidence of pre-resignation data staging.",
    steps: [
      { title: "Review file access patterns", artifacts: ["shellbags", "jump-lists", "lnk-files", "usn-journal"], description: "Identify access to sensitive directories, unusual file browsing patterns, and after-hours activity." },
      { title: "Check USB device usage", artifacts: ["usb-devices", "security-events"], description: "USB storage connections: when, what device, what volume serial. Check for large data copies." },
      { title: "Analyze data staging", artifacts: ["usn-journal", "mft", "recycle-bin", "prefetch"], description: "Look for creation of archives (zip/rar/7z), files moved to USB paths, or staging directories." },
      { title: "Check cloud uploads", artifacts: ["browser-history", "dns-cache", "srum", "activities-cache"], description: "Personal cloud storage access (Google Drive, Dropbox, personal email), file sharing sites." },
      { title: "Review print activity", artifacts: ["security-events", "print-spooler", "prefetch"], description: "Check print spooler logs for printing of sensitive documents." },
      { title: "Analyze email activity", artifacts: ["browser-history", "windows-search", "prefetch"], description: "Forwarding corporate email to personal accounts, large attachment sends." },
      { title: "Check clipboard and screenshots", artifacts: ["clipboard-history", "activities-cache", "rdp-bitmap-cache"], description: "Clipboard history for copied data, screenshot tools usage, RDP to personal systems." },
      { title: "Timeline reconstruction", artifacts: ["bam-dam", "userassist", "prefetch", "security-events"], description: "Build a timeline of user activity in the days before departure." }
    ],
    mitre: ["T1052", "T1567", "T1074", "T1005", "T1115"]
  },
  {
    id: "supply-chain",
    name: "Supply Chain Attack Investigation",
    icon: "\u26D3\uFE0F",
    description: "Investigate compromised software supply chains: identify trojanized updates, compromised build systems, malicious dependencies, and backdoored software.",
    steps: [
      { title: "Identify the compromised software", artifacts: ["amcache", "shimcache", "prefetch", "sccm-logs"], description: "Find the trojanized application via execution artifacts. Check SCCM for deployment records." },
      { title: "Verify software integrity", artifacts: ["zone-identifier", "macos-quarantine"], description: "Check download sources, digital signatures, and file hashes against known-good versions." },
      { title: "Analyze post-install activity", artifacts: ["sysmon-events", "powershell-events", "prefetch"], description: "Look for unexpected child processes, network connections, or file drops after installation." },
      { title: "Check persistence installed", artifacts: ["run-keys", "scheduled-tasks", "services", "wmi-subscriptions"], description: "Supply chain implants often install secondary persistence after initial execution." },
      { title: "Review network C2 activity", artifacts: ["firewall-logs", "dns-cache", "srum", "network-profiles"], description: "Identify C2 domains, beaconing patterns, and data exfiltration from the backdoor." },
      { title: "Determine blast radius", artifacts: ["sccm-logs", "group-policy-logs", "security-events"], description: "How many systems received the compromised update? Check deployment logs." },
      { title: "Analyze package managers (Linux)", artifacts: ["bash-history", "syslog", "auditd-logs"], description: "Check pip/npm/gem install history, modified packages, typosquatting indicators." }
    ],
    mitre: ["T1195", "T1195.001", "T1195.002", "T1072"]
  },
  {
    id: "webshell",
    name: "Web Shell Detection",
    icon: "\uD83D\uDD77\uFE0F",
    description: "Detect and investigate web shells: identify uploaded web shells, their capabilities, commands executed, and lateral movement from web servers.",
    steps: [
      { title: "Check web server access logs", artifacts: ["linux-network"], description: "Analyze access logs for POST requests to unusual files, long query strings, encoded payloads." },
      { title: "Find web shell files", artifacts: ["usn-journal", "mft", "macos-fsevents"], description: "Look for recently created/modified files in web directories: .aspx, .php, .jsp, .jspx files." },
      { title: "Analyze web server process activity", artifacts: ["sysmon-events", "auditd-logs", "prefetch"], description: "w3wp.exe/httpd/nginx spawning cmd.exe, powershell.exe, or /bin/sh is a strong web shell indicator." },
      { title: "Review executed commands", artifacts: ["powershell-events", "bash-history", "security-events"], description: "What commands were executed through the web shell? Check for whoami, ipconfig, net user." },
      { title: "Check for data access", artifacts: ["shellbags", "usn-journal", "auditd-logs"], description: "What files were accessed or exfiltrated via the web shell?" },
      { title: "Identify lateral movement", artifacts: ["security-events", "auth-log", "rdp-events"], description: "Did the attacker pivot from the web server to internal systems?" },
      { title: "Check for persistence", artifacts: ["scheduled-tasks", "crontab", "services", "linux-persistence"], description: "Web shell operators often install secondary persistence beyond the web shell itself." }
    ],
    mitre: ["T1505.003", "T1059", "T1190"]
  },
  {
    id: "phishing",
    name: "Phishing Analysis",
    icon: "\uD83C\uDFA3",
    description: "Investigate phishing attacks: trace the email delivery, user interaction, payload execution, and post-compromise activity.",
    steps: [
      { title: "Identify the phishing email/link", artifacts: ["browser-history", "zone-identifier", "macos-quarantine"], description: "Find the download source URL in Zone.Identifier or Quarantine events. Check browser history for the phishing page." },
      { title: "Analyze the payload", artifacts: ["prefetch", "amcache", "usn-journal", "defender-logs"], description: "What file was downloaded? Was it executed? Did Defender detect it? Check for macro-enabled docs, scripts, executables." },
      { title: "Check credential harvesting", artifacts: ["browser-history", "security-events", "credential-manager"], description: "Was it a credential phishing page? Check for subsequent unauthorized logins from new IPs." },
      { title: "Trace macro/script execution", artifacts: ["powershell-events", "sysmon-events", "prefetch"], description: "If a document was opened, check for macro execution: WINWORD.EXE spawning powershell.exe or cmd.exe." },
      { title: "Identify downloaded payloads", artifacts: ["prefetch", "usn-journal", "dns-cache"], description: "Macros often download second-stage payloads. Check DNS, Prefetch for curl/wget/certutil/bitsadmin." },
      { title: "Check post-compromise activity", artifacts: ["security-events", "run-keys", "scheduled-tasks"], description: "What did the attacker do after initial access? Check for persistence and lateral movement." },
      { title: "Determine scope", artifacts: ["security-events", "auth-log"], description: "Were other users targeted? Check for the same source/URLs across multiple accounts." }
    ],
    mitre: ["T1566", "T1566.001", "T1566.002", "T1204"]
  },
  {
    id: "lolbins",
    name: "Living-off-the-Land (LOLBins)",
    icon: "\uD83E\uDEDB",
    description: "Detect abuse of legitimate system binaries (LOLBins) for execution, download, persistence, and defense evasion without dropping custom malware.",
    steps: [
      { title: "Check common LOLBin execution", artifacts: ["prefetch", "amcache", "shimcache", "bam-dam"], description: "Look for execution of: certutil, bitsadmin, mshta, regsvr32, rundll32, cmstp, msiexec, wmic, forfiles, pcalua." },
      { title: "Analyze PowerShell abuse", artifacts: ["powershell-events", "powershell-transcripts", "sysmon-events"], description: "Encoded commands (-enc), download cradles (IEX/Invoke-Expression), AMSI bypass attempts." },
      { title: "Check download activity via LOLBins", artifacts: ["prefetch", "sysmon-events", "dns-cache"], description: "certutil -urlcache, bitsadmin /transfer, Invoke-WebRequest, curl, wget usage." },
      { title: "Review script host abuse", artifacts: ["prefetch", "sysmon-events", "usn-journal"], description: "wscript.exe/cscript.exe running .vbs/.js files, mshta.exe running .hta files." },
      { title: "Check DLL side-loading", artifacts: ["sysmon-events", "amcache", "shimcache"], description: "Legitimate executables loading malicious DLLs from non-standard paths." },
      { title: "Analyze WMIC and WinRM", artifacts: ["sysmon-events", "security-events", "prefetch"], description: "wmic process call create, winrs commands, WinRM connections for remote execution." },
      { title: "Check scheduled task abuse", artifacts: ["scheduled-tasks", "task-scheduler-events", "sysmon-events"], description: "schtasks.exe creating tasks with LOLBin actions: mshta, rundll32, regsvr32 as task actions." },
      { title: "Review Linux LOLBins", artifacts: ["bash-history", "auditd-logs", "syslog"], description: "curl|bash, python -c, perl -e, socat, ncat, openssl s_client for data exfiltration or reverse shells." }
    ],
    mitre: ["T1218", "T1216", "T1059", "T1197", "T1574.002"]
  },
  {
    id: "cryptomining",
    name: "Cryptomining Detection",
    icon: "\u26CF\uFE0F",
    description: "Detect unauthorized cryptocurrency mining: identify mining processes, pool connections, resource abuse, and persistence mechanisms used by cryptominers.",
    steps: [
      { title: "Identify high CPU/GPU processes", artifacts: ["srum", "prefetch", "bam-dam", "sysmon-events"], description: "SRUM tracks CPU/network per application. Look for sustained high CPU from unknown processes." },
      { title: "Check for mining pool connections", artifacts: ["firewall-logs", "dns-cache", "sysmon-events"], description: "DNS queries and connections to known mining pools (pool.minexmr.com, nanopool.org, etc.)." },
      { title: "Analyze mining software execution", artifacts: ["prefetch", "amcache", "shimcache", "auditd-logs"], description: "Look for xmrig, ccminer, cgminer, NBMiner, or renamed mining binaries." },
      { title: "Check for containerized miners", artifacts: ["docker-logs", "syslog"], description: "Docker containers running mining images, unauthorized container creation." },
      { title: "Review persistence mechanisms", artifacts: ["scheduled-tasks", "crontab", "services", "linux-persistence"], description: "Mining persistence via scheduled tasks, cron jobs, or systemd services." },
      { title: "Check for browser-based mining", artifacts: ["browser-history", "sysmon-events", "dns-cache"], description: "WebSocket connections to mining proxies, Coinhive-style browser miners." }
    ],
    mitre: ["T1496", "T1053", "T1543"]
  },
  {
    id: "dc-compromise",
    name: "Domain Controller Compromise",
    icon: "\uD83C\uDFE6",
    description: "Investigate compromise of Active Directory domain controllers: DCSync, NTDS.dit theft, Golden/Silver ticket attacks, and AD persistence mechanisms.",
    steps: [
      { title: "Check for DCSync activity", artifacts: ["security-events"], description: "Event ID 4662: replication rights (DS-Replication-Get-Changes) used by non-DC accounts." },
      { title: "Analyze NTDS.dit access", artifacts: ["security-events", "usn-journal", "volume-shadow-copies"], description: "Shadow copy creation targeting NTDS.dit, ntdsutil usage, volume shadow copy of System32." },
      { title: "Check for Golden/Silver tickets", artifacts: ["security-events"], description: "Event 4769 with unusual encryption types, TGT requests for non-existent accounts." },
      { title: "Review Group Policy modifications", artifacts: ["group-policy-logs", "usn-journal"], description: "Unauthorized GPO changes for mass deployment of malware or credential harvesting." },
      { title: "Analyze AdminSDHolder tampering", artifacts: ["security-events", "system-hive"], description: "ACL changes on AdminSDHolder, granting persistence via SDProp propagation." },
      { title: "Check DCShadow indicators", artifacts: ["security-events", "sysmon-events", "dns-cache"], description: "Rogue DC registration, SPN registration for directory replication services." },
      { title: "Review Skeleton Key / SSP", artifacts: ["security-events", "sysmon-events", "system-hive"], description: "DLL loaded into LSASS for master password, Security Package registry modifications." }
    ],
    mitre: ["T1003.006", "T1558.001", "T1484.001", "T1207"]
  },
  {
    id: "cloud-takeover",
    name: "Cloud Account Takeover",
    icon: "\u2601\uFE0F",
    description: "Investigate cloud account compromise: OAuth token theft, unauthorized API access, cloud resource abuse, and cloud-to-on-premises pivoting.",
    steps: [
      { title: "Identify initial access method", artifacts: ["browser-history", "security-events", "auth-log"], description: "Phishing, token theft, password spray, or compromised SSO. Check login sources and IPs." },
      { title: "Review OAuth/token activity", artifacts: ["security-events", "browser-history"], description: "Illicit consent grants, OAuth app registrations, token refresh anomalies." },
      { title: "Check cloud API access", artifacts: ["sysmon-events", "dns-cache", "firewall-logs"], description: "Azure/AWS/GCP API calls, CLI tool usage (az, aws, gcloud), SDK connections." },
      { title: "Analyze email/data access", artifacts: ["browser-history", "dns-cache", "srum"], description: "Email forwarding rules, mailbox exports, SharePoint/OneDrive bulk downloads." },
      { title: "Check cloud resource abuse", artifacts: ["dns-cache", "firewall-logs"], description: "New VMs for cryptomining, storage accounts for staging, functions for C2." },
      { title: "Review on-premises pivoting", artifacts: ["security-events", "auth-log", "rdp-events"], description: "Azure AD Connect abuse, cloud-to-on-prem lateral movement via tokens." }
    ],
    mitre: ["T1078.004", "T1550.001", "T1098.003"]
  },
  {
    id: "rootkit",
    name: "Rootkit Investigation",
    icon: "\uD83D\uDC1B",
    description: "Detect and investigate rootkits: kernel-level hooks, hidden processes/files, bootkit indicators, and driver-based persistence.",
    steps: [
      { title: "Check for hidden processes", artifacts: ["sysmon-events", "etw-traces", "auditd-logs"], description: "Compare process listings from different sources. Cross-reference with /proc (Linux) or PsActiveProcessHead (Windows)." },
      { title: "Analyze loaded drivers/modules", artifacts: ["system-hive", "sysmon-events", "syslog"], description: "Unsigned kernel drivers, recently loaded modules, suspicious driver paths." },
      { title: "Check boot configuration", artifacts: ["boot-config", "system-hive"], description: "Boot configuration modifications, test signing enabled, early-launch drivers." },
      { title: "Scan for file system hiding", artifacts: ["mft", "usn-journal", "macos-fsevents"], description: "Compare MFT entries against directory listings to find hidden files." },
      { title: "Analyze hook detection", artifacts: ["sysmon-events", "etw-traces"], description: "SSDT hooks, IDT hooks, IRP hooks, inline function patches in ntoskrnl or hal.dll." },
      { title: "Check for LD_PRELOAD/DYLD injection", artifacts: ["linux-persistence", "syslog", "macos-plist"], description: "ld.so.preload entries, LD_PRELOAD env vars, DYLD_INSERT_LIBRARIES on macOS." },
      { title: "Run integrity checks", artifacts: ["defender-logs", "macos-mrt"], description: "Defender detections, MRT results, compare system binaries against known-good hashes." }
    ],
    mitre: ["T1014", "T1542", "T1547.006", "T1574.006"]
  },
  {
    id: "bec",
    name: "Business Email Compromise",
    icon: "\uD83D\uDCE7",
    description: "Investigate BEC attacks: email account takeover, inbox rule manipulation, impersonation, and financial fraud via compromised business email.",
    steps: [
      { title: "Identify account compromise", artifacts: ["security-events", "auth-log", "browser-history"], description: "Unusual login locations/times, impossible travel, new device registrations." },
      { title: "Check email forwarding rules", artifacts: ["browser-history", "dns-cache"], description: "Auto-forwarding to external addresses, inbox rules hiding emails, delegated access." },
      { title: "Analyze impersonation activity", artifacts: ["browser-history", "dns-cache", "srum"], description: "Emails sent impersonating executives, modified display names, reply-to changes." },
      { title: "Review financial requests", artifacts: ["browser-history", "windows-search"], description: "Wire transfer instructions, invoice modifications, payment redirection emails." },
      { title: "Check credential harvesting", artifacts: ["credential-manager", "browser-history", "zone-identifier"], description: "Phishing pages visited, credentials stored, MFA bypass indicators." },
      { title: "Determine data exposure", artifacts: ["browser-history", "srum", "activities-cache"], description: "What emails/attachments were accessed? Were contacts exported?" }
    ],
    mitre: ["T1114", "T1114.003", "T1078", "T1566"]
  }
];

const CORRELATIONS = [
  { name: "Execution Proof", description: "Corroborate program execution with multiple sources", artifacts: ["prefetch", "amcache", "shimcache", "userassist", "bam-dam", "srum"] },
  { name: "File Download", description: "Trace a file download from source to disk", artifacts: ["browser-history", "zone-identifier", "macos-quarantine", "dns-cache", "usn-journal"] },
  { name: "Lateral Movement", description: "Track attacker movement between systems", artifacts: ["security-events", "auth-log", "rdp-events", "rdp-bitmap-cache", "firewall-logs"] },
  { name: "Persistence", description: "Cross-reference persistence mechanisms", artifacts: ["run-keys", "scheduled-tasks", "services", "wmi-subscriptions", "crontab", "macos-plist"] },
  { name: "Data Staging & Exfil", description: "Track data collection and exfiltration", artifacts: ["usn-journal", "shellbags", "usb-devices", "srum", "clipboard-history"] },
  { name: "User Activity Timeline", description: "Reconstruct what a user did", artifacts: ["userassist", "shellbags", "jump-lists", "lnk-files", "activities-cache", "bam-dam"] },
  { name: "Credential Access", description: "Detect credential theft activity", artifacts: ["security-events", "sysmon-events", "sam-hive", "credential-manager"] },
  { name: "Defense Evasion", description: "Identify attempts to hide tracks", artifacts: ["security-events", "defender-logs", "etw-traces", "applocker-logs", "selinux-apparmor"] }
];

const GUIDES = [
  {
    id: "memory-analysis",
    name: "Memory Analysis",
    icon: "\uD83E\uDDE0",
    sections: [
      { title: "Acquisition", content: "Acquire memory using tools like WinPmem, DumpIt, FTK Imager, or LiME (Linux). For virtual machines, suspend the VM and collect the .vmem file. Always acquire memory before shutting down - volatile data is lost on power off." },
      { title: "Process Analysis", content: "Use Volatility 3: vol -f memory.dmp windows.pslist (process list), windows.pstree (tree view), windows.cmdline (command lines). Look for: processes with no parent, unusual parent-child relationships (winword.exe > powershell.exe), processes running from temp directories." },
      { title: "Network Connections", content: "vol -f memory.dmp windows.netscan - lists active and recently closed connections. Cross-reference with process list to identify which processes had network activity. Look for connections to known-bad IPs or unusual ports." },
      { title: "Code Injection Detection", content: "vol -f memory.dmp windows.malfind - finds injected code in process memory (MZ headers in VADs without file backing). Also check: windows.hollowprocesses, windows.vadinfo for suspicious memory regions with PAGE_EXECUTE_READWRITE." },
      { title: "Key Artifacts", content: "Registry hives: vol windows.registry.hivelist. DLLs: vol windows.dlllist. Handles: vol windows.handles. Clipboard: vol windows.clipboard. Strings from suspicious processes: vol windows.strings --pid <pid>." }
    ]
  },
  {
    id: "timeline-forensics",
    name: "Timeline Analysis",
    icon: "\u23F0",
    sections: [
      { title: "Super Timeline Creation", content: "Use Plaso (log2timeline) to create a super timeline from a forensic image: log2timeline.py timeline.plaso /path/to/image. Then filter with psort: psort.py -o l2tcsv timeline.plaso 'date > \"2024-01-01\" AND date < \"2024-01-31\"' > timeline.csv" },
      { title: "Key Sources", content: "NTFS timestamps ($MFT, $UsnJrnl, $LogFile), Windows Event Logs, Prefetch, Registry (last write timestamps), browser history, Shellbags, Jump Lists, LNK files. Linux: file timestamps, auth.log, syslog, bash_history." },
      { title: "Timestamp Analysis", content: "NTFS stores 4 timestamps per file: Created, Modified, Accessed, Entry Modified (MACE). Timestomping typically modifies Created/Modified but not Entry Modified ($MFT). Compare $SI timestamps vs $FN timestamps to detect timestomping." },
      { title: "Pivot Points", content: "Start from a known-bad indicator (IP, file hash, process name) and pivot outward in time. Build the timeline bidirectionally: what happened before (initial access) and after (lateral movement, persistence, exfiltration)." },
      { title: "Tools", content: "Plaso/log2timeline (super timeline), Timeline Explorer (Eric Zimmerman), AXIOM Timeline, Autopsy Timeline. For quick analysis: MFTECmd + Timeline Explorer, or fls + mactime from Sleuth Kit." }
    ]
  },
  {
    id: "disk-imaging",
    name: "Disk Imaging & Acquisition",
    icon: "\uD83D\uDCBE",
    sections: [
      { title: "Imaging Principles", content: "Always use write blockers. Create a forensic image (bit-for-bit copy), not a logical copy. Calculate hashes before and after imaging (MD5 + SHA256). Document chain of custody. Never work on the original evidence." },
      { title: "Windows Imaging", content: "FTK Imager (GUI, free): File > Create Disk Image > Physical Drive. Supports E01 (EnCase), AFF4, raw/dd. Arsenal Image Mounter can mount forensic images as read-only volumes. Use KAPE for targeted triage collection." },
      { title: "Linux Imaging", content: "dd: dd if=/dev/sda of=/path/to/image.dd bs=4M status=progress. dc3dd: adds hashing and logging. ewfacquire: creates E01 format. Always image the block device (/dev/sda), not a partition. Use lsblk to verify target." },
      { title: "Memory Acquisition", content: "Windows: WinPmem, DumpIt, Belkasoft RAM Capturer. Linux: LiME (Loadable Kernel Module). macOS: osxpmem. VMs: suspend and collect .vmem/.vmss (VMware) or .sav (Hyper-V)." },
      { title: "Remote & Cloud", content: "KAPE for remote triage via network share. Velociraptor for enterprise-scale collection. Cloud: AWS EBS snapshots, Azure disk snapshots, GCP disk clone. Container forensics: docker export, ctr snapshot." }
    ]
  },
  {
    id: "log-analysis",
    name: "Log Analysis Techniques",
    icon: "\uD83D\uDCCA",
    sections: [
      { title: "Windows Event Log Analysis", content: "Key logs: Security.evtx (4624/4625 logon, 4688 process creation, 4720 account created), System.evtx (7045 service install), PowerShell/Operational (4104 script blocks). Tools: EvtxExplorer, Hayabusa, Chainsaw, DeepBlueCLI." },
      { title: "Linux Log Analysis", content: "auth.log: SSH logins, sudo usage, su commands. syslog/messages: service events, kernel messages. audit.log: syscall tracing, file access. Use: journalctl for systemd, ausearch/aureport for auditd, grep/awk for text parsing." },
      { title: "Log Correlation", content: "Correlate across sources: Event 4624 (logon) + Event 4688 (process) + Sysmon Event 1 (create) gives: who logged in, what they ran, and what it did. Use timestamp alignment and account name as correlation keys." },
      { title: "Sigma Rules", content: "Sigma provides vendor-agnostic detection rules for log analysis. Convert to SIEM queries with sigmac. Hayabusa and Chainsaw apply Sigma rules directly against EVTX files for offline analysis." },
      { title: "Anti-Forensics Detection", content: "Check for: Event 1102 (audit log cleared), time gaps in logs, missing expected log entries, service stop events for logging services, Sysmon uninstall. Compare log sizes against expected retention." }
    ]
  }
];
