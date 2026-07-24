# PortSpy

```
       .oXXXXXXXXXXXXXXXXXXo.
     .oXXXXX/XXXXXXXX\XXXXXXXo.
    /XXXXXX-\XXXXXXXX/-XXXXXXXx\
   dXXXXXX/XX\XXXXXX/XX\XXXXXXXXb
  XXXXXXXXXXXX\XXXX/XXXXXXXXXXXXX
  XXX'~   ~`OO8bXXXd8OO'~  ~`XXXXX
  9XX'        `98v8P'         `XXP'
   9X.        .db|db.         .XP
   ___)b. .dbo.dP_v'`__.odb. .dX(                              
  / _ \___  _ __| |_/ _\_ __  _   _ 
 / /_)/ _ \| '__| __\ \| '_ \| | | |
/ ___/ (_) | |  | |__\ \ |_) | |_| |
\/    \___/|_|   \__\__/ .__/ \__, |
  ,dXXXXXXXXXXb.        |_|    |___/          
 dXXXXXXXXXXP'   .   `9XXXXXXXXXXb
dXXXXXXXXXXXb   d|b   dXXXXXXXXXXXb
9XXb'  `XXXXXb.dX|Xb.dXXXXX'  `dXXP
 `'     9XXXXXX(   )XXXXXXP     `'
         XXXX X.`N'.X XXXX
         XP^X'`O   0'`X^XX
         X. R  `   '  9 )X
         `K  `       '  7'
          `             '
       
PortSpy  -   Advanced Network Port 
& Process Auditor By Mohamed BOURI
```

**Advanced Network Port & Process Auditor**

A professional CLI tool for auditing local network ports, mapping them to processes, and safely managing process lifecycle with built-in heuristic safety checks.

---

##  Safety Warning

> **PortSpy can terminate running processes.** Always use `--dry-run` first to preview what `kill` would do. The `--force` flag bypasses all safety checks and may destabilize your system. Use with caution.

---

## Features

| Feature | Description |
|---------|-------------|
| **Port Scanning** | Check what process is listening on any specific port |
| **Range Sweeping** | Multi-threaded scan across port ranges with smart connection caching |
| **Process Kill** | Safely terminate processes by port with 3-tier danger scoring |
| **Dry-Run Mode** | Preview kills before executing them |
| **Multi-Format Output** | `table` (human), `json` (automation), `csv` (reports) |
| **Heuristic Safety** | `SAFE` / `WARNING` / `CRITICAL` process classification |
| **Audit Logging** | All kill attempts logged to `~/.config/portspy/portspy.log` |
| **Cross-Platform** | Works on Linux, macOS, and Windows |
| **SO_REUSEPORT Aware** | Detects multiple processes sharing the same port |

---

## Installation

### From Source

```bash
git clone https://github.com/Mohamed-bouri/portspy.git
cd portspy
pip install -r requirements.txt
python portspy.py --help
```

### Install as CLI Command (Recommended)

```bash
pip install -e .
```

This installs `portspy` as a system command:

```bash
portspy --version
```

### Requirements

- Python 3.8+
- `psutil` (installed automatically via requirements)

```
psutil>=5.9.0
```

---

## Quick Start

### 1. Check a Single Port

```bash
portspy scan 8080
```

**Example Output:**
```
PORT       PID        NAME                 USER            DANGER     PARENT
--------------------------------------------------------------------------------
8080       15432      node                 alice           SAFE       zsh
```

### 2. Scan a Range of Ports

```bash
portspy sweep 8000 8100
```

**Example Output:**
```
[*] Sweeping ports 8000-8100...

PORT       PID        NAME                 USER            DANGER     PARENT
--------------------------------------------------------------------------------
8000       15432      node                 alice           SAFE       zsh
8080       15432      node                 alice           SAFE       zsh
```

### 3. Show Process Details (JSON)

```bash
portspy scan 443 --format json
```

**Example Output:**
```json
[
  {
    "port": 443,
    "pid": 1024,
    "name": "nginx",
    "exe": "/usr/sbin/nginx",
    "status": "sleeping",
    "username": "root",
    "danger_level": "WARNING",
    "ppid": 1,
    "parent_name": "systemd"
  }
]
```

### 4. Preview a Kill (Dry-Run)

```bash
portspy kill 3000 --dry-run
```

**Example Output:**
```
[+] DRY-RUN: Would terminate 'node' (PID: 15432)
```

### 5. Kill a Process

```bash
portspy kill 3000
```

**Example Output:**
```
[+] Successfully terminated 'node' (PID: 15432)
```

### 6. Force Kill a System Service

```bash
portspy kill 22 --force
```

> Only use `--force` when you absolutely know what you are doing.

---

## Commands Reference

### `scan <port>`

Check what process is listening on a specific port.

```bash
portspy scan 8080
portspy scan 443 --state LISTEN
portspy scan 3306 --format json
```

**Options:**
- `--state` — Filter by connection state: `LISTEN`, `ESTABLISHED`, `CLOSE_WAIT`
- `--format` — Output format: `table` (default), `json`, `csv`

---

### `sweep <start_port> <end_port>`

Multi-threaded scan across a port range.

```bash
portspy sweep 1 1024
portspy sweep 8000 9000 --workers 100
portspy sweep 3000 4000 --format csv > ports.csv
```

**Options:**
- `--workers` — Number of threads (default: 50)
- `--format` — Output format: `table`, `json`, `csv`

---

### `kill <port>`

Terminate the process occupying the specified port.

```bash
portspy kill 8080              # Normal kill with safety checks
portspy kill 8080 --dry-run    # Preview what would happen
portspy kill 8080 --force      # Bypass all safety warnings
```

**Options:**
- `--dry-run` — Show what would be killed without actually doing it
- `--force` — Override CRITICAL and WARNING safety checks

**Safety Levels:**

| Level | Behavior |
|-------|----------|
| `SAFE` | Killed immediately |
| `WARNING` | Blocked unless `--force` is used |
| `CRITICAL` | Blocked unless `--force` is used (system may become unstable) |

---

### `info <pid>`

Show detailed information about a process by its PID.

```bash
portspy info 15432
```

---

### Global Flags

| Flag | Description |
|------|-------------|
| `--version` | Show version number |
| `--verbose` | Show privilege warnings and extra info |
| `--format` | Set output format: `table`, `json`, `csv` |
| `--banner` | Display the PortSpy ASCII banner |
| `-h, --help` | Show help message |

---

## Output Formats

### Table (Default)
Human-readable aligned columns. Best for terminal use.

```bash
portspy scan 8080
```

### JSON
Machine-parseable. Best for automation and piping to `jq`.

```bash
portspy scan 8080 --format json | jq '.[0].name'
```

### CSV
Spreadsheet-friendly. Best for reports and documentation.

```bash
portspy sweep 1 1000 --format csv > port_report.csv
```

---

## Safety & Heuristics

PortSpy uses a 3-tier danger classification to prevent accidental system damage:

### CRITICAL (Blocked by default)
- PID 1 (`init`, `systemd`)
- Kernel threads
- Core Windows services (`svchost.exe`, `lsass.exe`, `services.exe`)
- **Never kill these unless you know exactly what you are doing.**

### WARNING (Blocked by default)
- Root-owned services (`sshd`, `nginx`, `dockerd`)
- Common database servers (`mysqld`, `postgres`, `mongod`)
- **Killing these may disrupt services but won't crash the OS.**

### SAFE (Allowed)
- User-owned applications (`node`, `python`, `java`)
- Development servers
- **These can be terminated safely.**

Use `--force` to override blocks. All attempts are logged to:

```
~/.config/portspy/portspy.log
```

---

## Examples

### Find and kill a development server

```bash
# Step 1: Find what's on port 3000
portspy scan 3000

# Step 2: Preview the kill
portspy kill 3000 --dry-run

# Step 3: Execute
portspy kill 3000
```

### Export all listening ports to a report

```bash
portspy sweep 1 65535 --format csv > all_ports.csv
```

### Check if a system service is running

```bash
portspy scan 22 --format json
# Check if sshd is listening
```

### Audit log location

```bash
cat ~/.config/portspy/portspy.log
```

---

## Privilege Requirements

| Action | Required Privilege |
|--------|-------------------|
| Scan own user's ports | Regular user |
| Scan all ports / system services | Root / Administrator |
| Kill own processes | Regular user |
| Kill root/system processes | Root / Administrator |

PortSpy detects your privilege level on startup and warns you if elevated access is needed.

---

## Project Structure

```
portspy/
├── portspy.py          # Main application
├── pyproject.toml      # Package configuration
├── requirements.txt    # Dependencies
├── README.md           # This file
└── tests/              # Test suite (optional)
    └── test_portspy.py
└── scrns/
    └── 2026-07-24_110115.jpg
    └── 2026-07-24_110151.jpg
```

---

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

Please ensure your code includes type hints and follows the existing safety patterns for process management.

---

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.

---

## Disclaimer

This tool is intended for **system administration, development, and authorized security auditing** only. The authors are not responsible for any system instability, data loss, or damage caused by terminating critical processes. Always use `--dry-run` first.

---

<p align="center">
  <i>Stay secure. Audit responsibly.</i>
</p>
