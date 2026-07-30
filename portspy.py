#!/usr/bin/env python3
"""
PortSpy v2.1 - Advanced Network Port & Process Auditor
Interactive shell, multi-threaded scanning, heuristic safety checks,
forensic reporting, and structured output.
By Mohamed BOURI
"""

from __future__ import annotations

import os
import sys
import json
import csv
import logging
import argparse
import platform
import cmd
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, asdict
from typing import List, Optional, Dict, Any, Tuple
from enum import Enum
from pathlib import Path

import psutil

# --- Configuration ---
APP_NAME = "PortSpy"
VERSION = "2.1.0"
DEFAULT_WORKERS = 50
LOG_DIR = Path.home() / ".config" / "portspy"
LOG_FILE = LOG_DIR / "portspy.log"

BANNER = r"""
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

Type 'help' or '?' to list commands. Type 'exit' to quit.
"""

PROMPT = "\033[92mPortSpy>\033[0m "

# OS-Critical processes that should NEVER be killed without explicit force
CRITICAL_PROCS = {
    'svchost.exe', 'System', 'systemd', 'init', 'explorer.exe',
    'smss.exe', 'csrss.exe', 'launchd', 'kernel', 'wininit.exe',
    'services.exe', 'lsass.exe', 'registry'
}

# High-priority system services (warn strongly)
SYSTEM_SERVICES = {
    'sshd', 'crond', 'cron', 'dockerd', 'containerd', 'nginx',
    'apache2', 'httpd', 'mysqld', 'postgres', 'mongod', 'redis-server'
}


class DangerLevel(Enum):
    SAFE = 1
    WARNING = 2
    CRITICAL = 3


@dataclass
class PortInfo:
    port: int
    pid: int
    name: str
    exe: Optional[str]
    status: str
    username: Optional[str]
    danger_level: DangerLevel
    ppid: Optional[int] = None
    parent_name: Optional[str] = None


class PortSpyCore:
    """Core engine for port scanning and process management."""

    def __init__(self):
        self.logger = self._setup_logging()
        self._connections_cache: Optional[List[Any]] = None
        self._cache_timestamp: float = 0

    def _setup_logging(self) -> logging.Logger:
        """Configure file logging for audit trail."""
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        logger = logging.getLogger("portspy")
        logger.setLevel(logging.INFO)

        if not logger.handlers:
            handler = logging.FileHandler(LOG_FILE)
            formatter = logging.Formatter(
                '%(asctime)s - %(levelname)s - %(message)s'
            )
            handler.setFormatter(formatter)
            logger.addHandler(handler)
        return logger

    def _get_connections(self, force_refresh: bool = False) -> List[Any]:
        """Cached wrapper for psutil.net_connections()."""
        import time
        now = time.time()
        if (not force_refresh and self._connections_cache is not None 
            and (now - self._cache_timestamp) < 2.0):
            return self._connections_cache

        self._connections_cache = psutil.net_connections(kind='inet')
        self._cache_timestamp = now
        return self._connections_cache

    def _get_danger_level(self, proc: psutil.Process) -> DangerLevel:
        """Heuristic process danger scoring."""
        try:
            name = proc.name().lower()
            pid = proc.pid

            if pid <= 1 or name in {p.lower() for p in CRITICAL_PROCS}:
                return DangerLevel.CRITICAL

            try:
                if platform.system() != 'Windows':
                    if proc.uids().real == 0:
                        if name in {s.lower() for s in SYSTEM_SERVICES}:
                            return DangerLevel.CRITICAL
                        return DangerLevel.WARNING
            except (AttributeError, psutil.AccessDenied):
                pass

            if name in {s.lower() for s in SYSTEM_SERVICES}:
                return DangerLevel.WARNING

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

        return DangerLevel.SAFE

    def _get_process_info(self, proc: psutil.Process, port: int) -> PortInfo:
        """Extract structured information from a process object."""
        try:
            name = proc.name()
            pid = proc.pid
            exe = proc.exe() if hasattr(proc, 'exe') else None
            username = proc.username() if hasattr(proc, 'username') else None
            status = proc.status()
            danger = self._get_danger_level(proc)

            ppid = proc.ppid()
            parent_name = None
            if ppid:
                try:
                    parent = psutil.Process(ppid)
                    parent_name = parent.name()
                except psutil.NoSuchProcess:
                    parent_name = "[Zombie/Orphaned]"

            return PortInfo(
                port=port,
                pid=pid,
                name=name,
                exe=exe,
                status=status,
                username=username,
                danger_level=danger,
                ppid=ppid,
                parent_name=parent_name
            )
        except psutil.AccessDenied:
            return PortInfo(
                port=port,
                pid=proc.pid,
                name=proc.name(),
                exe="[Access Denied]",
                status="unknown",
                username="[Access Denied]",
                danger_level=DangerLevel.WARNING,
                ppid=proc.ppid()
            )

    def get_processes_by_port(self, port: int) -> List[PortInfo]:
        """Find all processes listening on a specific port."""
        results = []
        connections = self._get_connections()

        for conn in connections:
            if (hasattr(conn, 'laddr') and conn.laddr 
                and conn.laddr.port == port 
                and conn.pid):
                try:
                    proc = psutil.Process(conn.pid)
                    results.append(self._get_process_info(proc, port))
                except psutil.NoSuchProcess:
                    continue
        return results

    def scan_port(self, port: int, state_filter: Optional[str] = None) -> List[PortInfo]:
        """Scan a specific port with optional connection state filtering."""
        if not (1 <= port <= 65535):
            raise ValueError("Port must be between 1 and 65535")

        conns = self._get_connections(force_refresh=True)
        results = []

        for conn in conns:
            if (hasattr(conn, 'laddr') and conn.laddr 
                and conn.laddr.port == port 
                and conn.pid):

                if state_filter and conn.status != state_filter:
                    continue

                try:
                    proc = psutil.Process(conn.pid)
                    results.append(self._get_process_info(proc, port))
                except psutil.NoSuchProcess:
                    continue

        return results

    def sweep_ports(self, start: int, end: int, workers: int = DEFAULT_WORKERS) -> List[PortInfo]:
        """Multi-threaded sweep across a port range."""
        if not (1 <= start <= 65535 and 1 <= end <= 65535):
            raise ValueError("Ports must be between 1 and 65535")
        if start > end:
            raise ValueError("Start port must be <= end port")

        all_conns = self._get_connections(force_refresh=True)
        port_map: Dict[int, List[int]] = {}

        for conn in all_conns:
            if (hasattr(conn, 'laddr') and conn.laddr 
                and conn.laddr.port 
                and conn.pid):
                p = conn.laddr.port
                if start <= p <= end:
                    port_map.setdefault(p, []).append(conn.pid)

        results = []
        seen = set()
        for port, pids in port_map.items():
            for pid in set(pids):
                if (port, pid) in seen:
                    continue
                seen.add((port, pid))
                try:
                    proc = psutil.Process(pid)
                    results.append(self._get_process_info(proc, port))
                except psutil.NoSuchProcess:
                    continue

        return sorted(results, key=lambda x: x.port)

    def kill_by_port(self, port: int, force: bool = False, dry_run: bool = False) -> Tuple[bool, List[str]]:
        """Terminate processes on a given port."""
        targets = self.get_processes_by_port(port)
        if not targets:
            return False, [f"No process found listening on port {port}"]

        messages = []
        killed_any = False

        for target in targets:
            pid = target.pid
            name = target.name

            if target.danger_level == DangerLevel.CRITICAL and not force:
                messages.append(
                    f"BLOCKED: '{name}' (PID: {pid}) is SYSTEM CRITICAL. "
                    f"Use --force to override (DANGEROUS)."
                )
                self.logger.warning(f"Blocked kill attempt on critical process {name} (PID: {pid})")
                continue

            if target.danger_level == DangerLevel.WARNING and not force:
                messages.append(
                    f"WARNING: '{name}' (PID: {pid}) is a system service. "
                    f"Use --force to override."
                )
                self.logger.warning(f"Blocked kill attempt on warning process {name} (PID: {pid})")
                continue

            if dry_run:
                messages.append(f"DRY-RUN: Would terminate '{name}' (PID: {pid})")
                continue

            try:
                proc = psutil.Process(pid)
                self.logger.info(f"Terminating {name} (PID: {pid}) on port {port}")
                proc.terminate()

                try:
                    proc.wait(timeout=3)
                    messages.append(f"Successfully terminated '{name}' (PID: {pid})")
                    killed_any = True
                except psutil.TimeoutExpired:
                    messages.append(
                        f"Process {pid} did not terminate gracefully. "
                        f"Use OS-level force kill if needed."
                    )
                    self.logger.error(f"Timeout terminating PID {pid}")

            except psutil.AccessDenied:
                msg = f"Access Denied: Cannot kill {name} (PID: {pid}). Run as Admin/Root."
                messages.append(msg)
                self.logger.error(msg)
            except psutil.NoSuchProcess:
                messages.append(f"Process {pid} no longer exists")
            except Exception as e:
                messages.append(f"Error killing {pid}: {e}")
                self.logger.error(f"Exception killing PID {pid}: {e}")

        return killed_any, messages


class OutputFormatter:
    """Handle different output formats."""

    @staticmethod
    def to_table(data: List[PortInfo]) -> str:
        if not data:
            return "No active ports found."

        lines = []
        lines.append(f"{'PORT':<10} {'PID':<10} {'NAME':<20} {'USER':<15} {'DANGER':<10} {'PARENT'}")
        lines.append("-" * 80)

        for item in data:
            danger_str = item.danger_level.name
            user = item.username or "unknown"
            parent = item.parent_name or "N/A"
            lines.append(
                f"{item.port:<10} {item.pid:<10} {item.name:<20} "
                f"{user:<15} {danger_str:<10} {parent}"
            )
        return "\n".join(lines)

    @staticmethod
    def to_json(data: List[PortInfo]) -> str:
        dict_data = []
        for item in data:
            d = asdict(item)
            d['danger_level'] = item.danger_level.name
            dict_data.append(d)
        return json.dumps(dict_data, indent=2)

    @staticmethod
    def to_csv(data: List[PortInfo]) -> str:
        if not data:
            return "port,pid,name,exe,status,username,danger_level,ppid,parent_name"

        import io
        output = io.StringIO()
        fieldnames = ['port', 'pid', 'name', 'exe', 'status', 
                      'username', 'danger_level', 'ppid', 'parent_name']
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()

        for item in data:
            d = asdict(item)
            d['danger_level'] = item.danger_level.name
            writer.writerow(d)
        return output.getvalue()


def check_privileges() -> Tuple[bool, str]:
    """Check if running with elevated privileges."""
    system = platform.system()
    if system == 'Windows':
        import ctypes
        is_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
    else:
        is_admin = os.geteuid() == 0 if hasattr(os, 'geteuid') else False

    if is_admin:
        return True, "Running with elevated privileges. Be careful."
    return False, "Running without elevated privileges. Some operations may fail."


# ---------------------------------------------------------------------------
# Interactive Shell (cmd.Cmd)
# ---------------------------------------------------------------------------

class PortSpyShell(cmd.Cmd):
    intro = BANNER
    prompt = PROMPT

    def __init__(self):
        super().__init__()
        self.core = PortSpyCore()
        self.formatter = OutputFormatter()
        self.default_format = "table"

    def _print_results(self, data: List[PortInfo]):
        if self.default_format == "table":
            print(self.formatter.to_table(data))
        elif self.default_format == "json":
            print(self.formatter.to_json(data))
        elif self.default_format == "csv":
            print(self.formatter.to_csv(data))

    # -------------------------------------------------------------- #
    # Commands
    # -------------------------------------------------------------- #

    def do_scan(self, arg):
        """
        scan <port> [--state LISTEN|ESTABLISHED|CLOSE_WAIT]
        Check what process is listening on a specific port.
        """
        parts = arg.split()
        if not parts or not parts[0].isdigit():
            print("[-] Usage: scan <port> [--state LISTEN|ESTABLISHED|CLOSE_WAIT]")
            return

        port = int(parts[0])
        state = None
        for i, p in enumerate(parts):
            if p == "--state" and i + 1 < len(parts):
                state = parts[i + 1]

        try:
            results = self.core.scan_port(port, state)
            if not results:
                print(f"[-] Port {port} appears to be closed or unoccupied.")
            else:
                self._print_results(results)
        except ValueError as e:
            print(f"[-] Error: {e}")

    def do_sweep(self, arg):
        """
        sweep <start_port> <end_port> [--workers N]
        Multi-threaded scan across a range of local ports.
        """
        parts = arg.split()
        if len(parts) < 2 or not parts[0].isdigit() or not parts[1].isdigit():
            print("[-] Usage: sweep <start_port> <end_port> [--workers N]")
            return

        start = int(parts[0])
        end = int(parts[1])
        workers = DEFAULT_WORKERS

        for i, p in enumerate(parts):
            if p == "--workers" and i + 1 < len(parts):
                workers = int(parts[i + 1])

        try:
            print(f"[*] Sweeping ports {start}-{end}...")
            results = self.core.sweep_ports(start, end, workers)
            self._print_results(results)
        except ValueError as e:
            print(f"[-] Error: {e}")

    def do_kill(self, arg):
        """
        kill <port> [--force] [--dry-run]
        Terminate the process occupying the specified port.
        Uses heuristic safety checks to prevent OS crashes.
        """
        parts = arg.split()
        if not parts or not parts[0].isdigit():
            print("[-] Usage: kill <port> [--force] [--dry-run]")
            return

        port = int(parts[0])
        force = "--force" in parts
        dry_run = "--dry-run" in parts

        success, messages = self.core.kill_by_port(port, force, dry_run)
        for msg in messages:
            prefix = "[+] " if "Successfully" in msg or "DRY-RUN" in msg else "[!] "
            print(f"{prefix}{msg}")

    def do_info(self, arg):
        """
        info <pid>
        Show detailed information about a process by its PID.
        """
        if not arg.strip() or not arg.strip().isdigit():
            print("[-] Usage: info <pid>")
            return

        pid = int(arg.strip())
        try:
            proc = psutil.Process(pid)
            info = self.core._get_process_info(proc, 0)
            print(self.formatter.to_json([info]))
        except psutil.NoSuchProcess:
            print(f"[-] Process {pid} not found.")

    def do_format(self, arg):
        """
        format <table|json|csv>
        Set the default output format for scan/sweep results.
        """
        fmt = arg.strip().lower()
        if fmt in ("table", "json", "csv"):
            self.default_format = fmt
            print(f"[+] Output format set to: {fmt}")
        else:
            print(f"[*] Current format: {self.default_format}")
            print("[-] Usage: format <table|json|csv>")

    def do_whoami(self, arg):
        """Show current user and privilege level."""
        is_admin, msg = check_privileges()
        print(f"[*] {msg}")
        print(f"[*] User: {os.getlogin() if hasattr(os, 'getlogin') else 'unknown'}")
        print(f"[*] Platform: {platform.system()} {platform.release()}")

    def do_clear(self, arg):
        """Clear the terminal screen."""
        os.system('cls' if os.name == 'nt' else 'clear')

    def do_exit(self, arg):
        """Exit PortSpy."""
        print("Exiting PortSpy. Stay secure.")
        return True

    def do_quit(self, arg):
        """Exit PortSpy."""
        return self.do_exit(arg)

    def do_help(self, arg):
        """Show help."""
        print(r"""
====================================================================
                         AVAILABLE COMMANDS
====================================================================
  scan <port> [--state STATE]    Check what process owns a port
      --state LISTEN             Filter by connection state
      --state ESTABLISHED
      --state CLOSE_WAIT

  sweep <start> <end> [opts]     Scan a range of ports
      --workers N                Thread count (default: 50)

  kill <port> [opts]             Kill process on a port
      --force                    Bypass safety checks (DANGEROUS)
      --dry-run                  Preview only

  info <pid>                     Show process details by PID

  format <table|json|csv>        Set output format
  whoami                         Show user & privilege info
  clear                          Clear screen
  exit / quit                    Leave PortSpy
====================================================================
        """)


# ---------------------------------------------------------------------------
# CLI Parser (direct command mode)
# ---------------------------------------------------------------------------

def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog='portspy',
        description='Advanced Network Port & Process Auditor',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=r"""
Examples:
  portspy                          # Launch interactive shell
  portspy scan 8080
  portspy scan 443 --format json
  portspy sweep 8000 9000 --workers 100
  portspy kill 3000 --dry-run
  portspy kill 3000 --force
  portspy --banner
        """
    )

    parser.add_argument('--version', action='version', version=f'%(prog)s {VERSION}')
    parser.add_argument('--verbose', '-v', action='store_true', help='Enable verbose output')
    parser.add_argument('--format', choices=['table', 'json', 'csv'], default='table',
                        help='Output format (default: table)')
    parser.add_argument('--banner', action='store_true', help='Display the PortSpy banner')

    subparsers = parser.add_subparsers(dest='command', help='Available commands')

    scan_parser = subparsers.add_parser('scan', help='Check a specific port')
    scan_parser.add_argument('port', type=int, help='Port number to scan')
    scan_parser.add_argument('--state', choices=['LISTEN', 'ESTABLISHED', 'CLOSE_WAIT'],
                            help='Filter by connection state')

    sweep_parser = subparsers.add_parser('sweep', help='Scan a range of ports')
    sweep_parser.add_argument('start', type=int, help='Start port')
    sweep_parser.add_argument('end', type=int, help='End port')
    sweep_parser.add_argument('--workers', type=int, default=DEFAULT_WORKERS,
                             help=f'Number of threads (default: {DEFAULT_WORKERS})')

    kill_parser = subparsers.add_parser('kill', help='Kill process on a port')
    kill_parser.add_argument('port', type=int, help='Port number')
    kill_parser.add_argument('--force', action='store_true',
                            help='Override safety checks (DANGEROUS)')
    kill_parser.add_argument('--dry-run', action='store_true',
                            help='Show what would be done without doing it')

    info_parser = subparsers.add_parser('info', help='Show process info by PID')
    info_parser.add_argument('pid', type=int, help='Process ID')

    return parser


# ---------------------------------------------------------------------------
# Main Entry Point
# ---------------------------------------------------------------------------

def main():
    parser = create_parser()
    args = parser.parse_args()

    # --banner: print and exit
    if args.banner:
        print(BANNER)
        sys.exit(0)

    # No command: launch interactive shell
    if not args.command:
        try:
            PortSpyShell().cmdloop()
        except KeyboardInterrupt:
            print("\nExiting PortSpy.")
            sys.exit(0)
        return

    # Privilege check
    is_admin, priv_msg = check_privileges()
    if args.verbose:
        print(f"[i] {priv_msg}")

    core = PortSpyCore()
    formatter = OutputFormatter()

    try:
        if args.command == 'scan':
            results = core.scan_port(args.port, args.state)
            if not results:
                print(f"[-] Port {args.port} appears to be closed or unoccupied.")
            else:
                print(formatter.to_table(results) if args.format == 'table' 
                      else formatter.to_json(results) if args.format == 'json'
                      else formatter.to_csv(results))

        elif args.command == 'sweep':
            print(f"[*] Sweeping ports {args.start}-{args.end}...")
            results = core.sweep_ports(args.start, args.end, args.workers)
            print(formatter.to_table(results) if args.format == 'table'
                  else formatter.to_json(results) if args.format == 'json'
                  else formatter.to_csv(results))

        elif args.command == 'kill':
            success, messages = core.kill_by_port(args.port, args.force, args.dry_run)
            for msg in messages:
                print(f"{'[+] ' if 'Successfully' in msg or 'DRY-RUN' in msg else '[!] '}{msg}")
            sys.exit(0 if success else 1)

        elif args.command == 'info':
            try:
                proc = psutil.Process(args.pid)
                info = core._get_process_info(proc, 0)
                print(formatter.to_json([info]))
            except psutil.NoSuchProcess:
                print(f"[-] Process {args.pid} not found.")
                sys.exit(1)

    except ValueError as e:
        print(f"[-] Error: {e}")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n[!] Operation cancelled by user.")
        sys.exit(130)


if __name__ == '__main__':
    main()
