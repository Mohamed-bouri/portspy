#!/usr/bin/env python3
"""
PortSpy - Advanced Network Port & Process Auditor
Features an interactive shell, multi-threaded scanning, and heuristic process safety checks.
"""

import os
import sys
import socket
import psutil
import cmd
from concurrent.futures import ThreadPoolExecutor

# OS-Critical processes that should trigger a warning before killing
CRITICAL_PROCS = {'svchost.exe', 'System', 'systemd', 'init', 'explorer.exe', 'smss.exe', 'csrss.exe', 'launchd'}

BANNER = r"""
  _____           _    _____             
 |  __ \         | |  / ____|            
 | |__) |__  _ __| |_| (___  _ __  _   _ 
 |  ___/ _ \| '__| __|\___ \| '_ \| | | |
 | |  | (_) | |  | |_ ____) | |_) | |_| |
 |_|   \___/|_|   \__|_____/| .__/ \__, |
                            | |     __/ |
   [ Network Port Auditor ] |_|    |___/ 
"""

class PortSpyShell(cmd.Cmd):
    intro = BANNER + "\nWelcome to PortSpy Interactive Shell. Type 'help' or '?' to list commands.\n"
    prompt = "\033[92mPortSpy>\033[0m "

    def __init__(self):
        super().__init__()

    # ---------------------------------------------------------
    # CORE ALGORITHM: Heuristic Process Scoring
    # ---------------------------------------------------------
    def _get_process_danger_score(self, proc):
        """Returns a boolean indicating if the process is highly critical to the OS."""
        try:
            name = proc.name()
            if name in CRITICAL_PROCS or proc.uids().real == 0: # Root/System level
                return True
        except (psutil.NoSuchProcess, psutil.AccessDenied, AttributeError):
            pass
        return False

    def _get_process_by_port(self, port):
        """Locates a process occupying a specific local port."""
        for conn in psutil.net_connections(kind='inet'):
            if conn.laddr.port == port and conn.pid:
                try:
                    return psutil.Process(conn.pid)
                except psutil.NoSuchProcess:
                    return None
        return None

    # ---------------------------------------------------------
    # COMMANDS
    # ---------------------------------------------------------
    def do_scan(self, arg):
        """
        scan <port>
        Check a specific port to see what process is listening.
        Example: scan 8080
        """
        if not arg.isdigit():
            print("[-] Please provide a valid port number.")
            return
        
        port = int(arg)
        proc = self._get_process_by_port(port)
        
        if proc:
            try:
                print(f"[+] Port {port} is OPEN and occupied by:")
                print(f"    -> PID:  {proc.pid}")
                print(f"    -> Name: {proc.name()}")
                print(f"    -> Exec: {proc.exe()}")
                
                # Check for parent process (Zombie tracking)
                ppid = proc.ppid()
                if ppid:
                    try:
                        parent = psutil.Process(ppid)
                        print(f"    -> Parent: {parent.name()} (PID: {ppid})")
                    except psutil.NoSuchProcess:
                        print(f"    -> Parent: [Orphaned/Zombie]")
            except psutil.AccessDenied:
                print(f"[!] Port {port} is occupied, but Access Denied to read process details. (Try running as Admin/Root)")
        else:
            print(f"[-] Port {port} appears to be closed or unoccupied.")

    def do_sweep(self, arg):
        """
        sweep <start_port> <end_port>
        Multi-threaded scan across a range of local ports to find active listeners.
        Example: sweep 8000 8100
        """
        args = arg.split()
        if len(args) != 2 or not args[0].isdigit() or not args[1].isdigit():
            print("[-] Usage: sweep <start_port> <end_port>")
            return
            
        start_port, end_port = int(args[0]), int(args[1])
        print(f"[*] Initiating multi-threaded sweep from port {start_port} to {end_port}...")

        active_ports = []
        
        def check_port(p):
            proc = self._get_process_by_port(p)
            if proc:
                try:
                    active_ports.append((p, proc.pid, proc.name()))
                except psutil.NoSuchProcess:
                    pass

        # Multi-threaded execution for speed
        with ThreadPoolExecutor(max_workers=50) as executor:
            executor.map(check_port, range(start_port, end_port + 1))

        if active_ports:
            print("\n[+] Active Ports Found:")
            print(f"{'PORT':<10} {'PID':<10} {'PROCESS NAME'}")
            print("-" * 40)
            for p, pid, name in sorted(active_ports):
                print(f"{p:<10} {pid:<10} {name}")
        else:
            print("[-] No active ports found in that range.")

    def do_kill(self, arg):
        """
        kill <port> [--force]
        Terminates the process occupying the specified port.
        Uses heuristic safety checks to prevent OS crashes.
        Example: kill 3000
        """
        args = arg.split()
        if not args:
            print("[-] Usage: kill <port> [--force]")
            return

        port_str = args[0]
        force = "--force" in args

        if not port_str.isdigit():
            print("[-] Invalid port number.")
            return

        port = int(port_str)
        proc = self._get_process_by_port(port)

        if not proc:
            print(f"[-] No process found listening on port {port}.")
            return

        try:
            name = proc.name()
            pid = proc.pid
            
            # Heuristic Safety Check
            if self._get_process_danger_score(proc) and not force:
                print(f"[!] WARNING: Process '{name}' (PID: {pid}) is marked as SYSTEM CRITICAL.")
                print("    Killing this may cause system instability.")
                print("    To override, use: kill <port> --force")
                return

            print(f"[*] Attempting to terminate '{name}' (PID: {pid}) on port {port}...")
            proc.terminate()
            proc.wait(timeout=3)
            print(f"[+] Successfully terminated PID {pid}.")

        except psutil.AccessDenied:
            print("[-] Access Denied. You need Administrator/Root privileges to kill this process.")
        except psutil.TimeoutExpired:
            print("[-] Process did not terminate gracefully. Try forcing it at the OS level.")
        except Exception as e:
            print(f"[-] Error: {e}")

    def do_clear(self, arg):
        """
        clear
        Clears the terminal screen.
        """
        os.system('cls' if os.name == 'nt' else 'clear')

    def do_exit(self, arg):
        """
        exit
        Exits the PortSpy shell.
        """
        print("Exiting PortSpy. Stay secure.")
        return True

    # Map 'quit' and 'q' to exit as well
    do_quit = do_exit
    do_q = do_exit

if __name__ == '__main__':
    # Allow passing direct commands from terminal without entering shell
    if len(sys.argv) > 1:
        # e.g., python portspy.py kill 8080
        PortSpyShell().onecmd(" ".join(sys.argv[1:]))
    else:
        # Launch Interactive REPL Loop
        try:
            PortSpyShell().cmdloop()
        except KeyboardInterrupt:
            print("\nExiting PortSpy.")
            sys.exit(0)
