#!/usr/bin/env python3
"""Writes a journal export stream of fictitious entries (documentation
addresses, .example names) to stdout. systemd-journal-remote turns it into
journal files: see README.md."""
import struct, sys

BOOT = "5f1c2a9be4d04c1f9a6b7c8d9e0f1a2b"
MACHINE = "0a1b2c3d4e5f60718293a4b5c6d7e8f9"
HOST = "srv-web01"
T0 = 1796026500_000000  # 2026-11-30 08:15:00 UTC, microseconds

out = sys.stdout.buffer
n = 0


def field(name, value):
    if isinstance(value, str):
        value = value.encode()
    if b"\n" in value or any(b < 32 and b != 9 for b in value) or not is_utf8(value):
        out.write(name.encode() + b"\n" + struct.pack("<Q", len(value)) + value + b"\n")
    else:
        out.write(name.encode() + b"=" + value + b"\n")


def is_utf8(b):
    try:
        b.decode()
        return True
    except UnicodeDecodeError:
        return False


def entry(dt, ident, message, pid=None, comm=None, exe=None, unit=None, uid=0, prio=6, facility=3,
          transport="syslog", extra=()):
    global n
    n += 1
    usec = T0 + int(dt * 1_000_000)
    field("__REALTIME_TIMESTAMP", str(usec))
    field("__MONOTONIC_TIMESTAMP", str(120_000_000 + int(dt * 1_000_000)))
    field("_BOOT_ID", BOOT)
    field("_MACHINE_ID", MACHINE)
    field("_HOSTNAME", HOST)
    field("_TRANSPORT", transport)
    field("PRIORITY", str(prio))
    if transport != "kernel":
        field("SYSLOG_FACILITY", str(facility))
        field("_UID", str(uid))
        field("_SOURCE_REALTIME_TIMESTAMP", str(usec - 150))
    field("SYSLOG_IDENTIFIER", ident)
    if pid:
        field("_PID", str(pid))
        field("SYSLOG_PID", str(pid))
    if comm:
        field("_COMM", comm)
    if exe:
        field("_EXE", exe)
        field("_CMDLINE", exe)
    if unit:
        field("_SYSTEMD_UNIT", unit)
    for k, v in extra:
        field(k, v)
    field("MESSAGE", message)
    out.write(b"\n")


entry(0, "kernel", "Linux version 6.1.0-28-amd64 (build@builder.example) #1 SMP PREEMPT_DYNAMIC",
      transport="kernel")
entry(1.2, "systemd", "Started ssh.service - OpenBSD Secure Shell server.", pid=1, comm="systemd",
      exe="/usr/lib/systemd/systemd", unit="init.scope")
# Twelve failures: below what the SSH brute force rule asks for (twenty),
# above it if each were read twice.
for i in range(12):
    entry(10 + i, "sshd", f"Failed password for root from 203.0.113.45 port {50122 + i} ssh2",
          pid=2301 + i, comm="sshd", exe="/usr/sbin/sshd", unit="ssh.service", facility=10)
entry(24, "sshd", "Invalid user oracle from 203.0.113.45 port 50140", pid=2315, comm="sshd",
      exe="/usr/sbin/sshd", unit="ssh.service", facility=10)
entry(30, "sshd", "Accepted password for deploy from 203.0.113.45 port 50150 ssh2", pid=2320, comm="sshd",
      exe="/usr/sbin/sshd", unit="ssh.service", facility=10)
entry(41.5, "sudo", "  deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/bash", pid=2340,
      comm="sudo", exe="/usr/bin/sudo", unit="session-4.scope", uid=1001, prio=5, facility=10)
entry(60, "CRON", "(root) CMD (/usr/local/bin/backup.sh)", pid=2400, comm="cron", exe="/usr/sbin/cron",
      unit="cron.service", facility=9)
# Longer than journald's compression threshold (512 bytes): stored compressed.
trace = "Traceback (most recent call last): " + " ".join(
    f'File "/srv/app/handlers/h{i}.py", line {100 + i}, in handle_{i}' for i in range(30)) + " ValueError: fin de trace"
entry(75, "app", trace, pid=2500, comm="python3", exe="/usr/bin/python3.11", unit="app.service", uid=33, prio=3)
# Two lines and a byte that is not UTF-8: exported as a binary field.
entry(80, "app", b"premiere ligne\nseconde ligne \xff fin", pid=2500, comm="python3", exe="/usr/bin/python3.11",
      unit="app.service", uid=33, prio=4)
# Far beyond what the reader keeps of one field.
entry(90, "app", "DEBUT " + "0123456789abcdef" * 8192 + " FIN", pid=2500, comm="python3",
      exe="/usr/bin/python3.11", unit="app.service", uid=33, prio=7)
entry(100, "sshd", "Disconnected from user deploy 203.0.113.45 port 50150", pid=2320, comm="sshd",
      exe="/usr/sbin/sshd", unit="ssh.service", facility=10)
sys.stderr.write(f"{n} entries\n")
