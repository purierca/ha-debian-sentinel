#!/usr/bin/python3
"""Debian Sentinel v0.3.0. Read-only JSON collector sent through SSH stdin.

Runs without installing on the host. Privileged SMART and journal inspection may
be incomplete for unprivileged users. No raw journal or secret environment output.
"""
import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections import Counter

VERSION = "0.3.0"
DATA_MOUNT = ""  # Set by the HA integration at execution time.
EXPECT_DOCKER = True
EXPECT_TAILSCALE = True
SECONDS = 86400
DEADLINE = time.monotonic() + 44  # Keep below the remote SSH command timeout.
CHECKS = []
METRICS = {}
HISTORY = []
SEVERITY = {"OK": 0, "Info": 1, "Unknown": 2, "Warning": 3, "Critical": 4}


def cmd(args, timeout=5):
    """Run a fixed, never-shell command; return (stdout, error)."""
    if not shutil.which(args[0]):
        return "", f"{args[0]} not installed"
    remaining = DEADLINE - time.monotonic()
    if remaining < 1:
        return "", "audit time budget exhausted"
    try:
        p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           text=True, errors="replace", timeout=min(timeout, remaining),
                           check=False)
        if p.returncode and not p.stdout.strip():
            return "", f"{args[0]} exited {p.returncode}"
        return p.stdout.strip(), None
    except subprocess.TimeoutExpired:
        return "", f"{args[0]} timed out"
    except OSError as exc:
        return "", f"{args[0]}: {type(exc).__name__}"


def add(section, status, summary, action="", commands=None):
    CHECKS.append({"section": section, "status": status, "summary": summary,
                   "action": action, "commands": commands or []})


def text(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read().strip()
    except (OSError, UnicodeError):
        return ""


def num(value, default=0):
    try:
        return float(value)
    except (ValueError, TypeError, OverflowError):
        return default


def gib(value):
    return round(value / 1024 ** 3, 1)


def check_cpu_memory():
    cpus = os.cpu_count() or 1
    METRICS["cpu_cores"] = cpus
    METRICS["kernel"] = os.uname().release
    METRICS["uptime_days"] = round(num(text("/proc/uptime").split()[0] if text("/proc/uptime") else 0) / SECONDS, 1)
    loads = os.getloadavg() if hasattr(os, "getloadavg") else (0.0, 0.0, 0.0)
    METRICS["load_1m"] = round(loads[0], 2)
    METRICS["load_5m"] = round(loads[1], 2)
    if loads[1] / cpus >= 2.5:
        add("CPU", "Critical", f"5-minute load {loads[1]:.1f} across {cpus} threads",
            "Find sustained CPU or I/O bottlenecks.", ["uptime", "top -o %CPU", "vmstat 1 5"])
    elif loads[1] / cpus >= 1.3:
        add("CPU", "Warning", f"5-minute load {loads[1]:.1f} across {cpus} threads",
            "Check which workload or blocked I/O is driving load.",
            ["uptime", "ps -eo pid,comm,%cpu,%mem --sort=-%cpu | head -20", "vmstat 1 5"])
    else:
        add("CPU", "OK", f"Load {loads[0]:.1f}/{loads[1]:.1f}/{loads[2]:.1f}; {cpus} threads")

    mem = {}
    for line in text("/proc/meminfo").splitlines():
        m = re.match(r"^(\w+):\s+(\d+)", line)
        if m:
            mem[m.group(1)] = int(m.group(2)) * 1024
    total, avail = mem.get("MemTotal", 0), mem.get("MemAvailable", 0)
    swap_total, swap_free = mem.get("SwapTotal", 0), mem.get("SwapFree", 0)
    if total:
        percent = 100 * avail / total
        METRICS.update(ram_total_gib=gib(total), ram_available_gib=gib(avail), ram_available_pct=round(percent, 1),
                       swap_used_gib=gib(max(swap_total - swap_free, 0)), swap_total_gib=gib(swap_total))
        if percent < 5:
            add("Memory", "Critical", f"Only {percent:.1f}% RAM available ({gib(avail)} GiB)",
                "Identify runaway processes and OOM activity. Cached memory is excluded.",
                ["free -h", "ps -eo pid,comm,rss --sort=-rss | head -20", "vmstat 1 5"])
        elif percent < 12:
            add("Memory", "Warning", f"RAM available {percent:.1f}% ({gib(avail)} GiB)",
                "Inspect RAM consumers and memory pressure.",
                ["free -h", "ps -eo pid,comm,rss --sort=-rss | head -20"])
        else:
            add("Memory", "OK", f"{gib(avail)} GiB available ({percent:.0f}%); swap used {gib(max(swap_total-swap_free,0))} GiB")
    else:
        add("Memory", "Unknown", "Could not read /proc/meminfo")

    for name, path, warn, critical in (
        ("Memory PSI", "/proc/pressure/memory", 2.0, 10.0),
        ("I/O PSI", "/proc/pressure/io", 10.0, 25.0),
    ):
        raw = text(path)
        match = re.search(r"full\s+avg10=([\d.]+)", raw)
        if not match:
            # PSI is optional on older/custom kernels: disclose coverage.
            add(name, "Info", "Kernel PSI full-pressure metric not available")
            continue
        psi = float(match.group(1))
        METRICS[name.lower().replace(" ", "_") + "_pct"] = psi
        if psi >= critical:
            add(name, "Critical", f"10-second full stall pressure: {psi:.1f}%",
                "Inspect memory thrashing or blocked storage.", ["cat /proc/pressure/memory", "cat /proc/pressure/io", "vmstat 1 5"])
        elif psi >= warn:
            add(name, "Warning", f"10-second full stall pressure: {psi:.1f}%",
                "Inspect sustained stalls and heavy containers.", ["cat /proc/pressure/memory", "cat /proc/pressure/io"])
        else:
            add(name, "OK", f"Full stall pressure {psi:.1f}%")


def check_live_activity():
    """One-second differential sample; idle swap allocation is not an alarm."""
    def stat():
        fields = text("/proc/stat").splitlines()
        row = next((line for line in fields if line.startswith("cpu ")), "")
        values = [int(x) for x in row.split()[1:11]] if row else []
        swap = {}
        for line in text("/proc/vmstat").splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[0] in ("pswpin", "pswpout"):
                swap[parts[0]] = int(parts[1])
        return values, swap

    (a, sa) = stat()
    time.sleep(1)
    (b, sb) = stat()
    if len(a) >= 5 and len(b) >= 5:
        total = sum(b) - sum(a)
        idle = (b[3] - a[3]) + (b[4] - a[4])
        busy = 100 * max(0, total - idle) / total if total else 0
        iowait = 100 * (b[4] - a[4]) / total if total else 0
        METRICS["cpu_busy_pct_sample"] = round(busy, 1)
        METRICS["cpu_iowait_pct_sample"] = round(iowait, 1)
        if iowait > 35:
            add("CPU I/O wait", "Warning", f"1s CPU iowait {iowait:.0f}%",
                "Look for disk stalls and blocked processes.", ["vmstat 1 5", "iostat -xz 1 5", "journalctl -k -b -p warning -n 60"])
        elif busy >= 98 and METRICS["load_5m"] / METRICS["cpu_cores"] > 1.2:
            add("CPU activity", "Warning", f"1s CPU busy {busy:.0f}% with elevated 5m load",
                "Check whether this is sustained or only a scan-time spike.", ["top -o %CPU", "vmstat 1 5"])
        else:
            add("CPU activity", "OK", f"1s busy {busy:.0f}% · iowait {iowait:.0f}%")
    pages = max(0, sb.get("pswpin", 0)-sa.get("pswpin", 0)) + max(0, sb.get("pswpout", 0)-sa.get("pswpout", 0))
    METRICS["swap_pages_per_sec_sample"] = pages
    if pages >= 1024 and METRICS.get("ram_available_pct", 100) < 25:
        add("Active swapping", "Warning", f"{pages} pages swapped in/out in 1 second with low available RAM",
            "Check thrashing, but don't equate merely allocated swap with active swapping.", ["vmstat 1 5", "cat /proc/pressure/memory", "free -h"])
    else:
        add("Active swapping", "OK", f"{pages} pages swapped in/out during 1-second sample")

def check_thermal():
    sensors = []
    try:
        roots = [os.path.join("/sys/class/hwmon", f) for f in os.listdir("/sys/class/hwmon") if f.startswith("hwmon")]
    except OSError:
        roots = []
    for root in roots:
        try:
            files = os.listdir(root)  # hwmonN are symlinks: os.walk would skip them.
        except OSError:
            continue
        name = text(os.path.join(root, "name"))
        for fname in files:
            if not re.fullmatch(r"temp\d+_input", fname):
                continue
            value = num(text(os.path.join(root, fname)), -1) / 1000
            if not (0 < value < 130):
                continue
            label = text(os.path.join(root, fname.replace("_input", "_label"))) or name
            sensors.append((name, label, value))
    if not sensors:
        add("Temperatures", "Info", "No hwmon temperatures exposed")
        return
    # Avoid reporting bogus auxiliary chipset channels as critical; use CPU/NVMe sensors.
    relevant = [(name, label, temp) for name, label, temp in sensors
                if any(k in name.lower() for k in ("k10temp", "coretemp", "nvme", "amdgpu"))]
    if not relevant:
        relevant = sensors
    hottest = max(relevant, key=lambda row: row[2])
    name, label, temp = hottest
    METRICS["highest_temperature_c"] = round(temp, 1)
    critical = 90 if name.lower() == "nvme" else 95
    warn = 75 if name.lower() == "nvme" else 85
    label = re.sub(r"[^a-zA-Z0-9 _.-]", "", f"{name} {label}")[:48]
    if temp >= critical:
        add("Temperatures", "Critical", f"{label}: {temp:.0f} C",
            "Investigate cooling and possible thermal throttling.", ["sensors", "journalctl -k -b -g 'thermal|throttl' -n 30"])
    elif temp >= warn:
        add("Temperatures", "Warning", f"{label}: {temp:.0f} C",
            "Inspect fans, airflow and thermal throttling.", ["sensors", "cat /sys/class/thermal/thermal_zone*/temp"])
    else:
        add("Temperatures", "OK", f"Highest CPU/NVMe/GPU sensor {label}: {temp:.0f} C")


def check_filesystems():
    paths = ["/"] + ([DATA_MOUNT] if DATA_MOUNT else [])
    docker_root, _ = cmd(["docker", "info", "--format", "{{.DockerRootDir}}"], timeout=4)
    if docker_root.startswith("/") and docker_root not in paths:
        paths.append(docker_root)
    if DATA_MOUNT and not os.path.ismount(DATA_MOUNT):
        add("Data HDD mount", "Critical", f"Expected mount {DATA_MOUNT} is missing",
            "Do not write new data to the underlying empty directory before checking the disk.",
            [f"findmnt {DATA_MOUNT}", "lsblk -f", "journalctl -k -b -g 'I/O error|Buffer I/O|sd[a-z]' -n 60"])
    elif DATA_MOUNT:
        add("Data HDD mount", "OK", f"{DATA_MOUNT} mounted")
    else:
        add("Data HDD mount", "Info", "Additional data mount not configured")
    seen = set()
    for path in paths:
        if not os.path.exists(path):
            continue
        try:
            st = os.statvfs(path)
        except OSError:
            add("Disk", "Critical", f"Cannot stat filesystem at {path}",
                "Inspect disk I/O and mount state.", ["lsblk -f", "df -hT"])
            continue
        dev, _ = cmd(["findmnt", "-T", path, "-n", "-o", "SOURCE"], timeout=2)
        if not dev:
            dev = path
        key = (dev, st.f_blocks, st.f_files)
        if key in seen:
            continue
        seen.add(key)
        capacity = st.f_blocks * st.f_frsize
        free = st.f_bavail * st.f_frsize  # Available to normal applications.
        used = max(0, capacity - st.f_bfree * st.f_frsize)
        pct = 100 * used / capacity if capacity else 0
        inode_pct = 100 * (st.f_files - st.f_ffree) / st.f_files if st.f_files else 0
        METRICS[f"disk_{len(seen)}"] = {"path": path, "used_pct": round(pct, 1), "free_gib": gib(free), "inodes_pct": round(inode_pct, 1)}
        brief = f"{path}: {pct:.1f}% used, {gib(free)} GiB free (inodes {inode_pct:.0f}%)"
        if pct >= 97 or (free < 2 * 1024 ** 3 and pct > 90) or inode_pct >= 98:
            status = "Critical"
        elif pct >= 90 or inode_pct >= 90:
            status = "Warning"
        else:
            status = "OK"
        add(f"Disk {path}", status, brief,
            "Check what is consuming disk/inodes before deleting anything." if status != "OK" else "",
            [f"df -hT {path}", f"df -i {path}", f"sudo du -xhd1 {path} | sort -h | tail -15"] if status != "OK" else [])
        if st.f_flag & getattr(os, "ST_RDONLY", 1):
            add(f"Disk {path} mode", "Critical", f"Filesystem at {path} is read-only",
                "Investigate disk or filesystem errors before attempting remount.", ["findmnt -o TARGET,SOURCE,OPTIONS", "journalctl -k -b -p warning -n 80"])


def check_smart():
    if not shutil.which("lsblk"):
        add("SMART", "Unknown", "lsblk missing; storage devices could not be enumerated")
        return
    raw, err = cmd(["lsblk", "-J", "-b", "-o", "NAME,TYPE,TRAN,SIZE,MODEL"], timeout=3)
    try:
        devices = [d for d in json.loads(raw)["blockdevices"] if d.get("type") == "disk"]
    except (KeyError, ValueError, TypeError):
        add("SMART", "Unknown", f"Cannot enumerate disks ({err or 'lsblk parse error'})")
        return
    if not devices:
        add("SMART", "Info", "No physical block disks found")
        return
    if len(devices) > 6:
        add("SMART coverage", "Unknown", f"{len(devices)} disks detected; only first 6 inspected",
            "Increase disk cap and total command time budget for servers with many disks.", ["lsblk -o NAME,TYPE,SIZE,MODEL"])
    if not shutil.which("smartctl"):
        add("SMART", "Unknown", "smartmontools not installed; disk wear/error counters are not checked",
            "Install the read-only SMART diagnostic utility.", ["sudo apt install smartmontools"])
        return
    for disk in devices[:6]:
        path = "/dev/" + str(disk.get("name", ""))
        if not re.fullmatch(r"/dev/[a-zA-Z0-9_-]+", path):
            continue
        raw, err = cmd(["smartctl", "-j", "-a", path], timeout=5)
        try:
            obj = json.loads(raw)
        except (TypeError, ValueError):
            add(f"SMART {path}", "Unknown", f"SMART unavailable ({err or 'unsupported bridge/controller'})",
                "Try the appropriate controller type or confirm SMART passthrough.",
                [f"sudo smartctl --scan-open", f"sudo smartctl -a {path}"])
            continue
        smart = obj.get("smart_status", {}).get("passed")
        nvme = obj.get("nvme_smart_health_information_log", {})
        errors = []
        critical = False
        if smart is False:
            critical = True
            errors.append("SMART overall-health FAILED")
        if isinstance(nvme, dict):
            if num(nvme.get("critical_warning")) > 0:
                critical = True
                errors.append("NVMe critical warning set")
            media_errors = num(nvme.get("media_errors"))
            if media_errors:
                errors.append(f"NVMe media errors={int(media_errors)} (cumulative)")
        ata = obj.get("ata_smart_attributes", {}).get("table", [])
        for entry in ata:
            key = entry.get("id")
            value = num((entry.get("raw") or {}).get("value"))
            if key in (5, 197, 198) and value > 0:
                errors.append(f"SMART attribute {key}={int(value)} (cumulative)")
                if key in (197, 198):
                    critical = True
        if smart is None and not nvme and not ata:
            add(f"SMART {path}", "Unknown", "SMART data not exposed by this drive/bridge",
                "Check whether the controller supports SMART passthrough.", [f"sudo smartctl -a {path}"])
        elif critical:
            add(f"SMART {path}", "Critical", "; ".join(errors)[:240],
                "Back up affected data and investigate before further heavy disk I/O.",
                [f"sudo smartctl -a {path}", "lsblk -f", "journalctl -k -b -g 'I/O error|Buffer I/O' -n 80"])
        elif errors:
            add(f"SMART {path}", "Warning", "; ".join(errors)[:240],
                "Check whether counters are increasing; capture baseline before replacement decisions.",
                [f"sudo smartctl -a {path}", f"sudo smartctl -l error {path}"])
        else:
            add(f"SMART {path}", "OK", "SMART reported no health-failure indicators")


def check_docker():
    if not EXPECT_DOCKER:
        add("Docker", "Info", "Docker checks disabled in configuration")
        return
    if not shutil.which("docker"):
        add("Docker", "Critical", "Docker CLI missing", "Check Docker installation.", ["systemctl status docker --no-pager"])
        return
    if os.path.exists("/var/run/docker.sock") and not os.access("/var/run/docker.sock", os.R_OK | os.W_OK):
        add("Docker", "Unknown", "SSH user lacks access to the Docker daemon socket",
            "Grant only deliberately authorized users access to Docker; Docker socket access is effectively root-equivalent.",
            ["id -nG", "ls -l /var/run/docker.sock", "sudo docker ps -a"])
        return
    raw, err = cmd(["docker", "info", "--format", "{{json .ServerVersion}}"], timeout=5)
    if not raw:
        add("Docker", "Critical", f"Docker daemon not responding ({err or 'no server version'})",
            "Inspect the daemon and socket.", ["systemctl status docker --no-pager", "journalctl -u docker -b -n 100"])
        return
    ids, err = cmd(["docker", "ps", "-aq", "--no-trunc"], timeout=5)
    if err and not ids:
        add("Docker", "Unknown", "Unable to enumerate containers", "Inspect Docker.", ["docker ps -a"])
        return
    all_ids = ids.split()
    container_ids = all_ids[:120]
    if len(all_ids) > len(container_ids):
        add("Docker coverage", "Unknown", f"Only {len(container_ids)} of {len(all_ids)} containers inspected")
    if not container_ids:
        add("Docker", "Warning", "Docker is running but no containers found", "Confirm expected workloads.", ["docker ps -a"])
        return
    # Avoid "docker inspect" full JSON: that contains container env vars and secrets.
    fmt = ('{{json .Name}}|{{json .State.Status}}|{{json .State.OOMKilled}}|'
           '{{json .State.ExitCode}}|{{json .HostConfig.RestartPolicy.Name}}|'
           '{{if .State.Health}}{{json .State.Health.Status}}{{else}}"none"{{end}}')
    raw, err = cmd(["docker", "inspect", "--format", fmt, *container_ids], timeout=10)
    containers = []
    for line in raw.splitlines():
        try:
            fields = [json.loads(v) for v in line.split("|")]
            if len(fields) == 6:
                containers.append(fields)
        except ValueError:
            pass
    if not containers:
        add("Docker", "Unknown", "Docker inspect did not return usable data", "Inspect containers.", ["docker ps -a"])
        return
    counts = Counter()
    problems = []
    for name, status, oom_killed, exitcode, policy, health in containers:
        name = str(name).lstrip("/")
        counts[status] += 1
        if health == "unhealthy":
            problems.append(("Critical", f"{name} unhealthy"))
        elif status == "restarting":
            problems.append(("Critical", f"{name} restarting"))
        elif oom_killed:
            problems.append(("Critical", f"{name} OOM-killed"))
        elif status != "running" and (policy in ("always", "unless-stopped") or
                                         (policy == "on-failure" and status == "exited" and exitcode != 0)):
            problems.append(("Warning", f"{name} {status} (restart policy: {policy})"))
        elif status == "paused":
            problems.append(("Warning", f"{name} paused"))
    METRICS["docker_running"] = counts["running"]
    METRICS["docker_total"] = len(containers)
    if problems:
        worst = max(problems, key=lambda p: SEVERITY[p[0]])[0]
        summary = f"{counts['running']}/{len(containers)} running; " + ", ".join(x[1] for x in problems[:6])
        if len(problems) > 6:
            summary += f" (+{len(problems)-6} more)"
        add("Docker", worst, summary,
            "Inspect unhealthy/stopped containers and their logs; do not restart everything blindly.",
            ["docker ps -a --format 'table {{.Names}}\\t{{.Status}}'", "docker stats --no-stream",
             "docker inspect --format '{{json .State}}' CONTAINER", "docker logs --tail 100 CONTAINER"])
    else:
        add("Docker", "OK", f"{counts['running']}/{len(containers)} containers running; no unhealthy/restarting containers")
    # Keep operational snapshot compact and separate from health thresholds.
    stats, _ = cmd(["docker", "stats", "--no-stream", "--format", "{{json .}}"], timeout=10)
    ranking = []
    for line in stats.splitlines():
        try:
            row = json.loads(line)
            ranking.append((num(str(row.get("CPUPerc", "0")).replace("%", "")),
                            str(row.get("Name", ""))[:48],
                            str(row.get("MemUsage", "")).split(" /")[0]))
        except (ValueError, TypeError):
            pass
    METRICS["top_cpu_containers"] = [f"{name} {cpu:.0f}% CPU, {mem} RAM" for cpu, name, mem in sorted(ranking, reverse=True)[:4]]


def check_services_network():
    raw, err = cmd(["systemctl", "--failed", "--no-legend", "--plain"], timeout=4)
    names = [line.split()[0] for line in raw.splitlines() if line.strip() and "." in line.split()[0]]
    if err:
        add("Systemd", "Unknown", f"Failed units could not be inspected ({err})")
    elif names:
        add("Systemd", "Warning", "Failed services: " + ", ".join(names[:6]),
            "Inspect individual units before acting.",
            ["systemctl --failed", "systemctl status UNIT --no-pager", "journalctl -u UNIT -b -n 80"])
    else:
        add("Systemd", "OK", "No failed system services")
    bt, _ = cmd(["systemctl", "is-enabled", "bluetooth.service"], timeout=2)
    METRICS["bluetooth_service"] = bt.strip() or "unknown"
    clock, _ = cmd(["timedatectl", "show", "--property=NTPSynchronized", "--value"], timeout=3)
    if clock == "yes":
        add("Clock sync", "OK", "System time synchronized")
    elif clock == "no" and METRICS.get("uptime_days", 0) >= 0.1:
        add("Clock sync", "Warning", "System time not reported NTP-synchronized",
            "Clock drift can break HTTPS certificates, logs and Tailscale.", ["timedatectl status", "systemctl status systemd-timesyncd --no-pager"])
    else:
        add("Clock sync", "Info", "Time sync unknown or system recently booted")

    if EXPECT_TAILSCALE and shutil.which("tailscale"):
        raw, err = cmd(["tailscale", "status", "--json"], timeout=5)
        try:
            obj = json.loads(raw)
        except ValueError:
            add("Tailscale", "Warning", "Tailscale status unavailable",
                "Confirm the daemon and tunnel state.", ["sudo systemctl status tailscaled", "tailscale status"])
        else:
            backend = obj.get("BackendState", "unknown")
            health = obj.get("Health") or []
            if backend != "Running" or health:
                msg = f"Backend {backend}" + (f"; {len(health)} reported health warning(s)" if health else "")
                add("Tailscale", "Warning", msg,
                    "Inspect Tailscale connectivity and the daemon.", ["tailscale status", "tailscale netcheck", "sudo systemctl status tailscaled"])
            else:
                add("Tailscale", "OK", "VPN backend running; no local health warnings")
    elif EXPECT_TAILSCALE:
        add("Tailscale", "Unknown", "Tailscale CLI unavailable; tunnel not verified")
    else:
        add("Tailscale", "Info", "Tailscale not installed (not required)")

    # No external address is stored in the output.
    raw, err = cmd(["ip", "route", "show", "default"], timeout=3)
    if not raw:
        add("Gateway", "Warning", "No default route detected", "Inspect host routing.", ["ip -br addr", "ip route", "resolvectl status"])
    else:
        add("Gateway", "OK", "Default route present")
    raw, err = cmd(["getent", "ahostsv4", "github.com"], timeout=5)
    if raw:
        add("DNS", "OK", "External DNS resolution succeeded")
    else:
        add("DNS", "Warning", "External DNS resolution failed or timed out",
            "Check resolver and upstream connectivity.", ["resolvectl status", "getent ahostsv4 github.com"])


def check_journal():
    # No results can mean missing permissions, not a clean kernel. Test access first.
    sample, sample_error = cmd(
        ["journalctl", "-k", "-b", "0", "--no-pager", "-n", "1", "-o", "json"],
        timeout=4,
    )
    if not sample:
        add("Kernel journal", "Unknown", "Cannot verify access to kernel journal; no kernel log entry available",
            "For complete crash diagnostics allow this user to read system journals (e.g. adm group).",
            ["id -nG", "sudo journalctl -k -b -n 5", "sudo usermod -aG adm USER"])
        return
    # Explicit -b all matters: journalctl -k otherwise limits to current boot!
    pattern = (r"Buffer I/O error|I/O error, dev|blk_update_request|EXT4-fs error|BTRFS.*error|"
               r"nvme.*(?:timeout|reset|I/O error)|list_del corruption|hci_chan_del|"
               r"kernel panic|BUG:|Oops:|general protection fault|watchdog.*lockup|"
               r"amdgpu.*(?:error|fail|reset|timeout|hang|fault)|i915.*(?:error|fail|reset|timeout|hang|fault)|"
               r"GPU reset|Out of memory:|oom-kill|Memory cgroup out of memory|thermal throttling")
    raw, err = cmd(["journalctl", "-k", "-b", "all", "--since", "-7 days", "--no-pager", "-q",
                    "--case-sensitive=no", "-g", pattern, "-o", "json", "-n", "500"], timeout=9)
    if err and not raw:
        add("Kernel journal", "Unknown", "Kernel history could not be read",
            "Confirm systemd journal availability and persistent storage.",
            ["sudo journalctl --list-boots", "sudo journalctl -k -b -1 -n 40"])
        return
    if os.path.isdir("/var/log/journal"):
        add("Crash log retention", "OK", "Persistent systemd journal directory exists")
    else:
        add("Crash log retention", "Unknown", "Persistent journal directory absent; older boot logs may be lost",
            "Verify the journal's Storage setting before enabling persistence.",
            ["journalctl --disk-usage", "sudo journalctl --list-boots", "grep '^Storage=' /etc/systemd/journald.conf"])
    now = time.time()
    counts = Counter()
    old = Counter()
    if len(raw.splitlines()) >= 500:
        add("Journal coverage", "Unknown", "Kernel journal scan hit 500-line cap; earlier matches could be omitted",
            "Narrow the time window or increase capped collection after checking journal size.",
            ["sudo journalctl -k -b all --since '24 hours ago' -p warning --no-pager | tail -n 100"])
    for line in raw.splitlines():
        try:
            obj = json.loads(line)
            msg = str(obj.get("MESSAGE", ""))
            timestamp = int(obj.get("__REALTIME_TIMESTAMP", "0")) / 1000000
        except (ValueError, TypeError):
            continue
        low = msg.lower()
        if re.search(r"buffer i/o error|i/o error, dev|blk_update_request|ext4-fs error|btrfs.*error|nvme.*(?:timeout|reset|i/o error)", low):
            kind = "Storage I/O"
        elif re.search(r"hci_chan_del|list_del corruption", low):
            kind = "Bluetooth/kernel corruption"
        elif re.search(r"kernel panic|bug:|oops:|general protection fault|watchdog.*lockup", low):
            kind = "Kernel faults"
        elif re.search(r"amdgpu|i915|gpu reset", low):
            kind = "GPU"
        elif re.search(r"out of memory|oom-kill", low):
            kind = "OOM"
        elif "thermal" in low:
            kind = "Thermal throttling"
        else:
            continue
        # Store categories and counts, not raw potentially sensitive journal messages.
        (counts if (0 <= now - timestamp <= SECONDS) else old)[kind] += 1
    METRICS["kernel_issues_last_24h"] = dict(counts)
    METRICS["kernel_issues_prior_7d"] = dict(old)
    if counts:
        for kind, amount in counts.items():
            if kind == "Storage I/O":
                status = "Critical" if amount >= 2 else "Warning"
                action = "Inspect the affected block device and controller; identify its stable disk ID."
                commands = ["sudo journalctl -k -b all --since '24 hours ago' -g 'I/O error|Buffer I/O' --no-pager -n 80", "lsblk -f", "sudo smartctl --scan-open"]
            elif kind in ("Bluetooth/kernel corruption", "Kernel faults"):
                status = "Critical"
                action = "Investigate crash signatures and current kernel; check Bluetooth service state."
                commands = ["uname -r", "systemctl is-enabled bluetooth.service", "sudo journalctl -k -b all -g 'hci_chan_del|list_del corruption|BUG:|Oops:' -n 80"]
            elif kind == "GPU":
                status, action = "Warning", "Check AMD graphics driver resets without assuming the GPU is faulty."
                commands = ["lspci -nn | grep -Ei 'vga|display|3d'", "sudo journalctl -k -b all -g 'amdgpu|gpu reset' -n 80"]
            else:
                status, action = "Warning", "Review the relevant kernel events and their timing."
                commands = ["sudo journalctl -k -b all --since '24 hours ago' -p warning --no-pager -n 100", "free -h", "vmstat 1 5"]
            add(f"Kernel: {kind}", status, f"{amount} matching journal line(s) within last 24h", action, commands)
    else:
        add("Kernel journal", "OK", "No matched critical kernel errors in the last 24h")
    if old:
        HIST = ", ".join(f"{name} ({n})" for name, n in old.items())
        HISTORY.append("Earlier within last 7 days, but not last 24h: " + HIST)
        if old.get("Bluetooth/kernel corruption") and METRICS.get("bluetooth_service") != "masked":
            add("Bluetooth", "Warning", "Earlier Bluetooth crash signatures found; Bluetooth service is not masked",
                "Confirm whether Bluetooth is needed and whether the historical issue was addressed.",
                ["systemctl is-enabled bluetooth.service", "sudo systemctl mask --now bluetooth.service"])
    boots, _ = cmd(["journalctl", "--list-boots", "--no-pager", "-q"], timeout=3)
    boot_times = []
    for line in boots.splitlines():
        if not re.match(r"\s*-?\d+\s+[0-9a-f]{32}", line):
            continue
        dates = re.findall(r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+"
                           r"(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})", line)
        if dates:
            try:
                boot_times.append(time.mktime(dt.datetime.strptime(dates[0], "%Y-%m-%d %H:%M:%S").timetuple()))
            except ValueError:
                pass
    METRICS["journal_boots_available"] = len([line for line in boots.splitlines() if re.match(r"\s*-?\d+\s+[0-9a-f]{32}", line)])
    in_24h = sum(0 <= now - boot < SECONDS for boot in boot_times)
    METRICS["boots_last_24h"] = in_24h
    if in_24h >= 3:
        add("Reboot frequency", "Warning", f"{in_24h} boot records in 24h (possible reboot loop)",
            "Determine whether reboots were planned and correlate preceding journal entries.",
            ["sudo journalctl --list-boots", "last -x reboot | head -20", "sudo journalctl -k -b -1 -p warning -n 100"])
    elif in_24h:
        add("Reboot frequency", "OK", f"{in_24h} boot(s) in 24h; review if unexpected")
    elif boot_times:
        add("Reboot frequency", "OK", "No boot detected in last 24h")
    else:
        add("Reboot frequency", "Info", "No parsable historical boot timestamps; reboot-loop check limited")


def finalize():
    def sort_key(item):
        return (-SEVERITY[item["status"]], item["section"])
    issues = sorted([c for c in CHECKS if c["status"] in ("Critical", "Warning", "Unknown")], key=sort_key)
    warning = sum(c["status"] == "Warning" for c in CHECKS)
    critical = sum(c["status"] == "Critical" for c in CHECKS)
    unknown = sum(c["status"] == "Unknown" for c in CHECKS)
    status = "Critical" if critical else "Warning" if warning else "Incomplete" if unknown else "Healthy"
    stamp = dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="seconds")
    lines = [f"## Debian host health — {status}",
             f"**Checked:** {stamp}  ",
             f"**Kernel:** `{METRICS.get('kernel','unknown')}` · **Uptime:** {METRICS.get('uptime_days','?')} days  ",
             f"**Checks:** {len(CHECKS)} · Critical: {critical} · Warnings: {warning} · Unverified: {unknown}", ""]
    if status == "Healthy":
        lines.extend(["**All monitored checks passed.**", ""])
    else:
        lines.extend(["### Needs attention", ""])
        for issue in issues[:12]:
            lines.append(f"**{issue['status']} — {issue['section']}:** {issue['summary']}")
            if issue["action"]:
                lines.append(f"  - Next: {issue['action']}")
            for line in issue["commands"][:3]:
                lines.append(f"  - `{line}`")
            lines.append("")
        if len(issues) > 12:
            lines.append(f"_{len(issues)-12} additional findings omitted; see prompt for all issue summaries._")
    lines.extend(["### Other checks", ""])
    for check in CHECKS:
        if check["status"] == "OK":
            lines.append(f"- **{check['section']}** · {check['summary']}")
    info = [c for c in CHECKS if c["status"] == "Info"]
    if info:
        lines.extend(["", "### Coverage notes"])
        lines += [f"- {c['section']}: {c['summary']}" for c in info]
    if HISTORY:
        lines.extend(["", "### Historical context (not a current alarm)"])
        lines += [f"- {line}" for line in HISTORY]
    if METRICS.get("top_cpu_containers"):
        lines.extend(["", "### Busy Docker containers (snapshot)"])
        lines += [f"- {line}" for line in METRICS["top_cpu_containers"]]
    lines.extend(["", "_Read-only assessment. One-time samples and heuristic thresholds are not a diagnosis._"])
    report = "\n".join(lines)
    # Prompt is deliberately bounded and structured to fit HA state attributes.
    prompt_lines = [
        "Please analyze this Debian host health-check output from my self-hosted server.",
        "Prioritize actual threats, distinguish active problems from old events, and avoid speculative fixes.",
        "For each problem: root-cause hypotheses ranked by evidence, exact safe read-only commands to run next,",
        "what output would confirm/reject each hypothesis, and then any proposed fix with risks and rollback.",
        "Please distinguish active errors from historical kernel events and cumulative SMART counters.",
        "Do not assume that a missing journal or SMART result means the host is healthy.", "", report,
        "", "## Structured health data", json.dumps({
            "version": VERSION, "status": status,
            "metrics": METRICS, "findings": [{k: c[k] for k in ("section", "status", "summary", "action", "commands")} for c in issues],
        }, ensure_ascii=False, separators=(",", ":"))]
    prompt = "\n".join(prompt_lines)
    # HA Recorder caps one entity's combined attributes at 16 KiB; bound both.
    def clip_utf8(value, max_bytes, suffix):
        raw = value.encode("utf-8")
        if len(raw) <= max_bytes:
            return value
        return raw[:max_bytes - len(suffix.encode("utf-8"))].decode("utf-8", "ignore") + suffix
    report = clip_utf8(report, 4300, "\n... report shortened; see host diagnostic command.")
    prompt = clip_utf8(prompt, 7600, "\n... prompt shortened; ask for specific follow-up logs.")
    metric_names = ("cpu_cores", "uptime_days", "load_5m", "cpu_busy_pct_sample",
                    "cpu_iowait_pct_sample", "ram_total_gib", "ram_available_gib",
                    "ram_available_pct", "swap_used_gib", "swap_pages_per_sec_sample",
                    "memory_psi_pct", "i/o_psi_pct", "highest_temperature_c",
                    "docker_running", "docker_total", "boots_last_24h",
                    "bluetooth_service")
    safe_metrics = {k: METRICS[k] for k in metric_names if k in METRICS}
    return {"status": status, "checked_at": stamp, "version": VERSION,
            "metrics": safe_metrics,
            "critical_count": critical, "warning_count": warning,
            "unknown_count": unknown, "issue_count": len(issues),
            "check_count": len(CHECKS), "report": report, "prompt": prompt}


def main():
    if len(sys.argv) != 1:
        print("Usage: debian-sentinel-collector (no arguments)", file=sys.stderr)
        return 2
    for check in (check_cpu_memory, check_live_activity, check_thermal, check_filesystems,
                  check_services_network, check_journal, check_docker, check_smart):
        try:
            check()
        except Exception as exc:  # Keep the output usable even if one probe breaks.
            add(check.__name__, "Unknown", f"Probe failed: {type(exc).__name__}")
    print(json.dumps(finalize(), ensure_ascii=False, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
