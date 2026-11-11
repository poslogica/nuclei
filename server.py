"""MCP server that drives Nuclei through the docker-compose stack next to this file.

Why this looks the way it does:

* Findings go to a file, never into the tool response. A busy scan produces more
  than any response budget can carry, and a truncated response silently drops
  criticals. The JSONL is copied to the host scan dir; the reply carries counts,
  a deduplicated sample, and the evidence path.
* Scope is enforced here, before anything is sent to Nuclei. PTES/OSSTMM assume a
  signed scope; a wrapper that scans whatever string it is handed is a liability.
* Timeouts kill the scan. `docker compose exec` dying does not kill the process
  running inside the container, so each run carries an execution id that is also
  used to pkill the orphan.
"""

import ipaddress
import json
import os
import re
import signal
import subprocess
import time
import uuid
from collections import Counter
from datetime import datetime, timezone

from mcp.server.fastmcp import FastMCP

HERE = os.path.dirname(os.path.abspath(__file__))
COMPOSE_FILE = os.path.join(HERE, "docker-compose.yml")
SERVICE = "nuclei"

# Finished scan output, copied to the host so a report can cite it.
SCAN_DIR = os.environ.get("PENTEST_SCAN_DIR") or os.path.join(HERE, "scans")
REMOTE_SCAN_DIR = "/root/scans"
# One hostname / wildcard / CIDR per line. Missing or empty = nothing is scanned.
SCOPE_FILE = os.environ.get("PENTEST_SCOPE_FILE") or os.path.join(HERE, "scope.txt")
# Break-glass for lab targets with no meaningful hostname. Set deliberately.
ALLOW_ANY = os.environ.get("PENTEST_ALLOW_ANY") == "1"

MAX_RESPONSE_CHARS = 12_000
TOP_FINDINGS = 40

# Default template tree inside the container (persisted on nuclei-data volume).
TEMPLATES_DIR = "/root/nuclei-templates"

AUDIT_LOG = os.path.join(HERE, "scans.log.jsonl")
AUDIT_MAX_BYTES = 5 * 1024 * 1024          # rotate at 5 MiB, keep .1 .. .5
AUDIT_BACKUPS = 5

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info", "unknown"]

mcp = FastMCP("nuclei")


# --------------------------------------------------------------------------- #
# scope enforcement
# --------------------------------------------------------------------------- #
def _scope_rules() -> list[str]:
    if not os.path.exists(SCOPE_FILE):
        return []
    rules = []
    with open(SCOPE_FILE) as f:
        for line in f:
            entry = line.split("#", 1)[0].strip()
            if entry:
                rules.append(entry)
    return rules


def _host_of(target: str) -> str:
    """Bare hostname/IP of a target string: no scheme, port, or path."""
    host = target.strip()
    if "://" in host:
        host = host.split("://", 1)[1]
    host = host.split("/", 1)[0].split("?", 1)[0]
    if host.startswith("["):                            # [::1]:8080
        host = host.split("]", 1)[0] + "]"
    elif host.count(":") == 1:
        host = host.rsplit(":", 1)[0]
    return host.lower().rstrip(".")


def _host_in_scope(host: str, rules: list[str]) -> bool:
    for rule in rules:
        r = rule.lower().rstrip(".")
        if r.startswith("*.") or r.startswith("."):
            suffix = r.lstrip("*")
            if host == suffix.lstrip(".") or host.endswith(suffix):
                return True
        elif "/" in r:
            try:
                if ipaddress.ip_address(host.strip("[]")) in ipaddress.ip_network(r, strict=False):
                    return True
            except ValueError:
                pass                                    # CIDR rule, hostname target
        elif host == r:
            return True
    return False


def _scope_error(targets: list[str]) -> str | None:
    """Error string when the scan must not run, else None."""
    rules = _scope_rules()
    if not rules and not ALLOW_ANY:
        return (
            f"SCOPE NOT DEFINED - refusing to scan. Put every authorized host in "
            f"{SCOPE_FILE} (hostname, *.wildcard, or CIDR, one per line), or set "
            f"PENTEST_ALLOW_ANY=1 for lab use only."
        )
    if not rules:
        return None
    offenders = sorted({_host_of(t) for t in targets if not _host_in_scope(_host_of(t), rules)})
    if offenders:
        return (
            f"OUT OF SCOPE - refusing to scan: {', '.join(offenders)}. "
            f"Authorized targets live in {SCOPE_FILE}. A pentest tool must not touch "
            f"a host that is not on the signed scope."
        )
    return None


# --------------------------------------------------------------------------- #
# docker plumbing
# --------------------------------------------------------------------------- #
def _compose(*args: str, timeout: int, input_text: str | None = None):
    return subprocess.run(
        ["docker", "compose", "-f", COMPOSE_FILE, *args],
        capture_output=True, text=True, timeout=timeout, input=input_text,
    )


def _sh(script: str, timeout: int = 60, input_text: str | None = None):
    return _compose("exec", "-T", SERVICE, "sh", "-c", script,
                    timeout=timeout, input_text=input_text)


def _rotate_audit_log() -> None:
    """scans.log.jsonl -> .1 -> .2 ... -> .N (oldest dropped) once too big."""
    if not os.path.exists(AUDIT_LOG) or os.path.getsize(AUDIT_LOG) < AUDIT_MAX_BYTES:
        return
    for i in range(AUDIT_BACKUPS - 1, 0, -1):
        if os.path.exists(f"{AUDIT_LOG}.{i}"):
            os.replace(f"{AUDIT_LOG}.{i}", f"{AUDIT_LOG}.{i + 1}")
    os.replace(AUDIT_LOG, f"{AUDIT_LOG}.1")


def _audit(entry: dict) -> None:
    """Append one JSONL line per run and mirror it into `docker logs nuclei`."""
    line = json.dumps(entry)
    try:
        _rotate_audit_log()
        with open(AUDIT_LOG, "a") as f:
            f.write(line + "\n")
        _compose("exec", "-T", SERVICE, "sh", "-c", "cat > /proc/1/fd/1",
                 input_text=line + "\n", timeout=15)
    except Exception:
        pass                                    # logging must never break a scan


# --------------------------------------------------------------------------- #
# scan
# --------------------------------------------------------------------------- #
def _split_targets(target: str) -> list[str]:
    return [t.strip() for t in re.split(r"[\n,]", target) if t.strip()]


def _severity_of(finding: dict) -> str:
    return (finding.get("info", {}).get("severity")
            or finding.get("severity") or "unknown").lower()


def _summarise(findings: list[dict]) -> tuple[Counter, list[str]]:
    """Raw counts plus a deduplicated (template-id, matched-at) sample."""
    counts: Counter = Counter(_severity_of(f) for f in findings)
    unique: dict[tuple, dict] = {}
    for f in findings:
        unique.setdefault((f.get("template-id"), f.get("matched-at") or f.get("url")), f)

    lines = []
    for sev in SEVERITY_ORDER:
        for f in [x for x in unique.values() if _severity_of(x) == sev][:TOP_FINDINGS]:
            lines.append(
                f"[{sev.upper():8}] {f.get('template-id') or f.get('matcher-name') or '?'}"
                f"  {f.get('matched-at') or f.get('url') or f.get('host') or ''}"
            )
    return counts, lines


def _read_jsonl(path: str) -> list[dict]:
    out = []
    if not os.path.exists(path):
        return out
    with open(path) as f:
        for ln in f:
            ln = ln.strip()
            if ln.startswith("{"):
                try:
                    out.append(json.loads(ln))
                except json.JSONDecodeError:
                    pass
    return out


def _run_scan(args: list[str], targets_desc: str, run_id: str, timeout_seconds: int) -> str:
    started = time.time()
    os.makedirs(SCAN_DIR, exist_ok=True)
    host_jsonl = os.path.join(SCAN_DIR, f"{run_id}.jsonl")
    remote_jsonl = f"{REMOTE_SCAN_DIR}/{run_id}.jsonl"

    _compose("up", "-d", "--quiet-pull", timeout=120)      # no-op if already running
    _sh(f"mkdir -p {REMOTE_SCAN_DIR}", timeout=30)

    # NOTE: -id is nuclei's TEMPLATE-ID FILTER, not a run label. Passing our
    # run_id there filtered every template away ("no templates provided for
    # scan" / "no templates with tech tag") — found 2026-11-12. The run marker
    # rides in the -o evidence path instead; pkill targets that path.
    argv = ["docker", "compose", "-f", COMPOSE_FILE, "exec", "-T", SERVICE,
            "nuclei", *args, "-o", remote_jsonl]
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, start_new_session=True)
    timed_out = False
    try:
        stdout, stderr = proc.communicate(timeout=timeout_seconds)
        rc: int | None = proc.returncode
    except subprocess.TimeoutExpired:
        timed_out = True
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)    # local client group
        try:
            _sh(f"pkill -f '{run_id}.jsonl'", timeout=30)   # the orphan inside
        except Exception:
            pass
        stdout, stderr = proc.communicate()
        rc = None

    # Whatever the exit status, keep what was found.
    try:
        _compose("cp", f"{SERVICE}:{remote_jsonl}", host_jsonl, timeout=120)
    except Exception:
        pass
    findings = _read_jsonl(host_jsonl)
    counts, lines = _summarise(findings)

    _audit({
        "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "run_id": run_id,
        "targets": targets_desc,
        "args": args,
        "exit": rc,
        "timed_out": timed_out,
        "seconds": round(time.time() - started, 1),
        "findings": len(findings),
        "by_severity": {s: counts[s] for s in SEVERITY_ORDER if counts[s]},
        "output": host_jsonl,
    })

    status = f"TIMEOUT after {timeout_seconds}s (scan killed)" if timed_out else f"exit {rc}"
    header = [
        f"run_id {run_id}   targets: {targets_desc}",
        f"status: {status}",
        f"duration {round(time.time() - started, 1)}s   findings {len(findings)}   "
        + "  ".join(f"{s}:{counts[s]}" for s in SEVERITY_ORDER if counts[s]),
        f"evidence (host): {host_jsonl}",
        f"evidence (container): {remote_jsonl}",
        f"audit: {AUDIT_LOG}",
    ]
    if lines:
        body = "\n".join(lines[:TOP_FINDINGS])
        if len(lines) > TOP_FINDINGS:
            body += f"\n... {len(lines) - TOP_FINDINGS} more unique findings in the evidence file"
    else:
        tail = (stderr or stdout or "").strip().splitlines()[-6:]
        body = "\n".join(tail) if tail else "(no findings)"

    text = "\n".join(header) + "\n\n" + body
    if len(text) > MAX_RESPONSE_CHARS:
        text = text[:MAX_RESPONSE_CHARS] + f"\n[response clipped; full findings in {host_jsonl}]"
    return text + "\n\nReproduce every finding manually (curl/nmap) before it goes into a report."


# --------------------------------------------------------------------------- #
# tools
# --------------------------------------------------------------------------- #
@mcp.tool()
def nuclei_scan(
    target: str,
    tags: str = "",
    severity: str = "",
    templates: str = "",
    workflows: str = "",
    exclude_tags: str = "",
    rate_limit: int = 50,
    timeout_seconds: int = 600,
) -> str:
    """Run an authorized Nuclei scan against targets that are in scope.
    
    target: one URL/host, several separated by commas or newlines, or
    "@/root/scans/list.txt" for a target list inside the container (every line is
    checked against the scope file before the scan starts). tags/severity: comma
    separated (severity: info,low,medium,high,critical). If you pass a template
    path (e.g. "http/miscellaneous/") it is used; otherwise auto-scan (Wappalyzer
    tech detection) is engaged. Findings are written to a JSONL evidence file;
    the reply gives counts, a deduplicated sample, and the path.
    """
    target = target.strip()
    if not target:
        return "no target given"

    if target.startswith("@"):
        p = _sh(f"cat {target[1:]}", timeout=60)
        list_hosts = _split_targets(p.stdout)
        if not list_hosts:
            return f"target list {target} is empty or missing inside the container"
        err = _scope_error(list_hosts)
        if err:
            return err + f"\n(list {target} holds {len(list_hosts)} targets)"
        target_arg = ["-l", target[1:]]
        targets_desc = f"{target} ({len(list_hosts)} targets)"
    else:
        hosts = _split_targets(target)
        err = _scope_error(hosts)
        if err:
            return err
        if len(hosts) > 1:
            list_path = f"{REMOTE_SCAN_DIR}/targets-{uuid.uuid4().hex[:8]}.txt"
            _sh(f"cat > {list_path}", timeout=60, input_text="\n".join(hosts) + "\n")
            target_arg = ["-l", list_path]
        else:
            target_arg = ["-u", hosts[0]]
        targets_desc = ", ".join(hosts)

    # Build notable scan arguments.
    args = ["-jsonl", "-silent", "-nc", "-omit-raw", "-rl", str(rate_limit)] + target_arg
    if tags:
        args += ["-tags", tags]
    if severity:
        args += ["-severity", severity]
    if exclude_tags:
        args += ["-etags", exclude_tags]
    if workflows:
        args += ["-w", workflows]
    # Use -t if a template path is given (relative paths resolve against the
    # container template tree); otherwise auto-scan (-as).
    if templates:
        resolved = []
        for t in (x.strip() for x in templates.split(",") if x.strip()):
            resolved.append(t if t.startswith("/") else f"{TEMPLATES_DIR}/{t}")
        args += ["-t", ",".join(resolved)]
    else:
        args += ["-as"]

    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:6]
    return _run_scan(args, targets_desc, run_id, timeout_seconds)


@mcp.tool()
def nuclei_environment() -> str:
    """Scope plus the tooling manifest (versions and sha256) that belongs in a
    report's evidence appendix."""
    rules = _scope_rules()
    out = [f"scope file: {SCOPE_FILE}",
           f"PENTEST_ALLOW_ANY: {'on (lab only)' if ALLOW_ANY else 'off'}",
           "authorized targets:" if rules else "NO SCOPE DEFINED - every scan is refused.",
           *[f"  {r}" for r in rules],
           f"scan evidence dir (host): {SCAN_DIR}",
           ""]
    p = _sh("echo '== tool manifest (name version sha256 source) =='; "
            "cat /root/tools/versions.txt 2>/dev/null || echo '(none)'; "
            "echo '== scanners =='; for t in nuclei subfinder httpx dnsx naabu katana nmap; do "
            "printf '%-9s %s\\n' \"$t\" \"$(command -v $t || echo MISSING)\"; done; "
            "echo '== templates =='; find /root/nuclei-templates -name '*.yaml' | wc -l")
    out.append(p.stdout.strip() or "(container not reachable)")
    return "\n".join(out)


@mcp.tool()
def nuclei_update_templates() -> str:
    """Download/update the Nuclei template library into the persistent volume."""
    _compose("up", "-d", "--quiet-pull", timeout=120)
    try:
        p = _compose("exec", "-T", SERVICE, "nuclei", "-update-templates", "-nc", timeout=600)
    except subprocess.TimeoutExpired:
        return "template update timed out after 600s"
    _audit({"time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "args": ["-update-templates"], "exit": p.returncode, "findings": 0})
    return (p.stdout.strip() or p.stderr.strip()[-2000:] or "ok")[:MAX_RESPONSE_CHARS]


@mcp.tool()
def nuclei_version() -> str:
    """Show Nuclei, template, and scanner versions for the evidence appendix."""
    return nuclei_environment()


if __name__ == "__main__":
    mcp.run()
