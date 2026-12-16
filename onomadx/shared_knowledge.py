from __future__ import annotations

from pathlib import Path
from typing import Optional
import os
import re
import stat

# ═══════════════════════════════════════════════════════════════
# SHARED KNOWLEDGE
# ═══════════════════════════════════════════════════════════════


SENSITIVE_PATHS = ["/", "/etc", "/root", "/proc", "/sys", "/boot", "/dev", "/var/run", "/run",
                   "/var/lib/nomad", "/opt/nomad", "/var/lib/docker", "/var/lib/containerd",
                   "/var/lib/kubelet", "/home", "/usr", "/bin", "/sbin", "/lib", "/lib64",
                   "/var/log", "/etc/nomad.d", "/var/lib/vault", "/etc/ssl/private"]
RUNTIME_SOCKETS = ("docker.sock", "containerd.sock", "crio.sock", "podman.sock", "dockershim.sock",
                   "/run/containerd", "/var/run/docker", "nomad.sock")
DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "SYS_RAWIO", "SYS_BOOT",
                  "DAC_READ_SEARCH", "NET_ADMIN", "SYS_TIME", "MAC_ADMIN",
                  "MAC_OVERRIDE", "BPF", "PERFMON", "SYSLOG", "LINUX_IMMUTABLE"}
WEAK_CIPHER_MARKERS = ("CBC", "3DES", "RC4", "NULL", "EXPORT", "DES_")
SECRET_KEY_RE = re.compile(r"(?i)(pass(word|wd)?|secret|token|api[_\-]?key|private[_\-]?key|"
                           r"credential|access[_\-]?key|auth[_\-]?key|client[_\-]?secret)")
TEMPLATE_SECRET_RE = re.compile(r"\b(secret|secrets|nomadVar|nomadVarList|pkiCert|caRoot)\s+\"|"
                                r"\.Data\.(data\.)?\w*(pass|secret|token|key|cert)", re.I)
UUID_RE = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
NOMAD_TOKEN_RE = re.compile(
    r"(?i)(nomad_token|secret_?id|replication_token|\btoken|x-nomad-token|bootstrap)"
    r"[\"']?\s*[:=]\s*[\"']?(" + UUID_RE + r")")
VAULT_TOKEN_RE = re.compile(r"\b(hv[sbr]\.[A-Za-z0-9_\-]{20,}|s\.[A-Za-z0-9]{24})\b")
PEM_KEY_RE = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
CURL_SH_RE = re.compile(r"(curl|wget)[^|;&]*\|\s*(ba|z|k)?sh\b", re.I)
JDWP_RE = re.compile(r"(-agentlib:jdwp|-Xrunjdwp|-Xdebug)", re.I)

def path_is_sensitive(p: str) -> bool:
    p = p.rstrip("/") or "/"
    for s in SENSITIVE_PATHS:
        if s == "/":
            if p == "/":
                return True
            continue
        if p == s or p.startswith(s + "/"):
            return True
    return False

def path_is_socket(p: str) -> bool:
    return any(s in p for s in RUNTIME_SOCKETS)

def file_mode(p: Optional[Path]) -> Optional[int]:
    if p is None:
        return None
    try:
        return stat.S_IMODE(os.stat(p).st_mode)
    except OSError:
        return None

def fmt_mode(m: Optional[int]) -> str:
    return "?" if m is None else oct(m)[2:].zfill(4)
