from __future__ import annotations

from typing import Dict, Tuple

# ═══════════════════════════════════════════════════════════════
# HARDENED TEMPLATES
# ═══════════════════════════════════════════════════════════════


TEMPLATE_SERVER = '''# ONomadX hardened Nomad SERVER agent — /etc/nomad.d/server.hcl
# chmod 0640 root:nomad  ·  data_dir 0700 nomad:nomad
datacenter           = "dc1"
region               = "global"
data_dir             = "/opt/nomad/data"
plugin_dir           = "/opt/nomad/plugins"
bind_addr            = "{{ GetPrivateIP }}"
log_level            = "INFO"
enable_syslog        = true
enable_debug         = false
disable_update_check = true

server {
  enabled          = true
  bootstrap_expect = 3
  # replace with the output of: nomad operator gossip keyring generate
  encrypt          = "UkVQTEFDRS1NRS1XSVRILUdFTkVSQVRFRC1LRVkhISE="
}

acl {
  enabled    = true
  token_ttl  = "30s"
  policy_ttl = "60s"
}

tls {
  http                   = true
  rpc                    = true
  ca_file                = "/etc/nomad.d/tls/nomad-agent-ca.pem"
  cert_file              = "/etc/nomad.d/tls/global-server-nomad.pem"
  key_file               = "/etc/nomad.d/tls/global-server-nomad-key.pem"
  verify_server_hostname = true
  verify_https_client    = true
  tls_min_version        = "tls12"
}

ui {
  enabled = true
}

audit {
  enabled = true
  sink "audit" {
    type   = "file"
    format = "json"
    path   = "/var/log/nomad/audit.json"
  }
}

limits {
  http_max_conns_per_client = 100
  rpc_max_conns_per_client  = 100
}
'''

TEMPLATE_CLIENT = '''# ONomadX hardened Nomad CLIENT agent — /etc/nomad.d/client.hcl
datacenter    = "dc1"
data_dir      = "/opt/nomad/data"
plugin_dir    = "/opt/nomad/plugins"
bind_addr     = "{{ GetPrivateIP }}"
log_level     = "INFO"
enable_syslog = true
enable_debug  = false

client {
  enabled             = true
  servers             = ["nomad-1.internal:4647", "nomad-2.internal:4647", "nomad-3.internal:4647"]
  disable_remote_exec = true

  host_volume "app-data" {
    path      = "/srv/nomad/app-data"
    read_only = true
  }
}

acl {
  enabled = true
}

tls {
  http                   = true
  rpc                    = true
  ca_file                = "/etc/nomad.d/tls/nomad-agent-ca.pem"
  cert_file              = "/etc/nomad.d/tls/global-client-nomad.pem"
  key_file               = "/etc/nomad.d/tls/global-client-nomad-key.pem"
  verify_server_hostname = true
  verify_https_client    = true
  tls_min_version        = "tls12"
}

plugin "raw_exec" {
  config {
    enabled = false
  }
}

plugin "docker" {
  config {
    allow_privileged = false
    allow_caps       = ["audit_write", "chown", "fowner", "kill", "net_bind_service", "setgid", "setuid"]
    volumes {
      enabled = false
    }
  }
}

limits {
  http_max_conns_per_client = 100
}
'''

TEMPLATE_JOB = '''# ONomadX hardened job spec — web.nomad.hcl
job "web" {
  datacenters = ["dc1"]
  type        = "service"

  group "web" {
    count = 2

    network {
      mode = "bridge"
      port "http" {
        to = 8080
      }
    }

    task "app" {
      driver = "docker"
      user   = "10001"

      config {
        image           = "registry.internal/web:1.4.2@sha256:0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"
        ports           = ["http"]
        readonly_rootfs = true
        cap_drop        = ["all"]
        security_opt    = ["no-new-privileges"]
      }

      identity {
        file = true
        env  = false
      }

      template {
        data        = <<-EOH
          {{ with secret "kv/data/web" }}
          DB_PASSWORD={{ .Data.data.password }}
          {{ end }}
        EOH
        destination = "secrets/app.env"
        perms       = "0400"
        env         = true
      }

      artifact {
        source = "https://releases.internal/web/config-1.4.2.tar.gz"
        options {
          checksum = "sha256:9b74c9897bac770ffc029102a200c5de9b74c9897bac770ffc029102a200c5de"
        }
      }

      resources {
        cpu        = 500
        memory     = 256
        memory_max = 512
      }

      vault {
        role = "web"
      }
    }
  }
}
'''

TEMPLATE_ANON = '''# ONomadX hardened anonymous policy — nomad acl policy apply anonymous anonymous.hcl
# Unauthenticated callers get nothing except read on nodes (for health dashboards).
# Remove the node block entirely if not required.
namespace "default" {
  policy = "deny"
}

node {
  policy = "read"
}
'''

TEMPLATES: Dict[str, Tuple[str, str]] = {
    "server":    (TEMPLATE_SERVER, "Hardened server agent (ACL, mTLS, gossip key, audit, limits)"),
    "client":    (TEMPLATE_CLIENT, "Hardened client agent (raw_exec off, docker locked down)"),
    "job":       (TEMPLATE_JOB,    "Hardened job (digest-pinned image, secrets/ templates, limits)"),
    "anonymous": (TEMPLATE_ANON,   "Locked-down anonymous ACL policy"),
}

def template_text(which: str) -> str:
    return TEMPLATES.get(which, ("", ""))[0]
