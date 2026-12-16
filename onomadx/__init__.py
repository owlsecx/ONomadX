# ONomadX — HashiCorp Nomad Security Auditor
# Audits HashiCorp Nomad configurations off disk (read-only): an HCL-subset
# (and JSON) parser builds a document model from agent configs, job specs and
# ACL policies, then checks TLS, gossip encryption, ACLs, task drivers, volumes,
# templates, artifacts, Vault integration, secret exposure and file permissions.
# Findings map to CWE / MITRE ATT&CK with a score, an A–F grade, hardened
# templates and TXT / MD / JSON / CSV / SARIF export. Standard library only.

__version__ = "1.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
