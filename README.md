# sec-writeups

Security case writeups from real-world exercises and hackathon simulations — documenting exploitation chains, root causes, and defensive lessons.

> All scenarios are based on authorized security exercises and simulated environments. No real systems, credentials, or organizations are identified.

---

## Cases

| # | Title | Category | Difficulty |
|---|---|---|---|
| [01](cases/01-linux-pivot/) | Linux Exposed, Reverse Proxy Misconfiguration and Pivot via SSH Tunnel | Web · Lateral Movement · Pivoting | Medium |
| [02](cases/02-container-metadata/) | Containerized Linux App, Cloud Metadata Abuse and Temporary Identity Escalation | Cloud · IAM · Container | Hard |
| [03](cases/03-linux-privesc-systemd/) | Linux Host, systemd Service Abuse and Privilege Escalation Without a Public Exploit | Privilege Escalation · Linux | Hard |
| [04](cases/04-kubernetes-rbac/) | Kubernetes, Excessive Service Account and Lateral Movement Between Namespaces | Cloud · K8s · Lateral Movement | Expert |
| [05](cases/05-cloud-iam-trust/) | Cloud IAM, Weak Trust Policy Condition and Privilege Escalation via Role Chaining | Cloud · IAM · Privilege Escalation | Expert |

---

## Structure

Each case follows the same format:

- **Scenario** — environment context and starting conditions
- **Reconnaissance** — what was identified and how
- **Exploitation Chain** — step-by-step with commands
- **Root Cause** — what went wrong and why
- **Lessons Learned** — defensive takeaways

---

## Author

Julio Mauro · [github.com/juliomauro](https://github.com/juliomauro)  
IT Security Specialist · Vulnerability Management · Cloud Security
