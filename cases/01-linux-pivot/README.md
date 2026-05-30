# Case 01 — Linux Exposed, Reverse Proxy Misconfiguration and Pivot via SSH Tunnel

**Difficulty:** Medium  
**Environment:** Linux · Nginx · SSH · Private Network  
**Category:** Web · Lateral Movement · Pivoting  
**Flag:** `FLAG{linux_pivot_started_with_one_bad_header}`

---

## Scenario

A Linux server exposed to the internet with a seemingly small attack surface. Only two public ports were responding: a simple HTTP application and an SSH service protected by key authentication. At first glance, no obvious direct exploitation path.

The challenge was to go from an apparently static web application to a host that had no public route, no external DNS entry, and accepted no direct connection.

---

## Reconnaissance

Initial scan revealed:

```
PORT   STATE SERVICE
22/tcp open  ssh
80/tcp open  http
```

The HTTP application returned simple responses. No obvious forms, no login, no CMS. But careful analysis of headers and behavior revealed inconsistencies:

- Responses to certain paths included internal proxy headers (`X-Forwarded-For`, `Via`)
- Some paths returned `502 Bad Gateway` — indicating a backend process on localhost
- Error messages exposed Nginx version and upstream address (`127.0.0.1:8080`)

---

## Exploitation Chain

### Step 1 — Reverse proxy header manipulation

Nginx was forwarding requests to an internal application at `127.0.0.1:8080`. Administrative routes were restricted by origin, but the proxy accepted `X-Forwarded-For` and `X-Real-IP` headers without validation.

```http
GET /admin/diagnostics HTTP/1.1
Host: target.example.com
X-Forwarded-For: 127.0.0.1
X-Real-IP: 127.0.0.1
```

Response: `200 OK` — the admin panel was now accessible.

### Step 2 — Information disclosure via diagnostic endpoint

The admin panel exposed system diagnostics: environment variables, configuration paths, and log fragments. No shell, no direct file read — but enough operational context.

In one of the log fragments:

```
[deploy] Running SSH key rotation for internal hosts
[deploy] Using key: /tmp/deploy_key_20231105
[deploy] Target: 10.10.0.0/24
```

A temporary SSH deploy key was being used to access internal hosts on a private subnet.

### Step 3 — Recovering the deploy key

The diagnostic endpoint allowed reading specific paths. The temporary key was still present on disk:

```http
GET /admin/diagnostics?path=/tmp/deploy_key_20231105
```

Low-privilege key — but valid for SSH access to internal hosts.

### Step 4 — SSH tunnel to reach the internal network

With the key in hand, a reverse tunnel was created to expose the internal network through the compromised server:

```bash
ssh -i deploy_key_20231105 -L 1080:10.10.0.0:22 deploy@target.example.com -N
```

### Step 5 — Internal host mapping without noisy scanning

Instead of a broad scan that could trigger alerts, targeted probing via the tunnel was used to identify live hosts responding on port 22 and 80 on the `10.10.0.0/24` range.

```bash
for i in $(seq 1 254); do
  nc -z -w1 10.10.0.$i 22 2>/dev/null && echo "10.10.0.$i open"
done
```

### Step 6 — Flag retrieval

One internal host responded on port 80 with an application only reachable from the compromised server. The flag was exposed at `/flag`:

```
FLAG{linux_pivot_started_with_one_bad_header}
```

---

## Root Cause

| Finding | Risk |
|---|---|
| Nginx accepting `X-Forwarded-For` without validation | Bypass of origin-based access control |
| Admin panel accessible via header manipulation | Unauthorized access to internal functionality |
| Verbose logs exposing operational credentials | Credential leakage via diagnostic endpoint |
| Temporary SSH key not cleaned up after use | Persistent access vector |
| Internal network reachable from internet-facing host | Insufficient network segmentation |

---

## Lessons Learned

**For defenders:**
- Never trust `X-Forwarded-For` or `X-Real-IP` headers for access control decisions — they are trivially forged
- Restrict admin endpoints by network-level controls, not just header-based origin checks
- Rotate and delete temporary credentials immediately after use
- Limit outbound connectivity from internet-facing hosts to only required destinations
- Log access to sensitive paths and alert on anomalous patterns

**The core problem** was not a single CVE. It was a combination of a misconfigured reverse proxy, verbose operational logs, a forgotten credential, and poor network segmentation — each individually low-risk, together forming a full compromise chain.
