# Web Application Firewall with ML Based Anomaly Detection


## Overview

Traditional Web Application Firewalls rely on manually curated rule sets (signatures) that must be constantly updated. This project takes a **machine-learning-first** approach using the **Isolation Forest** algorithm — an unsupervised anomaly detection technique that learns the profile of *normal* (benign) HTTP traffic and flags anything that deviates significantly as **anomalous / malicious**.

**Key advantages:**

- **No labelled attack data required** — the model is trained exclusively on good traffic.
- **Zero-day detection** — novel attacks that deviate from normal patterns are caught even without a signature.
- **Lightweight** — pure Python, no external WAF engine dependencies.
- **Configurable** — works with any website or web application as the upstream target.

**Attacks detected:** SQL Injection, Cross-Site Scripting (XSS), Command Injection, Path Traversal, encoded/obfuscated payloads, and more.

**Flow:**
1. Client sends an HTTP request to the reverse proxy (`proxy.py`).
2. The proxy delegates inspection to the **WAF engine** (`waf.py`).
3. The WAF engine's **ML detector** extracts a **12-dimensional feature vector** and runs it through the **Isolation Forest** model.
4. If the model predicts **+1 (normal)** → the proxy forwards the request to the upstream server.
5. If the model predicts **-1 (anomaly)** → the proxy returns a `403 Forbidden` JSON response.
6. Every request (allowed or blocked) is logged to `logs/waf_YYYY-MM-DD.log`.


## Prerequisites

| Requirement       | Version    |
|--------------------|-----------| 
| **Python**         | 3.8+      |
| **scikit-learn**   | ≥ 1.0     |
| **pandas**         | ≥ 1.3     |
| **numpy**          | ≥ 1.20    |

---

## Installation

```bash
# 1. Clone the repository
git clone <repository-url>
cd WAF_Isolation_Forest

# 2. Create a virtual environment (recommended)
python -m venv venv

# On Windows:
venv\Scripts\activate

# On Linux/macOS:
source venv/bin/activate

# 3. Install dependencies
pip install scikit-learn pandas numpy
```
## Usage

### Step 1 -- Parse Training Data (Optional)

> **Skip this step if `Training Data/Good_requests.csv` and `Training Data/All_data.csv` already exist** (they are included in the repository).

If you have new Burp Suite XML log files to parse:

```bash
# Parse benign traffic
python log_parse.py --log path/to/good_request.log --output "Training Data/Good_requests.csv" --label good

# Parse malicious traffic
python log_parse.py --log path/to/bad_request.log --output "Training Data/Malicious_Requests.csv" --label bad
```

### Step 2 — Train the Model

```bash
python train_model.py
```

### Step 3 — Run the WAF Proxy

Deploy the WAF in front of the website you want to protect. The WAF binds on `0.0.0.0` by default so it accepts traffic from any client on the network.

```bash
# Protect a website running at 192.168.1.50 on port 80
python proxy.py --upstream http://192.168.1.50:80

# Protect a website on a different port
python proxy.py --port 8080 --upstream http://192.168.1.50:3000

# More examples:
python proxy.py --upstream http://10.0.0.5:8000         # Django app on internal network
python proxy.py --upstream http://webapp-server:80       # Hostname-based
python proxy.py --upstream http://demo.testfire.net      # External site
```

**Command-line arguments:**

| Argument      | Default                    | Description                                       |
|---------------|----------------------------|---------------------------------------------------|
| `--host`      | `0.0.0.0`                  | Address to bind (0.0.0.0 = all network interfaces)|
| `--port`      | `8080`                     | Port to listen on                                 |
| `--upstream`  | `http://localhost:80`      | URL of the actual website to protect              |

## Feature Vector
Each HTTP request is converted into a **12-dimensional numeric vector**:

| #  | Feature           | Description                                     |
|----|-------------------|-------------------------------------------------|
| 1  | `single_q`        | Count of `'` (single quote) characters          |
| 2  | `double_q`        | Count of `"` (double quote) characters          |
| 3  | `dashes`          | Count of `--` (SQL comment) sequences           |
| 4  | `braces`          | Count of `(` (function call) characters         |
| 5  | `spaces`          | Count of space characters (URL-decoded)         |
| 6  | `percentages`     | Count of `%` in raw URL (0 if ≤ 3)              |
| 7  | `semicolons`      | Count of `;` (statement separator) characters   |
| 8  | `angle_brackets`  | Count of `<` and `>` (HTML/XSS indicators)      |
| 9  | `special_chars`   | Count of `$`, `&`, `\|` (shell metacharacters)  |
| 10 | `path_length`     | Total length of decoded URL path                |
| 11 | `body_length`     | Total length of decoded POST body               |
| 12 | `badwords_count`  | Occurrences of attack keywords (sleep, select, union, drop, script, admin, etc.) |

Features are extracted from both the URL **path** and the request **body**, after URL-decoding.

---

## Configuration

### Isolation Forest Hyperparameters (`train_model.py`)

| Parameter        | Default | Description                                    |
|------------------|---------|------------------------------------------------|
| `N_ESTIMATORS`   | 200     | Number of isolation trees in the ensemble      |
| `CONTAMINATION`  | 0.01    | Expected outlier fraction in training data     |
| `RANDOM_STATE`   | 42      | Random seed for reproducibility                |


## Logs

The WAF writes **JSON-lines** log files to `logs/waf_YYYY-MM-DD.log`:

```json
{
  "timestamp": "2026-04-25T10:30:00Z",
  "path": "/api/users",
  "body": "",
  "prediction": 1,
  "score": 0.359957,
  "action": "ALLOW"
}
```

Each record includes:

| Field         | Description                                     |
|---------------|-------------------------------------------------|
| `timestamp`   | UTC timestamp of the request                    |
| `path`        | URL path (with query string)                    |
| `body`        | Request body (truncated to 500 chars)           |
| `prediction`  | `+1` = normal, `-1` = anomaly                   |
| `score`       | Anomaly score (lower = more anomalous)          |
| `action`      | `ALLOW` or `BLOCK`                              |

---

## Deployment Guide
**Step-by-step:**

1. **Deploy the WAF** on a server that sits in front of your web application:
   ```bash
   python proxy.py --port 8080 --upstream http://192.168.1.50:80
   ```

2. **Route all traffic through the WAF** — point your DNS or load balancer to the WAF server's IP and port instead of the web server directly.

3. **Block direct access** to the upstream web server using firewall rules — only allow connections from the WAF server's IP. This ensures attackers cannot bypass the WAF.

4. **Production hardening** (recommended):
   - Run behind **nginx** or **HAProxy** for TLS/HTTPS termination.
   - Use a process manager like **systemd** or **supervisord** to keep the WAF running.
   - Set up log rotation for the `logs/` directory.


## Troubleshooting

| Issue                                     | Solution                                                   |
|-------------------------------------------|------------------------------------------------------------| 
| `Model/scaler file not found`             | Run `python train_model.py` first                          |
| `Connection refused` on upstream          | Ensure the upstream server is running and URL is correct    |
| Legitimate requests being blocked (FP)    | Lower `CONTAMINATION` in `train_model.py` and retrain      |
| Attacks not being blocked (FN)            | Extend `BADWORDS`, increase `CONTAMINATION`, or add features|
| `502 Bad Gateway`                         | Upstream server is down or unreachable                      |


