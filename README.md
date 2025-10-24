# Burp ClusterBomb Tools

A compact toolkit of custom Python scripts created during my PortSwigger Web Security Academy journey to automate SQL injection enumeration and SSRF testing.
Each script was designed to save manual effort while working inside Burp Suite using its **ClusterBomb** payload position strategy.

> **Note:** These scripts are for **educational and authorized testing only** — do not use against systems without explicit permission.

---

## 🧩 Tools Overview

| Script | Technique | Description |
|---------|------------|-------------|
| `ClusterBomBool.py` | Boolean-based SQLi | Infers characters by comparing True/False conditions |
| `clusterBomb.py` | Error-based SQLi | Extracts characters using DB error responses |
| `ClusterBomTime.py` | Time-based SQLi | Uses server response delay to identify matches |
| `ssrf_listener.py` | SSRF | Minimal HTTP listener to capture SSRF callbacks |

---

## ⚙️ Requirements

- Python 3.8+
- Requests library → `pip install requests`
- Burp Suite running on `127.0.0.1:8080` (for proxy interception)

---

## 🚀 Usage

### Boolean-based SQLi
```bash
python3 ClusterBomBool.py https://example.com
