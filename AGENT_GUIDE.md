# Endpoint Agent Guide

AegisEDR includes a cross-platform Python 3.12+ endpoint monitoring agent (`agent/aegis_agent/`) supporting **Windows** and **Linux**.

## Capabilities

- **System Monitoring (`collectors/system.py`)**: CPU, memory, disk utilization, logged-in users, and agent self-integrity health (`healthy` / `tamper_warning`).
- **Process Monitoring (`collectors/process.py`)**: PID, PPID, process name, executable path, command line, user context, CPU/memory %, start time, SHA-256 hash (cached by path/mtime/size), and parent ancestry chain.
- **Network Monitoring (`collectors/network.py`)**: TCP/UDP active connections, local/remote endpoints, state, PID/process association, and external/unusual-port flagging.
- **File Integrity Monitoring (`collectors/file.py`)**: Real-time `watchdog` observer capturing file creation, modification, deletion, and moves with SHA-256 hashing and executable/mass-modification severity classification.
- **Platform Adapters (`adapters/windows.py`, `adapters/linux.py`)**:
  - Windows: Registry `Run` key persistence monitoring and Startup folder checks.
  - Linux: `/etc/cron.d` & `/etc/systemd/system` unit checks and `/var/log/auth.log` / `/var/log/secure` authentication failure monitoring.
- **Offline Buffering & Secure Transport (`storage.py`, `transport.py`)**: Persistent SQLite FIFO buffer with automatic flush upon reconnect, TLS certificate validation, per-device `X-Agent-Id` / `X-Agent-Secret`, and replay-resistant nonces + timestamps.

## CLI Usage

```bash
cd agent
python -m venv .venv
# Activate venv, then:
pip install -r requirements.txt

# 1. Enroll using a tenant Enrollment API key generated in the SOC Dashboard
python -m aegis_agent.cli enroll \
  --server-url https://YOUR_HOST/api/v1 \
  --enrollment-key aegis_YOUR_KEY

# 2. Run foreground or install as a system service
python -m aegis_agent.cli run
```

Service installers are located in `agent/deploy/`:
- Linux systemd: `agent/deploy/install_linux.sh` and `agent/deploy/aegis-agent.service`
- Windows scheduled startup task: `agent/deploy/install_windows_service.ps1`
