# ai-firewall-
# 
# AI Firewall

<img width="1344" height="756" alt="image" src="https://github.com/user-attachments/assets/95aa37fe-0103-48cd-95ba-7f7a898d9dbf" />

A config-driven, model-agnostic **AI Firewall Control Plane** built with **Node.js (Express)** and **React (Vite)**. It decouples out-of-band AI threat triage from deterministic Linux kernel enforcement (`ipset` + `iptables` / `ip6tables`), allowing you to swap between **Ollama**, **Gemini**, **vLLM**, **LiteLLM**, or any **OpenAI-compatible** endpoint via a single JSON configuration file.

## Features

- **Dual-Stack Kernel Enforcement (IPv4 + IPv6):** Automatically routes IPv4 and IPv6 attackers into dedicated kernel `ipset` tables (`ai_fw_v4` and `ai_fw_v6`).
- **Model-Agnostic AI Router:** Zero vendor SDK lock-in using native Node 20+ `fetch`, supporting automatic provider failover and fail-open safety.
- **Tier-0 Deterministic Fast-Path:** Blocks extreme volumetric bursts (`req_per_min >= tier0BurstRpm`) in milliseconds without spending LLM tokens.
- **CIDR-Aware Allowlist Immunity:** Protects management IPs and entire private/VPN subnets (e.g., `10.0.0.0/8`, `192.168.0.0/16`) from accidental lockouts.
- **Repeat-Offender Escalation:** Automatically doubles ban TTLs on repeated high-confidence strikes (capped at 24 hours).
- **SOC Firewall Console:** View active bans with expiration timers, switch AI providers live, toggle `SHADOW` vs. `ACTIVE` mode, manually block/unban IPs, or trigger an emergency flush.
- **Tamper-Evident Audit Trail:** Appends SHA-256 hashed records to `backend/audit.jsonl` and writes timestamped config backups to `backend/backups/` before any live config change.

---

## Architecture

1. **Inline Data Plane (Kernel):** `iptables` / `ip6tables` drop packets matching `ai_fw_v4` / `ai_fw_v6` at wire speed—zero LLM latency in the live traffic path.
2. **Out-of-Band AI Control Plane:** Sanitized WAF/proxy telemetry is posted to `/api/telemetry`, evaluated by Tier-0 rules or the configured LLM, and validated against a strict JSON schema.
3. **Firewall Engine:** Enforces allowlist/CIDR checks, confidence thresholds, and `SHADOW` (dry-run) vs. `ACTIVE` (`ipset`) execution using `execFile` (no shell interpolation).

---

## Quick Start

### 1. Initialize Linux Kernel Firewall Tables (Required for `ACTIVE` Mode)
```bash
chmod +x scripts/setup-firewall.sh
./scripts/setup-firewall.sh

cd backend
cp ../.env.example .env
# Edit .env to set PERIMETER_API_KEY (and GEMINI_API_KEY / OPENAI_API_KEY if using cloud models)
npm install
npm start
cd frontend
npm install
npm run dev

Configuration (backend/ai-firewall.config.json)
enforcementMode: "SHADOW" (dry-run logging) or "ACTIVE" (live kernel ipset blocking).

confidenceThreshold: Minimum AI confidence (0.5–1.0) required to trigger a block.

tier0BurstRpm: Requests-per-minute threshold for instant deterministic blocking.

allowlist: Permanent IPs and IPv4 CIDR ranges immune to blocking.

activeProvider & fallbackOrder: Define your primary AI provider and automatic failover chain.

# Health check
curl -s [http://127.0.0.1:4001/api/health](http://127.0.0.1:4001/api/health)

# Simulate a Tier-0 burst
curl -s -X POST [http://127.0.0.1:4001/api/telemetry](http://127.0.0.1:4001/api/telemetry) \
  -H "Content-Type: application/json" \
  -H "X-API-Key: change-me-to-a-strong-random-token" \
  -d '{"src_ip":"198.51.100.77","layer":"L3_L4","method":"GET","path":"/","status":429,"req_per_min":450}'
