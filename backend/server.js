import express from "express";
import cors from "cors";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { analyzeTelemetry } from "./aiRouter.js";
import { enforceBlock, getActiveBans, unbanIp, flushAllBans } from "./firewallEngine.js";

const app = express();
app.use(cors());
app.use(express.json({ limit: "256kb" }));

const CONFIG_PATH = path.resolve("./ai-firewall.config.json");
const AUDIT_LOG_PATH = path.resolve("./audit.jsonl");
const BACKUP_DIR = path.resolve("./backups");

let config = JSON.parse(fs.readFileSync(CONFIG_PATH, "utf-8"));
const recentVerdicts = [];

function requireApiKey(req, res, next) {
  const expected = process.env.PERIMETER_API_KEY;
  if (!expected) return next();
  if (req.headers["x-api-key"] !== expected) {
    return res.status(401).json({ error: "Unauthorized: invalid or missing X-API-Key" });
  }
  next();
}

function writeConfigSafely(newConfig) {
  if (!fs.existsSync(BACKUP_DIR)) fs.mkdirSync(BACKUP_DIR, { recursive: true });
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  fs.copyFileSync(CONFIG_PATH, path.join(BACKUP_DIR, `config-${stamp}.json`));
  const tmpPath = `${CONFIG_PATH}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(newConfig, null, 2));
  fs.renameSync(tmpPath, CONFIG_PATH);
}

function appendAuditRecord(record) {
  const sha256 = crypto.createHash("sha256").update(JSON.stringify(record)).digest("hex");
  fs.appendFileSync(AUDIT_LOG_PATH, `${JSON.stringify({ ...record, sha256 })}\n`);
}

app.get("/api/health", (req, res) => {
  res.json({ ok: true, mode: config.enforcementMode, provider: config.activeProvider });
});

app.get("/api/status", (req, res) => {
  res.json({
    enforcementMode: config.enforcementMode,
    confidenceThreshold: config.confidenceThreshold,
    tier0BurstRpm: config.tier0BurstRpm,
    activeProvider: config.activeProvider,
    availableProviders: Object.keys(config.providers),
    allowlist: config.allowlist,
    activeBans: getActiveBans(),
    recentVerdicts
  });
});

app.post("/api/config", requireApiKey, (req, res) => {
  const { activeProvider, enforcementMode, confidenceThreshold } = req.body;
  if (activeProvider && config.providers[activeProvider]) config.activeProvider = activeProvider;
  if (["SHADOW", "ACTIVE"].includes(enforcementMode)) config.enforcementMode = enforcementMode;
  if (confidenceThreshold !== undefined) {
    const val = Number(confidenceThreshold);
    if (val >= 0.5 && val <= 1.0) config.confidenceThreshold = val;
  }
  writeConfigSafely(config);
  res.json({ ok: true });
});

app.post("/api/telemetry", requireApiKey, async (req, res) => {
  const event = req.body || {};
  const aiResult = await analyzeTelemetry(event, config);
  const providerLabel = `${aiResult.providerUsed} (${aiResult.modelUsed})`;
  const enforcement = await enforceBlock(event.src_ip, aiResult.verdict, providerLabel, config);

  const record = {
    id: `evt_${Date.now()}`,
    timestamp: new Date().toISOString(),
    src_ip: event.src_ip,
    path: event.path || "/",
    provider: providerLabel,
    ...aiResult.verdict,
    enforcement
  };

  recentVerdicts.unshift(record);
  if (recentVerdicts.length > 50) recentVerdicts.pop();
  appendAuditRecord(record);
  res.json(record);
});

app.post("/api/bans/manual", requireApiKey, async (req, res) => {
  const { ip, ttl_seconds = 3600, reason = "manual_soc_block" } = req.body || {};
  const verdict = {
    threat_type: reason,
    confidence: 1.0,
    recommended_action: "BLOCK_IP_TEMP",
    ttl_seconds: Number(ttl_seconds),
    evidence_summary: "Manual firewall block issued from SOC console."
  };
  const enforcement = await enforceBlock(ip, verdict, "manual-admin", config);
  appendAuditRecord({ id: `man_${Date.now()}`, timestamp: new Date().toISOString(), src_ip: ip, ...verdict, enforcement });
  res.json(enforcement);
});

app.post("/api/bans/unban", requireApiKey, async (req, res) => {
  const { ip } = req.body || {};
  const result = await unbanIp(ip, config);
  appendAuditRecord({ id: `unb_${Date.now()}`, timestamp: new Date().toISOString(), action: "UNBAN", src_ip: ip, result });
  res.json(result);
});

app.post("/api/bans/flush", requireApiKey, async (req, res) => {
  const result = await flushAllBans(config);
  appendAuditRecord({ id: `fls_${Date.now()}`, timestamp: new Date().toISOString(), action: "FLUSH_ALL", result });
  res.json(result);
});

const PORT = process.env.PORT || 4001;
app.listen(PORT, "127.0.0.1", () => {
  console.log(`AI Firewall Control Plane listening on http://127.0.0.1:${PORT}`);
});
