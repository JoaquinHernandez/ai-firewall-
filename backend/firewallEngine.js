import { execFile } from "node:child_process";
import { promisify } from "node:util";
import net from "node:net";

const execFileAsync = promisify(execFile);

// In-memory active ban table: ip -> { ip, family, reason, provider, expiresAt, mode, strikes }
const activeBans = new Map();
const strikeHistory = new Map();

function ipv4ToInt(ip) {
  return ip.split(".").reduce((acc, oct) => (acc << 8) + Number(oct), 0) >>> 0;
}

export function isAllowlisted(ip, allowlist) {
  const ipVersion = net.isIP(ip);
  if (!ipVersion) return false;

  for (const entry of allowlist) {
    if (entry === ip) return true;
    if (ipVersion === 4 && entry.includes("/")) {
      const [subnet, prefixStr] = entry.split("/");
      const prefix = Number(prefixStr);
      if (net.isIP(subnet) === 4 && prefix >= 0 && prefix <= 32) {
        const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
        if ((ipv4ToInt(ip) & mask) === (ipv4ToInt(subnet) & mask)) {
          return true;
        }
      }
    }
  }
  return false;
}

export function getActiveBans() {
  const now = Date.now();
  for (const [ip, ban] of activeBans.entries()) {
    if (ban.expiresAt <= now) activeBans.delete(ip);
  }
  return Array.from(activeBans.values()).sort((a, b) => b.expiresAt - a.expiresAt);
}

export async function enforceBlock(srcIp, verdict, providerLabel, config) {
  const family = net.isIP(srcIp);
  if (!family) {
    return { status: "SKIPPED", detail: `Invalid IP format: ${srcIp}` };
  }

  if (isAllowlisted(srcIp, config.allowlist)) {
    return { status: "PROTECTED", detail: `${srcIp} matched permanent allowlist/CIDR.` };
  }

  if (
    verdict.recommended_action !== "BLOCK_IP_TEMP" ||
    Number(verdict.confidence) < Number(config.confidenceThreshold)
  ) {
    return {
      status: "NO_BLOCK",
      detail: `Action=${verdict.recommended_action}, Confidence=${verdict.confidence} (Threshold=${config.confidenceThreshold})`
    };
  }

  // Repeat-offender TTL escalation (doubles per strike, capped at 24h)
  const strikes = (strikeHistory.get(srcIp) || 0) + 1;
  strikeHistory.set(srcIp, strikes);
  const baseTtl = Math.min(Math.max(Number(verdict.ttl_seconds) || 900, 60), 86400);
  const ttl = Math.min(baseTtl * Math.pow(2, strikes - 1), 86400);

  const ipsetName = family === 6 ? config.ipsetV6 : config.ipsetV4;
  const banRecord = {
    ip: srcIp,
    family: `IPv${family}`,
    reason: verdict.threat_type || "malicious_activity",
    provider: providerLabel,
    strikes,
    ttlSeconds: ttl,
    mode: config.enforcementMode,
    expiresAt: Date.now() + ttl * 1000
  };

  if (config.enforcementMode !== "ACTIVE") {
    activeBans.set(srcIp, banRecord);
    return {
      status: "SHADOW_BLOCK",
      detail: `[DRY-RUN] Strike #${strikes} — Would run: ipset add ${ipsetName} ${srcIp} timeout ${ttl} -exist`
    };
  }

  try {
    await execFileAsync("sudo", [
      "ipset",
      "add",
      ipsetName,
      srcIp,
      "timeout",
      String(ttl),
      "-exist"
    ]);
    activeBans.set(srcIp, banRecord);
    return {
      status: "ENFORCED_IPSET",
      detail: `Blocked ${srcIp} in '${ipsetName}' for ${ttl}s (Strike #${strikes})`
    };
  } catch (err) {
    return {
      status: "ENFORCEMENT_ERROR",
      detail: `ipset command failed: ${err.message}`
    };
  }
}

export async function unbanIp(srcIp, config) {
  const family = net.isIP(srcIp);
  if (!family) return { ok: false, detail: `Invalid IP: ${srcIp}` };

  activeBans.delete(srcIp);
  strikeHistory.delete(srcIp);

  if (config.enforcementMode !== "ACTIVE") {
    return { ok: true, detail: `Removed ${srcIp} from SHADOW ban table.` };
  }

  const ipsetName = family === 6 ? config.ipsetV6 : config.ipsetV4;
  try {
    await execFileAsync("sudo", ["ipset", "del", ipsetName, srcIp, "-exist"]);
    return { ok: true, detail: `Unbanned ${srcIp} from kernel ipset '${ipsetName}'.` };
  } catch (err) {
    return { ok: false, detail: `ipset del failed: ${err.message}` };
  }
}

export async function flushAllBans(config) {
  activeBans.clear();
  strikeHistory.clear();

  if (config.enforcementMode !== "ACTIVE") {
    return { ok: true, detail: "Cleared all SHADOW bans." };
  }

  try {
    await execFileAsync("sudo", ["ipset", "flush", config.ipsetV4]);
    await execFileAsync("sudo", ["ipset", "flush", config.ipsetV6]);
    return { ok: true, detail: `Flushed kernel ipsets '${config.ipsetV4}' and '${config.ipsetV6}'.` };
  } catch (err) {
    return { ok: false, detail: `ipset flush failed: ${err.message}` };
  }
}
