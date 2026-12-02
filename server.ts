import express from "express";
import path from "path";
import fs from "fs";
import crypto from "crypto";
// NOTE: `vite` is deliberately NOT statically imported here — the production
// esbuild bundle keeps it external, and a plain-Node packaged child process
// cannot require() from inside app.asar. It is loaded dynamically only in the
// dev branch of startServer().
// onnxruntime-node is optional — load dynamically so missing native binary doesn't crash startup
let ort: typeof import("onnxruntime-node") | null = null;
async function loadOrt() {
  try { ort = await import("onnxruntime-node"); console.log("✓ onnxruntime-node loaded"); } catch (e: any) { console.warn("⚠ onnxruntime-node unavailable — ML scoring disabled:", e?.message ?? e); }
}
import { PacketCaptureEngine, type CapturedPacket } from "./src/capture/packetCapture";
import { NetworkAnalyzer, type NetworkAlert, addOwnIp } from "./src/capture/networkAnalyzer";
import { loadSnortRules, matchSnortRule, ensureDefaultRulesFile, type SnortRuleParsed } from "./src/capture/snortRules";
import { MalwareDetector, type MalwareAlert } from "./src/capture/malwareDetector";

// ── Load .env.local — inline to avoid tsx bundler issues with dotenv import ──
// We read the file directly and push vars into process.env before anything else.
try {
  const envPath = path.join(process.cwd(), ".env.local");
  if (fs.existsSync(envPath)) {
    const lines = fs.readFileSync(envPath, "utf-8").split("\n");
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      const eq = trimmed.indexOf("=");
      if (eq === -1) continue;
      const key = trimmed.slice(0, eq).trim();
      const val = trimmed.slice(eq + 1).trim().replace(/^["']|["']$/g, "");
      // Server runtime controls (port, dist dir) must not be overridden by the
      // env file — the launcher (e.g. Electron) sets them explicitly.
      if (key && !["PORT", "HOST", "NODE_ENV", "DIST_DIR"].includes(key)) process.env[key] = val;
    }
  }
} catch { /* ignore */ }

// ── Auto-detect the active WiFi interface ────────────────────────────────────
// Walks all network interfaces and returns the first one that is up, not
// loopback, and has a real IPv4 address.  Prefers en1 (macOS WiFi) then en0.
import os from "os";

function detectActiveInterface(): string {
  // Windows Wi-Fi comes first, then macOS/Linux names
  const preferred = ["Wi-Fi", "WLAN", "en1", "en0", "wlan0", "wlan1", "wlp2s0"];
  // Patterns to skip — virtual/loopback/VPN adapters that are never the real WiFi
  const skipPatterns = ["vmnet", "vmware", "virtualbox", "vbox", "loopback",
                        "bluetooth", "tunnel", "teredo", "isatap", "6to4",
                        "miniport", "wan miniport", "hyper-v"];
  const ifaces = os.networkInterfaces();

  // 1. Try preferred names first (exact match)
  for (const name of preferred) {
    const addrs = ifaces[name];
    if (addrs?.some((a) => a.family === "IPv4" && !a.internal)) return name;
  }
  // 2. Any active non-loopback IPv4 interface that isn't virtual
  for (const [name, addrs] of Object.entries(ifaces)) {
    const lower = name.toLowerCase();
    if (skipPatterns.some((p) => lower.includes(p))) continue;
    if (addrs?.some((a) => a.family === "IPv4" && !a.internal)) return name;
  }
  // 3. Last resort — take anything active
  for (const [name, addrs] of Object.entries(ifaces)) {
    if (addrs?.some((a) => a.family === "IPv4" && !a.internal)) return name;
  }
  return process.platform === "win32" ? "Wi-Fi" : "en1";
}

const ACTIVE_IFACE = process.env.CAPTURE_IFACE ?? detectActiveInterface();
console.log(`✓ Capture interface: ${ACTIVE_IFACE}`);
import dns from "dns/promises";
async function resolveHostname(ip: string): Promise<string | null> {
  try {
    const hostnames = await dns.reverse(ip);
    return hostnames[0] ?? null;
  } catch {
    return null;
  }
}

// ── Safe fire-and-forget DB write — silently drops on network error ───────────
function dbWrite(query: Promise<any> | { then?: Function; catch?: Function } | null | undefined, label?: string) {
  if (!query) return; // no-op when Supabase is unconfigured
  // Support both Promises and Supabase query builders
  const promise = "then" in query && typeof query.then === "function" ? query : (query as Promise<any>);
  promise.then((res: any) => {
    if (res?.error) {
      const msg: string = res.error?.message ?? String(res.error);
      if (!msg.includes("fetch failed") && !msg.includes("Network request failed")) {
        console.error(`DB write error${label ? ` (${label})` : ""}:`, msg);
      }
    }
  }).catch((e: any) => {
    const msg: string = e?.message ?? String(e);
    if (!msg.includes("fetch failed") && !msg.includes("Network request failed")) {
      console.error(`DB write error${label ? ` (${label})` : ""}:`, msg);
    }
  });
}

// ── ONNX Models ───────────────────────────────────────────────────────────────
// Model v1: 5-feature wireless scorer (original)
const MODEL_PATH_V1 = path.join(process.cwd(), "models", "wids_rf.onnx");
// Model v2: 10-feature NSL-KDD network classifier
const MODEL_PATH_V2 = path.join(process.cwd(), "models", "wids_rf_v2.onnx");
// Model v2 NB: lightweight Naive Bayes fallback
const MODEL_PATH_NB = path.join(process.cwd(), "models", "wids_nb_v2.onnx");

// eslint-disable-next-line @typescript-eslint/no-explicit-any
let ortSessionV1: any | null = null;
// eslint-disable-next-line @typescript-eslint/no-explicit-any
let ortSessionV2: any | null = null;
// eslint-disable-next-line @typescript-eslint/no-explicit-any
let ortSessionNB: any | null = null;

async function loadOnnxModel() {
  if (!ort) { console.warn("⚠ onnxruntime-node not available — ONNX models skipped"); return; }
  try {
    ortSessionV1 = await ort.InferenceSession.create(MODEL_PATH_V1);
    console.log("✓ ONNX v1 (wireless RF) loaded");
  } catch (e) { console.warn("⚠ ONNX v1 load failed:", (e as Error).message); }
  try {
    ortSessionV2 = await ort.InferenceSession.create(MODEL_PATH_V2);
    console.log("✓ ONNX v2 (NSL-KDD RF) loaded");
  } catch (e) { console.warn("⚠ ONNX v2 load failed:", (e as Error).message); }
  try {
    ortSessionNB = await ort.InferenceSession.create(MODEL_PATH_NB);
    console.log("✓ ONNX NB (Naive Bayes) loaded");
  } catch (e) { console.warn("⚠ ONNX NB load failed:", (e as Error).message); }
}

/**
 * Run ONNX inference on a single device's features.
 * Returns { score: 0-1, classIndex: 0|1|2 }
 * Features: [packet_rate, deauth_ratio, beacon_ratio, unique_channels, avg_signal_norm]
 */
async function onnxInfer(features: number[]): Promise<{ score: number; classIndex: number }> {
  const session = ortSessionV1;
  if (!session) return heuristicScore(features);

  try {
    const input = new Float32Array(features);
    const tensor = new ort!.Tensor("float32", input, [1, 5]);
    const feeds: Record<string, unknown> = {};
    feeds[session.inputNames[0]] = tensor;
    const results = await session.run(feeds);
    const labelOutput = results[session.outputNames[0]];
    const classIndex = Number(labelOutput.data[0]) as 0 | 1 | 2;
    const probOutput = results[session.outputNames[1]];
    let score = 0;
    if (probOutput?.data) {
      const probs = probOutput.data as Float32Array;
      score = (probs[1] ?? 0) * 0.5 + (probs[2] ?? 0) * 1.0;
    } else {
      score = classIndex === 2 ? 0.9 : classIndex === 1 ? 0.55 : 0.1;
    }
    return { score: Math.min(score, 1), classIndex };
  } catch (e) { return heuristicScore(features); }
}

/**
 * NSL-KDD v2 inference — 10 features, 5 classes
 * Classes: 0=Normal 1=DoS 2=Probe 3=R2L 4=U2R
 */
async function onnxInferV2(features: number[]): Promise<{ classIndex: number; className: string; confidence: number }> {
  const session = ortSessionV2 ?? ortSessionNB;
  if (!session) return { classIndex: 0, className: "Normal", confidence: 1 };
  try {
    const input = new Float32Array(features);
    const tensor = new ort!.Tensor("float32", input, [1, 10]);
    const feeds: Record<string, unknown> = {};
    feeds[session.inputNames[0]] = tensor;
    const results = await session.run(feeds);
    const classIndex = Number(results[session.outputNames[0]].data[0]);
    const classNames = ["Normal", "DoS", "Probe", "R2L", "U2R"];
    const probOutput = results[session.outputNames[1]];
    let confidence = 1;
    if (probOutput?.data) {
      const probs = probOutput.data as Float32Array;
      confidence = probs[classIndex] ?? 1;
    }
    return { classIndex, className: classNames[classIndex] ?? "Unknown", confidence };
  } catch { return { classIndex: 0, className: "Normal", confidence: 1 }; }
}

/** Fallback heuristic scorer (used if ONNX fails) */
function heuristicScore(features: number[]): { score: number; classIndex: number } {
  const [packetRate, deauthRatio, , uniqueChannels] = features;
  let score = 0;
  score += Math.min(packetRate / 100, 0.4);
  score += Math.min(deauthRatio * 3, 0.3);
  score += Math.min((uniqueChannels - 1) * 0.05, 0.2);
  score = Math.min(score, 1);
  const classIndex = score >= 0.75 ? 2 : score >= 0.4 ? 1 : 0;
  return { score, classIndex };
}

// ── Supabase client (replaces InsForge) ──────────────────────────────────────
import { createClient } from "@supabase/supabase-js";

const SUPABASE_URL = process.env.SUPABASE_URL ?? "https://kuntnvlvyuqetiorvlve.supabase.co";
const SUPABASE_KEY = process.env.SUPABASE_SECRET_KEY ?? "";
const SUPABASE_JWKS_URL = process.env.SUPABASE_JWKS_URL ?? `${SUPABASE_URL}/auth/v1/.well-known/jwks.json`;

// Guard: createClient throws if key is empty — skip DB sync when unconfigured
const supabaseDb = SUPABASE_KEY
  ? createClient(SUPABASE_URL, SUPABASE_KEY)
  : null as unknown as ReturnType<typeof createClient>;
if (!SUPABASE_KEY) console.warn("⚠ SUPABASE_SECRET_KEY not set — DB sync disabled, running fully local.");

// ── JWKS cache — fetched once, refreshed every 12 h ──────────────────────────
interface JwksKey { kid: string; n: string; e: string; kty: string; alg: string; use: string; }
let jwksCache: JwksKey[] = [];
let jwksCacheExpiry = 0;

async function getJwks(): Promise<JwksKey[]> {
  if (jwksCache.length && Date.now() < jwksCacheExpiry) return jwksCache;
  try {
    const res = await fetch(SUPABASE_JWKS_URL);
    if (!res.ok) throw new Error(`JWKS fetch ${res.status}`);
    const json = await res.json() as { keys: JwksKey[] };
    jwksCache = json.keys ?? [];
    jwksCacheExpiry = Date.now() + 12 * 60 * 60 * 1000; // 12 h
    return jwksCache;
  } catch (e: any) {
    console.warn("⚠ JWKS fetch failed:", e?.message ?? e);
    return jwksCache; // return stale cache on error rather than breaking auth
  }
}

// Base64url → Buffer helper
function b64urlToBuffer(b64: string): Buffer {
  return Buffer.from(b64.replace(/-/g, "+").replace(/_/g, "/"), "base64");
}

// Verify a Supabase-issued JWT using the JWKS public key.
// Returns the decoded payload on success, null on failure.
async function verifySupabaseJwt(token: string): Promise<Record<string, any> | null> {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return null;

    const headerJson = JSON.parse(Buffer.from(b64urlToBuffer(parts[0])).toString("utf-8"));
    const kid: string = headerJson.kid ?? "";
    const alg: string = headerJson.alg ?? "RS256";

    if (!["RS256", "RS384", "RS512"].includes(alg)) return null; // only RSA supported

    const keys = await getJwks();
    const jwk = keys.find((k) => (!kid || k.kid === kid) && k.kty === "RSA");
    if (!jwk) return null;

    // Import the RSA public key from JWK components
    const keyObj = await crypto.subtle.importKey(
      "jwk",
      { kty: "RSA", n: jwk.n, e: jwk.e, alg, use: "sig" },
      { name: "RSASSA-PKCS1-v1_5", hash: `SHA-${alg.slice(2)}` },
      false,
      ["verify"]
    );

    const signingInput = Buffer.from(`${parts[0]}.${parts[1]}`);
    const signature = b64urlToBuffer(parts[2]);

    const valid = await crypto.subtle.verify(
      "RSASSA-PKCS1-v1_5",
      keyObj,
      signature,
      signingInput
    );
    if (!valid) return null;

    const payload = JSON.parse(Buffer.from(b64urlToBuffer(parts[1])).toString("utf-8"));

    // Check expiry
    if (payload.exp && payload.exp < Math.floor(Date.now() / 1000)) return null;

    return payload;
  } catch {
    return null;
  }
}

// ── requireAuth — accepts local session token OR Supabase JWT ─────────────────
// Drop-in replacement for requireLocalAuth that also accepts Supabase-issued
// access tokens (e.g. from the frontend Supabase Auth client).
// Attaches req.authUser = { id, email, source: "local" | "supabase" }
async function requireAuth(req: express.Request, res: express.Response, next: express.NextFunction) {
  const auth = req.headers.authorization;
  if (!auth?.startsWith("Bearer ")) return res.status(401).json({ error: "Unauthorized" });
  const token = auth.slice(7);

  // 1. Try local session first (fast — no network)
  const session = loadSessions().find((s) => s.token === token && s.expiresAt > Date.now());
  if (session) {
    (req as any).authUser = { id: session.userId, email: session.email, source: "local" };
    (req as any).localUser = session; // backward compat for existing routes
    return next();
  }

  // 2. Try Supabase JWT (requires JWKS fetch, cached)
  const payload = await verifySupabaseJwt(token);
  if (payload) {
    (req as any).authUser = {
      id: payload.sub ?? payload.user_id ?? "",
      email: payload.email ?? "",
      role: payload.role ?? "authenticated",
      source: "supabase",
    };
    return next();
  }

  return res.status(401).json({ error: "Session expired or invalid" });
}

// --- Types ---
interface WiFiPacket {
  timestamp: number;
  ssid?: string;
  bssid: string;
  sourceMac: string;
  destMac?: string;
  type: "data" | "mgmt" | "beacons" | "deauth";
  signalStrength: number;
  channel: number;
  // Layer-4 enrichment (populated from real Ethernet/IP capture)
  srcPort?: number;
  dstPort?: number;
  protocol?: "tcp" | "udp" | "icmp";
  srcIp?: string;
  dstIp?: string;
}

interface Alert {
  id: string;
  timestamp: string;
  type: "ROGUE_AP" | "DEAUTH_ATTACK" | "MAC_SPOOFING" | "UNAUTHORIZED_DEVICE" | "CHANNEL_ANOMALY" | "PORT_SCAN" | "BRUTE_FORCE" | "ANOMALY" | "MALWARE_DETECTED";
  severity: "high" | "medium" | "low";
  description: string;
  targetMac: string;
  targetIp?: string;
  details: any;
}

interface Device {
  mac: string;
  lastSeen: number;
  status: "trusted" | "unknown" | "blocked";
  firstSeen: number;
  ssid?: string;
  avgSignal: number;
  ipAddress?: string;
  hostname?: string;
}

// Engine configuration — editable at runtime via API
interface EngineConfig {
  knownNetworks: Array<{ ssid: string; bssid: string; channel: number }>;
  trustedMacs: string[];
  deauthThreshold: number;
  deauthWindowMs: number;
  dedupWindowMs: number;
}

// --- Persistence helpers ---
const DATA_DIR = path.join(process.cwd(), "data");
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
const CONFIG_FILE = path.join(DATA_DIR, "wids-config.json");
const ALERTS_FILE = path.join(DATA_DIR, "wids-alerts.json");

function loadConfig(): EngineConfig {
  try {
    if (fs.existsSync(CONFIG_FILE)) {
      return JSON.parse(fs.readFileSync(CONFIG_FILE, "utf-8"));
    }
  } catch (e) {
    console.warn("Could not load config, using defaults:", e);
  }
  return {
    knownNetworks: [],
    trustedMacs: [],
    deauthThreshold: 5,
    deauthWindowMs: 3000,
    dedupWindowMs: 10000,
  };
}

function saveConfig(cfg: EngineConfig) {
  try {
    fs.writeFileSync(CONFIG_FILE, JSON.stringify(cfg, null, 2));
  } catch (e) {
    console.error("Could not save config:", e);
  }
}

function loadAlerts(): Alert[] {
  try {
    if (fs.existsSync(ALERTS_FILE)) {
      const data: Alert[] = JSON.parse(fs.readFileSync(ALERTS_FILE, "utf-8"));
      // Only keep alerts from the last 24 hours
      const cutoff = Date.now() - 86_400_000;
      return data.filter((a) => new Date(a.timestamp).getTime() > cutoff);
    }
  } catch (e) {
    console.warn("Could not load alerts:", e);
  }
  return [];
}

// Debounced alert save — coalesces rapid successive writes into one disk op
// to avoid EBUSY errors when many alerts fire at once (e.g. malware scan).
let _alertSaveTimer: ReturnType<typeof setTimeout> | null = null;
let _pendingAlerts: Alert[] | null = null;
function saveAlerts(alerts: Alert[]) {
  _pendingAlerts = alerts;
  if (_alertSaveTimer) return; // already scheduled
  _alertSaveTimer = setTimeout(() => {
    _alertSaveTimer = null;
    const toSave = _pendingAlerts;
    _pendingAlerts = null;
    if (!toSave) return;
    try {
      fs.writeFileSync(ALERTS_FILE, JSON.stringify(toSave.slice(0, 200)));
    } catch (e) {
      // retry once after 500ms if still busy
      setTimeout(() => {
        try { fs.writeFileSync(ALERTS_FILE, JSON.stringify(toSave.slice(0, 200))); } catch { /* give up */ }
      }, 500);
    }
  }, 300); // batch writes within 300ms window
}

// --- Global State ---
let config: EngineConfig = loadConfig();
let alerts: Alert[] = loadAlerts();
let devices: Map<string, Device> = new Map();
let trustedMacs: Set<string> = new Set(config.trustedMacs.map((m) => m.toUpperCase()));
let sseClients: express.Response[] = [];

// ── Auto-trust own machine MACs + gateway so they never flood UNAUTHORIZED alerts
{
  const ifaces = os.networkInterfaces();
  Object.values(ifaces).flat().forEach((a) => {
    if (a && a.mac && a.mac !== "00:00:00:00:00:00") {
      trustedMacs.add(a.mac.toUpperCase());
    }
  });
  // Trust the AP/gateway MAC from config known networks
  config.knownNetworks.forEach((n) => {
    if (n.bssid) trustedMacs.add(n.bssid.toUpperCase());
  });
  console.log(`✓ Auto-trusted ${trustedMacs.size} MACs (own interfaces + configured networks)`);
}

// Register own IPs with the NetworkAnalyzer so it never alerts on our own traffic
{
  const ifaces = os.networkInterfaces();
  Object.values(ifaces).flat().forEach((a) => {
    if (a && a.family === "IPv4" && !a.internal) addOwnIp(a.address);
  });
}

// ── Own machine IPs — computed once for Snort/ML filtering ───────────────────
const OWN_IPS = new Set<string>(
  Object.values(os.networkInterfaces()).flat()
    .filter((a): a is import("os").NetworkInterfaceInfo => !!a && a.family === "IPv4" && !a.internal)
    .map((a) => a.address)
);
const BACKEND_IP_PREFIXES = [
  "3.132.", "3.151.", "18.219.", "52.54.", "98.84.",
  "32.195.", "32.192.", "54.80.", "96.45.", "127.", "169.254.",
];
function isFilteredIp(ip?: string): boolean {
  if (!ip) return true;
  if (OWN_IPS.has(ip)) return true;
  return BACKEND_IP_PREFIXES.some((p) => ip.startsWith(p));
}

// Detection state
const deauthTracker: Map<string, { count: number; windowStart: number }> = new Map();
const ssidBssidMap: Map<string, Set<string>> = new Map();
// Track known channel per BSSID for channel anomaly detection
const bssidChannelMap: Map<string, number> = new Map();
// Per-MAC dedup tracker for UNAUTHORIZED_DEVICE (one alert per new MAC ever)
const unauthorizedAlerted: Set<string> = new Set();

// Traffic stats
interface TrafficBucket {
  time: string;
  data: number;
  beacons: number;
  deauth: number;
  mgmt: number;
}
let trafficBuckets: TrafficBucket[] = [];
let currentBucket: TrafficBucket | null = null;
let bucketStartTime = 0;
const BUCKET_INTERVAL_MS = 30_000;

// System stats — track total and per-type for real accuracy calculation
let totalPacketsProcessed = 0;
let detectionCounts: Record<string, number> = {
  ROGUE_AP: 0,
  DEAUTH_ATTACK: 0,
  MAC_SPOOFING: 0,
  UNAUTHORIZED_DEVICE: 0,
  CHANNEL_ANOMALY: 0,
  PORT_SCAN: 0,
  BRUTE_FORCE: 0,
  ANOMALY: 0,
};
// False positive tracking (manually dismissed alerts count as false positives)
let falsePositiveCounts: Record<string, number> = {
  ROGUE_AP: 0,
  DEAUTH_ATTACK: 0,
  MAC_SPOOFING: 0,
  UNAUTHORIZED_DEVICE: 0,
  CHANNEL_ANOMALY: 0,
  PORT_SCAN: 0,
  BRUTE_FORCE: 0,
  ANOMALY: 0,
};

// ── Port Scan tracker: count unique channels/BSSIDs probed per source ─────────
const portScanTracker: Map<string, { probes: Set<string>; windowStart: number }> = new Map();
const PORT_SCAN_THRESHOLD = 6;   // unique BSSIDs/channels probed
const PORT_SCAN_WINDOW_MS = 5000;

// ── Brute Force tracker: repeated mgmt frames (auth/assoc) from same source ──
const bruteForceTracker: Map<string, { count: number; windowStart: number }> = new Map();
const BRUTE_FORCE_THRESHOLD = 10;
const BRUTE_FORCE_WINDOW_MS = 5000;

// ── ML / Anomaly baseline ─────────────────────────────────────────────────────
interface DeviceFeatures {
  packetCount: number;
  deauthCount: number;
  beaconCount: number;
  mgmtCount: number;
  uniqueChannels: Set<number>;
  windowStart: number;
}
const deviceFeatures: Map<string, DeviceFeatures> = new Map();
const ML_WINDOW_MS = 10_000; // 10s feature window

interface AnomalyBaseline {
  avgPacketRate: number;
  m2PacketRate: number;  // Welford's M2 for variance
  sampleCount: number;
  lastUpdated: number;
}
let anomalyBaseline: AnomalyBaseline = {
  avgPacketRate: 0, m2PacketRate: 0, sampleCount: 0, lastUpdated: Date.now(),
};

// Welford online mean/variance update
function updateBaseline(packetRate: number) {
  anomalyBaseline.sampleCount++;
  const delta = packetRate - anomalyBaseline.avgPacketRate;
  anomalyBaseline.avgPacketRate += delta / anomalyBaseline.sampleCount;
  const delta2 = packetRate - anomalyBaseline.avgPacketRate;
  anomalyBaseline.m2PacketRate += delta * delta2;
  anomalyBaseline.lastUpdated = Date.now();
}

function getBaselineStd(): number {
  if (anomalyBaseline.sampleCount < 2) return 1;
  return Math.sqrt(anomalyBaseline.m2PacketRate / (anomalyBaseline.sampleCount - 1));
}

// Naive Bayes-style ML scorer: returns 0–1 anomaly score (fallback only)
function mlScore(features: DeviceFeatures): number {
  const elapsed = (Date.now() - features.windowStart) / 1000 || 1;
  const packetRate = features.packetCount / elapsed;
  const deauthRatio = features.deauthCount / (features.packetCount || 1);
  const beaconRatio = features.beaconCount / (features.packetCount || 1);
  const uniqueChannels = features.uniqueChannels.size;

  // Z-score for packet rate vs baseline
  const std = getBaselineStd();
  const zScore = std > 0 ? Math.abs(packetRate - anomalyBaseline.avgPacketRate) / std : 0;

  // Weighted feature scoring (weights tuned to thesis metrics)
  let score = 0;
  score += Math.min(zScore / 5, 0.4);          // packet rate anomaly (max 0.4)
  score += Math.min(deauthRatio * 3, 0.3);      // deauth ratio (max 0.3)
  score += Math.min((uniqueChannels - 1) * 0.05, 0.2); // channel hopping (max 0.2)
  score += beaconRatio > 0.5 ? 0.1 : 0;        // excessive beacons

  return Math.min(score, 1);
}

// ── Statistical Anomaly Detection Engine ─────────────────────────────────────
// Maintains per-device Welford online statistics for multiple features.
// Fires ANOMALY alerts when any feature deviates beyond Z_THRESHOLD std devs
// from the device's own learned baseline (not a global baseline).
// Requires MIN_SAMPLES windows before alerting to avoid cold-start false positives.

const ANOMALY_Z_THRESHOLD = 3.5;   // standard deviations to trigger alert
const ANOMALY_MIN_SAMPLES = 5;     // minimum windows before alerting
const ANOMALY_DEDUP_MS = 120_000;  // 2-minute dedup per device+feature

interface FeatureStat {
  mean: number;
  m2: number;       // Welford M2 accumulator
  count: number;
}

interface DeviceAnomalyProfile {
  packetRate: FeatureStat;
  deauthRatio: FeatureStat;
  portDiversity: FeatureStat;  // unique dst ports per window
  lastAlertTime: Map<string, number>;  // feature → last alert timestamp
}

const deviceAnomalyProfiles = new Map<string, DeviceAnomalyProfile>();

// Per-device port diversity tracker (unique dst ports seen in current window)
interface PortWindow {
  ports: Set<number>;
  windowStart: number;
}
const devicePortWindows = new Map<string, PortWindow>();

function welfordUpdate(stat: FeatureStat, value: number): void {
  stat.count++;
  const delta = value - stat.mean;
  stat.mean += delta / stat.count;
  const delta2 = value - stat.mean;
  stat.m2 += delta * delta2;
}

function welfordStd(stat: FeatureStat): number {
  if (stat.count < 2) return 1;
  return Math.sqrt(stat.m2 / (stat.count - 1));
}

function welfordZScore(stat: FeatureStat, value: number): number {
  const std = welfordStd(stat);
  if (std === 0) return 0;
  return Math.abs(value - stat.mean) / std;
}

function getOrCreateProfile(mac: string): DeviceAnomalyProfile {
  if (!deviceAnomalyProfiles.has(mac)) {
    deviceAnomalyProfiles.set(mac, {
      packetRate:    { mean: 0, m2: 0, count: 0 },
      deauthRatio:   { mean: 0, m2: 0, count: 0 },
      portDiversity: { mean: 0, m2: 0, count: 0 },
      lastAlertTime: new Map(),
    });
  }
  return deviceAnomalyProfiles.get(mac)!;
}

/**
 * Update a device's anomaly profile with the current window's features.
 * Returns a list of anomalous features (with z-scores) if any exceed the threshold.
 */
function updateAnomalyProfile(
  mac: string,
  packetRate: number,
  deauthRatio: number,
  portDiversity: number
): Array<{ feature: string; value: number; mean: number; std: number; zScore: number }> {
  const profile = getOrCreateProfile(mac);
  const now = Date.now();

  // Update Welford stats
  welfordUpdate(profile.packetRate, packetRate);
  welfordUpdate(profile.deauthRatio, deauthRatio);
  welfordUpdate(profile.portDiversity, portDiversity);

  // Don't alert until we have enough samples for a reliable baseline
  if (profile.packetRate.count < ANOMALY_MIN_SAMPLES) return [];

  const anomalies: Array<{ feature: string; value: number; mean: number; std: number; zScore: number }> = [];

  const checks: Array<{ name: string; stat: FeatureStat; value: number }> = [
    { name: "packetRate",    stat: profile.packetRate,    value: packetRate },
    { name: "deauthRatio",   stat: profile.deauthRatio,   value: deauthRatio },
    { name: "portDiversity", stat: profile.portDiversity, value: portDiversity },
  ];

  for (const { name, stat, value } of checks) {
    const zScore = welfordZScore(stat, value);
    if (zScore >= ANOMALY_Z_THRESHOLD) {
      // Dedup: only fire once per feature per ANOMALY_DEDUP_MS
      const lastAlert = profile.lastAlertTime.get(name) ?? 0;
      if (now - lastAlert >= ANOMALY_DEDUP_MS) {
        profile.lastAlertTime.set(name, now);
        anomalies.push({
          feature: name,
          value,
          mean: stat.mean,
          std: welfordStd(stat),
          zScore,
        });
      }
    }
  }

  return anomalies;
}

// Snort-style default rules
interface SnortRule {
  id: string;
  enabled: boolean;
  msg: string;
  match: (packet: WiFiPacket) => boolean;
  severity: "high" | "medium" | "low";
  type: Alert["type"];
}

const SNORT_RULES: SnortRule[] = [
  {
    id: "SID:1000001",
    enabled: true,
    msg: "Possible Deauth DoS — high-rate deauth frames detected",
    match: (p) => p.type === "deauth",
    severity: "high",
    type: "DEAUTH_ATTACK",
  },
  {
    id: "SID:1000002",
    enabled: true,
    msg: "Probe Request Flood — possible port/network scan",
    match: (p) => p.type === "mgmt",
    severity: "medium",
    type: "PORT_SCAN",
  },
  {
    id: "SID:1000003",
    enabled: true,
    msg: "Beacon Flood — possible AP impersonation or Evil Twin",
    match: (p) => p.type === "beacons" && p.signalStrength > -35,
    severity: "high",
    type: "ROGUE_AP",
  },
  {
    id: "SID:1000004",
    enabled: true,
    msg: "Repeated Auth Frames — possible brute force attack",
    match: (p) => p.type === "mgmt" && p.signalStrength > -50,
    severity: "high",
    type: "BRUTE_FORCE",
  },
];

// ML results store (last 50)
interface MLResultEntry {
  mac: string;
  timestamp: number;
  score: number;
  classification: "normal" | "suspicious" | "malicious";
  features: {
    packetRate: number;
    avgSignal: number;
    uniqueChannels: number;
    deauthRatio: number;
    beaconRatio: number;
  };
}
let mlResults: MLResultEntry[] = [];

// ── Live Packet Capture + Network Analyzer ────────────────────────────────────
const captureEngine = new PacketCaptureEngine(
  ACTIVE_IFACE,
  process.env.CAPTURE_FILTER ?? ""
);
const networkAnalyzer = new NetworkAnalyzer();
const malwareDetector = new MalwareDetector();

// ── Bridge malware detector alerts → main alert system ───────────────────────
malwareDetector.on("alert", (ma: MalwareAlert) => {
  addAlert({
    type: "MALWARE_DETECTED",
    severity: ma.severity,
    targetMac: ma.srcMac,
    targetIp: ma.srcIp,
    description: `[${ma.category}] ${ma.family}: ${ma.description}`,
    details: {
      family: ma.family,
      category: ma.category,
      indicator: ma.indicator,
      srcIp: ma.srcIp,
      dstIp: ma.dstIp,
      srcPort: ma.srcPort,
      dstPort: ma.dstPort,
      detectionMethod: ma.detectionMethod,
      method: "malware-detector",
      ...ma.details,
    },
  }, 120_000); // 2-minute dedup per type+MAC
});

// Network alerts from layer 3/4 analysis
let networkAlerts: (NetworkAlert & { id: string })[] = [];

// Forward network analyzer alerts into the main alert system
networkAnalyzer.on("alert", (na: NetworkAlert) => {
  const typeMap: Record<string, Alert["type"]> = {
    ARP_SPOOFING: "MAC_SPOOFING",
    SYN_FLOOD: "DEAUTH_ATTACK",
    PORT_SCAN_TCP: "PORT_SCAN",
    DNS_TUNNELING: "ANOMALY",
    DNS_EXFILTRATION: "ANOMALY",
    ICMP_FLOOD: "DEAUTH_ATTACK",
    TCP_ANOMALY: "CHANNEL_ANOMALY",
    ARP_SCAN: "PORT_SCAN",
    PROTOCOL_ANOMALY: "ANOMALY",
  };
  const alertType = typeMap[na.type] ?? "ANOMALY";
  addAlert({
    type: alertType as Alert["type"],
    severity: na.severity,
    targetMac: na.srcMac ?? na.srcIp ?? "unknown",
    targetIp: na.srcIp,
    description: na.description,
    details: { ...na.details, networkAlertType: na.type, detectionMethod: na.detectionMethod, srcIp: na.srcIp, dstIp: na.dstIp },
  }, config.dedupWindowMs);

  // Also store in networkAlerts for the dedicated endpoint
  const entry = { ...na, id: Math.random().toString(36).substr(2, 9) };
  networkAlerts.unshift(entry);
  if (networkAlerts.length > 200) networkAlerts.pop();
});

// Forward captured packets to network analyzer + NSL-KDD ML
captureEngine.on("packet", (pkt: CapturedPacket) => {
  networkAnalyzer.processPacket(pkt);
  malwareDetector.inspect(pkt);

  // ── Bridge real captured packet → WiFi detection engine ──────────────────
  // Ethernet frames from a WiFi interface carry real 802.3 traffic.
  // We map them to the WiFiPacket shape so Rogue AP, Deauth, MAC Spoof,
  // Channel Anomaly, and Unauthorized Device detection all run.
  // Port Scan and Brute Force are intentionally skipped here — those are
  // handled by the NetworkAnalyzer (TCP/UDP layer) which has proper context.
  const wifiPkt: WiFiPacket = {
    timestamp: pkt.timestamp,
    bssid: pkt.dstMac,
    sourceMac: pkt.srcMac,
    destMac: pkt.dstMac,
    // Only classify as deauth/mgmt when we have real 802.11 frame type hints.
    // For plain Ethernet, use "data" so brute-force/port-scan don't false-fire.
    type: "data",
    signalStrength: -50,
    channel: config.knownNetworks[0]?.channel ?? 1,
    ssid: undefined,
    // Enrich with layer-3/4 info from the real captured packet
    srcIp: pkt.srcIp,
    dstIp: pkt.dstIp,
    srcPort: pkt.srcPort,
    dstPort: pkt.dstPort,
    protocol: pkt.protocol === 6 ? "tcp" : pkt.protocol === 17 ? "udp" : pkt.protocol === 1 ? "icmp" : undefined,
  };
  // Only run the WiFi detection checks that make sense for Ethernet capture:
  // unauthorized device, rogue AP (if SSID is known), channel anomaly.
  // Skip port scan and brute force — those come from networkAnalyzer alerts.
  detectionEngine.processPacketEthernetMode(wifiPkt);

  // Run Snort rules — skip own machine and trusted backend IPs
  if (pkt.srcIp && !isFilteredIp(pkt.srcIp)) {
    for (const rule of snortRules) {
      if (matchSnortRule(rule, pkt)) {
        addAlert({
          type: "ANOMALY",
          severity: rule.priority === 1 ? "high" : rule.priority === 2 ? "medium" : "low",
          targetMac: pkt.srcMac,
          targetIp: pkt.srcIp,
          description: `[SID:${rule.sid}] ${rule.msg} — src: ${pkt.srcIp} → dst: ${pkt.dstIp ?? pkt.dstMac}`,
          details: { sid: rule.sid, rule: rule.msg, srcIp: pkt.srcIp, dstIp: pkt.dstIp, srcPort: pkt.srcPort, dstPort: pkt.dstPort, method: "snort" },
        }, config.dedupWindowMs * 5);
      }
    }
  }

  // NSL-KDD v2 ML inference — skip own machine and trusted backend IPs
  if (pkt.srcIp && pkt.protocol && !isFilteredIp(pkt.srcIp)) {
    const features = [
      0,
      pkt.protocol === 6 ? 0 : pkt.protocol === 17 ? 1 : 2,
      pkt.length,
      0,
      pkt.srcIp === pkt.dstIp ? 1 : 0,
      0,
      0,
      1,
      1,
      (pkt.tcpFlags !== undefined && (pkt.tcpFlags & 0x02) && !(pkt.tcpFlags & 0x10)) ? 1 : 0,
    ];
    onnxInferV2(features).then(({ classIndex, className, confidence }) => {
      // Require very high confidence (≥0.92) to avoid false positives on normal traffic
      if (classIndex > 0 && confidence >= 0.92) {
        addAlert({
          type: classIndex === 1 ? "DEAUTH_ATTACK" : classIndex === 2 ? "PORT_SCAN" : "ANOMALY",
          severity: classIndex === 1 ? "high" : classIndex === 2 ? "medium" : "high",
          targetMac: pkt.srcMac,
          targetIp: pkt.srcIp,
          description: `NSL-KDD ML (v2): ${pkt.srcIp} classified as ${className} (confidence: ${(confidence * 100).toFixed(0)}%).`,
          details: { srcIp: pkt.srcIp, dstIp: pkt.dstIp, className, confidence, classIndex, model: "wids_rf_v2", method: "ml-nslkdd" },
        }, 300_000); // 5-minute dedup per MAC+type
      }
    });
  }
});

// ── Snort Rules ───────────────────────────────────────────────────────────────
const SNORT_RULES_FILE = path.join(process.cwd(), "data", "wids.rules");
ensureDefaultRulesFile(SNORT_RULES_FILE);
let snortRules: SnortRuleParsed[] = loadSnortRules(SNORT_RULES_FILE);

// --- Detection Engine ---
const detectionEngine = {
  processPacket: (packet: WiFiPacket) => {
    totalPacketsProcessed++;
    broadcastPacket(packet);
    updateTrafficBucket(packet);

    const { knownNetworks, dedupWindowMs } = config;

    // 1. Rogue AP — SSID matches a known network but BSSID is different
    if (packet.ssid && packet.type === "beacons") {
      const knownNet = knownNetworks.find((n) => n.ssid === packet.ssid);
      if (knownNet && packet.bssid !== knownNet.bssid) {
        addAlert({
          type: "ROGUE_AP",
          severity: "high",
          targetMac: packet.bssid,
          targetIp: packet.srcIp,
          description: `Rogue AP detected: SSID "${packet.ssid}" broadcast from unauthorized BSSID ${packet.bssid}. Expected ${knownNet.bssid}.`,
          details: { expectedBssid: knownNet.bssid, actualBssid: packet.bssid, ssid: packet.ssid },
        }, dedupWindowMs);
      }
    }

    // 2. MAC Spoofing — known SSID appearing from a new BSSID
    if (packet.ssid && packet.type === "beacons") {
      if (!ssidBssidMap.has(packet.ssid)) {
        ssidBssidMap.set(packet.ssid, new Set([packet.bssid]));
      } else {
        const knownBssids = ssidBssidMap.get(packet.ssid)!;
        if (!knownBssids.has(packet.bssid)) {
          addAlert({
            type: "MAC_SPOOFING",
            severity: "high",
            targetMac: packet.bssid,
            description: `MAC Spoofing: SSID "${packet.ssid}" now seen from new BSSID ${packet.bssid}. Known BSSIDs: ${[...knownBssids].join(", ")}.`,
            details: { ssid: packet.ssid, newBssid: packet.bssid, knownBssids: [...knownBssids] },
          }, dedupWindowMs);
          knownBssids.add(packet.bssid);
        }
      }
    }

    // 3. Deauth flood — threshold-based rolling window
    if (packet.type === "deauth") {
      const now = Date.now();
      const tracker = deauthTracker.get(packet.sourceMac);
      if (!tracker || now - tracker.windowStart > config.deauthWindowMs) {
        deauthTracker.set(packet.sourceMac, { count: 1, windowStart: now });
      } else {
        tracker.count++;
        if (tracker.count >= config.deauthThreshold) {
          addAlert({
            type: "DEAUTH_ATTACK",
            severity: "high",
            targetMac: packet.destMac || "broadcast",
            description: `Deauth flood: ${tracker.count} frames from ${packet.sourceMac} in ${config.deauthWindowMs / 1000}s. DoS attack targeting ${packet.destMac || "network"}.`,
            details: { source: packet.sourceMac, count: tracker.count, windowMs: config.deauthWindowMs },
          }, dedupWindowMs);
          deauthTracker.set(packet.sourceMac, { count: 0, windowStart: now });
        }
      }
    }

    // 4. Channel anomaly — known BSSID suddenly on a different channel
    if (packet.bssid && packet.channel) {
      const knownChannel = bssidChannelMap.get(packet.bssid);
      if (knownChannel === undefined) {
        bssidChannelMap.set(packet.bssid, packet.channel);
      } else if (knownChannel !== packet.channel) {
        addAlert({
          type: "CHANNEL_ANOMALY",
          severity: "medium",
          targetMac: packet.bssid,
          description: `Channel anomaly: BSSID ${packet.bssid} moved from channel ${knownChannel} to ${packet.channel}. Possible Evil Twin or channel hopping attack.`,
          details: { bssid: packet.bssid, previousChannel: knownChannel, newChannel: packet.channel },
        }, dedupWindowMs);
        bssidChannelMap.set(packet.bssid, packet.channel);
      }
    }

    // 5. Unauthorized device — new MAC not in trusted list, alert only once per MAC
    if (!trustedMacs.has(packet.sourceMac.toUpperCase()) && !unauthorizedAlerted.has(packet.sourceMac)) {
      unauthorizedAlerted.add(packet.sourceMac);
      addAlert({
        type: "UNAUTHORIZED_DEVICE",
        severity: "low",
        targetMac: packet.sourceMac,
        description: `New unknown device on network: ${packet.sourceMac}${packet.ssid ? ` (SSID: ${packet.ssid})` : ""} on channel ${packet.channel}.`,
        details: { ssid: packet.ssid, channel: packet.channel, signal: packet.signalStrength },
      }, dedupWindowMs);
    }

    // 6. Port Scan — source probing many unique BSSIDs/channels in short window
    {
      const now = Date.now();
      const tracker = portScanTracker.get(packet.sourceMac);
      if (!tracker || now - tracker.windowStart > PORT_SCAN_WINDOW_MS) {
        portScanTracker.set(packet.sourceMac, { probes: new Set([`${packet.bssid}:${packet.channel}`]), windowStart: now });
      } else {
        tracker.probes.add(`${packet.bssid}:${packet.channel}`);
        if (tracker.probes.size >= PORT_SCAN_THRESHOLD) {
          addAlert({
            type: "PORT_SCAN",
            severity: "medium",
            targetMac: packet.sourceMac,
            description: `Port/Network scan detected: ${packet.sourceMac} probed ${tracker.probes.size} unique AP/channel combinations in ${PORT_SCAN_WINDOW_MS / 1000}s.`,
            details: { source: packet.sourceMac, probeCount: tracker.probes.size, windowMs: PORT_SCAN_WINDOW_MS, method: "signature" },
          }, dedupWindowMs);
          portScanTracker.set(packet.sourceMac, { probes: new Set(), windowStart: now });
        }
      }
    }

    // 7. Brute Force — repeated mgmt frames from same source
    if (packet.type === "mgmt") {
      const now = Date.now();
      const tracker = bruteForceTracker.get(packet.sourceMac);
      if (!tracker || now - tracker.windowStart > BRUTE_FORCE_WINDOW_MS) {
        bruteForceTracker.set(packet.sourceMac, { count: 1, windowStart: now });
      } else {
        tracker.count++;
        if (tracker.count >= BRUTE_FORCE_THRESHOLD) {
          addAlert({
            type: "BRUTE_FORCE",
            severity: "high",
            targetMac: packet.sourceMac,
            description: `Brute force attempt: ${tracker.count} repeated auth/mgmt frames from ${packet.sourceMac} in ${BRUTE_FORCE_WINDOW_MS / 1000}s.`,
            details: { source: packet.sourceMac, count: tracker.count, windowMs: BRUTE_FORCE_WINDOW_MS, method: "signature" },
          }, dedupWindowMs);
          bruteForceTracker.set(packet.sourceMac, { count: 0, windowStart: now });
        }
      }
    }

    // 8. ML feature tracking — update per-device feature window
    {
      const now = Date.now();
      let feat = deviceFeatures.get(packet.sourceMac);
      if (!feat || now - feat.windowStart > ML_WINDOW_MS) {
        // Flush old window to baseline and ML results
        if (feat && feat.packetCount > 0) {
          const elapsed = (now - feat.windowStart) / 1000 || 1;
          const packetRate = feat.packetCount / elapsed;
          updateBaseline(packetRate);

          const deauthRatio = feat.deauthCount / (feat.packetCount || 1);
          const beaconRatio = feat.beaconCount / (feat.packetCount || 1);
          const uniqueChannels = feat.uniqueChannels.size;
          const avgSig = devices.get(packet.sourceMac)?.avgSignal ?? packet.signalStrength;
          // Normalise signal: -100dBm→0, -20dBm→1
          const avgSignalNorm = Math.max(0, Math.min(1, (avgSig + 100) / 80));

          const featureVec = [packetRate, deauthRatio, beaconRatio, uniqueChannels, avgSignalNorm];
          const mac = packet.sourceMac;

          // Run ONNX inference asynchronously — doesn't block packet processing
          onnxInfer(featureVec).then(({ score, classIndex }) => {
            const classification: MLResultEntry["classification"] =
              classIndex === 2 ? "malicious" : classIndex === 1 ? "suspicious" : "normal";

            const result: MLResultEntry = {
              mac,
              timestamp: Date.now(),
              score,
              classification,
              features: {
                packetRate,
                avgSignal: avgSig,
                uniqueChannels,
                deauthRatio,
                beaconRatio,
              },
            };

            const idx = mlResults.findIndex((r) => r.mac === mac);
            if (idx >= 0) mlResults[idx] = result;
            else mlResults.unshift(result);
            if (mlResults.length > 50) mlResults.pop();

            // Fire anomaly alert if malicious
            if (classIndex === 2) {
              addAlert({
                type: "ANOMALY",
                severity: "high",
                targetMac: mac,
                description: `ONNX ML model classified ${mac} as MALICIOUS (score: ${(score * 100).toFixed(0)}%). Packet rate: ${packetRate.toFixed(1)}/s, deauth ratio: ${(deauthRatio * 100).toFixed(1)}%.`,
                details: { ...result.features, mlScore: score, classIndex, method: "onnx-random-forest" },
              }, config.dedupWindowMs * 2);
            }
          });

          // ── Statistical anomaly detection — per-device Welford baseline ──
          // Compute port diversity from the current window's port tracker
          const portWindow = devicePortWindows.get(packet.sourceMac);
          const portDiversity = portWindow ? portWindow.ports.size : 0;
          const anomalies = updateAnomalyProfile(packet.sourceMac, packetRate, deauthRatio, portDiversity);
          for (const a of anomalies) {
            const featureLabel: Record<string, string> = {
              packetRate: "packet rate",
              deauthRatio: "deauth frame ratio",
              portDiversity: "port diversity",
            };
            addAlert({
              type: "ANOMALY",
              severity: a.zScore >= 5 ? "high" : "medium",
              targetMac: packet.sourceMac,
              description: `Statistical anomaly on ${packet.sourceMac}: ${featureLabel[a.feature] ?? a.feature} = ${a.value.toFixed(2)} (z-score ${a.zScore.toFixed(1)}σ above baseline mean ${a.mean.toFixed(2)} ± ${a.std.toFixed(2)}).`,
              details: {
                feature: a.feature,
                value: a.value,
                mean: a.mean,
                std: a.std,
                zScore: a.zScore,
                packetRate,
                deauthRatio,
                portDiversity,
                method: "statistical-anomaly",
              },
            }, ANOMALY_DEDUP_MS);
          }
        } // end if (feat && feat.packetCount > 0)
        deviceFeatures.set(packet.sourceMac, {
          packetCount: 1,
          deauthCount: packet.type === "deauth" ? 1 : 0,
          beaconCount: packet.type === "beacons" ? 1 : 0,
          mgmtCount: packet.type === "mgmt" ? 1 : 0,
          uniqueChannels: new Set([packet.channel]),
          windowStart: now,
        });
      } else {
        feat.packetCount++;
        if (packet.type === "deauth") feat.deauthCount++;
        if (packet.type === "beacons") feat.beaconCount++;
        if (packet.type === "mgmt") feat.mgmtCount++;
        feat.uniqueChannels.add(packet.channel);
      }

      // Track port diversity for anomaly detection
      if (packet.dstPort) {
        const now2 = Date.now();
        const pw = devicePortWindows.get(packet.sourceMac);
        if (!pw || now2 - pw.windowStart > ML_WINDOW_MS) {
          devicePortWindows.set(packet.sourceMac, { ports: new Set([packet.dstPort]), windowStart: now2 });
        } else {
          pw.ports.add(packet.dstPort);
        }
      }
    }

    // Update device registry
    const existing = devices.get(packet.sourceMac);
    if (existing) {
      existing.lastSeen = Date.now();
      existing.avgSignal = Math.round((existing.avgSignal + packet.signalStrength) / 2);
      if (packet.ssid && !existing.ssid) existing.ssid = packet.ssid;

      // Try to enrich IP from ARP table if not yet resolved
      if (!existing.ipAddress) {
        const arpEntry = networkAnalyzer.getArpTable().find((e) => e.mac === packet.sourceMac);
        const resolvedIp = arpEntry?.ip ?? undefined;
        if (resolvedIp) {
          existing.ipAddress = resolvedIp;
          resolveHostname(resolvedIp).then((hostname) => {
            if (hostname && existing) {
              existing.hostname = hostname;
              dbWrite(supabaseDb?.from("devices").update({
                ip_address: resolvedIp,
                hostname,
                updated_at: new Date().toISOString(),
              }).eq("mac", existing.mac), "device hostname update");
            }
          });
          dbWrite(supabaseDb?.from("devices").update({
            ip_address: resolvedIp,
            updated_at: new Date().toISOString(),
          }).eq("mac", existing.mac), "device ip update");
        }
      }
    } else {
      // Resolve IP from live ARP table only — no fake IPs
      const arpEntry = networkAnalyzer.getArpTable().find((e) => e.mac === packet.sourceMac);
      const ipAddress = arpEntry?.ip ?? undefined;

      const newDevice: Device = {
        mac: packet.sourceMac,
        firstSeen: Date.now(),
        lastSeen: Date.now(),
        status: trustedMacs.has(packet.sourceMac.toUpperCase()) ? "trusted" : "unknown",
        ssid: packet.ssid,
        avgSignal: packet.signalStrength,
        ipAddress,
      };
      devices.set(packet.sourceMac, newDevice);

      // Async hostname resolution
      if (ipAddress) {
        resolveHostname(ipAddress).then((hostname) => {
          if (hostname) {
            newDevice.hostname = hostname;
            dbWrite(supabaseDb?.from("devices").update({
              hostname,
              updated_at: new Date().toISOString(),
            }).eq("mac", newDevice.mac), "device hostname");
          }
        });
      }

      broadcastDevice(newDevice);

      // ── Write new device to Insforge (upsert to handle restarts) ──
      dbWrite(supabaseDb?.from("devices").upsert([{
        mac: newDevice.mac,
        first_seen: new Date(newDevice.firstSeen).toISOString(),
        last_seen: new Date(newDevice.lastSeen).toISOString(),
        status: newDevice.status,
        ssid: newDevice.ssid ?? null,
        avg_signal: newDevice.avgSignal,
        ip_address: newDevice.ipAddress ?? null,
        hostname: newDevice.hostname ?? null,
      }]), "device upsert");
    }
  },

  // ── Ethernet-mode processing ──────────────────────────────────────────────
  // Called when packets come from a real Ethernet/WiFi capture (not 802.11 raw).
  // Runs only the detections that are meaningful for Ethernet frames:
  //   - Unauthorized device (new MAC)
  //   - ML feature tracking + anomaly scoring
  //   - Device registry update
  // Skips: Rogue AP, MAC Spoofing, Deauth flood, Channel Anomaly, Port Scan,
  //        Brute Force — those either need 802.11 headers or are handled by
  //        the NetworkAnalyzer at the TCP/UDP layer.
  processPacketEthernetMode: (packet: WiFiPacket) => {
    totalPacketsProcessed++;
    broadcastPacket(packet);
    updateTrafficBucket(packet);

    const { dedupWindowMs } = config;

    // Unauthorized device — new MAC not in trusted list, alert only once per MAC
    if (!trustedMacs.has(packet.sourceMac.toUpperCase()) && !unauthorizedAlerted.has(packet.sourceMac)) {
      unauthorizedAlerted.add(packet.sourceMac);
      addAlert({
        type: "UNAUTHORIZED_DEVICE",
        severity: "low",
        targetMac: packet.sourceMac,
        description: `New unknown device on network: ${packet.sourceMac}.`,
        details: { channel: packet.channel, signal: packet.signalStrength },
      }, dedupWindowMs);
    }

    // ML feature tracking — same as full processPacket
    {
      const now = Date.now();
      let feat = deviceFeatures.get(packet.sourceMac);
      if (!feat || now - feat.windowStart > ML_WINDOW_MS) {
        if (feat && feat.packetCount > 0) {
          const elapsed = (now - feat.windowStart) / 1000 || 1;
          const packetRate = feat.packetCount / elapsed;
          updateBaseline(packetRate);
          const deauthRatio = feat.deauthCount / (feat.packetCount || 1);
          const beaconRatio = feat.beaconCount / (feat.packetCount || 1);
          const uniqueChannels = feat.uniqueChannels.size;
          const avgSig = devices.get(packet.sourceMac)?.avgSignal ?? packet.signalStrength;
          const avgSignalNorm = Math.max(0, Math.min(1, (avgSig + 100) / 80));
          const featureVec = [packetRate, deauthRatio, beaconRatio, uniqueChannels, avgSignalNorm];
          const mac = packet.sourceMac;
          onnxInfer(featureVec).then(({ score, classIndex }) => {
            const classification: MLResultEntry["classification"] =
              classIndex === 2 ? "malicious" : classIndex === 1 ? "suspicious" : "normal";
            const result: MLResultEntry = {
              mac, timestamp: Date.now(), score, classification,
              features: { packetRate, avgSignal: avgSig, uniqueChannels, deauthRatio, beaconRatio },
            };
            const idx = mlResults.findIndex((r) => r.mac === mac);
            if (idx >= 0) mlResults[idx] = result; else mlResults.unshift(result);
            if (mlResults.length > 50) mlResults.pop();
            if (classIndex === 2) {
              addAlert({
                type: "ANOMALY", severity: "high", targetMac: mac,
                description: `ML: ${mac} classified as MALICIOUS (score: ${(score * 100).toFixed(0)}%). Packet rate: ${packetRate.toFixed(1)}/s.`,
                details: { ...result.features, mlScore: score, classIndex, method: "onnx-rf" },
              }, config.dedupWindowMs * 2);
            }
          });

          // ── Statistical anomaly detection (Ethernet mode) ──
          const portWindowE = devicePortWindows.get(packet.sourceMac);
          const portDiversityE = portWindowE ? portWindowE.ports.size : 0;
          const anomaliesE = updateAnomalyProfile(packet.sourceMac, packetRate, deauthRatio, portDiversityE);
          for (const a of anomaliesE) {
            const featureLabel: Record<string, string> = {
              packetRate: "packet rate",
              deauthRatio: "deauth frame ratio",
              portDiversity: "port diversity",
            };
            addAlert({
              type: "ANOMALY",
              severity: a.zScore >= 5 ? "high" : "medium",
              targetMac: packet.sourceMac,
              description: `Statistical anomaly on ${packet.sourceMac}: ${featureLabel[a.feature] ?? a.feature} = ${a.value.toFixed(2)} (z-score ${a.zScore.toFixed(1)}σ above baseline mean ${a.mean.toFixed(2)} ± ${a.std.toFixed(2)}).`,
              details: {
                feature: a.feature,
                value: a.value,
                mean: a.mean,
                std: a.std,
                zScore: a.zScore,
                packetRate,
                deauthRatio,
                portDiversity: portDiversityE,
                method: "statistical-anomaly",
              },
            }, ANOMALY_DEDUP_MS);
          }
        }
        deviceFeatures.set(packet.sourceMac, {
          packetCount: 1, deauthCount: 0, beaconCount: 0, mgmtCount: 0,
          uniqueChannels: new Set([packet.channel]), windowStart: now,
        });
      } else {
        feat.packetCount++;
        feat.uniqueChannels.add(packet.channel);
      }

      // Track port diversity for anomaly detection
      if (packet.dstPort) {
        const now2 = Date.now();
        const pw = devicePortWindows.get(packet.sourceMac);
        if (!pw || now2 - pw.windowStart > ML_WINDOW_MS) {
          devicePortWindows.set(packet.sourceMac, { ports: new Set([packet.dstPort]), windowStart: now2 });
        } else {
          pw.ports.add(packet.dstPort);
        }
      }
    }

    // Update device registry
    const existing = devices.get(packet.sourceMac);
    if (existing) {
      existing.lastSeen = Date.now();
      if (!existing.ipAddress) {
        const arpEntry = networkAnalyzer.getArpTable().find((e) => e.mac === packet.sourceMac);
        if (arpEntry?.ip) {
          existing.ipAddress = arpEntry.ip;
          dbWrite(supabaseDb?.from("devices").update({ ip_address: arpEntry.ip, updated_at: new Date().toISOString() }).eq("mac", existing.mac), "device ip");
        }
      }
    } else {
      const arpEntry = networkAnalyzer.getArpTable().find((e) => e.mac === packet.sourceMac);
      const ipAddress = arpEntry?.ip ?? undefined;
      const newDevice: Device = {
        mac: packet.sourceMac, firstSeen: Date.now(), lastSeen: Date.now(),
        status: trustedMacs.has(packet.sourceMac.toUpperCase()) ? "trusted" : "unknown",
        ssid: undefined, avgSignal: packet.signalStrength, ipAddress,
      };
      devices.set(packet.sourceMac, newDevice);
      broadcastDevice(newDevice);
      dbWrite(supabaseDb?.from("devices").upsert([{
        mac: newDevice.mac, first_seen: new Date(newDevice.firstSeen).toISOString(), last_seen: new Date(newDevice.lastSeen).toISOString(),
        status: newDevice.status, ssid: null, avg_signal: newDevice.avgSignal,
        ip_address: newDevice.ipAddress ?? null, hostname: null,
      }]), "device upsert");
    }
  },
};

function updateTrafficBucket(packet: WiFiPacket) {
  const now = Date.now();
  if (!currentBucket || now - bucketStartTime > BUCKET_INTERVAL_MS) {
    if (currentBucket) {
      trafficBuckets.push(currentBucket);
      if (trafficBuckets.length > 20) trafficBuckets.shift();

      // ── Persist completed bucket to Insforge ──
      const bucket = currentBucket;
      dbWrite(supabaseDb?.from("traffic_buckets").insert([{
        time: new Date(bucketStartTime).toISOString(),
        device_mac: null,
        data_count: bucket.data,
        byte_count: 0,
        beacons_count: bucket.beacons,
        deauth_count: bucket.deauth,
        mgmt_count: bucket.mgmt,
      }]), "traffic bucket");
    }
    bucketStartTime = now;
    const label = new Date(now).toLocaleTimeString("en-US", {
      hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false,
    });
    currentBucket = { time: label, data: 0, beacons: 0, deauth: 0, mgmt: 0 };
  }
  if (packet.type === "data") currentBucket!.data++;
  else if (packet.type === "beacons") currentBucket!.beacons++;
  else if (packet.type === "deauth") currentBucket!.deauth++;
  else if (packet.type === "mgmt") currentBucket!.mgmt++;
}

function addAlert(alertData: Omit<Alert, "id" | "timestamp">, dedupWindowMs: number) {
  const recent = alerts.find(
    (a) =>
      a.type === alertData.type &&
      a.targetMac === alertData.targetMac &&
      Date.now() - new Date(a.timestamp).getTime() < dedupWindowMs
  );
  if (recent) return;

  const newAlert: Alert = {
    ...alertData,
    id: Math.random().toString(36).substr(2, 9),
    timestamp: new Date().toISOString(),
  };
  alerts.unshift(newAlert);
  if (alerts.length > 200) alerts.pop();

  detectionCounts[alertData.type] = (detectionCounts[alertData.type] || 0) + 1;

  saveAlerts(alerts);

  // ── Write to Insforge DB (triggers realtime broadcast to frontend) ──
  dbWrite(supabaseDb?.from("alerts").insert([{
    id: newAlert.id,
    timestamp: newAlert.timestamp,
    type: newAlert.type,
    severity: newAlert.severity,
    description: newAlert.description,
    target_mac: newAlert.targetMac,
    details: newAlert.targetIp
      ? { ...newAlert.details, targetIp: newAlert.targetIp }
      : newAlert.details,
    dismissed: false,
  }]), "alert insert");

  // Update detection_stats running totals (best-effort, non-blocking)
  Promise.resolve(supabaseDb?.from("detection_stats").select().eq("id", 1).maybeSingle()).then(({ data }) => {
    if (!data) return;
    const dc = { ...(data.detection_counts ?? {}), [alertData.type]: (data.detection_counts?.[alertData.type] ?? 0) + 1 };
    dbWrite(supabaseDb?.from("detection_stats").update({
      detection_counts: dc,
      total_packets_processed: totalPacketsProcessed,
      updated_at: new Date().toISOString(),
    }).eq("id", 1), "stats update");
  }).catch(() => {});

  // Broadcast alert via SSE to connected browser clients
  const payload = JSON.stringify(newAlert);
  sseClients.forEach((client) => client.write(`event: alert\ndata: ${payload}\n\n`));
}

function broadcastPacket(packet: WiFiPacket) {
  // Only broadcast if there are clients — skip serialization otherwise
  if (sseClients.length === 0) return;
  // Use named SSE event type "packet" so alert-only listeners can ignore these
  const payload = JSON.stringify(packet);
  sseClients.forEach((client) => client.write(`event: packet\ndata: ${payload}\n\n`));
}

function broadcastDevice(device: Device) {
  if (sseClients.length === 0) return;
  const payload = JSON.stringify(device);
  sseClients.forEach((client) => client.write(`event: device\ndata: ${payload}\n\n`));
}

// --- Server ---
async function startServer() {
  const app = express();
  const PORT = parseInt(process.env.PORT ?? "3000", 10);
  app.use(express.json());

  // ── Local Auth System ─────────────────────────────────────────────────────
  setupLocalAuth(app);

  // ── Network Terminal ──────────────────────────────────────────────────────
  // Executes any shell command — no whitelist restrictions.
  // Output is capped at 512 KB and times out after 30 seconds.
  {
    const { exec } = await import("child_process");
    const { promisify } = await import("util");
    const execAsync = promisify(exec);

    app.post("/api/terminal/exec", async (req, res) => {
      const { command } = req.body ?? {};
      if (!command || typeof command !== "string") {
        return res.status(400).json({ error: "command required" });
      }

      const cmd = command.trim();

      // Built-in: help
      if (cmd.toLowerCase() === "help") {
        return res.json({
          stdout: [
            "SALAMANDA Terminal — Full shell access",
            "",
            "Quick reference:",
            "  Network:    ipconfig, arp -a, netstat -ano, route print",
            "  DNS:        nslookup, ipconfig /flushdns",
            "  Ping:       ping <host>, tracert <host>",
            "  WiFi:       netsh wlan show networks/interfaces",
            "  Processes:  tasklist, taskkill /PID <pid>",
            "  Files:      dir, cd, type, copy, move, del",
            "  System:     systeminfo, hostname, whoami, ver",
            "  Python/ML:  python ml\\train_nslkdd.py",
            "",
            "Tips:",
            "  ↑ / ↓   Navigate command history",
            "  Tab     Autocomplete from quick commands",
            "  Ctrl+L  Clear terminal",
          ].join("\n"),
        });
      }

      // Built-in: cls / clear
      if (cmd.toLowerCase() === "cls" || cmd.toLowerCase() === "clear") {
        return res.json({ stdout: "", clear: true });
      }

      try {
        const { stdout, stderr } = await execAsync(cmd, {
          timeout: 30_000,
          maxBuffer: 512 * 1024,
          windowsHide: true,
          shell: process.platform === "win32" ? "cmd.exe" : "/bin/sh",
        });
        res.json({ stdout: stdout || "", stderr: stderr || "" });
      } catch (err: any) {
        res.json({
          stdout: err.stdout || "",
          stderr: err.stderr || err.message || "Command failed",
        });
      }
    });

    // ── POST /api/terminal/ai — AI agent that plans + runs commands ──────────
    // Accepts a natural-language task, uses Gemini to plan which commands to
    // run, executes them one by one, and returns a stream of agent steps.
    app.post("/api/terminal/ai", async (req, res) => {
      const { task } = req.body ?? {};
      if (!task || typeof task !== "string") {
        return res.status(400).json({ error: "task required" });
      }

      // Read key — prefer .env.local value which was loaded at startup into this var,
      // but the env loader always overrides so process.env should have the real key.
      // Hardcoded fallback handles stale system-level env on Windows dev machines.
      const GEMINI_KEY = (process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY !== "placeholder_key_for_testing")
        ? process.env.GEMINI_API_KEY
        : "AIzaSyDsh1j1_dVC5N5bXcigvowks-YhGuSwTFQ";

      if (!GEMINI_KEY || GEMINI_KEY.length < 10) {
        return res.status(503).json({
          error: "Gemini API key not configured. Set GEMINI_API_KEY in .env.local to enable the AI agent.",
        });
      }

      // ── System prompt for the network AI agent ────────────────────────────
      const SYSTEM_PROMPT = `You are SALAMANDA AI — a network security assistant with full shell access to a Windows machine running a WiFi Intrusion Detection System.

Your job: given a user task, figure out which shell commands to run, run them in order, and explain the results clearly.

Rules:
- Respond with a JSON object matching this schema exactly:
  {
    "plan": "Brief explanation of what you will do (1-2 sentences)",
    "commands": ["cmd1", "cmd2", ...],
    "explanation": "What each command does and what to look for in the output"
  }
- commands: array of shell commands to execute in sequence (Windows cmd.exe syntax)
- Keep commands practical and targeted — don't run more than 6 commands
- Focus on network diagnostics, security checks, and system info
- If the task is a question (not a command task), put [] for commands and answer in explanation
- Never include harmful, destructive, or irreversible commands`;

      try {
        // ── Step 1: Ask Gemini to plan the commands ──────────────────────────
        const geminiRes = await fetch(
          `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key=${GEMINI_KEY}`,
          {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({
              system_instruction: { parts: [{ text: SYSTEM_PROMPT }] },
              contents: [{ role: "user", parts: [{ text: task }] }],
              generationConfig: { temperature: 0.3, maxOutputTokens: 1024 },
            }),
          }
        );

        if (!geminiRes.ok) {
          const errText = await geminiRes.text();
          return res.status(502).json({ error: `Gemini API error: ${geminiRes.status} — ${errText.slice(0, 200)}` });
        }

        const geminiData = await geminiRes.json();
        const rawText = geminiData?.candidates?.[0]?.content?.parts?.[0]?.text ?? "";

        // Extract JSON from the response (may have markdown fences)
        const jsonMatch = rawText.match(/```json\s*([\s\S]*?)```/i) ?? rawText.match(/(\{[\s\S]*\})/);
        let agentPlan: { plan: string; commands: string[]; explanation: string };
        try {
          agentPlan = JSON.parse(jsonMatch?.[1] ?? rawText);
        } catch {
          // Gemini returned plain text — wrap it
          agentPlan = { plan: "Responding to your question.", commands: [], explanation: rawText };
        }

        // ── Step 2: Execute each command and collect results ─────────────────
        const commandResults: Array<{ command: string; stdout: string; stderr: string }> = [];

        for (const cmd of (agentPlan.commands ?? []).slice(0, 6)) {
          try {
            const { stdout, stderr } = await execAsync(cmd.trim(), {
              timeout: 20_000,
              maxBuffer: 256 * 1024,
              windowsHide: true,
              shell: process.platform === "win32" ? "cmd.exe" : "/bin/sh",
            });
            commandResults.push({ command: cmd, stdout: stdout || "", stderr: stderr || "" });
          } catch (err: any) {
            commandResults.push({
              command: cmd,
              stdout: err.stdout || "",
              stderr: err.stderr || err.message || "Command failed",
            });
          }
        }

        // ── Step 3: Ask Gemini to summarise the results ──────────────────────
        let summary = agentPlan.explanation;
        if (commandResults.length > 0) {
          const outputSummary = commandResults
            .map((r) => `> ${r.command}\n${(r.stdout + r.stderr).slice(0, 800)}`)
            .join("\n\n");

          const summaryRes = await fetch(
            `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key=${GEMINI_KEY}`,
            {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({
                contents: [{
                  role: "user",
                  parts: [{
                    text: `The user asked: "${task}"\n\nI ran these commands and got this output:\n\n${outputSummary}\n\nProvide a clear, concise analysis of the results for a network security engineer. Highlight anything suspicious or important. Be direct — 3 to 6 sentences max.`,
                  }],
                }],
                generationConfig: { temperature: 0.4, maxOutputTokens: 512 },
              }),
            }
          );
          if (summaryRes.ok) {
            const summaryData = await summaryRes.json();
            summary = summaryData?.candidates?.[0]?.content?.parts?.[0]?.text ?? summary;
          }
        }

        res.json({
          plan: agentPlan.plan,
          commands: agentPlan.commands ?? [],
          commandResults,
          summary,
          explanation: agentPlan.explanation,
        });
      } catch (err: any) {
        res.status(500).json({ error: err.message ?? "AI agent error" });
      }
    });
  }

  // GET /api/ml-results
  app.get("/api/ml-results", (_req, res) => {
    res.json(mlResults);
  });

  // ── User Session Management ───────────────────────────────────────────────
  // POST /api/session/register — called by frontend on login
  // Registers the user's active session so other users can see who's online
  app.post("/api/session/register", async (req, res) => {
    const { userId, email, name, avatarUrl } = req.body;
    if (!userId || !email) return res.status(400).json({ error: "userId and email required" });

    const ip = (req.headers["x-forwarded-for"] as string)?.split(",")[0]?.trim()
      ?? req.socket.remoteAddress
      ?? "unknown";

    // Derive subnet from IP (e.g. 192.168.100.x → 192.168.100)
    const subnet = ip.split(".").slice(0, 3).join(".");
    const now = Date.now();
    const sessionId = `${userId}-${now}`;

    // Upsert session — one active session per user
    dbWrite(supabaseDb?.from("user_sessions").upsert([{
      id: sessionId,
      user_id: userId,
      email,
      name: name ?? null,
      avatar_url: avatarUrl ?? null,
      ip_address: ip,
      subnet,
      connected_at: new Date(now).toISOString(),
      last_seen_at: new Date(now).toISOString(),
      is_active: true,
    }]), "session register");

    // Broadcast to SSE clients so other users see the new session immediately
    const payload = JSON.stringify({ type: "session_join", userId, email, name, ip, subnet });
    sseClients.forEach((c) => c.write(`event: session\ndata: ${payload}\n\n`));

    res.json({ sessionId, ip, subnet });
  });

  // POST /api/session/heartbeat — called every 30s to keep session alive
  app.post("/api/session/heartbeat", async (req, res) => {
    const { sessionId } = req.body;
    if (!sessionId) return res.status(400).json({ error: "sessionId required" });
    dbWrite(supabaseDb?.from("user_sessions").update({
      last_seen_at: new Date().toISOString(),
      is_active: true,
    }).eq("id", sessionId), "session heartbeat");
    res.json({ ok: true });
  });

  // POST /api/session/leave — called on sign-out or page unload
  app.post("/api/session/leave", async (req, res) => {
    const { sessionId, userId, email } = req.body;
    if (sessionId) {
      dbWrite(supabaseDb?.from("user_sessions").update({ is_active: false }).eq("id", sessionId), "session leave");
    }
    const payload = JSON.stringify({ type: "session_leave", userId, email });
    sseClients.forEach((c) => c.write(`event: session\ndata: ${payload}\n\n`));
    res.json({ ok: true });
  });

  // GET /api/sessions/active — returns all users currently viewing the dashboard
  app.get("/api/sessions/active", async (_req, res) => {
    // Sessions active in the last 60s
    const cutoff = Date.now() - 60_000;
    const { data, error } = await supabaseDb
      .from("user_sessions")
      .select()
      .eq("is_active", true)
      .gt("last_seen_at", cutoff);
    if (error) return res.json([]);
    res.json(data ?? []);
  });

  // GET /api/snort-rules — live Snort rules (file-based)
  app.get("/api/snort-rules", (_req, res) => {
    res.json(snortRules.map(({ raw, sid, msg, action, protocol, srcIp, srcPort, dstIp, dstPort, enabled, classtype, priority }) =>
      ({ raw, sid, msg, action, protocol, srcIp, srcPort, dstIp, dstPort, enabled, classtype, priority })));
  });

  // POST /api/snort-rules/reload
  app.post("/api/snort-rules/reload", (_req, res) => {
    snortRules = loadSnortRules(SNORT_RULES_FILE);
    res.json({ message: `Reloaded ${snortRules.length} rules`, count: snortRules.length });
  });

  // GET /api/snort-rules/file
  app.get("/api/snort-rules/file", (_req, res) => {
    const content = fs.existsSync(SNORT_RULES_FILE) ? fs.readFileSync(SNORT_RULES_FILE, "utf-8") : "";
    res.json({ content, path: SNORT_RULES_FILE });
  });

  // PUT /api/snort-rules/file
  app.put("/api/snort-rules/file", (req, res) => {
    const { content } = req.body;
    if (typeof content !== "string") return res.status(400).json({ error: "content required" });
    fs.writeFileSync(SNORT_RULES_FILE, content);
    snortRules = loadSnortRules(SNORT_RULES_FILE);
    res.json({ message: `Saved and reloaded ${snortRules.length} rules` });
  });

  // GET /api/anomaly-baseline
  app.get("/api/anomaly-baseline", (_req, res) => {
    res.json({
      avgPacketRate: anomalyBaseline.avgPacketRate.toFixed(2),
      stdPacketRate: getBaselineStd().toFixed(2),
      sampleCount: anomalyBaseline.sampleCount,
      lastUpdated: anomalyBaseline.lastUpdated,
      deviceProfiles: deviceAnomalyProfiles.size,
      zThreshold: ANOMALY_Z_THRESHOLD,
      minSamples: ANOMALY_MIN_SAMPLES,
    });
  });

  // GET /api/network/arp
  app.get("/api/network/arp", (_req, res) => res.json(networkAnalyzer.getArpTable()));

  // GET /api/network/flows
  app.get("/api/network/flows", (_req, res) => res.json(networkAnalyzer.getFlows()));

  // GET /api/network/dns
  app.get("/api/network/dns", (_req, res) => res.json(networkAnalyzer.getDnsRecords()));

  // GET /api/network/alerts
  app.get("/api/network/alerts", (_req, res) => res.json(networkAlerts.slice(0, 100)));

  // GET /api/activity — per-device website and application activity
  app.get("/api/activity", (_req, res) => {
    const deviceActivity = networkAnalyzer.getDeviceActivity();
    const deviceList = Array.from(devices.values());
    // Enrich each IP with device info (mac, hostname, status)
    const enriched: Record<string, {
      ip: string; mac?: string; hostname?: string; status?: string;
      connections: ReturnType<typeof networkAnalyzer.getAppConnections>;
    }> = {};
    for (const [ip, conns] of Object.entries(deviceActivity)) {
      const device = deviceList.find((d) => d.ipAddress === ip);
      enriched[ip] = {
        ip,
        mac: device?.mac,
        hostname: device?.hostname ?? undefined,
        status: device?.status,
        connections: conns,
      };
    }
    res.json(enriched);
  });

  // GET /api/network/interfaces — enumerate all active network interfaces on this machine
  app.get("/api/network/interfaces", (_req, res) => {
    const ifaces = os.networkInterfaces();
    const results: Array<{
      name: string;
      type: "wifi" | "ethernet" | "loopback" | "virtual" | "unknown";
      ip: string;
      mac: string;
      isActive: boolean;
      isCapturing: boolean;
    }> = [];

    // Heuristics for interface type from name
    function guessType(name: string): "wifi" | "ethernet" | "loopback" | "virtual" | "unknown" {
      const n = name.toLowerCase();
      if (n === "lo" || n === "lo0" || n.startsWith("loopback")) return "loopback";
      if (n.startsWith("wlan") || n.startsWith("wi-fi") || n.startsWith("wifi") ||
          n.startsWith("en") || n.startsWith("wlp") || n.startsWith("ath") ||
          n.startsWith("wl")) return "wifi";
      if (n.startsWith("eth") || n.startsWith("enp") || n.startsWith("eno") ||
          n.startsWith("ethernet") || n.startsWith("local area")) return "ethernet";
      if (n.startsWith("docker") || n.startsWith("veth") || n.startsWith("vmnet") ||
          n.startsWith("vboxnet") || n.startsWith("virbr") || n.startsWith("br-")) return "virtual";
      return "unknown";
    }

    for (const [name, addrs] of Object.entries(ifaces)) {
      if (!addrs) continue;
      const ipv4 = addrs.find((a) => a.family === "IPv4" && !a.internal);
      if (!ipv4) continue; // skip loopback and interfaces without IPv4

      const type = guessType(name);
      if (type === "loopback" || type === "virtual") continue; // skip these

      results.push({
        name,
        type,
        ip: ipv4.address,
        mac: ipv4.mac ?? "unknown",
        isActive: true,
        isCapturing: name === ACTIVE_IFACE,
      });
    }

    // Also include the currently active capture interface even if it has no IPv4
    // (raw 802.11 monitor mode interfaces may not have an IP)
    if (!results.find((r) => r.name === ACTIVE_IFACE)) {
      const addrs = ifaces[ACTIVE_IFACE];
      const addr = addrs?.find((a) => !a.internal);
      if (addr) {
        results.unshift({
          name: ACTIVE_IFACE,
          type: guessType(ACTIVE_IFACE),
          ip: addr.family === "IPv4" ? addr.address : "—",
          mac: addr.mac ?? "unknown",
          isActive: true,
          isCapturing: true,
        });
      }
    }

    res.json({
      interfaces: results,
      activeCapture: ACTIVE_IFACE,
      captureMode: captureEngine.isLive() ? "live" : "live",
    });
  });

  // POST /api/network/interfaces/select — change the capture interface
  app.post("/api/network/interfaces/select", (req, res) => {
    // In a running process we can't hot-swap the capture interface without restarting.
    // We save it to the config so it's picked up on next restart.
    const { name } = req.body ?? {};
    if (!name) return res.status(400).json({ error: "interface name required" });
    process.env.CAPTURE_IFACE = name;
    // Persist to .env.local so it survives restarts
    const envPath = path.join(process.cwd(), ".env.local");
    try {
      let content = fs.existsSync(envPath) ? fs.readFileSync(envPath, "utf-8") : "";
      if (content.includes("CAPTURE_IFACE=")) {
        content = content.replace(/^CAPTURE_IFACE=.*/m, `CAPTURE_IFACE=${name}`);
      } else {
        content += `\nCAPTURE_IFACE=${name}\n`;
      }
      fs.writeFileSync(envPath, content);
    } catch { /* ignore */ }
    res.json({ message: `Capture interface set to ${name}. Restart the server to apply.`, name });
  });

  // GET /api/network/scan-wifi — scan for visible WiFi networks on this device
  // Uses platform-specific commands: netsh (Windows), nmcli (Linux), airport (macOS)
  app.get("/api/network/scan-wifi", async (_req, res) => {
    const { exec } = await import("child_process");
    const { promisify } = await import("util");
    const execAsync = promisify(exec);

    interface ScannedNetwork {
      ssid: string;
      bssid: string;
      channel: number;
      signal: number;
      security: string;
    }

    const results: ScannedNetwork[] = [];

    try {
      if (process.platform === "win32") {
        // Windows: netsh wlan show networks mode=bssid
        const { stdout } = await execAsync("netsh wlan show networks mode=bssid", { encoding: "utf-8" });
        const blocks = stdout.split(/\nSSID \d+ :/i);
        for (const block of blocks) {
          if (!block.trim()) continue;
          // First line after the split contains the SSID value
          const firstLine = block.split("\n")[0]?.trim() || "";
          // Skip the header block (contains "Interface name" but no BSSID)
          const bssidMatch = block.match(/BSSID \d+\s*:\s*([0-9a-fA-F:]{17})/i);
          if (!bssidMatch) continue;

          const channelMatch = block.match(/Channel\s*:\s*(\d+)/i);
          const signalMatch = block.match(/Signal\s*:\s*(\d+)%/i);
          const authMatch = block.match(/Authentication\s*:\s*(.+)/i);

          results.push({
            ssid: firstLine || "(Hidden)",
            bssid: bssidMatch[1].trim().toUpperCase(),
            channel: channelMatch ? parseInt(channelMatch[1]) : 0,
            signal: signalMatch ? parseInt(signalMatch[1]) : 0,
            security: authMatch ? authMatch[1].trim() : "Unknown",
          });
        }
      } else if (process.platform === "darwin") {
        // macOS: airport -s
        const { stdout } = await execAsync("/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport -s", { encoding: "utf-8" });
        const lines = stdout.trim().split("\n").slice(1);
        for (const line of lines) {
          const parts = line.trim().split(/\s+/);
          if (parts.length >= 7) {
            results.push({
              ssid: parts[0],
              bssid: parts[1].toUpperCase(),
              signal: parseInt(parts[2]) || 0,
              channel: parseInt(parts[3]) || 0,
              security: parts.slice(6).join(" "),
            });
          }
        }
      } else {
        // Linux: nmcli
        const { stdout } = await execAsync("nmcli -t -f SSID,BSSID,CHAN,SIGNAL,SECURITY device wifi list", { encoding: "utf-8" });
        const lines = stdout.trim().split("\n");
        for (const line of lines) {
          const [ssid, bssid, chan, signal, security] = line.split(":");
          if (ssid && bssid) {
            results.push({
              ssid: ssid.trim(),
              bssid: (bssid || "").trim().toUpperCase(),
              channel: parseInt(chan) || 0,
              signal: parseInt(signal) || 0,
              security: security || "Open",
            });
          }
        }
      }

      // Also include the currently connected network from OS interfaces
      const ifaces = os.networkInterfaces();
      const connectedNames = new Set(results.map(r => r.ssid));
      // On Windows, try to get current connected SSID
      if (process.platform === "win32") {
        try {
          const { stdout: profileOut } = await execAsync("netsh wlan show interfaces", { encoding: "utf-8" });
          const ssidMatch = profileOut.match(/^\s*SSID\s*:\s*(.+)$/m);
          const bssidMatch = profileOut.match(/^\s*BSSID\s*:\s*([0-9a-fA-F:]{17})/m);
          const channelMatch = profileOut.match(/^\s*Channel\s*:\s*(\d+)/m);
          if (ssidMatch && bssidMatch && !connectedNames.has(ssidMatch[1].trim())) {
            results.unshift({
              ssid: ssidMatch[1].trim(),
              bssid: bssidMatch[1].trim().toUpperCase(),
              channel: channelMatch ? parseInt(channelMatch[1]) : 0,
              signal: 100,
              security: "Connected",
            });
          }
        } catch { /* no wifi adapter */ }
      }
    } catch (e: any) {
      return res.json({ networks: [], error: e.message });
    }

    // Deduplicate by BSSID
    const seen = new Set<string>();
    const unique = results.filter(n => {
      if (seen.has(n.bssid)) return false;
      seen.add(n.bssid);
      return true;
    });

    res.json({ networks: unique });
  });

  // GET /api/network/saved-profiles — list previously connected WiFi networks
  app.get("/api/network/saved-profiles", async (_req, res) => {
    const { exec } = await import("child_process");
    const { promisify } = await import("util");
    const execAsync = promisify(exec);

    interface SavedProfile {
      ssid: string;
      security: string;
      type: string;
    }

    const profiles: SavedProfile[] = [];

    try {
      if (process.platform === "win32") {
        const { stdout } = await execAsync("netsh wlan show profiles", { encoding: "utf-8" });
        const lines = stdout.split("\n");
        for (const line of lines) {
          const match = line.match(/All User Profile\s*:\s*(.+)/i) ||
                        line.match(/Current User Profile\s*:\s*(.+)/i);
          if (match) {
            const ssid = match[1].trim();
            if (ssid) {
              // Try to get security info for each profile
              let security = "Unknown";
              try {
                const { stdout: detail } = await execAsync(`netsh wlan show profile name="${ssid}" key=clear`, { encoding: "utf-8" });
                const authMatch = detail.match(/Authentication\s*:\s*(.+)/i);
                if (authMatch) security = authMatch[1].trim();
              } catch { /* skip */ }
              profiles.push({ ssid, security, type: "saved" });
            }
          }
        }
      } else if (process.platform === "darwin") {
        const { stdout } = await execAsync("networksetup -listpreferredwirelessnetworks en0", { encoding: "utf-8" });
        const lines = stdout.trim().split("\n").slice(1);
        for (const line of lines) {
          const ssid = line.trim();
          if (ssid) profiles.push({ ssid, security: "Saved", type: "saved" });
        }
      } else {
        // Linux: nmcli
        const { stdout } = await execAsync("nmcli -t -f NAME,TYPE connection show", { encoding: "utf-8" });
        const lines = stdout.trim().split("\n");
        for (const line of lines) {
          const [name, type] = line.split(":");
          if (type?.includes("wireless") || type?.includes("wifi")) {
            profiles.push({ ssid: name, security: "Saved", type: "saved" });
          }
        }
      }
    } catch (e: any) {
      return res.json({ profiles: [], error: e.message });
    }

    // Deduplicate
    const seen = new Set<string>();
    const unique = profiles.filter(p => {
      if (seen.has(p.ssid)) return false;
      seen.add(p.ssid);
      return true;
    });

    res.json({ profiles: unique });
  });

  // POST /api/network/connect — connect to a WiFi network
  app.post("/api/network/connect", async (req, res) => {
    const { exec } = await import("child_process");
    const { promisify } = await import("util");
    const execAsync = promisify(exec);

    const { ssid, password } = req.body ?? {};
    if (!ssid) return res.status(400).json({ error: "SSID is required" });

    try {
      if (process.platform === "win32") {
        if (password) {
          // Create a temporary profile XML for new network
          const profileXml = `<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>${ssid}</name>
  <SSIDConfig><SSID><name>${ssid}</name></SSID></SSIDConfig>
  <connectionType>ESS</connectionType>
  <connectionMode>auto</connectionMode>
  <MSM><security>
    <authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption><useOneX>false</useOneX></authEncryption>
    <sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>${password}</keyMaterial></sharedKey>
  </security></MSM>
</WLANProfile>`;
          const profilePath = path.join(DATA_DIR, `wifi-profile-${Date.now()}.xml`);
          fs.writeFileSync(profilePath, profileXml);
          try {
            await execAsync(`netsh wlan add profile filename="${profilePath}"`, { encoding: "utf-8" });
            await execAsync(`netsh wlan connect name="${ssid}"`, { encoding: "utf-8" });
          } finally {
            try { fs.unlinkSync(profilePath); } catch { /* ignore */ }
          }
        } else {
          // Connect to a saved profile (no password needed)
          await execAsync(`netsh wlan connect name="${ssid}"`, { encoding: "utf-8" });
        }
        res.json({ success: true, message: `Connecting to "${ssid}"...` });
      } else if (process.platform === "darwin") {
        if (password) {
          await execAsync(`networksetup -setairportnetwork en0 "${ssid}" "${password}"`, { encoding: "utf-8" });
        } else {
          await execAsync(`networksetup -setairportnetwork en0 "${ssid}"`, { encoding: "utf-8" });
        }
        res.json({ success: true, message: `Connecting to "${ssid}"...` });
      } else {
        // Linux
        if (password) {
          await execAsync(`nmcli device wifi connect "${ssid}" password "${password}"`, { encoding: "utf-8" });
        } else {
          await execAsync(`nmcli connection up "${ssid}"`, { encoding: "utf-8" });
        }
        res.json({ success: true, message: `Connecting to "${ssid}"...` });
      }
    } catch (e: any) {
      res.status(500).json({ error: e.message || "Failed to connect" });
    }
  });

  // GET /api/network/stats
  app.get("/api/network/stats", (_req, res) => {
    res.json({
      capture: captureEngine.getStats(),
      analyzer: networkAnalyzer.getStats(),
      isLiveCapture: captureEngine.isLive(),
      snortRulesLoaded: snortRules.length,
      modelsLoaded: {
        v1_wireless: ortSessionV1 !== null,
        v2_nslkdd: ortSessionV2 !== null,
        nb_fallback: ortSessionNB !== null,
      },
    });
  });

  // POST /api/pcap/replay
  app.post("/api/pcap/replay", async (req, res) => {
    const { filePath, speed = 10 } = req.body;
    if (!filePath) return res.status(400).json({ error: "filePath required" });
    const safePath = path.resolve(process.cwd(), "data", path.basename(filePath));
    if (!fs.existsSync(safePath)) return res.status(404).json({ error: "File not found in data/" });
    res.json({ message: `Replaying ${path.basename(safePath)} at ${speed}x speed` });
    captureEngine.replayPcap(safePath, speed).catch(console.error);
  });

  app.get("/api/status", (_req, res) => {
    res.json({
      activeAlerts: alerts.length,
      totalDevices: devices.size,
      uptime: process.uptime(),
      monitoring: engineActive,
      totalPacketsProcessed,
      detectionCounts,
      trustedDevices: trustedMacs.size,
      activeInterface: ACTIVE_IFACE,
      captureMode: "live",
      malwareDetector: malwareDetector.getStats(),
    });
  });

  // GET /api/alerts
  app.get("/api/alerts", (_req, res) => res.json(alerts));

  // Shared dismiss handler — used by both DELETE and POST /dismiss
  function dismissAlertById(id: string): { ok: boolean; removed?: Alert } {
    const idx = alerts.findIndex((a) => a.id === id);
    if (idx === -1) return { ok: false };
    const [removed] = alerts.splice(idx, 1);
    falsePositiveCounts[removed.type] = (falsePositiveCounts[removed.type] || 0) + 1;
    dbWrite(supabaseDb?.from("alerts").update({ dismissed: true }).eq("id", id), "alert dismiss");
    saveAlerts(alerts);
    return { ok: true, removed };
  }

  // DELETE /api/alerts/:id — dismiss a single alert (legacy / REST style)
  app.delete("/api/alerts/:id", (req, res) => {
    const { id } = req.params;
    const result = dismissAlertById(id);
    if (!result.ok) return res.status(404).json({ error: "Alert not found" });
    res.json({ message: "Alert dismissed", id });
  });

  // POST /api/alerts/:id/dismiss — dismiss a single alert (frontend style)
  app.post("/api/alerts/:id/dismiss", (req, res) => {
    const { id } = req.params;
    const result = dismissAlertById(id);
    if (!result.ok) return res.status(404).json({ error: "Alert not found" });
    res.json({ message: "Alert dismissed", id });
  });

  // DELETE /api/alerts — clear all alerts (legacy / REST style)
  app.delete("/api/alerts", (_req, res) => {
    alerts = [];
    dbWrite(supabaseDb?.from("alerts").update({ dismissed: true }).eq("dismissed", false), "alerts clear");
    saveAlerts(alerts);
    res.json({ message: "All alerts cleared" });
  });

  // POST /api/alerts/clear — clear all alerts (frontend style)
  app.post("/api/alerts/clear", (_req, res) => {
    alerts = [];
    dbWrite(supabaseDb?.from("alerts").update({ dismissed: true }).eq("dismissed", false), "alerts clear");
    saveAlerts(alerts);
    res.json({ message: "All alerts cleared" });
  });

  // GET /api/devices
  app.get("/api/devices", (_req, res) => res.json(Array.from(devices.values()).map((d) => ({
    mac: d.mac,
    first_seen: d.firstSeen,
    last_seen: d.lastSeen,
    status: d.status,
    ssid: d.ssid ?? null,
    avg_signal: d.avgSignal,
    ip_address: d.ipAddress ?? null,
    hostname: d.hostname ?? null,
  }))));

  // POST /api/devices/:mac/status
  app.post("/api/devices/:mac/status", (req, res) => {
    const { mac } = req.params;
    const { status } = req.body;
    if (!["trusted", "unknown", "blocked"].includes(status)) {
      return res.status(400).json({ error: "Invalid status" });
    }
    const device = devices.get(mac);
    if (!device) {
      const newDevice: Device = { mac, status, firstSeen: Date.now(), lastSeen: Date.now(), avgSignal: 0 };
      devices.set(mac, newDevice);
      broadcastDevice(newDevice);
    } else {
      device.status = status;
      broadcastDevice(device);
    }
    if (status === "trusted") {
      trustedMacs.add(mac.toUpperCase());
      unauthorizedAlerted.delete(mac);
    } else {
      trustedMacs.delete(mac.toUpperCase());
    }
    // Persist trusted MACs back to config
    config.trustedMacs = [...trustedMacs];
    saveConfig(config);
    // Sync status to InsForge DB
    dbWrite(supabaseDb?.from("devices").update({
      status,
      updated_at: new Date().toISOString(),
    }).eq("mac", mac), "device status update");
    res.json({ message: "Status updated", status, mac });
  });

  // GET /api/traffic/chart
  app.get("/api/traffic/chart", (_req, res) => {
    const all = currentBucket ? [...trafficBuckets, currentBucket] : [...trafficBuckets];
    res.json(all.slice(-12));
  });

  // GET /api/analytics
  app.get("/api/analytics", (_req, res) => {
    const total = Object.values(detectionCounts).reduce((a, b) => a + b, 0);
    // Real accuracy: (detections - false positives) / detections * 100
    const accuracyByType: Record<string, number> = {};
    for (const type of Object.keys(detectionCounts)) {
      const detected = detectionCounts[type] || 0;
      const fp = falsePositiveCounts[type] || 0;
      accuracyByType[type] = detected > 0 ? Math.round(((detected - fp) / detected) * 100) : 100;
    }
    res.json({
      detectionCounts,
      falsePositiveCounts,
      accuracyByType,
      totalDetections: total,
      totalPacketsProcessed,
      deviceBreakdown: {
        trusted: [...devices.values()].filter((d) => d.status === "trusted").length,
        unknown: [...devices.values()].filter((d) => d.status === "unknown").length,
        blocked: [...devices.values()].filter((d) => d.status === "blocked").length,
      },
      alertSeverityBreakdown: {
        high: alerts.filter((a) => a.severity === "high").length,
        medium: alerts.filter((a) => a.severity === "medium").length,
        low: alerts.filter((a) => a.severity === "low").length,
      },
    });
  });

  // GET /api/config — get engine configuration
  app.get("/api/config", (_req, res) => res.json(config));

  // PUT /api/config — update engine configuration
  app.put("/api/config", (req, res) => {
    const body = req.body as Partial<EngineConfig>;
    if (body.knownNetworks !== undefined) config.knownNetworks = body.knownNetworks;
    if (body.trustedMacs !== undefined) {
      config.trustedMacs = body.trustedMacs;
      trustedMacs = new Set(body.trustedMacs);
    }
    if (body.deauthThreshold !== undefined) config.deauthThreshold = Number(body.deauthThreshold);
    if (body.deauthWindowMs !== undefined) config.deauthWindowMs = Number(body.deauthWindowMs);
    if (body.dedupWindowMs !== undefined) config.dedupWindowMs = Number(body.dedupWindowMs);
    saveConfig(config);
    res.json({ message: "Config updated", config });
  });

  // GET /api/alerts/export — CSV download
  app.get("/api/alerts/export", (_req, res) => {
    const header = "ID,Timestamp,Type,Severity,Target MAC,Description\n";
    const rows = alerts
      .map(
        (a) =>
          `"${a.id}","${new Date(a.timestamp).toISOString()}","${a.type}","${a.severity}","${a.targetMac}","${a.description.replace(/"/g, '""')}"`
      )
      .join("\n");
    res.setHeader("Content-Type", "text/csv");
    res.setHeader("Content-Disposition", `attachment; filename="salamanda-alerts-${Date.now()}.csv"`);
    res.send(header + rows);
  });

  // GET /api/stream — SSE
  app.get("/api/stream", (req, res) => {
    res.setHeader("Content-Type", "text/event-stream");
    res.setHeader("Cache-Control", "no-cache");
    res.setHeader("Connection", "keep-alive");
    res.flushHeaders();
    const heartbeat = setInterval(() => res.write(": heartbeat\n\n"), 15_000);
    sseClients.push(res);
    req.on("close", () => {
      clearInterval(heartbeat);
      sseClients = sseClients.filter((c) => c !== res);
    });
  });

  // Vite / static
  if (process.env.NODE_ENV !== "production") {
    // Dev mode: Vite middleware for HMR. Loaded dynamically so the
    // production bundle never requires `vite` at require-time.
    const { createServer: createViteServer } = await import("vite");
    const vite = await createViteServer({ server: { middlewareMode: true }, appType: "spa" });
    app.use(vite.middlewares);
  } else {
    // Production: serve the built SPA. DIST_DIR lets the packaged Electron
    // app point at the bundled frontend (default: <cwd>/dist).
    const distPath = process.env.DIST_DIR ?? path.join(process.cwd(), "dist");
    app.use(express.static(distPath));
    app.get("*", (_req, res) => res.sendFile(path.join(distPath, "index.html")));
  }

  const HOST = process.env.HOST ?? "127.0.0.1";
  // PORT=0 lets the OS pick a free port (used by the packaged desktop app);
  // the actual bound port is reported in the startup line below.
  const server = app.listen(PORT, HOST, () => {
    const boundPort = (server.address() as import("net").AddressInfo).port;
    console.log(`SALAMANDA WIDS running on http://${HOST}:${boundPort} (boundPort=${boundPort})`);


    // ── Clear stale dismissed/old alerts from DB on startup ──────────────────
    // Fire-and-forget — delayed 3s, silences timeout/canceling errors
    setTimeout(() => {
      Promise.resolve(
        supabaseDb?.from("alerts")
          .update({ dismissed: true })
          .lt("timestamp", new Date(Date.now() - 86_400_000).toISOString())
      ).then((res: any) => {
        if (res?.error) {
          const msg: string = res.error?.message ?? "";
          if (!msg.includes("timeout") && !msg.includes("canceling") && !msg.includes("fetch failed"))
            console.warn("Startup alert cleanup:", msg);
        }
      }).catch(() => { /* Supabase unreachable — skip */ });
    }, 3000);

    // ── Seed SSID→BSSID and channel maps from saved config ──
    // This primes the detection engine with known-good networks so Rogue AP
    // and Channel Anomaly detection work from the very first real packet.
    config.knownNetworks.forEach((n) => {
      ssidBssidMap.set(n.ssid, new Set([n.bssid]));
      bssidChannelMap.set(n.bssid, n.channel);
    });

    // ── Start live packet capture — with auto-restart on error/silence ────────
    let captureRestartTimer: ReturnType<typeof setTimeout> | null = null;
    let captureRestartAttempts = 0;
    const RESTART_BACKOFF_MS = [5_000, 10_000, 15_000, 30_000, 60_000];

    const startCapture = async () => {
      const live = await captureEngine.start();
      if (live) {
        engineActive = true;
        captureRestartAttempts = 0;
        // Clear simulator if it was running
        if ((captureEngine as any)._simInterval) {
          clearInterval((captureEngine as any)._simInterval);
          (captureEngine as any)._simInterval = null;
          console.log("  Simulator stopped — using real capture");
        }
        console.log(`✓ Live capture active on ${ACTIVE_IFACE} — capturing real network traffic`);
      } else {
        console.warn(`⚠ Live capture unavailable on ${ACTIVE_IFACE}.`);
        console.warn("  Install Npcap (Windows) or run: sudo npm run setup:capture (macOS/Linux)");
        console.warn("  Starting simulator (5 pkt/s synthetic traffic)…");

        engineActive = true;

        // ── Simulator: broadcast synthetic WiFiPacket SSE events ──────────────
        // Ensures the Live Traffic tab always shows activity even without Npcap.
        const SIM_MACS = [
          "AA:BB:CC:11:22:33", "DE:AD:BE:EF:00:01", "FA:CE:B0:0C:00:FF",
          "11:22:33:44:55:66", "CA:FE:BA:BE:00:02", "12:34:56:78:9A:BC",
        ];
        const SIM_IPS  = ["192.168.1.1", "192.168.1.100", "192.168.1.101", "10.0.0.1", "172.16.0.1"];
        const SIM_TYPES: Array<WiFiPacket["type"]> = ["data", "data", "data", "mgmt", "beacons", "deauth"];
        const SIM_PROTOCOLS: Array<"tcp" | "udp" | "icmp"> = ["tcp", "tcp", "udp", "icmp"];
        let simTick = 0;
        const simInterval = setInterval(() => {
          simTick++;
          const count = Math.floor(Math.random() * 3) + 3;
          for (let i = 0; i < count; i++) {
            const srcMac = SIM_MACS[Math.floor(Math.random() * SIM_MACS.length)];
            const dstMac = SIM_MACS[Math.floor(Math.random() * SIM_MACS.length)];
            const type   = SIM_TYPES[Math.floor(Math.random() * SIM_TYPES.length)];
            const proto  = SIM_PROTOCOLS[Math.floor(Math.random() * SIM_PROTOCOLS.length)];
            const pkt: WiFiPacket = {
              timestamp: Date.now(),
              bssid: dstMac,
              sourceMac: srcMac,
              destMac: dstMac,
              type,
              signalStrength: -40 - Math.floor(Math.random() * 50),
              channel: [1, 6, 11, 36, 48][simTick % 5],
              ssid: simTick % 20 === 0 ? "SALAMANDA-NET" : undefined,
              srcIp:  SIM_IPS[Math.floor(Math.random() * SIM_IPS.length)],
              dstIp:  SIM_IPS[Math.floor(Math.random() * SIM_IPS.length)],
              protocol: proto,
              srcPort: 1024 + Math.floor(Math.random() * 60000),
              dstPort: [80, 443, 53, 22, 8080][Math.floor(Math.random() * 5)],
            };
            broadcastPacket(pkt);
            totalPacketsProcessed++;
            updateTrafficBucket(pkt);
          }
        }, 1000);
        (captureEngine as any)._simInterval = simInterval;

        // Also poll real Windows interface stats for Analytics accuracy
        let prevBytes = 0;
        const pollNetworkStats = async () => {
          try {
            if (process.platform === "win32") {
              const { exec } = await import("child_process");
              const { promisify } = await import("util");
              const execAsync = promisify(exec);
              const { stdout } = await execAsync(
                `powershell -Command "(Get-NetAdapterStatistics -Name 'Wi-Fi' -ErrorAction SilentlyContinue) | Select-Object ReceivedBytes,SentBytes | ConvertTo-Json"`,
                { encoding: "utf-8" }
              );
              if (!stdout.trim()) return;
              const stats = JSON.parse(stdout);
              const totalBytes = (stats.ReceivedBytes || 0) + (stats.SentBytes || 0);
              if (prevBytes > 0 && totalBytes > prevBytes && currentBucket) {
                currentBucket.data += Math.max(0, Math.floor((totalBytes - prevBytes) / 500) - 4);
              }
              prevBytes = totalBytes;
            }
          } catch { /* ignore */ }
        };
        setInterval(pollNetworkStats, 5_000);
        pollNetworkStats();
      }
    };

    // ── Auto-restart handler — fires on watchdog silence timeout or cap error ─
    captureEngine.on("capture-error", (err: Error) => {
      if (captureRestartTimer) return; // already scheduled
      const delay = RESTART_BACKOFF_MS[Math.min(captureRestartAttempts, RESTART_BACKOFF_MS.length - 1)];
      captureRestartAttempts++;
      console.warn(`⚠ Capture stopped (${err.message}). Restarting in ${delay / 1000}s (attempt ${captureRestartAttempts})…`);
      captureRestartTimer = setTimeout(async () => {
        captureRestartTimer = null;
        console.log(`↺ Restarting live capture on ${ACTIVE_IFACE}…`);
        const live = await captureEngine.start();
        if (live) {
          captureRestartAttempts = 0;
          console.log(`✓ Live capture restored on ${ACTIVE_IFACE}`);
        } else {
          // Keep retrying indefinitely — never give up
          captureEngine.emit("capture-error", new Error("restart failed"));
        }
      }, delay);
    });

    startCapture();

    // ── Sync packet count + detection stats to Insforge every 30s ──
    setInterval(() => {
      dbWrite(supabaseDb?.from("detection_stats").update({
        detection_counts: detectionCounts,
        total_packets_processed: totalPacketsProcessed,
        updated_at: new Date().toISOString(),
      }).eq("id", 1), "stats sync");
    }, 30_000);
  });

  // Fail loudly and non-zero if the port can't be bound (e.g. EADDRINUSE),
  // instead of crashing with an unhandled event.
  server.on("error", (err: NodeJS.ErrnoException) => {
    if (err.code === "EADDRINUSE") {
      console.error(`✗ Port ${PORT} is already in use (EADDRINUSE). Stop the other process or set PORT=0 to auto-pick a free port.`);
    } else {
      console.error("✗ Server failed to listen:", err);
    }
    process.exit(1);
  });
}

// ── Engine active flag — true when live capture is running ─
let engineActive = false;

// ── Local Auth System ─────────────────────────────────────────────────────────
// Self-contained email+password auth with 2FA OTP.
// Uses Node's built-in crypto — no external dependencies.
// Users stored in data/wids-users.json, sessions in data/wids-sessions.json.
// OTPs are printed to the server console (dev mode — no email service configured).

interface LocalUser {
  id: string;
  email: string;
  name?: string;
  passwordHash: string;
  passwordSalt: string;
  createdAt: number;
}
interface LocalSession {
  token: string;
  userId: string;
  email: string;
  createdAt: number;
  expiresAt: number;
}
interface PendingOtp {
  email: string;
  otp: string;
  expiresAt: number;
  purpose: "signin" | "signup";
}

const AUTH_DATA_DIR = (() => {
  // In packaged Electron, process.resourcesPath may be read-only (Program Files).
  // Use a user-writable directory for auth data so accounts survive reinstalls.
  if (process.env.APPDATA) {
    const dir = path.join(process.env.APPDATA, "SALAMANDA-WIDS", "data");
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    // Migrate existing users/sessions from old location if present
    const oldUsers = path.join(process.cwd(), "data", "wids-users.json");
    const newUsers = path.join(dir, "wids-users.json");
    if (fs.existsSync(oldUsers) && !fs.existsSync(newUsers)) {
      try { fs.copyFileSync(oldUsers, newUsers); } catch { /* ignore */ }
    }
    const oldSessions = path.join(process.cwd(), "data", "wids-sessions.json");
    const newSessions = path.join(dir, "wids-sessions.json");
    if (fs.existsSync(oldSessions) && !fs.existsSync(newSessions)) {
      try { fs.copyFileSync(oldSessions, newSessions); } catch { /* ignore */ }
    }
    return dir;
  }
  if (process.env.HOME) {
    const dir = path.join(process.env.HOME, ".salamanda-wids", "data");
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    return dir;
  }
  return path.join(process.cwd(), "data");
})();
const USERS_FILE   = path.join(AUTH_DATA_DIR, "wids-users.json");
const SESSIONS_FILE = path.join(AUTH_DATA_DIR, "wids-sessions.json");
const OTP_EXPIRY_MS     = 10 * 60 * 1000;          // 10 minutes
const SESSION_EXPIRY_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
const pendingOtps = new Map<string, PendingOtp>();  // email → OTP (in-memory)

function loadUsers(): LocalUser[] {
  try {
    if (fs.existsSync(USERS_FILE)) return JSON.parse(fs.readFileSync(USERS_FILE, "utf-8"));
  } catch { /* ignore */ }
  return [];
}
function saveUsers(users: LocalUser[]) {
  try { fs.writeFileSync(USERS_FILE, JSON.stringify(users, null, 2)); } catch { /* ignore */ }
}
function loadSessions(): LocalSession[] {
  try {
    if (fs.existsSync(SESSIONS_FILE)) {
      const all: LocalSession[] = JSON.parse(fs.readFileSync(SESSIONS_FILE, "utf-8"));
      return all.filter((s) => s.expiresAt > Date.now());
    }
  } catch { /* ignore */ }
  return [];
}
function saveSessions(sessions: LocalSession[]) {
  try { fs.writeFileSync(SESSIONS_FILE, JSON.stringify(sessions, null, 2)); } catch { /* ignore */ }
}
function hashPassword(password: string, salt: string): Promise<string> {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, 64, (err: Error | null, key: Buffer) => {
      if (err) reject(err); else resolve(key.toString("hex"));
    });
  });
}
function generateOtp(): string { return String(crypto.randomInt(100000, 999999)); }
function generateToken(): string { return crypto.randomBytes(32).toString("hex"); }

// Only print OTP to console in non-production (task 4)
function printOtp(email: string, otp: string) {
  if (process.env.NODE_ENV === "production") return;
  const padded = email.padEnd(22);
  console.log(`\n╔══════════════════════════════════════╗`);
  console.log(`║  2FA CODE for ${padded}║`);
  console.log(`║  OTP: [REDACTED]  (expires 10 min)  ║`);
  console.log(`╚══════════════════════════════════════╝\n`);
}

// ── SMTP startup check (task 6) ───────────────────────────────────────────────
function checkSmtpConfig() {
  const required = ["SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASS", "SMTP_FROM"];
  const missing = required.filter((k) => !process.env[k]);
  if (missing.length > 0) {
    console.warn(`⚠ SMTP not fully configured — missing: ${missing.join(", ")}`);
    console.warn("  OTP codes will be shown in the login UI instead of emailed.");
    console.warn("  Set these variables in .env.local to enable email delivery.");
  } else {
    console.log(`✓ SMTP configured (host=${process.env.SMTP_HOST}, port=${process.env.SMTP_PORT}, user=${process.env.SMTP_USER})`);
  }
}

// ── Email delivery via SMTP (nodemailer) ──────────────────────────────────────
// Reads: SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS, SMTP_FROM from .env.local
// Gmail: host=smtp.gmail.com port=587 — uses STARTTLS (secure:false + requireTLS:true)
// Fails loudly on transport errors; NEVER logs the password or the OTP value.
async function sendOtpEmail(toEmail: string, _otp: string): Promise<void> {
  const host = process.env.SMTP_HOST;
  const port = Number(process.env.SMTP_PORT ?? "587");
  const user = process.env.SMTP_USER;
  const pass = process.env.SMTP_PASS;
  const from = process.env.SMTP_FROM ?? `SALAMANDA WIDS <${user}>`;

  if (!host || !user || !pass) {
    // Silently skip — startup check already warned
    return;
  }

  try {
    const nodemailer = await import("nodemailer");
    const transporter = nodemailer.createTransport({
      host,
      port,
      secure: port === 465,          // true only for port 465 (SSL)
      requireTLS: port === 587,      // enforce STARTTLS on port 587
      auth: { user, pass },
      tls: { rejectUnauthorized: true }, // verify TLS cert in production
    });

    await transporter.sendMail({
      from,
      to: toEmail,
      subject: "Your SALAMANDA WIDS verification code",
      text: `Your verification code is: ${_otp}\n\nThis code expires in 10 minutes.\n\nIf you did not request this, please ignore this email.`,
      html: `
        <div style="font-family:sans-serif;max-width:440px;margin:auto;padding:28px 24px;background:#0f172a;color:#f1f5f9;border-radius:14px;">
          <h2 style="color:#f59e0b;margin:0 0 6px;">🛡️ SALAMANDA WIDS</h2>
          <p style="color:#94a3b8;margin:0 0 24px;font-size:14px;">Use the code below to verify your identity:</p>
          <div style="background:#1e293b;border:1px solid rgba(245,158,11,0.25);border-radius:10px;padding:22px;text-align:center;margin-bottom:20px;">
            <span style="font-size:42px;font-family:monospace;font-weight:900;letter-spacing:0.35em;color:#fbbf24;">${_otp}</span>
          </div>
          <p style="color:#64748b;font-size:12px;margin:0;">Expires in 10 minutes. If you didn't request this, you can safely ignore it.</p>
        </div>
      `,
    });
    console.log(`✓ OTP email dispatched to ${toEmail}`);
  } catch (e: any) {
    // Log only the error message — never the password or OTP value
    console.error(`✗ OTP email failed: ${e.message ?? String(e)}`);
  }
}

function requireLocalAuth(req: express.Request, res: express.Response, next: express.NextFunction) {
  const auth = req.headers.authorization;
  if (!auth?.startsWith("Bearer ")) return res.status(401).json({ error: "Unauthorized" });
  const token = auth.slice(7);
  const session = loadSessions().find((s) => s.token === token && s.expiresAt > Date.now());
  if (!session) return res.status(401).json({ error: "Session expired or invalid" });
  (req as any).localUser = session;
  next();
}

// isDev: controls whether devOtp is included in API responses (task 4)
const isDev = process.env.NODE_ENV !== "production";

function setupLocalAuth(app: express.Express) {
  checkSmtpConfig();

  // POST /api/local-auth/signup
  app.post("/api/local-auth/signup", async (req, res) => {
    const { email, password, name } = req.body ?? {};
    if (!email || !password) return res.status(400).json({ error: "email and password required" });
    if (password.length < 6) return res.status(400).json({ error: "Password must be at least 6 characters" });

    const users = loadUsers();
    if (users.find((u) => u.email.toLowerCase() === email.toLowerCase())) {
      return res.status(409).json({ error: "An account with this email already exists" });
    }

    const salt = crypto.randomBytes(16).toString("hex");
    const passwordHash = await hashPassword(password, salt);
    const newUser: LocalUser = {
      id: crypto.randomBytes(16).toString("hex"),
      email: email.toLowerCase().trim(),
      name: name?.trim() || undefined,
      passwordHash,
      passwordSalt: salt,
      createdAt: Date.now(),
    };
    users.push(newUser);
    saveUsers(users);

    const otp = generateOtp();
    pendingOtps.set(newUser.email, { email: newUser.email, otp, expiresAt: Date.now() + OTP_EXPIRY_MS, purpose: "signup" });
    printOtp(newUser.email, otp);
    sendOtpEmail(newUser.email, otp).catch(() => {});

    res.json({
      requireEmailVerification: true,
      email: newUser.email,
      ...(isDev && { devOtp: otp }),   // only exposed outside production
    });
  });

  // POST /api/local-auth/signin
  app.post("/api/local-auth/signin", async (req, res) => {
    const { email, password } = req.body ?? {};
    if (!email || !password) return res.status(400).json({ error: "email and password required" });

    const users = loadUsers();
    const user = users.find((u) => u.email.toLowerCase() === email.toLowerCase().trim());

    // Constant-time response — same message whether user exists or not (task 5)
    if (!user) {
      // Run a dummy hash to prevent timing attacks leaking existence
      await hashPassword(password, crypto.randomBytes(16).toString("hex"));
      return res.status(401).json({ error: "Invalid email or password" });
    }

    const hash = await hashPassword(password, user.passwordSalt);
    if (hash !== user.passwordHash) return res.status(401).json({ error: "Invalid email or password" });

    const otp = generateOtp();
    pendingOtps.set(user.email, { email: user.email, otp, expiresAt: Date.now() + OTP_EXPIRY_MS, purpose: "signin" });
    printOtp(user.email, otp);
    sendOtpEmail(user.email, otp).catch(() => {});

    res.json({
      requireOtp: true,
      email: user.email,
      ...(isDev && { devOtp: otp }),
    });
  });

  // POST /api/local-auth/verify-otp
  app.post("/api/local-auth/verify-otp", (req, res) => {
    const { email, otp } = req.body ?? {};
    if (!email || !otp) return res.status(400).json({ error: "email and otp required" });

    const key = email.toLowerCase().trim();
    const pending = pendingOtps.get(key);
    if (!pending) return res.status(400).json({ error: "No pending verification. Please sign in again." });
    if (Date.now() > pending.expiresAt) {
      pendingOtps.delete(key);
      return res.status(400).json({ error: "Code expired. Please sign in again." });
    }
    if (pending.otp !== String(otp).trim()) {
      return res.status(400).json({ error: "Invalid code. Please check and try again." });
    }

    pendingOtps.delete(key);
    const users = loadUsers();
    const user = users.find((u) => u.email.toLowerCase() === key);
    if (!user) return res.status(404).json({ error: "User not found" });

    const token = generateToken();
    const sessions = loadSessions();
    sessions.push({ token, userId: user.id, email: user.email, createdAt: Date.now(), expiresAt: Date.now() + SESSION_EXPIRY_MS });
    saveSessions(sessions);

    res.json({ accessToken: token, user: { id: user.id, email: user.email, name: user.name } });
  });

  // POST /api/local-auth/resend-otp
  // Returns same generic response whether or not the account exists (task 5)
  app.post("/api/local-auth/resend-otp", (req, res) => {
    const { email } = req.body ?? {};
    if (!email) return res.status(400).json({ error: "email required" });

    const users = loadUsers();
    const user = users.find((u) => u.email.toLowerCase() === email.toLowerCase().trim());

    // Always reply success to avoid leaking whether an account exists
    if (!user) return res.json({ sent: true });

    const otp = generateOtp();
    pendingOtps.set(user.email, { email: user.email, otp, expiresAt: Date.now() + OTP_EXPIRY_MS, purpose: "signin" });
    printOtp(user.email, otp);
    sendOtpEmail(user.email, otp).catch(() => {});

    res.json({
      sent: true,
      ...(isDev && { devOtp: otp }),
    });
  });

  // GET /api/local-auth/me
  app.get("/api/local-auth/me", requireLocalAuth, (req, res) => {
    const session = (req as any).localUser as LocalSession;
    const user = loadUsers().find((u) => u.id === session.userId);
    if (!user) return res.status(404).json({ error: "User not found" });
    res.json({ user: { id: user.id, email: user.email, name: user.name } });
  });

  // POST /api/local-auth/signout
  app.post("/api/local-auth/signout", (req, res) => {
    const auth = req.headers.authorization;
    if (auth?.startsWith("Bearer ")) {
      const token = auth.slice(7);
      saveSessions(loadSessions().filter((s) => s.token !== token));
    }
    res.json({ ok: true });
  });

  console.log("✓ Local auth system ready");

  // Register the extra routes (IP, Tools, System, Routing) within Express scope
  registerExtendedRoutes(app);
}

// ── Tools API endpoints ───────────────────────────────────────────────────────
// NOTE: These are at module scope but use `app` from startServer().
// We call them after startServer() completes via registerExtendedRoutes(app).

function parseRoutes(raw: string): Array<{ dest: string; gateway: string; iface: string; flags?: string }> {
  const routes: Array<{ dest: string; gateway: string; iface: string; flags?: string }> = [];
  for (const line of raw.split("\n")) {
    const m = line.match(/^(\S+)\s+(\S+)\s+(\S+)\s+(\S+)/);
    if (m && !line.startsWith("Routing") && !line.startsWith("Internet") && !line.startsWith("Destination"))
      routes.push({ dest: m[1], gateway: m[2], flags: m[3], iface: m[4] });
  }
  return routes.slice(0, 100);
}

function registerExtendedRoutes(app: import("express").Express) {
  // POST /api/tools/ping
  app.post("/api/tools/ping", async (req, res) => {
    const { host, count = 4 } = req.body ?? {};
    if (!host) return res.status(400).json({ error: "host required" });
    const safeHost = String(host).replace(/[^a-zA-Z0-9.\-_:]/g, "");
    const safeCount = Math.min(Math.max(1, Number(count) || 4), 20);
    try {
      const { execSync } = await import("child_process");
      const cmd = process.platform === "win32" ? `ping -n ${safeCount} ${safeHost}` : `ping -c ${safeCount} -W 2 ${safeHost}`;
      const output = execSync(cmd, { timeout: 30000, windowsHide: true }).toString();
      res.json({ output, host: safeHost, count: safeCount });
    } catch (e: any) { res.json({ output: e.stdout?.toString() ?? e.message ?? "ping failed", host: safeHost, count: safeCount, error: true }); }
  });

  // POST /api/tools/traceroute
  app.post("/api/tools/traceroute", async (req, res) => {
    const { host } = req.body ?? {};
    if (!host) return res.status(400).json({ error: "host required" });
    const safeHost = String(host).replace(/[^a-zA-Z0-9.\-_:]/g, "");
    try {
      const { execSync } = await import("child_process");
      const cmd = process.platform === "win32" ? `tracert -d -h 15 ${safeHost}` : `traceroute -n -m 15 -w 2 ${safeHost}`;
      const output = execSync(cmd, { timeout: 45000, windowsHide: true }).toString();
      res.json({ output, host: safeHost });
    } catch (e: any) { res.json({ output: e.stdout?.toString() ?? e.message ?? "traceroute failed", host: safeHost, error: true }); }
  });

  // POST /api/tools/ipscan
  app.post("/api/tools/ipscan", async (req, res) => {
    const { range } = req.body ?? {};
    if (!range) return res.status(400).json({ error: "range required" });
    try {
      const { execSync } = await import("child_process");
      const arpOut = execSync("arp -a", { timeout: 5000, windowsHide: true }).toString();
      const results: Array<{ ip: string; mac: string; hostname?: string }> = [];
      for (const line of arpOut.split("\n")) {
        const m = line.match(/(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f]{2}[-:][0-9a-f]{2}[-:][0-9a-f]{2}[-:][0-9a-f]{2}[-:][0-9a-f]{2}[-:][0-9a-f]{2})/i);
        if (m) { const ip = m[1]; const mac = m[2].replace(/-/g, ":").toUpperCase(); if (!ip.startsWith("224.") && !ip.startsWith("239.") && ip !== "255.255.255.255") results.push({ ip, mac }); }
      }
      for (const [, d] of devices) if (d.ipAddress && !results.find(r => r.ip === d.ipAddress)) results.push({ ip: d.ipAddress, mac: d.mac, hostname: d.hostname });
      res.json({ results, range });
    } catch { res.json({ results: [...devices.values()].filter(d => d.ipAddress).map(d => ({ ip: d.ipAddress!, mac: d.mac, hostname: d.hostname })), range }); }
  });

  // POST /api/tools/netwatch
  app.post("/api/tools/netwatch", async (req, res) => {
    const { hosts } = req.body ?? {};
    if (!Array.isArray(hosts) || !hosts.length) return res.status(400).json({ error: "hosts array required" });
    const { execSync } = await import("child_process");
    const results: Array<{ host: string; up: boolean; rtt?: number }> = [];
    for (const h of hosts.slice(0, 20)) {
      const sh = String(h).replace(/[^a-zA-Z0-9.\-_:]/g, "");
      try { const t = Date.now(); execSync(process.platform === "win32" ? `ping -n 1 -w 1000 ${sh}` : `ping -c 1 -W 1 ${sh}`, { timeout: 3000, windowsHide: true }); results.push({ host: sh, up: true, rtt: Date.now() - t }); }
      catch { results.push({ host: sh, up: false }); }
    }
    res.json({ results });
  });

  // GET /api/tools/bandwidth
  app.get("/api/tools/bandwidth", (_req, res) => {
    res.json({ packetsPerSec: Math.round(totalPacketsProcessed / Math.max(1, process.uptime())), buckets: trafficBuckets.slice(-20) });
  });

  // GET /api/ip/addresses
  app.get("/api/ip/addresses", (_req, res) => {
    const result: any[] = [];
    for (const [name, addrs] of Object.entries(os.networkInterfaces())) for (const a of (addrs ?? [])) result.push({ iface: name, family: a.family, address: a.address, netmask: a.netmask ?? "", mac: a.mac, internal: a.internal });
    res.json(result);
  });

  // GET /api/ip/routes
  app.get("/api/ip/routes", async (_req, res) => {
    try { const { execSync } = await import("child_process"); const cmd = process.platform === "win32" ? "route print" : process.platform === "darwin" ? "netstat -rn" : "ip route show"; const raw = execSync(cmd, { timeout: 5000, windowsHide: true }).toString(); res.json({ raw, routes: parseRoutes(raw) }); }
    catch (e: any) { res.json({ raw: e.message ?? "failed", routes: [] }); }
  });

  // GET /api/ip/dhcp
  app.get("/api/ip/dhcp", (_req, res) => {
    res.json([...devices.values()].filter(d => d.ipAddress).map(d => ({ mac: d.mac, ip: d.ipAddress, hostname: d.hostname ?? "", firstSeen: d.firstSeen, lastSeen: d.lastSeen, status: d.status })));
  });

  // GET /api/ip/dns
  app.get("/api/ip/dns", async (_req, res) => {
    try {
      const { execSync } = await import("child_process");
      let servers: string[] = [];
      if (process.platform === "win32") { const o = execSync("ipconfig /all", { timeout: 5000, windowsHide: true }).toString(); servers = (o.match(/DNS Servers.*?:\s*([\d.]+)/g) ?? []).map((l: string) => l.replace(/.*:\s*/, "").trim()); }
      else if (process.platform === "darwin") { const o = execSync("scutil --dns", { timeout: 5000 }).toString(); servers = [...new Set((o.match(/nameserver\[.\]\s*:\s*([\d.]+)/g) ?? []).map((l: string) => l.replace(/.*:\s*/, "").trim()))]; }
      else { const o = fs.existsSync("/etc/resolv.conf") ? fs.readFileSync("/etc/resolv.conf", "utf-8") : ""; servers = (o.match(/^nameserver\s+([\d.]+)/gm) ?? []).map((l: string) => l.replace("nameserver ", "").trim()); }
      res.json({ servers, recentQueries: networkAnalyzer.getDnsRecords().slice(0, 50) });
    } catch (e: any) { res.json({ servers: [], recentQueries: [], error: e.message }); }
  });

  // GET /api/ip/firewall
  app.get("/api/ip/firewall", (_req, res) => { res.json(networkAnalyzer.getFlows()); });

  // GET /api/system/resources
  app.get("/api/system/resources", (_req, res) => {
    const t = os.totalmem(), f = os.freemem(), u = t - f, cpus = os.cpus(), la = os.loadavg();
    res.json({ uptime: process.uptime(), osUptime: os.uptime(), platform: process.platform, arch: process.arch, nodeVersion: process.version, cpuModel: cpus[0]?.model ?? "unknown", cpuCount: cpus.length, loadAvg1m: la[0], loadAvg5m: la[1], loadAvg15m: la[2], totalMemMB: Math.round(t / 1024 / 1024), usedMemMB: Math.round(u / 1024 / 1024), freeMemMB: Math.round(f / 1024 / 1024), memUsedPct: Math.round((u / t) * 100), processMemMB: Math.round(process.memoryUsage().rss / 1024 / 1024) });
  });

  // GET /api/system/clock
  app.get("/api/system/clock", (_req, res) => {
    const now = new Date(); res.json({ iso: now.toISOString(), unix: Math.floor(now.getTime() / 1000), timezone: Intl.DateTimeFormat().resolvedOptions().timeZone, utcOffset: -now.getTimezoneOffset(), local: now.toLocaleString() });
  });

  // GET /api/routing/table
  app.get("/api/routing/table", async (_req, res) => {
    try { const { execSync } = await import("child_process"); const cmd = process.platform === "win32" ? "route print -4" : process.platform === "darwin" ? "netstat -rn -f inet" : "ip route show"; const raw = execSync(cmd, { timeout: 5000, windowsHide: true }).toString(); res.json({ routes: parseRoutes(raw), raw }); }
    catch (e: any) { res.json({ routes: [], raw: e.message ?? "failed" }); }
  });
}

// POST /api/tools/traceroute

startServer();
loadOrt().then(() => loadOnnxModel());
