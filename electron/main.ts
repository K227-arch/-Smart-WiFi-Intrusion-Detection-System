/**
 * SALAMANDA WIDS — Electron Main Process
 * Launches the Express backend and opens a BrowserWindow pointing to it.
 * Works on macOS, Windows, and Linux.
 *
 * Production: spawns the unpacked `dist/server.cjs` as a plain Node process
 * (ELECTRON_RUN_AS_NODE) with NODE_ENV=production, PORT=0 (OS-picked free
 * port) and DIST_DIR pointing at the unpacked frontend, then loads
 * http://127.0.0.1:<boundPort>. Never a fixed port, never `localhost`
 * (which may resolve to ::1).
 */

import { app, BrowserWindow, Menu, Tray, nativeImage, shell, ipcMain, dialog } from "electron";
import { spawn, execSync, type ChildProcess } from "child_process";
import net from "net";
import path from "path";
import fs from "fs";

// ── Dev vs production mode ───────────────────────────────────────────────────
const isDev = !app.isPackaged;
const DEV_PORT = 3000;

let mainWindow: BrowserWindow | null = null;
let tray: Tray | null = null;
let serverProcess: ChildProcess | null = null;
let serverBaseUrl = ""; // set once the backend is up (e.g. http://127.0.0.1:41234)

// ── Is a TCP port already listening? (used to avoid double-spawning in dev) ──
function isPortInUse(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const probe = net.connect({ port, host: "127.0.0.1" });
    probe.on("connect", () => { probe.destroy(); resolve(true); });
    probe.on("error", () => resolve(false));
    probe.setTimeout(500, () => { probe.destroy(); resolve(false); });
  });
}

// ── Ensure .env.local exists for the backend ────────────────────────────────
// On first run (no .env.local next to the app), copy from the bundled template.
// The template has safe defaults (URL, publishable key) but no secret key —
// the app runs in fully-local mode until the user adds one.
function ensureEnvFile(): void {
  const envDir = isDev ? path.join(__dirname, "..") : process.resourcesPath ?? "";
  const envPath = path.join(envDir, ".env.local");
  const templatePath = path.join(envDir, ".env.template");

  if (fs.existsSync(envPath)) return; // already configured

  // Try copying the bundled template
  if (fs.existsSync(templatePath)) {
    try {
      fs.copyFileSync(templatePath, envPath);
      console.log("[electron] Created .env.local from template");
      return;
    } catch (e) {
      console.warn("[electron] Could not copy .env.template:", e);
    }
  }

  // Fallback: write minimal env with safe defaults so the server starts
  const minimal = [
    "SUPABASE_URL=https://kuntnvlvyuqetiorvlve.supabase.co",
    'SUPABASE_PUBLISHABLE_KEY=sb_publishable_pEeWmRrCl_NB77xSmIkenA_J3srWmtZ',
    "SUPABASE_SECRET_KEY=",
    "CAPTURE_IFACE=Wi-Fi",
    "",
  ].join("\n");
  try {
    fs.writeFileSync(envPath, minimal);
    console.log("[electron] Created minimal .env.local");
  } catch (e) {
    console.warn("[electron] Could not write .env.local:", e);
  }
}

// ── Check and install Npcap if missing (Windows only) ─────────────────────────
function checkNpcap(): boolean {
  if (process.platform !== "win32") return true;
  return fs.existsSync("C:\\Program Files\\Npcap\\NPFInstall.exe");
}

async function promptNpcapInstall(): Promise<void> {
  if (process.platform !== "win32" || checkNpcap()) return;

  const installerPaths = [
    path.join(process.resourcesPath ?? "", "installers", "npcap-1.90.exe"),
    path.join(__dirname, "..", "installers", "npcap-1.90.exe"),
    path.join(process.cwd(), "installers", "npcap-1.90.exe"),
  ];

  const installer = installerPaths.find((p) => fs.existsSync(p));

  const { response } = await dialog.showMessageBox({
    type: "info",
    title: "SALAMANDA WIDS — Npcap Required",
    message: "Npcap is required for live packet capture.",
    detail: installer
      ? "SALAMANDA includes Npcap. Would you like to install it now? (Requires admin privileges)"
      : "Please install Npcap from https://npcap.com to enable live packet capture.",
    buttons: installer ? ["Install Now", "Skip (limited mode)"] : ["OK"],
    defaultId: 0,
  });

  if (response === 0 && installer) {
    try {
      // Run installer with elevation
      execSync(`powershell -Command "Start-Process '${installer}' -Verb RunAs -Wait"`, { stdio: "ignore" });
    } catch {
      // User cancelled UAC or install failed — continue without it
    }
  }
}

// ── Start the Express/WIDS backend server ────────────────────────────────────
// Resolves with the base URL (http://127.0.0.1:<port>) once the server reports
// its bound port. Rejects (with an error dialog shown by the caller) if the
// server process exits or never reports readiness.
function startBackend(): Promise<string> {
  return new Promise((resolve, reject) => {
    let settled = false;
    const done = (fn: () => void) => { if (!settled) { settled = true; fn(); } };
    const resolveUrl = (port: number) => done(() => resolve(`http://127.0.0.1:${port}`));
    const fail = (msg: string) => done(() => reject(new Error(msg)));

    if (isDev) {
      // Dev (`desktop:dev`): `npm run dev` already owns :3000 (wait-on proved
      // it). Plain `npm run desktop`: spawn tsx ourselves if the port is free.
      isPortInUse(DEV_PORT).then((inUse) => {
        if (inUse) return resolveUrl(DEV_PORT);
        const devServer = spawn("npx", ["tsx", path.join(__dirname, "..", "server.ts")], {
          cwd: path.join(__dirname, ".."),
          env: { ...process.env, PORT: String(DEV_PORT) },
          stdio: ["ignore", "pipe", "pipe"],
          shell: true,
        });
        serverProcess = devServer;
        devServer.stdout?.on("data", (d) => {
          console.log(`[server] ${d.toString().trim()}`);
          const m = d.toString().match(/boundPort=(\d+)/);
          if (m) resolveUrl(parseInt(m[1], 10));
          else if (d.toString().includes("SALAMANDA WIDS running")) resolveUrl(DEV_PORT);
        });
        devServer.stderr?.on("data", (d) => {
          const msg = d.toString().trim();
          if (msg) console.error(`[server:err] ${msg}`);
        });
        devServer.on("exit", (code) => {
          if (!settled) fail(`Dev server exited with code ${code} before becoming ready.`);
        });
        // tsx cold start can be slow — give it 30s, then fail loudly.
        setTimeout(() => fail("Dev server did not report readiness within 30s."), 30_000);
      });
      return;
    }

    // ── Production ──
    const resources = process.resourcesPath ?? "";
    const serverUnpacked = path.join(resources, "app.asar.unpacked", "dist", "server.cjs");
    const serverDirect = path.join(resources, "dist", "server.cjs");

    const serverScript = fs.existsSync(serverUnpacked) ? serverUnpacked
      : fs.existsSync(serverDirect) ? serverDirect
      : null;

    if (!serverScript) {
      fail(`Backend not found (looked for ${serverUnpacked} and ${serverDirect}).`);
      return;
    }

    // The built frontend must be readable by the plain-Node server process,
    // so it is asar-unpacked: <resources>/app.asar.unpacked/dist
    const distCandidates = [
      path.join(resources, "app.asar.unpacked", "dist"),
      path.join(resources, "dist"),
    ];
    const distDir = distCandidates.find((p) => fs.existsSync(path.join(p, "index.html")));

    if (!distDir) {
      fail(`Built frontend (dist/index.html) not found (looked in ${distCandidates.join(", ")}).`);
      return;
    }

    console.log(`[electron] Starting backend: ${process.execPath} ${serverScript} (cwd=${resources})`);

    serverProcess = spawn(process.execPath, [serverScript], {
      cwd: resources,
      env: {
        ...process.env,
        NODE_ENV: "production",
        PORT: "0", // OS picks a free port; server reports it via boundPort=
        DIST_DIR: distDir,
        ELECTRON_RUN_AS_NODE: "1",
      },
      stdio: ["ignore", "pipe", "pipe"],
      shell: false,
    });

    let stderrTail = "";
    serverProcess.stdout?.on("data", (d) => {
      const line = d.toString();
      console.log(`[server] ${line.trim()}`);
      const m = line.match(/boundPort=(\d+)/);
      if (m) resolveUrl(parseInt(m[1], 10));
    });

    serverProcess.stderr?.on("data", (d) => {
      const msg = d.toString().trim();
      if (msg) {
        console.error(`[server:err] ${msg}`);
        stderrTail = (stderrTail + "\n" + msg).slice(-2000);
      }
    });

    serverProcess.on("error", (e) => fail(`Failed to spawn backend: ${e.message}`));

    serverProcess.on("exit", (code, signal) => {
      fail(
        `The SALAMANDA backend exited before it was ready (code=${code}, signal=${signal}).` +
        (stderrTail ? `\n\nServer output:\n${stderrTail}` : "")
      );
    });

    // No blind resolve — a server that never reports readiness is a hard failure.
    setTimeout(() => fail("Backend did not report readiness within 30s."), 30_000);
  });
}

// ── Create the main window ────────────────────────────────────────────────────
function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1440,
    height: 900,
    minWidth: 1024,
    minHeight: 700,
    title: "SALAMANDA WIDS",
    backgroundColor: "#020617",
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
      webSecurity: !isDev, // relax CSP in dev for Vite HMR
    },
    // macOS: use native traffic lights
    titleBarStyle: process.platform === "darwin" ? "hiddenInset" : "default",
    icon: getAppIcon(),
  });

  mainWindow.loadURL(serverBaseUrl || `http://127.0.0.1:${DEV_PORT}`);

  // Surface load failures (dead server, wrong port) instead of a blank window.
  // (Typed via `any` — the pinned @types/electron stub predates this event.)
  (mainWindow.webContents as any).on("did-fail-to-load", (_e: unknown, code: number, desc: string, url: string) => {
    dialog.showErrorBox(
      "SALAMANDA WIDS — Backend Unreachable",
      `The dashboard could not be loaded from ${url} (error ${code}: ${desc}).\n\n` +
      "The local backend is not responding. Please restart the application."
    );
  });

  // Open external links in the OS browser
  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    if (!url.startsWith(serverBaseUrl)) shell.openExternal(url);
    return { action: "deny" };
  });

  if (isDev) mainWindow.webContents.openDevTools({ mode: "detach" });

  mainWindow.on("closed", () => { mainWindow = null; });
}

// ── System Tray ───────────────────────────────────────────────────────────────
function createTray() {
  const icon = getAppIcon() ?? nativeImage.createEmpty();
  tray = new Tray(icon.resize({ width: 16, height: 16 }));

  const menu = Menu.buildFromTemplate([
    { label: "Open SALAMANDA", click: () => { mainWindow?.show() ?? createWindow(); } },
    { type: "separator" },
    { label: "Quit", click: () => app.quit() },
  ]);

  tray.setContextMenu(menu);
  tray.setToolTip("SALAMANDA WIDS — Network Intrusion Detection");
  tray.on("click", () => { mainWindow?.isVisible() ? mainWindow.focus() : mainWindow?.show(); });
}

function getAppIcon(): Electron.NativeImage | undefined {
  const candidates = [
    path.join(__dirname, "..", "public", "icon.png"),
    path.join(__dirname, "..", "src", "assets", "icon.png"),
    path.join(process.resourcesPath ?? "", "icon.png"),
  ];
  for (const p of candidates) if (fs.existsSync(p)) return nativeImage.createFromPath(p);
  return undefined;
}

// ── App lifecycle ─────────────────────────────────────────────────────────────
app.whenReady().then(async () => {
  // macOS: hide dock icon while loading
  if (process.platform === "darwin") app.dock?.hide();

  // Check for Npcap on Windows — prompt install if missing
  await promptNpcapInstall();

  // Create .env.local from template on first run
  ensureEnvFile();

  try {
    serverBaseUrl = await startBackend();
  } catch (e: any) {
    dialog.showErrorBox(
      "SALAMANDA WIDS — Backend Failed to Start",
      `${e?.message ?? e}\n\nThe application cannot continue without its local backend and will now close.`
    );
    app.quit();
    return;
  }

  createWindow();
  createTray();

  if (process.platform === "darwin") app.dock?.show();

  app.on("activate", () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on("window-all-closed", () => {
  // On macOS keep the app running in the tray even with no windows
  if (process.platform !== "darwin") app.quit();
});

app.on("before-quit", () => {
  if (serverProcess) {
    console.log("[electron] Stopping backend...");
    serverProcess.kill("SIGTERM");
    serverProcess = null;
  }
});

// IPC: allow renderer to query app version / platform
ipcMain.handle("app-info", () => ({
  version: app.getVersion(),
  platform: process.platform,
  electron: process.versions.electron,
  node: process.versions.node,
}));
