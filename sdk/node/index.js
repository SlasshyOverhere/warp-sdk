import { spawn } from "node:child_process";
import { connect } from "node:net";
import { createInterface } from "node:readline";
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import path from "node:path";

const PROTOCOL = 1;
const STARTUP_TIMEOUT_MS = 120_000;
const STOP_TIMEOUT_MS = 5_000;
const REQUEST_TIMEOUT_MS = 30_000;
const STARTER_STDERR = 16 * 1024;

export class WarpError extends Error {
  constructor(message, options) {
    super(message, options);
    this.name = "WarpError";
  }
}

export function defaultDataDir(env = process.env) {
  if (process.platform === "win32") {
    return path.join(env.APPDATA || path.join(homedir(), "AppData", "Roaming"), "warpsdk");
  }
  if (process.platform === "darwin") {
    return path.join(homedir(), "Library", "Application Support", "warpsdk");
  }
  return path.join(env.XDG_CONFIG_HOME || path.join(homedir(), ".config"), "warpsdk");
}

function splitHostPort(addr) {
  const i = addr.lastIndexOf(":");
  if (i < 0) throw new WarpError(`warp-sdk: control address "${addr}" has no port`);
  let host = addr.slice(0, i);
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
  const port = Number(addr.slice(i + 1));
  if (!Number.isInteger(port) || port <= 0 || port > 65535) {
    throw new WarpError(`warp-sdk: control address "${addr}" has a bad port`);
  }
  return { host, port };
}

function delay(ms) {
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    timer.unref?.();
  });
}

function buildRunArgs(options) {
  const args = ["-socks", "127.0.0.1:0", "-http", "127.0.0.1:0"];
  if (!options.http) args.push("-no-http");
  if (options.dataDir) args.push("-data-dir", options.dataDir);
  if (options.allowRemote) args.push("-allow-remote");
  if (options.license) args.push("-license", options.license);
  if (options.endpoints.length) args.push("-endpoints", options.endpoints.join(","));
  if (options.mtu) args.push("-mtu", String(options.mtu));
  if (options.debug) args.push("-debug");
  args.push(...options.args);
  return args;
}

function normalizeInfo(raw) {
  if (!raw || typeof raw !== "object") throw new WarpError("warp-sdk: invalid ready line");
  if (raw.event !== "ready") throw new WarpError("warp-sdk: daemon did not send a ready line");
  if (raw.protocol !== undefined && raw.protocol !== PROTOCOL) {
    throw new WarpError(`warp-sdk: daemon speaks protocol ${raw.protocol}, this SDK speaks ${PROTOCOL}`);
  }
  for (const key of ["socks", "control", "token"]) {
    if (typeof raw[key] !== "string" || raw[key] === "") {
      throw new WarpError(`warp-sdk: ready line is missing "${key}"`);
    }
  }
  return {
    pid: Number(raw.pid) || 0,
    protocol: PROTOCOL,
    version: String(raw.version ?? ""),
    socks: raw.socks,
    http: raw.http || null,
    control: raw.control,
    token: raw.token,
    dataDir: raw.dataDir || null,
    startedAt: raw.startedAt || null,
  };
}

function normalizeStats(raw) {
  return {
    pid: Number(raw.pid) || 0,
    version: String(raw.version ?? ""),
    socks: String(raw.socks ?? ""),
    http: raw.http || null,
    control: String(raw.control ?? ""),
    uptime: String(raw.uptime ?? ""),
    endpoint: String(raw.endpoint ?? ""),
    activeConns: Number(raw.activeConns) || 0,
    txBytes: Number(raw.txBytes) || 0,
    rxBytes: Number(raw.rxBytes) || 0,
    rotations: Number(raw.rotations) || 0,
    failedRotations: Number(raw.failedRotations) || 0,
    recentEgress: Array.isArray(raw.recentEgress) ? raw.recentEgress : [],
    usedEgress: Array.isArray(raw.usedEgress) ? raw.usedEgress : [],
  };
}

function proxyEnv(socks, http) {
  const pairs = [["ALL_PROXY", `socks5h://${socks}`]];
  if (http) {
    pairs.push(["HTTP_PROXY", `http://${http}`], ["HTTPS_PROXY", `http://${http}`]);
  }
  pairs.push(["NO_PROXY", "localhost,127.0.0.1,::1"]);
  const env = {};
  for (const [key, value] of pairs) {
    env[key] = value;
    env[key.toLowerCase()] = value;
  }
  return env;
}

export class Warp {
  #options;
  #child = null;
  #info = null;
  #attached = false;
  #stderrTail = "";
  #settled = false;

  constructor(options = {}) {
    const command = options.command ?? (process.env.WARPD_BIN ? [process.env.WARPD_BIN] : ["warpd"]);
    if (!Array.isArray(command) || command.length === 0 || command.some((part) => typeof part !== "string")) {
      throw new WarpError("warp-sdk: command must be a non-empty array of strings");
    }
    this.#options = {
      command,
      dataDir: options.dataDir,
      http: options.http !== false,
      allowRemote: options.allowRemote === true,
      license: options.license,
      endpoints: options.endpoints ?? [],
      mtu: options.mtu ?? 0,
      debug: options.debug === true,
      args: options.args ?? [],
      env: options.env ?? {},
      startupTimeoutMs: options.startupTimeoutMs ?? STARTUP_TIMEOUT_MS,
      onLog: options.onLog,
    };
  }

  static async launch(options) {
    const warp = new Warp(options);
    await warp.start();
    return warp;
  }

  static async attach(control, token) {
    if (!control || !token) throw new WarpError("warp-sdk: attach needs a control address and token");
    const warp = new Warp();
    warp.#attached = true;
    warp.#info = {
      pid: 0,
      protocol: PROTOCOL,
      version: "",
      socks: "",
      http: null,
      control,
      token,
      dataDir: null,
      startedAt: null,
    };
    const stats = await warp.stats();
    warp.#info.pid = stats.pid;
    warp.#info.version = stats.version;
    warp.#info.socks = stats.socks;
    warp.#info.http = stats.http;
    if (!stats.socks) {
      warp.#info = null;
      throw new WarpError("warp-sdk: daemon did not report a SOCKS address");
    }
    return warp;
  }

  static async fromState(dataDir = defaultDataDir()) {
    const file = path.join(dataDir, "warpd.json");
    let raw;
    try {
      raw = JSON.parse(readFileSync(file, "utf8"));
    } catch (err) {
      throw new WarpError(`warp-sdk: no daemon state at ${file}: ${err.message}`, { cause: err });
    }
    return Warp.attach(raw.control, raw.token);
  }

  async start() {
    if (this.#info) throw new WarpError("warp-sdk: already started");
    const options = this.#options;
    const [bin, ...rest] = options.command;
    const child = spawn(bin, [...rest, "run", ...buildRunArgs(options)], {
      stdio: ["ignore", "pipe", "pipe"],
      env: { ...process.env, ...options.env },
      windowsHide: true,
    });
    this.#child = child;
    this.#attached = false;
    this.#stderrTail = "";
    this.#settled = false;

    const stdout = createInterface({ input: child.stdout, crlfDelay: Infinity });
    this.#watchStderr(child, options);

    const ready = new Promise((resolve, reject) => {
      let timer = null;
      const fail = (err) => {
        if (this.#settled) return;
        this.#settled = true;
        if (timer) clearTimeout(timer);
        reject(err);
      };

      timer = setTimeout(() => {
        fail(new WarpError(`warp-sdk: daemon was not ready after ${options.startupTimeoutMs}ms`));
        child.kill("SIGKILL");
      }, options.startupTimeoutMs);
      timer.unref?.();

      stdout.on("line", (line) => {
        if (this.#settled) {
          options.onLog?.(line, "stdout");
          return;
        }
        let parsed;
        try {
          parsed = JSON.parse(line);
        } catch {
          this.#stderrTail = (this.#stderrTail + line + "\n").slice(-STARTER_STDERR);
          return;
        }
        if (!parsed || parsed.event !== "ready") {
          this.#stderrTail = (this.#stderrTail + line + "\n").slice(-STARTER_STDERR);
          return;
        }
        try {
          this.#info = normalizeInfo(parsed);
        } catch (err) {
          fail(err);
          child.kill("SIGKILL");
          return;
        }
        this.#settled = true;
        if (timer) clearTimeout(timer);
        resolve(this.#info);
      });

      child.once("error", (err) => {
        fail(new WarpError(`warp-sdk: failed to start \"${bin}\": ${err.message}. Install warpd or set WARPD_BIN.`, { cause: err }));
      });

      child.once("exit", (code, signal) => {
        if (!this.#settled) {
          const detail = this.#stderrTail.trim();
          fail(new WarpError(
            `warp-sdk: daemon exited before it was ready (code ${code}, signal ${signal ?? "none"})` +
              (detail ? `: ${detail}` : ""),
          ));
          return;
        }
        this.#info = null;
      });
    });

    try {
      return await ready;
    } catch (err) {
      this.#child = null;
      this.#info = null;
      this.#settled = true;
      stdout.close();
      throw err;
    }
  }

  #watchStderr(child, options) {
    child.stderr.setEncoding("utf8");
    let pending = "";
    child.stderr.on("data", (chunk) => {
      pending += chunk;
      let newline;
      while ((newline = pending.indexOf("\n")) >= 0) {
        const line = pending.slice(0, newline).replace(/\r$/, "");
        pending = pending.slice(newline + 1);
        this.#stderrTail = (this.#stderrTail + line + "\n").slice(-STARTER_STDERR);
        options.onLog?.(line, "stderr");
      }
    });
  }

  async stop() {
    if (this.#attached) {
      this.detach();
      return;
    }
    await this.shutdown();
  }

  detach() {
    this.#info = null;
    this.#attached = false;
  }

  async shutdown() {
    const info = this.#info;
    const child = this.#child;
    this.#info = null;
    this.#child = null;
    if (info) {
      try {
        await this.#request(info, "stop", STOP_TIMEOUT_MS);
      } catch {
        // The daemon may already be gone; fall through to the kill.
      }
    }
    if (!child) return;
    const exited = new Promise((resolve) => child.once("exit", resolve));
    const already = child.exitCode !== null || child.signalCode !== null;
    if (!already && !(await Promise.race([exited.then(() => true), delay(STOP_TIMEOUT_MS).then(() => false)]))) {
      child.kill("SIGKILL");
      await Promise.race([exited, delay(2_000)]);
    }
  }

  get info() {
    return this.#info;
  }

  get socksUrl() {
    if (!this.#info) throw new WarpError("warp-sdk: daemon is not running");
    return `socks5h://${this.#info.socks}`;
  }

  get httpUrl() {
    if (!this.#info) throw new WarpError("warp-sdk: daemon is not running");
    return this.#info.http ? `http://${this.#info.http}` : null;
  }

  env() {
    if (!this.#info) throw new WarpError("warp-sdk: daemon is not running");
    return proxyEnv(this.#info.socks, this.#info.http ?? "");
  }

  async stats() {
    const resp = await this.#request(this.#requireInfo(), "status", REQUEST_TIMEOUT_MS);
    return normalizeStats(resp);
  }

  async rotate() {
    const resp = await this.#request(this.#requireInfo(), "rotate", REQUEST_TIMEOUT_MS);
    return { old: String(resp.old ?? ""), next: String(resp.next ?? "") };
  }

  async egress() {
    const resp = await this.#request(this.#requireInfo(), "egress", REQUEST_TIMEOUT_MS);
    return String(resp.egress ?? "");
  }

  #requireInfo() {
    if (!this.#info) throw new WarpError("warp-sdk: daemon is not running");
    return this.#info;
  }

  #request(info, cmd, timeoutMs) {
    const { host, port } = splitHostPort(info.control);
    return new Promise((resolve, reject) => {
      const socket = connect({ host, port });
      let buffer = "";
      let done = false;
      const finish = (err, value) => {
        if (done) return;
        done = true;
        socket.destroy();
        if (err) reject(err);
        else resolve(value);
      };
      socket.setEncoding("utf8");
      socket.setTimeout(timeoutMs, () => {
        finish(new WarpError(`warp-sdk: control ${cmd} timed out after ${timeoutMs}ms`));
      });
      socket.on("connect", () => {
        socket.write(JSON.stringify({ token: info.token, cmd }) + "\n");
      });
      socket.on("data", (chunk) => {
        buffer += chunk;
        const newline = buffer.indexOf("\n");
        if (newline < 0) return;
        let resp;
        try {
          resp = JSON.parse(buffer.slice(0, newline));
        } catch (err) {
          finish(new WarpError("warp-sdk: malformed control response", { cause: err }));
          return;
        }
        if (!resp || resp.ok !== true) {
          finish(new WarpError(`warp-sdk: ${resp?.error || "control request rejected"}`));
          return;
        }
        finish(null, resp);
      });
      socket.on("error", (err) => {
        finish(new WarpError(`warp-sdk: control ${cmd} failed: ${err.message}`, { cause: err }));
      });
      socket.on("close", () => {
        if (!done) finish(new WarpError(`warp-sdk: control ${cmd} closed without a response`));
      });
    });
  }
}

export default Warp;
