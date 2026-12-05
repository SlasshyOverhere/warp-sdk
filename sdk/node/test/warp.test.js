import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Warp, WarpError, defaultDataDir } from "../index.js";

const fake = fileURLToPath(new URL("./fake-daemon.mjs", import.meta.url));
const command = [process.execPath, fake];

test("starts a daemon and exposes proxy URLs", async (t) => {
  const warp = await Warp.launch({ command, http: true });
  t.after(() => warp.stop());
  const info = warp.info;
  assert.equal(info.protocol, 1);
  assert.equal(info.version, "fake");
  assert.equal(info.pid > 0, true);
  assert.match(warp.socksUrl, /^socks5h:\/\/127\.0\.0\.1:\d+$/);
  assert.match(warp.httpUrl, /^http:\/\/127\.0\.0\.1:\d+$/);

  const env = warp.env();
  assert.equal(env.ALL_PROXY, warp.socksUrl);
  assert.equal(env.HTTPS_PROXY, warp.httpUrl);
  assert.equal(env.http_proxy, warp.httpUrl);
  assert.equal(env.NO_PROXY, "localhost,127.0.0.1,::1");
});

test("can run without the HTTP proxy", async (t) => {
  const warp = await Warp.launch({ command, http: false, env: { FAKE_NO_HTTP: "1" } });
  t.after(() => warp.stop());
  assert.equal(warp.httpUrl, null);
  const env = warp.env();
  assert.equal("HTTP_PROXY" in env, false);
  assert.equal(env.ALL_PROXY, warp.socksUrl);
});

test("stats, rotate and egress round trip", async (t) => {
  const warp = await Warp.launch({ command });
  t.after(() => warp.stop());
  const stats = await warp.stats();
  assert.equal(stats.endpoint, "203.0.113.10:2408");
  assert.equal(stats.uptime, "1s");
  assert.deepEqual(stats.recentEgress, []);

  const rotation = await warp.rotate();
  assert.deepEqual(rotation, { old: "203.0.113.1", next: "203.0.113.2" });

  assert.equal(await warp.egress(), "203.0.113.1");
});

test("stop is graceful, idempotent and clears the info", async () => {
  const warp = await Warp.launch({ command });
  assert.ok(warp.info);
  await warp.stop();
  assert.equal(warp.info, null);
  await warp.stop();
  assert.throws(() => warp.socksUrl, WarpError);
});

test("a daemon that exits before ready surfaces stderr", async () => {
  await assert.rejects(
    Warp.launch({ command, env: { FAKE_FAIL: "1" } }),
    /exited before it was ready/,
  );
});

test("a daemon that never becomes ready times out", async () => {
  await assert.rejects(
    Warp.launch({ command, startupTimeoutMs: 300, env: { FAKE_NEVER_READY: "1" } }),
    /was not ready after 300ms/,
  );
});

test("a missing binary reports the command", async () => {
  await assert.rejects(
    Warp.launch({ command: ["definitely-not-a-warpd-binary-xyz"] }),
    /failed to start/,
  );
});

test("attach controls a running daemon without owning it", async (t) => {
  const owner = await Warp.launch({ command });
  t.after(() => owner.stop());
  const attached = await Warp.attach(owner.info.control, owner.info.token);
  const stats = await attached.stats();
  assert.equal(stats.pid, owner.info.pid);
  assert.match(attached.socksUrl, /^socks5h:\/\//);
  assert.equal(attached.env().ALL_PROXY, attached.socksUrl);

  await attached.stop();
  assert.equal(attached.info, null);
  assert.ok(owner.info, "attached stop must not stop the owner");
  assert.equal((await owner.stats()).pid, owner.info.pid);
});

test("fromState reads the daemon state file", async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), "warp-node-state-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const owner = await Warp.launch({ command, dataDir: dir });
  t.after(() => owner.stop());
  await writeFile(
    path.join(dir, "warpd.json"),
    JSON.stringify({ control: owner.info.control, token: owner.info.token }),
  );
  const attached = await Warp.fromState(dir);
  t.after(() => attached.detach());
  assert.equal((await attached.stats()).socks, owner.info.socks);
});

test("invalid attach details are rejected", async () => {
  await assert.rejects(Warp.fromState(path.join(tmpdir(), "warp-missing-state")), /no daemon state/);
  await assert.rejects(Warp.attach("127.0.0.1:1", "nope"), /control status failed/);
});

test("default data dir lives under the user config dir", () => {
  assert.match(defaultDataDir({}), /warpsdk$/);
  if (process.platform === "win32") {
    const appData = path.join(tmpdir(), "warp-appdata");
    assert.equal(defaultDataDir({ APPDATA: appData }), path.join(appData, "warpsdk"));
  } else {
    assert.equal(defaultDataDir({ XDG_CONFIG_HOME: "/tmp/xdg" }), path.join("/tmp/xdg", "warpsdk"));
  }
});
