import { createServer } from "node:net";

const env = process.env;
if (env.FAKE_FAIL) {
  console.error("fake-daemon: simulated failure");
  process.exit(9);
}
if (env.FAKE_DELAY_MS) {
  await new Promise((resolve) => setTimeout(resolve, Number(env.FAKE_DELAY_MS)));
}
if (env.FAKE_NEVER_READY) {
  await new Promise(() => {
    setInterval(() => {}, 1000);
  });
}

const token = env.FAKE_TOKEN || "fake-token";
const socks = env.FAKE_SOCKS || "127.0.0.1:1111";
const http = env.FAKE_NO_HTTP ? null : env.FAKE_HTTP || "127.0.0.1:2222";

function reply(req, control) {
  if (req.token !== token) return { ok: false, error: "invalid control token" };
  switch (req.cmd) {
    case "status":
      return {
        ok: true,
        pid: process.pid,
        protocol: 1,
        version: "fake",
        socks,
        http,
        control,
        uptime: "1s",
        endpoint: "203.0.113.10:2408",
        activeConns: 0,
        txBytes: 0,
        rxBytes: 0,
        rotations: 0,
        failedRotations: 0,
        recentEgress: [],
        usedEgress: [],
      };
    case "rotate":
      return { ok: true, old: "203.0.113.1", next: "203.0.113.2" };
    case "egress":
      return { ok: true, egress: "203.0.113.1" };
    case "stop":
      return { ok: true, stopping: true };
    default:
      return { ok: false, error: `unknown command "${req.cmd}"` };
  }
}

const server = createServer((sock) => {
  sock.setEncoding("utf8");
  let buffer = "";
  sock.on("data", (chunk) => {
    buffer += chunk;
    let newline;
    while ((newline = buffer.indexOf("\n")) >= 0) {
      const line = buffer.slice(0, newline);
      buffer = buffer.slice(newline + 1);
      let req;
      try {
        req = JSON.parse(line);
      } catch {
        sock.end(JSON.stringify({ ok: false, error: "bad json" }) + "\n");
        return;
      }
      const control = `127.0.0.1:${server.address().port}`;
      const resp = reply(req, control);
      sock.write(JSON.stringify(resp) + "\n");
      if (req.cmd === "stop" && resp.ok) {
        setTimeout(() => process.exit(0), 10);
      }
    }
  });
  sock.on("error", () => {});
});

server.listen(0, "127.0.0.1", () => {
  const control = `127.0.0.1:${server.address().port}`;
  console.log(JSON.stringify({
    event: "ready",
    pid: process.pid,
    protocol: 1,
    version: "fake",
    socks,
    http,
    control,
    token,
    dataDir: "fake",
    startedAt: new Date().toISOString(),
  }));
});
