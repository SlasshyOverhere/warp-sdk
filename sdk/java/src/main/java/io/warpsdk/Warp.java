package io.warpsdk;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

public final class Warp implements AutoCloseable {
    public static final int PROTOCOL = 1;
    private static final Duration STARTUP_TIMEOUT = Duration.ofSeconds(120);
    private static final Duration STOP_TIMEOUT = Duration.ofSeconds(5);
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(30);
    private static final int TAIL_LINES = 64;

    public record Info(int pid, int protocol, String version, String socks, String http, String control, String token,
                       String dataDir, String startedAt) {
    }

    public record Stats(int pid, String version, String socks, String http, String control, String uptime,
                        String endpoint, long activeConns, long txBytes, long rxBytes, long rotations,
                        long failedRotations, List<String> recentEgress, List<String> usedEgress) {
    }

    public record Rotation(String oldIp, String nextIp) {
    }

    @FunctionalInterface
    public interface LogListener {
        void onLog(String line, boolean stderr);
    }

    private Info info;
    private Process process;
    private boolean attached;
    private final LogListener onLog;
    private final Deque<String> tail = new ArrayDeque<>();

    private Warp(Info info, Process process, boolean attached, LogListener onLog) {
        this.info = info;
        this.process = process;
        this.attached = attached;
        this.onLog = onLog;
    }

    public static Builder builder() {
        return new Builder();
    }

    public static Warp launch(Builder options) {
        return options.start();
    }

    public static Warp attach(String control, String token) {
        if (control == null || control.isEmpty() || token == null || token.isEmpty()) {
            throw new WarpException("attach needs a control address and token");
        }
        Map<String, Object> response = control(control, token, "status", REQUEST_TIMEOUT);
        Stats stats = normalizeStats(response);
        if (stats.socks() == null || stats.socks().isEmpty()) {
            throw new WarpException("daemon did not report a SOCKS address");
        }
        Info info = new Info(stats.pid(), PROTOCOL, stats.version(), stats.socks(), stats.http(), control, token, null, null);
        return new Warp(info, null, true, null);
    }

    public static Warp fromState(Path dataDir) {
        Path path = dataDir.resolve("warpd.json");
        String text;
        try {
            text = Files.readString(path, StandardCharsets.UTF_8);
        } catch (IOException failure) {
            throw new WarpException("no daemon state at " + path + ": " + failure.getMessage(), failure);
        }
        Map<String, Object> state;
        try {
            state = asObject(Json.parse(text), "daemon state");
        } catch (WarpException failure) {
            throw new WarpException("malformed daemon state at " + path + ": " + failure.getMessage(), failure);
        }
        Object control = state.get("control");
        Object token = state.get("token");
        if (!(control instanceof String controlAddress) || !(token instanceof String controlToken)) {
            throw new WarpException("daemon state at " + path + " is incomplete");
        }
        return attach(controlAddress, controlToken);
    }

    public static Path defaultDataDir() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        String home = System.getProperty("user.home");
        if (os.contains("win")) {
            String appData = System.getenv("APPDATA");
            Path base = appData == null || appData.isBlank()
                    ? Path.of(home, "AppData", "Roaming")
                    : Path.of(appData);
            return base.resolve("warpsdk");
        }
        if (os.contains("mac")) {
            return Path.of(home, "Library", "Application Support", "warpsdk");
        }
        String xdg = System.getenv("XDG_CONFIG_HOME");
        Path base = xdg == null || xdg.isBlank() ? Path.of(home, ".config") : Path.of(xdg);
        return base.resolve("warpsdk");
    }

    public Info info() {
        return info;
    }

    public String socksUrl() {
        return "socks5h://" + requireInfo().socks();
    }

    public Optional<String> httpUrl() {
        String http = requireInfo().http();
        return http == null ? Optional.empty() : Optional.of("http://" + http);
    }

    public Map<String, String> env() {
        Info current = requireInfo();
        Map<String, String> env = new LinkedHashMap<>();
        env.put("ALL_PROXY", "socks5h://" + current.socks());
        if (current.http() != null) {
            env.put("HTTP_PROXY", "http://" + current.http());
            env.put("HTTPS_PROXY", "http://" + current.http());
        }
        env.put("NO_PROXY", "localhost,127.0.0.1,::1");
        Map<String, String> lower = new LinkedHashMap<>();
        env.forEach((key, value) -> lower.put(key.toLowerCase(Locale.ROOT), value));
        env.putAll(lower);
        return Collections.unmodifiableMap(env);
    }

    public Stats stats() {
        Info current = requireInfo();
        return normalizeStats(control(current.control(), current.token(), "status", REQUEST_TIMEOUT));
    }

    public Rotation rotate() {
        Info current = requireInfo();
        Map<String, Object> response = control(current.control(), current.token(), "rotate", REQUEST_TIMEOUT);
        return new Rotation(string(response, "old"), string(response, "next"));
    }

    public String egress() {
        Info current = requireInfo();
        return string(control(current.control(), current.token(), "egress", REQUEST_TIMEOUT), "egress");
    }

    public void stop() {
        if (attached) {
            detach();
            return;
        }
        shutdown();
    }

    public void shutdown() {
        Info current = info;
        info = null;
        if (current != null) {
            try {
                control(current.control(), current.token(), "stop", STOP_TIMEOUT);
            } catch (WarpException ignored) {
            }
        }
        Process child = process;
        process = null;
        if (child != null) {
            try {
                if (!child.waitFor(STOP_TIMEOUT.toMillis(), TimeUnit.MILLISECONDS)) {
                    child.destroyForcibly();
                    child.waitFor(2, TimeUnit.SECONDS);
                }
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                child.destroyForcibly();
            }
        }
    }

    public void detach() {
        info = null;
        attached = false;
    }

    @Override
    public void close() {
        stop();
    }

    private Info requireInfo() {
        if (info == null) {
            throw new WarpException("daemon is not running");
        }
        return info;
    }

    private void readStdout(BlockingQueue<String> ready) {
        Thread thread = new Thread(() -> {
            boolean sent = false;
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    if (!sent) {
                        try {
                            Object parsed = Json.parse(line);
                            if (parsed instanceof Map<?, ?> map && "ready".equals(map.get("event"))) {
                                sent = true;
                                ready.offer(line);
                                continue;
                            }
                        } catch (WarpException ignored) {
                        }
                    }
                    log(line, false);
                }
            } catch (IOException ignored) {
            }
        }, "warp-stdout");
        thread.setDaemon(true);
        thread.start();
    }

    private void readStderr() {
        Thread thread = new Thread(() -> {
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(process.getErrorStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    addTail(line);
                    log(line, true);
                }
            } catch (IOException ignored) {
            }
        }, "warp-stderr");
        thread.setDaemon(true);
        thread.start();
    }

    private void log(String line, boolean stderr) {
        if (onLog == null) {
            return;
        }
        try {
            onLog.onLog(line, stderr);
        } catch (RuntimeException ignored) {
        }
    }

    private synchronized void addTail(String line) {
        tail.addLast(line);
        while (tail.size() > TAIL_LINES) {
            tail.removeFirst();
        }
    }

    private synchronized String tailText() {
        return String.join(System.lineSeparator(), tail);
    }

    private static Warp start(Builder options) {
        List<String> argv = options.commandLine();
        if (argv.isEmpty() || argv.get(0) == null || argv.get(0).isEmpty()) {
            throw new WarpException("command must not be empty");
        }
        ProcessBuilder builder = new ProcessBuilder(argv);
        builder.redirectErrorStream(false);
        builder.environment().putAll(options.env);
        Process child;
        try {
            child = builder.start();
        } catch (IOException failure) {
            throw new WarpException("failed to start '" + argv.get(0) + "': " + failure.getMessage()
                    + ". Install warpd or set WARPD_BIN.", failure);
        }
        try {
            child.getOutputStream().close();
        } catch (IOException ignored) {
        }
        Warp warp = new Warp(null, child, false, options.onLog);
        BlockingQueue<String> ready = new LinkedBlockingQueue<>();
        warp.readStdout(ready);
        warp.readStderr();
        String line = null;
        long deadline = System.nanoTime() + options.startupTimeout.toNanos();
        try {
            while (System.nanoTime() < deadline) {
                line = ready.poll(100, TimeUnit.MILLISECONDS);
                if (line != null || !child.isAlive()) {
                    break;
                }
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            kill(child);
            throw new WarpException("interrupted while waiting for warpd", interrupted);
        }
        if (line == null) {
            boolean exited = !child.isAlive();
            int code = exited ? child.exitValue() : -1;
            kill(child);
            if (exited) {
                String detail = warp.tailText();
                throw new WarpException("daemon exited before it was ready (code " + code + ")"
                        + (detail.isEmpty() ? "" : ": " + detail));
            }
            throw new WarpException("daemon was not ready after " + options.startupTimeout.toSeconds() + "s");
        }
        try {
            warp.info = normalizeInfo(asObject(Json.parse(line), "ready line"));
        } catch (RuntimeException failure) {
            kill(child);
            throw failure;
        }
        return warp;
    }

    private static void kill(Process process) {
        process.destroyForcibly();
        try {
            process.waitFor(2, TimeUnit.SECONDS);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        }
    }

    private static Map<String, Object> control(String control, String token, String cmd, Duration timeout) {
        String[] hostPort = splitHostPort(control);
        int timeoutMillis = (int) Math.min(timeout.toMillis(), Integer.MAX_VALUE);
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(hostPort[0], Integer.parseInt(hostPort[1])), timeoutMillis);
            socket.setSoTimeout(timeoutMillis);
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("token", token);
            payload.put("cmd", cmd);
            OutputStream out = socket.getOutputStream();
            out.write(Json.stringify(payload).getBytes(StandardCharsets.UTF_8));
            out.write('\n');
            out.flush();
            BufferedReader reader = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
            String line = reader.readLine();
            if (line == null) {
                throw new WarpException("control " + cmd + " closed without a response");
            }
            Map<String, Object> response = asObject(Json.parse(line), "control response");
            if (!Boolean.TRUE.equals(response.get("ok"))) {
                Object error = response.get("error");
                throw new WarpException(error instanceof String message ? message : "control request rejected");
            }
            return response;
        } catch (IOException failure) {
            throw new WarpException("control " + cmd + " failed: " + failure.getMessage(), failure);
        }
    }

    private static String[] splitHostPort(String address) {
        int index = address.lastIndexOf(':');
        if (index < 0) {
            throw new WarpException("control address '" + address + "' has no port");
        }
        String host = address.substring(0, index);
        if (host.startsWith("[") && host.endsWith("]")) {
            host = host.substring(1, host.length() - 1);
        }
        int port;
        try {
            port = Integer.parseInt(address.substring(index + 1));
        } catch (NumberFormatException failure) {
            throw new WarpException("control address '" + address + "' has a bad port");
        }
        if (host.isEmpty() || port <= 0 || port > 65535) {
            throw new WarpException("control address '" + address + "' has a bad port");
        }
        return new String[] { host, Integer.toString(port) };
    }

    private static Info normalizeInfo(Map<String, Object> value) {
        if (!"ready".equals(value.get("event"))) {
            throw new WarpException("daemon did not send a ready line");
        }
        Object protocol = value.get("protocol");
        if (protocol instanceof Number number && number.intValue() != PROTOCOL) {
            throw new WarpException("daemon speaks protocol " + number + ", this SDK speaks " + PROTOCOL);
        }
        return new Info((int) number(value, "pid"), PROTOCOL, string(value, "version"), required(value, "socks"),
                stringOrNull(value, "http"), required(value, "control"), required(value, "token"),
                stringOrNull(value, "dataDir"), stringOrNull(value, "startedAt"));
    }

    private static Stats normalizeStats(Map<String, Object> value) {
        return new Stats((int) number(value, "pid"), string(value, "version"), string(value, "socks"),
                stringOrNull(value, "http"), string(value, "control"), string(value, "uptime"),
                string(value, "endpoint"), number(value, "activeConns"), number(value, "txBytes"),
                number(value, "rxBytes"), number(value, "rotations"), number(value, "failedRotations"),
                stringList(value, "recentEgress"), stringList(value, "usedEgress"));
    }

    private static Map<String, Object> asObject(Object value, String what) {
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> out = new LinkedHashMap<>();
            map.forEach((key, item) -> out.put(String.valueOf(key), item));
            return out;
        }
        throw new WarpException("malformed " + what);
    }

    private static String required(Map<String, Object> value, String key) {
        Object item = value.get(key);
        if (!(item instanceof String text) || text.isEmpty()) {
            throw new WarpException("ready line is missing '" + key + "'");
        }
        return text;
    }

    private static String string(Map<String, Object> value, String key) {
        Object item = value.get(key);
        return item instanceof String text ? text : "";
    }

    private static String stringOrNull(Map<String, Object> value, String key) {
        Object item = value.get(key);
        return item instanceof String text && !text.isEmpty() ? text : null;
    }

    private static long number(Map<String, Object> value, String key) {
        Object item = value.get(key);
        return item instanceof Number number ? number.longValue() : 0L;
    }

    private static List<String> stringList(Map<String, Object> value, String key) {
        List<String> items = new ArrayList<>();
        if (value.get(key) instanceof List<?> list) {
            for (Object item : list) {
                if (item instanceof String text) {
                    items.add(text);
                }
            }
        }
        return List.copyOf(items);
    }

    public static final class Builder {
        private List<String> command;
        private Path dataDir;
        private boolean http = true;
        private boolean allowRemote;
        private String license;
        private List<String> endpoints = List.of();
        private int mtu;
        private boolean debug;
        private List<String> args = List.of();
        private final Map<String, String> env = new LinkedHashMap<>();
        private Duration startupTimeout = STARTUP_TIMEOUT;
        private LogListener onLog;

        private Builder() {
            String binary = System.getenv("WARPD_BIN");
            this.command = List.of(binary == null || binary.isBlank() ? "warpd" : binary);
        }

        public Builder command(String... command) {
            this.command = List.of(command);
            return this;
        }

        public Builder command(List<String> command) {
            this.command = List.copyOf(command);
            return this;
        }

        public Builder dataDir(Path dataDir) {
            this.dataDir = dataDir;
            return this;
        }

        public Builder http(boolean enabled) {
            this.http = enabled;
            return this;
        }

        public Builder allowRemote(boolean enabled) {
            this.allowRemote = enabled;
            return this;
        }

        public Builder license(String license) {
            this.license = license;
            return this;
        }

        public Builder endpoints(List<String> endpoints) {
            this.endpoints = List.copyOf(endpoints);
            return this;
        }

        public Builder mtu(int mtu) {
            this.mtu = mtu;
            return this;
        }

        public Builder debug(boolean enabled) {
            this.debug = enabled;
            return this;
        }

        public Builder args(List<String> args) {
            this.args = List.copyOf(args);
            return this;
        }

        public Builder env(String key, String value) {
            this.env.put(key, value);
            return this;
        }

        public Builder startupTimeout(Duration timeout) {
            this.startupTimeout = timeout;
            return this;
        }

        public Builder onLog(LogListener listener) {
            this.onLog = listener;
            return this;
        }

        public Warp start() {
            return Warp.start(this);
        }

        List<String> commandLine() {
            List<String> argv = new ArrayList<>(command);
            argv.add("run");
            argv.addAll(runArgs());
            return argv;
        }

        private List<String> runArgs() {
            List<String> argv = new ArrayList<>();
            argv.add("-socks");
            argv.add("127.0.0.1:0");
            argv.add("-http");
            argv.add("127.0.0.1:0");
            if (!http) {
                argv.add("-no-http");
            }
            if (dataDir != null) {
                argv.add("-data-dir");
                argv.add(dataDir.toString());
            }
            if (allowRemote) {
                argv.add("-allow-remote");
            }
            if (license != null && !license.isEmpty()) {
                argv.add("-license");
                argv.add(license);
            }
            if (!endpoints.isEmpty()) {
                argv.add("-endpoints");
                argv.add(String.join(",", endpoints));
            }
            if (mtu > 0) {
                argv.add("-mtu");
                argv.add(Integer.toString(mtu));
            }
            if (debug) {
                argv.add("-debug");
            }
            argv.addAll(args);
            return argv;
        }
    }
}
