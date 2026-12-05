package io.warpsdk;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

public final class SelfTest {
    private static int passed;
    private static int failed;

    public static void main(String[] args) {
        test("json round trip", SelfTest::jsonRoundTrip);
        test("json rejects malformed input", SelfTest::jsonRejectsMalformed);
        test("builder arguments", SelfTest::builderArguments);
        test("attach controls the daemon", SelfTest::attachControlsDaemon);
        test("attach rejects a bad token", SelfTest::attachRejectsBadToken);
        test("fromState reads the state file", SelfTest::fromStateReadsState);
        test("fromState requires a state file", SelfTest::fromStateRequiresState);
        test("default data dir", SelfTest::defaultDataDir);
        System.out.println(passed + " passed, " + failed + " failed");
        if (failed > 0) {
            System.exit(1);
        }
    }

    private static void jsonRoundTrip() {
        Map<String, Object> source = new LinkedHashMap<>();
        source.put("name", "café");
        source.put("pair", "😀");
        source.put("list", Arrays.asList("a", 2.0, null));
        String encoded = Json.stringify(source);
        Map<String, Object> parsed = asObject(Json.parse(encoded));
        check("café".equals(parsed.get("name")), "name round trip");
        check("😀".equals(parsed.get("pair")), "surrogate round trip");
        check(((List<?>) parsed.get("list")).size() == 3, "list round trip");
        String raw = "quote\" and backslash \\ and newline\n";
        check(raw.equals(Json.parse(Json.quote(raw))), "escape round trip");
    }

    private static void jsonRejectsMalformed() {
        for (String bad : List.of("{", "{\"a\":}", "[1,]", "\"open")) {
            try {
                Json.parse(bad);
                throw new AssertionError("parsed invalid json: " + bad);
            } catch (WarpException expected) {
            }
        }
    }

    private static void builderArguments() {
        List<String> argv = Warp.builder()
                .command("warpd")
                .http(false)
                .dataDir(Path.of("/tmp/warp"))
                .allowRemote(true)
                .license("key")
                .endpoints(List.of("a:1", "b:2"))
                .mtu(1280)
                .debug(true)
                .args(List.of("-quiet"))
                .commandLine();
        check("warpd".equals(argv.get(0)), "program");
        check("run".equals(argv.get(1)), "run subcommand");
        check(argv.contains("-no-http"), "no-http");
        check(followedBy(argv, "-data-dir", Path.of("/tmp/warp").toString()), "data dir");
        check(argv.contains("-allow-remote"), "allow remote");
        check(followedBy(argv, "-license", "key"), "license");
        check(followedBy(argv, "-endpoints", "a:1,b:2"), "endpoints");
        check(followedBy(argv, "-mtu", "1280"), "mtu");
        check(argv.contains("-debug"), "debug");
        check("-quiet".equals(argv.get(argv.size() - 1)), "extra args");
    }

    private static void attachControlsDaemon() {
        try (FakeDaemon daemon = new FakeDaemon("good-token");
             Warp warp = Warp.attach(daemon.address(), "good-token")) {
            check(warp.info() != null, "info");
            check(warp.info().pid() == 4242, "pid");
            check("socks5h://127.0.0.1:1111".equals(warp.socksUrl()), "socks url");
            check("http://127.0.0.1:2222".equals(warp.httpUrl().orElse("")), "http url");
            check("http://127.0.0.1:2222".equals(warp.env().get("HTTPS_PROXY")), "proxy env");
            Warp.Stats stats = warp.stats();
            check(stats.txBytes() == 10, "tx bytes");
            check(stats.recentEgress().equals(List.of("203.0.113.1")), "recent egress");
            check("203.0.113.2".equals(warp.rotate().nextIp()), "rotate");
            check("203.0.113.1".equals(warp.egress()), "egress");
        } catch (IOException failure) {
            throw new AssertionError(failure);
        }
    }

    private static void attachRejectsBadToken() {
        try (FakeDaemon daemon = new FakeDaemon("good-token")) {
            try {
                Warp.attach(daemon.address(), "wrong-token");
                throw new AssertionError("attach succeeded with a bad token");
            } catch (WarpException expected) {
                check(expected.getMessage().contains("invalid control token"), expected.getMessage());
            }
        } catch (IOException failure) {
            throw new AssertionError(failure);
        }
    }

    private static void fromStateReadsState() {
        Path dir = null;
        try {
            dir = Files.createTempDirectory("warp-java-state");
            try (FakeDaemon daemon = new FakeDaemon("state-token")) {
                Files.writeString(dir.resolve("warpd.json"),
                        "{\"control\":\"" + daemon.address() + "\",\"token\":\"state-token\"}");
                try (Warp warp = Warp.fromState(dir)) {
                    check("127.0.0.1:1111".equals(warp.info().socks()), "from state socks");
                }
            }
        } catch (IOException failure) {
            throw new AssertionError(failure);
        } finally {
            delete(dir);
        }
    }

    private static void fromStateRequiresState() {
        Path dir = null;
        try {
            dir = Files.createTempDirectory("warp-java-missing");
            try {
                Warp.fromState(dir);
                throw new AssertionError("fromState succeeded without a state file");
            } catch (WarpException expected) {
                check(expected.getMessage().contains("no daemon state"), expected.getMessage());
            }
        } catch (IOException failure) {
            throw new AssertionError(failure);
        } finally {
            delete(dir);
        }
    }

    private static void defaultDataDir() {
        check("warpsdk".equals(Warp.defaultDataDir().getFileName().toString()), "data dir name");
    }

    private static boolean followedBy(List<String> argv, String flag, String value) {
        int index = argv.indexOf(flag);
        return index >= 0 && index + 1 < argv.size() && value.equals(argv.get(index + 1));
    }

    private static Map<String, Object> asObject(Object value) {
        @SuppressWarnings("unchecked")
        Map<String, Object> map = (Map<String, Object>) value;
        return map;
    }

    private static void delete(Path dir) {
        if (dir == null || !Files.exists(dir)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(dir)) {
            walk.sorted(Comparator.reverseOrder()).forEach(path -> {
                try {
                    Files.deleteIfExists(path);
                } catch (IOException ignored) {
                }
            });
        } catch (IOException ignored) {
        }
    }

    private static void test(String name, ThrowingRunnable body) {
        try {
            body.run();
            passed++;
            System.out.println("ok   " + name);
        } catch (Throwable failure) {
            failed++;
            System.out.println("FAIL " + name + ": " + failure);
            failure.printStackTrace(System.out);
        }
    }

    private static void check(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }

    @FunctionalInterface
    private interface ThrowingRunnable {
        void run() throws Exception;
    }

    private static final class FakeDaemon implements AutoCloseable {
        private final ServerSocket server;
        private final Thread thread;

        FakeDaemon(String token) throws IOException {
            server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
            thread = new Thread(() -> {
                while (!server.isClosed()) {
                    try (Socket socket = server.accept()) {
                        serve(socket, token);
                    } catch (IOException failure) {
                        return;
                    }
                }
            }, "fake-warpd");
            thread.setDaemon(true);
            thread.start();
        }

        String address() {
            return "127.0.0.1:" + server.getLocalPort();
        }

        private void serve(Socket socket, String token) throws IOException {
            BufferedReader reader = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
            String line = reader.readLine();
            if (line == null) {
                return;
            }
            Map<String, Object> request = asObject(Json.parse(line));
            Map<String, Object> response = new LinkedHashMap<>();
            if (!token.equals(request.get("token"))) {
                response.put("ok", false);
                response.put("error", "invalid control token");
            } else {
                switch (String.valueOf(request.get("cmd"))) {
                    case "status" -> {
                        response.put("ok", true);
                        response.put("pid", 4242);
                        response.put("protocol", 1);
                        response.put("version", "fake");
                        response.put("socks", "127.0.0.1:1111");
                        response.put("http", "127.0.0.1:2222");
                        response.put("control", address());
                        response.put("uptime", "3s");
                        response.put("endpoint", "203.0.113.10:2408");
                        response.put("activeConns", 2);
                        response.put("txBytes", 10);
                        response.put("rxBytes", 20);
                        response.put("rotations", 1);
                        response.put("failedRotations", 0);
                        response.put("recentEgress", List.of("203.0.113.1"));
                        response.put("usedEgress", List.of());
                    }
                    case "rotate" -> {
                        response.put("ok", true);
                        response.put("old", "203.0.113.1");
                        response.put("next", "203.0.113.2");
                    }
                    case "egress" -> {
                        response.put("ok", true);
                        response.put("egress", "203.0.113.1");
                    }
                    case "stop" -> {
                        response.put("ok", true);
                        response.put("stopping", true);
                    }
                    default -> {
                        response.put("ok", false);
                        response.put("error", "unknown command");
                    }
                }
            }
            socket.getOutputStream().write(Json.stringify(response).getBytes(StandardCharsets.UTF_8));
            socket.getOutputStream().write('\n');
            socket.getOutputStream().flush();
        }

        @Override
        public void close() throws IOException {
            server.close();
        }
    }
}
