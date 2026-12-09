package com.aiwaf.telemetry;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.io.StringReader;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class TelemetryClientTest {
    @TempDir
    Path dir;

    static final class Recorder implements TelemetryClient.Transport {
        final List<String> endpoints = new ArrayList<>();
        final List<Map<String, Object>> payloads = new ArrayList<>();
        boolean fail;

        @Override
        public void send(String endpoint, byte[] body) throws Exception {
            endpoints.add(endpoint);
            payloads.add(Sanitizer.map(Json.parse(new String(body, StandardCharsets.UTF_8))));
            if (fail) throw new java.io.IOException("network down");
        }

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> events() {
            List<Map<String, Object>> all = new ArrayList<>();
            for (Map<String, Object> payload : payloads) all.addAll((List<Map<String, Object>>) payload.get("events"));
            return all;
        }
    }

    Map<String, String> env(String... pairs) {
        Map<String, String> env = new HashMap<>();
        env.put("AIWAF_TELEMETRY_CONFIG", dir.resolve("telemetry.json").toString());
        for (int i = 0; i < pairs.length; i += 2) env.put(pairs[i], pairs[i + 1]);
        return env;
    }

    TelemetryClient make(Recorder recorder, String... pairs) {
        return new TelemetryClient(new TelemetryClient.Options().env(env(pairs)).transport(recorder).background(false)
            .stream(new PrintStream(new ByteArrayOutputStream())));
    }

    static IllegalStateException thrownInsideAiwaf(String message) {
        try {
            throw new IllegalStateException(message);
        } catch (IllegalStateException ex) {
            return ex;
        }
    }

    @Test
    void offByDefaultSendsNothing() {
        Recorder recorder = new Recorder();
        TelemetryClient client = make(recorder);
        assertEquals("off", client.status().get("mode"));
        client.reportException(new RuntimeException("secret"));
        client.reportCoverage("init_no_app", null, 1);
        client.countRule("sql_injection", 1, "block");
        client.flush();
        assertTrue(recorder.payloads.isEmpty());
    }

    @Test
    void environmentInstallIdIsUsedWhenThereIsNoSavedId() {
        String id = "11111111-1111-4111-8111-111111111111";
        for (String bad : new String[] {
                "11111111111141118111111111111111",
                "{" + id + "}",
                "00000000-0000-0000-0000-000000000000"
        }) {
            Recorder badRecorder = new Recorder();
            TelemetryClient badClient = make(badRecorder, "AIWAF_TELEMETRY", "on", "AIWAF_TELEMETRY_INSTALL_ID", bad);
            badClient.reportCoverage("native_fallback", null, 1);
            badClient.flush();
            assertFalse(bad.equals(badRecorder.events().get(0).get("install_id")));
        }
        Recorder recorder = new Recorder();
        TelemetryClient client = make(recorder, "AIWAF_TELEMETRY", "on",
                "AIWAF_TELEMETRY_INSTALL_ID", id.toUpperCase(Locale.ROOT));
        client.reportCoverage("native_fallback", null, 1);
        client.flush();
        assertEquals(id, recorder.events().get(0).get("install_id"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void enabledInTheConfigFileSendsSanitizedEvents() throws Exception {
        Consent.writeConfig(dir.resolve("telemetry.json"), true);
        Recorder recorder = new Recorder();
        TelemetryClient client = make(recorder);
        client.configure("1.4.0", "spring", "6.2.1");
        client.reportException(thrownInsideAiwaf("password=hunter2"));
        client.reportCoverage("setting_unsupported", "aiwaf_geo_block", 1);
        client.countRule("sql_injection", 2, "block");
        client.countRule("sql_injection", 1, "block");
        client.addExemptions(1, "block");
        client.flush();

        assertEquals("https://bouvane.com/api/telemetry/v1/events", recorder.endpoints.get(0));
        Map<String, Map<String, Object>> byType = recorder.events().stream()
            .collect(Collectors.toMap(e -> (String) e.get("type"), e -> e));
        Map<String, Object> crash = byType.get("crash");
        assertEquals("java.lang.IllegalStateException", crash.get("exception"));
        List<Map<String, Object>> frames = (List<Map<String, Object>>) crash.get("frames");
        Map<String, Object> last = frames.get(frames.size() - 1);
        assertEquals("com.aiwaf.telemetry.TelemetryClientTest", last.get("module"));
        assertEquals("thrownInsideAiwaf", last.get("function"));
        assertEquals("<external>", frames.get(0).get("module"));
        assertFalse(Json.write(recorder.payloads).contains("hunter2"));
        Map<String, Object> saved = Sanitizer.map(Json.parse(Files.readString(dir.resolve("telemetry.json"))));
        assertEquals(saved.get("install_id"), crash.get("install_id"));
        assertTrue(((String) crash.get("timestamp")).endsWith(":00:00Z"));
        assertEquals("spring", Sanitizer.map(crash.get("runtime")).get("framework"));
        assertEquals("aiwaf_geo_block", byType.get("coverage").get("reason"));
        assertEquals(Map.of("sql_injection", 3L), byType.get("rule_counts").get("counts"));
        assertEquals(1L, byType.get("rule_counts").get("exemptions_added"));
    }

    @Test
    void theSameCrashIsSentOnce() {
        Recorder recorder = new Recorder();
        TelemetryClient client = make(recorder, "AIWAF_TELEMETRY", "on");
        for (int i = 0; i < 3; i++) client.reportException(thrownInsideAiwaf("x"));
        client.flush();
        assertEquals(1, recorder.events().size());
    }

    @Test
    void aFailingSendIsSwallowed() {
        Recorder recorder = new Recorder();
        recorder.fail = true;
        TelemetryClient client = make(recorder, "AIWAF_TELEMETRY", "on");
        client.reportCoverage("native_fallback", "wasm_missing", 1);
        client.flush();
        assertEquals(1, recorder.payloads.size());
    }

    @Test
    @SuppressWarnings("unchecked")
    void batchesAreBounded() {
        Recorder recorder = new Recorder();
        TelemetryClient client = make(recorder, "AIWAF_TELEMETRY", "on");
        for (int i = 0; i < 250; i++) client.reportCoverage("inputs_incomplete", null, 1);
        client.flush();
        assertEquals(List.of(100, 100, 50), recorder.payloads.stream()
            .map(p -> ((List<Object>) p.get("events")).size()).collect(Collectors.toList()));
    }

    @Test
    void logModePrintsInsteadOfSending() {
        Recorder recorder = new Recorder();
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        TelemetryClient client = new TelemetryClient(new TelemetryClient.Options().env(env("AIWAF_TELEMETRY", "log"))
            .transport(recorder).background(false).stream(new PrintStream(buffer, true, StandardCharsets.UTF_8)));
        client.reportCoverage("init_failed", null, 1);
        client.flush();
        assertTrue(recorder.payloads.isEmpty());
        assertTrue(buffer.toString(StandardCharsets.UTF_8).startsWith("aiwaf-telemetry (not sent): "));
    }

    @Test
    void anInvalidEndpointTurnsItOff() {
        TelemetryClient client = make(new Recorder(), "AIWAF_TELEMETRY", "on", "AIWAF_TELEMETRY_ENDPOINT", "http://example.com/collect");
        assertEquals("off", client.status().get("mode"));
        assertEquals("endpoint_invalid", client.status().get("reason"));
    }

    @Test
    void badArgumentsNeverThrow() {
        TelemetryClient client = make(new Recorder(), "AIWAF_TELEMETRY", "on");
        client.reportCoverage(null, "x y", -5);
        client.countRule(null, 1, "block");
        client.countRule("rule", 1, null);
        client.reportException(null);
        client.flush();
    }

    @Test
    void badRuleNamesAreDropped() {
        Recorder recorder = new Recorder();
        TelemetryClient client = make(recorder, "AIWAF_TELEMETRY", "on");
        client.countRule("/admin/login?user=bob", 1, "block");
        client.countRule("path_probe", 1, "block");
        client.flush();
        String text = Json.write(recorder.payloads);
        assertFalse(text.contains("bob"));
        assertFalse(text.contains("path_probe"));
    }

    @Test
    void theRealTransportPostsJsonToALocalEndpoint() throws Exception {
        List<String> received = new ArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/events", exchange -> {
            received.add(exchange.getRequestMethod() + " " + exchange.getRequestHeaders().getFirst("Content-Type") + " "
                + exchange.getRequestHeaders().getFirst("User-Agent") + " "
                + new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            exchange.sendResponseHeaders(202, -1);
            exchange.close();
        });
        server.start();
        try {
            TelemetryClient client = new TelemetryClient(new TelemetryClient.Options().background(false).env(env(
                "AIWAF_TELEMETRY", "on",
                "AIWAF_TELEMETRY_ENDPOINT", "http://127.0.0.1:" + server.getAddress().getPort() + "/events")));
            client.reportCoverage("manifest_failed", "no_routes", 1);
            client.flush();
            assertEquals(1, received.size());
            assertTrue(received.get(0).startsWith("POST application/json aiwaf-telemetry/0.1.1 (java) {"));
            assertTrue(received.get(0).contains("\"code\":\"manifest_failed\""));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void cliEnableStatusDisable() throws Exception {
        Map<String, String> env = env();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        PrintStream print = new PrintStream(out, true, StandardCharsets.UTF_8);
        PrintStream quiet = new PrintStream(new ByteArrayOutputStream());
        BufferedReader none = new BufferedReader(new StringReader(""));
        assertEquals(0, Cli.run(new String[] {"enable", "--yes"}, env, print, quiet, none, false));
        Map<String, Object> saved = Sanitizer.map(Json.parse(Files.readString(dir.resolve("telemetry.json"))));
        assertEquals(Boolean.TRUE, saved.get("enabled"));
        assertEquals(36, ((String) saved.get("install_id")).length());
        assertTrue(out.toString(StandardCharsets.UTF_8).contains("never sends requests"));
        out.reset();
        assertEquals(0, Cli.run(new String[] {"status"}, env, print, quiet, none, false));
        String status = out.toString(StandardCharsets.UTF_8);
        assertTrue(status.contains("mode: on (config)"));
        assertTrue(status.contains("install ID: " + saved.get("install_id")));
        assertTrue(status.contains("privacy: https://bouvane.com/privacy/telemetry/"));
        assertEquals(0, Cli.run(new String[] {"disable"}, env, print, quiet, none, false));
        assertEquals(Map.of("enabled", false), Json.parse(Files.readString(dir.resolve("telemetry.json"))));
    }

    @Test
    void cliEnableNeedsAnAnswer() {
        Map<String, String> env = env();
        PrintStream quiet = new PrintStream(new ByteArrayOutputStream());
        assertEquals(1, Cli.run(new String[] {"enable"}, env, quiet, quiet, new BufferedReader(new StringReader("")), false));
        assertFalse(Files.exists(dir.resolve("telemetry.json")));
        assertEquals(0, Cli.run(new String[] {"enable"}, env, quiet, quiet, new BufferedReader(new StringReader("n\n")), true));
        assertFalse(Files.exists(dir.resolve("telemetry.json")));
    }

    @Test
    @SuppressWarnings("unchecked")
    void cliExampleIsSanitized() {
        TelemetryClient client = make(new Recorder());
        Map<String, Object> payload = Sanitizer.map(Json.parse(Cli.example(client)));
        List<Map<String, Object>> events = (List<Map<String, Object>>) payload.get("events");
        assertEquals(List.of("crash", "coverage", "rule_counts"), events.stream().map(e -> e.get("type")).collect(Collectors.toList()));
        Map<String, Object> first = ((List<Map<String, Object>>) events.get(0).get("frames")).get(0);
        assertEquals("<external>", first.get("module"));
    }

    @Test
    void reportInitSendsCountsAndReasonCodesOnly() {
        Recorder recorder = new Recorder();
        TelemetryClient client = make(recorder, "AIWAF_TELEMETRY", "on");
        client.reportInit("init", "ok", null, 12, 2, Map.of("unread_view", 2, "src/App.java:9", 1));
        client.reportInit("init", "failed", "app_load_failed", 0, 0, null);
        client.flush();
        List<Map<String, Object>> events = recorder.events();
        assertEquals(12L, events.get(0).get("route_count"));
        assertEquals(Map.of("unread_view", 2L), events.get(0).get("incomplete_reasons"));
        assertEquals("app_load_failed", events.get(1).get("failure"));
        assertFalse(Json.write(recorder.payloads).contains("App.java"));
    }

    @Test
    void needsConsentOnlyWhenNothingHasDecided() throws Exception {
        assertTrue(make(new Recorder()).needsConsent());
        assertFalse(make(new Recorder(), "CI", "true").needsConsent());
        assertFalse(make(new Recorder(), "AIWAF_TELEMETRY", "off").needsConsent());
        Consent.writeConfig(dir.resolve("telemetry.json"), false);
        assertFalse(make(new Recorder()).needsConsent());
    }
}
