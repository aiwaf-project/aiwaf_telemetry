package com.aiwaf.telemetry;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** aiwaf-telemetry status | enable [--yes] | disable | example */
public final class Cli {
    static final String PROMPT = "Send anonymous AIWAF crash and coverage reports to bouvane.com? [y/N] ";
    static final String USAGE = "usage: aiwaf-telemetry status | enable [--yes] | disable | example";

    private Cli() {
    }

    public static void main(String[] args) {
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        System.exit(run(args, System.getenv(), System.out, System.err, in, System.console() != null));
    }

    static int run(String[] args, Map<String, String> env, PrintStream out, PrintStream err, BufferedReader in, boolean interactive) {
        String command = args.length > 0 ? args[0] : "";
        TelemetryClient client = new TelemetryClient(new TelemetryClient.Options().env(env).background(false).stream(err));
        try {
            switch (command) {
                case "status": {
                    Map<String, Object> info = client.status();
                    out.println("mode: " + info.get("mode") + " (" + info.get("reason") + ")");
                    out.println("endpoint: " + (info.get("endpoint") != null ? info.get("endpoint") : "invalid AIWAF_TELEMETRY_ENDPOINT"));
                    out.println("config: " + info.get("config_path"));
                    String saved = Consent.installId(Consent.readConfig(client.configPath()));
                    out.println("install ID: " + (saved != null ? saved : "none saved (a new random one for each process)"));
                    out.println("privacy: " + Sanitizer.RULES.get("privacy_url"));
                    return 0;
                }
                case "enable": {
                    out.println(String.join("\n", Consent.disclosure()));
                    out.println();
                    if (!Arrays.asList(args).contains("--yes")) {
                        if (!interactive) {
                            err.println("Not enabled: run in a terminal to answer, or pass --yes.");
                            return 1;
                        }
                        out.print(PROMPT);
                        out.flush();
                        String answer = in.readLine();
                        answer = answer == null ? "" : answer.trim().toLowerCase(Locale.ROOT);
                        if (!answer.equals("y") && !answer.equals("yes")) {
                            out.println("Not enabled.");
                            return 0;
                        }
                    }
                    Consent.writeConfig(client.configPath(), true);
                    out.println("Enabled. Saved to " + client.configPath() + ".");
                    Map<String, Object> enabled = new LinkedHashMap<>();
                    enabled.put("enabled", true);
                    Consent.Decision decision = Consent.resolveMode(env, enabled);
                    if ("off".equals(decision.mode())) {
                        out.println("Note: it stays off here because of " + decision.reason() + " (see `aiwaf-telemetry status`).");
                    }
                    return 0;
                }
                case "disable":
                    Consent.writeConfig(client.configPath(), false);
                    out.println("Disabled. Saved to " + client.configPath() + ".");
                    return 0;
                case "example":
                    out.println(example(client));
                    return 0;
                default:
                    err.println(USAGE);
                    return 2;
            }
        } catch (IOException ex) {
            err.println("aiwaf-telemetry: " + ex.getMessage());
            return 1;
        }
    }

    static String example(TelemetryClient client) {
        Map<String, Object> runtime = client.runtimeCopy();
        List<Map<String, Object>> examples = new ArrayList<>();
        examples.add(Map.of("type", "crash", "runtime", runtime, "exception", "java.lang.IllegalStateException",
            "frames", List.of(Map.of("module", "com.example.Chat"),
                Map.of("module", "com.aiwaf.spring.AiwafWebSocketHandler", "function", "afterConnectionEstablished", "line", 88L))));
        examples.add(Map.of("type", "coverage", "runtime", runtime, "code", "setting_unsupported", "reason", "aiwaf_geo_block", "count", 1L));
        examples.add(Map.of("type", "rule_counts", "runtime", runtime, "period_start", "2026-12-02", "mode", "block",
            "counts", Map.of("sql_injection", 12L, "path_probe", 40L), "exemptions_added", 1L));
        List<Object> events = new ArrayList<>();
        for (Map<String, Object> example : examples) {
            Map<String, Object> body = Sanitizer.sanitize(example);
            if (body != null) events.add(client.envelope(body));
        }
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("schema_version", Sanitizer.RULES.get("schema_version"));
        payload.put("events", events);
        return Json.write(payload);
    }
}
