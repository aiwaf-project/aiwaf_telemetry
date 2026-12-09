package com.aiwaf.telemetry;

import java.io.BufferedReader;
import java.io.PrintStream;
import java.util.Map;

/**
 * Opt-in, anonymous crash and coverage telemetry for AIWAF. Off unless the operator turns it on
 * ({@code aiwaf-telemetry enable} or {@code AIWAF_TELEMETRY=on}). It never sends request data,
 * IP addresses, paths, hosts, headers or exception messages. Every method is safe to call when
 * it is off, and none of them throws.
 */
public final class AiwafTelemetry {
    private static volatile TelemetryClient client;

    private AiwafTelemetry() {
    }

    /** The process-wide client, created on first use from the environment and config file. */
    public static TelemetryClient client() {
        TelemetryClient current = client;
        if (current == null) {
            synchronized (AiwafTelemetry.class) {
                current = client;
                if (current == null) client = current = new TelemetryClient();
            }
        }
        return current;
    }

    public static void configure(String aiwafVersion, String framework, String frameworkVersion) {
        client().configure(aiwafVersion, framework, frameworkVersion);
    }

    public static void configure(String aiwafVersion, String framework, String frameworkVersion,
                                 String aiwafMode, String storageBackend) {
        client().configure(aiwafVersion, framework, frameworkVersion, aiwafMode, storageBackend);
    }

    public static void reportException(Throwable error) {
        client().reportException(error);
    }

    /** Reports one {@code aiwaf init} run; reasons maps incomplete-input reason codes to route counts. */
    public static void reportInit(String command, String outcome, String failure, long routeCount, long incompleteRoutes,
                                  Map<String, ? extends Number> reasons) {
        client().reportInit(command, outcome, failure, routeCount, incompleteRoutes, reasons);
    }

    /**
     * Asks once whether to send telemetry, if nothing has decided yet and someone can answer. Saves
     * the answer either way, so it isn't asked again. Returns whether telemetry is on now; never throws.
     */
    public static boolean askConsent(BufferedReader in, PrintStream out, boolean interactive) {
        try {
            TelemetryClient current = client();
            if (!interactive || !current.needsConsent()) return current.enabled();
            out.println(String.join("\n", Consent.disclosure()));
            out.print(Cli.PROMPT);
            out.flush();
            String answer = in.readLine();
            boolean yes = answer != null && java.util.Set.of("y", "yes").contains(answer.trim().toLowerCase(java.util.Locale.ROOT));
            Consent.writeConfig(current.configPath(), yes);
            synchronized (AiwafTelemetry.class) {
                client = null;
            }
            return client().enabled();
        } catch (Exception ex) {
            return false;
        }
    }

    /** Forgets the process-wide client, so the next call reads the environment and config again. */
    public static synchronized void reset() {
        client = null;
    }

    public static void reportCoverage(String code, String reason) {
        client().reportCoverage(code, reason, 1);
    }

    public static void countRule(String rule, String mode) {
        client().countRule(rule, 1, mode);
    }

    public static void addExemptions(long count, String mode) {
        client().addExemptions(count, mode);
    }

    public static void flush() {
        client().flush();
    }

    public static Map<String, Object> status() {
        return client().status();
    }
}
