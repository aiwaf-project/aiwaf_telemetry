package com.aiwaf.telemetry;

import java.io.PrintStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/** Collects events, sanitizes them and sends them in the background. Nothing here throws. */
public final class TelemetryClient {
    public static final String VERSION = "0.1.1";
    private static final Duration SEND_TIMEOUT = Duration.ofSeconds(3);
    private static final long INIT_RETRY_DELAY_MS = 250L;
    private static final DateTimeFormatter HOUR = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH':00:00Z'");
    private static final DateTimeFormatter DAY = DateTimeFormatter.ofPattern("yyyy-MM-dd");

    /** Sends one batch; may throw, and a failure is dropped. */
    @FunctionalInterface
    public interface Transport {
        void send(String endpoint, byte[] body) throws Exception;
    }

    public static final class Options {
        Map<String, String> env = System.getenv();
        Transport transport;
        PrintStream stream = System.err;
        Duration flushInterval = Duration.ofSeconds(60);
        boolean background = true;

        public Options env(Map<String, String> value) { env = value; return this; }
        public Options transport(Transport value) { transport = value; return this; }
        public Options stream(PrintStream value) { stream = value; return this; }
        public Options flushInterval(Duration value) { flushInterval = value; return this; }
        public Options background(boolean value) { background = value; return this; }
    }

    private final String mode;
    private final String reason;
    private final String endpoint;
    private final Path configPath;
    private final String installId;
    private final Transport transport;
    private final boolean defaultTransport;
    private final PrintStream stream;
    private final Duration flushInterval;
    private final boolean background;
    private final Map<String, Object> runtime = new LinkedHashMap<>();
    private final ArrayDeque<Map<String, Object>> queue = new ArrayDeque<>();
    private Map<String, Map<String, Long>> rules = new TreeMap<>();
    private Map<String, Long> exemptions = new TreeMap<>();
    private final Set<String> crashes = new HashSet<>();
    private final Object sendLock = new Object();
    private ScheduledExecutorService scheduler;
    private String heartbeatDay;
    private boolean heartbeatEnabled;

    public TelemetryClient() {
        this(new Options());
    }

    public TelemetryClient(Options options) {
        Map<String, String> env = options.env;
        configPath = Consent.configPath(env);
        Map<String, Object> config = Consent.readConfig(configPath);
        Consent.Decision decision = Consent.resolveMode(env, config);
        String resolved = Consent.resolveEndpoint(env.get("AIWAF_TELEMETRY_ENDPOINT"));
        if (resolved == null && !"off".equals(decision.mode())) {
            decision = new Consent.Decision("off", "endpoint_invalid");
            options.stream.println("AIWAF telemetry is off: AIWAF_TELEMETRY_ENDPOINT must be https, or http to localhost");
        }
        mode = decision.mode();
        reason = decision.reason();
        endpoint = resolved;
        String saved = Consent.installId(config);
        String supplied = environmentInstallId(env.get("AIWAF_TELEMETRY_INSTALL_ID"));
        installId = saved != null ? saved : supplied != null ? supplied : UUID.randomUUID().toString();
        transport = options.transport != null ? options.transport : TelemetryClient::httpSend;
        defaultTransport = options.transport == null;
        stream = options.stream;
        flushInterval = options.flushInterval;
        background = options.background;
        runtime.put("language", "java");
        runtime.put("language_version", System.getProperty("java.version"));
        runtime.put("telemetry_version", VERSION);
        runtime.put("os", osName());
        runtime.put("arch", System.getProperty("os.arch", "").toLowerCase(Locale.ROOT));
    }

    private static String environmentInstallId(String value) {
        return Consent.validInstallId(value);
    }

    private static String osName() {
        String name = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (name.startsWith("linux")) return "linux";
        if (name.startsWith("mac")) return "darwin";
        if (name.startsWith("windows")) return "windows";
        return "other";
    }

    private static void httpSend(String endpoint, byte[] body) throws Exception {
        httpSend(endpoint, body, SEND_TIMEOUT);
    }

    private static void httpSend(String endpoint, byte[] body, Duration timeout) throws Exception {
        HttpClient http = HttpClient.newBuilder().connectTimeout(timeout).build();
        HttpRequest request = HttpRequest.newBuilder(URI.create(endpoint))
            .timeout(timeout)
            .header("Content-Type", "application/json")
            .header("User-Agent", "aiwaf-telemetry/" + VERSION + " (java)")
            .POST(HttpRequest.BodyPublishers.ofByteArray(body))
            .build();
        HttpResponse<Void> response = http.send(request, HttpResponse.BodyHandlers.discarding());
        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            throw new java.io.IOException("telemetry endpoint returned " + response.statusCode());
        }
    }

    public boolean enabled() {
        return !"off".equals(mode);
    }

    public Map<String, Object> status() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("mode", mode);
        out.put("reason", reason);
        out.put("endpoint", endpoint);
        out.put("config_path", configPath.toString());
        return out;
    }

    public Path configPath() {
        return configPath;
    }

    /** Sets the AIWAF version and framework reported with every event; null leaves a value as it is. */
    public synchronized void configure(String aiwafVersion, String framework, String frameworkVersion) {
        configure(aiwafVersion, framework, frameworkVersion, null, null);
    }

    public synchronized void configure(String aiwafVersion, String framework, String frameworkVersion,
                                       String aiwafMode, String storageBackend) {
        if (aiwafVersion != null) runtime.put("aiwaf_version", aiwafVersion);
        if (framework != null) runtime.put("framework", framework);
        if (frameworkVersion != null) runtime.put("framework_version", frameworkVersion);
        if (aiwafMode != null) runtime.put("aiwaf_mode", aiwafMode);
        if (storageBackend != null) runtime.put("storage_backend", storageBackend);
        if (aiwafMode != null || storageBackend != null) heartbeatEnabled = true;
        maybeHeartbeat();
    }

    /** Reports an exception's class and AIWAF's own stack frames, never its message. */
    public void reportException(Throwable error) {
        if (!enabled() || error == null) return;
        try {
            List<Object> frames = new ArrayList<>();
            for (StackTraceElement element : error.getStackTrace()) {
                Map<String, Object> frame = new LinkedHashMap<>();
                frame.put("module", element.getClassName());
                frame.put("function", element.getMethodName());
                frame.put("line", (long) element.getLineNumber());
                frames.add(frame);
            }
            // The JVM lists the innermost frame first; the schema, like Python's, lists it last.
            Collections.reverse(frames);
            Map<String, Object> event = new LinkedHashMap<>();
            event.put("type", "crash");
            event.put("runtime", runtimeCopy());
            event.put("exception", error.getClass().getName());
            event.put("frames", frames);
            Map<String, Object> body = Sanitizer.sanitize(event);
            if (body == null) return;
            String signature = Json.write(List.of(body.get("exception"), body.get("frames")));
            synchronized (this) {
                if (crashes.contains(signature) || crashes.size() >= Sanitizer.limit("crash_events_per_process")) return;
                crashes.add(signature);
            }
            enqueue(body);
        } catch (RuntimeException ignored) {
            // never throw into the host app
        }
    }

    /** Reports a coverage gap, such as init_no_app with reason no_export. */
    public void reportCoverage(String code, String reason, long count) {
        if (!enabled()) return;
        try {
            Map<String, Object> event = new LinkedHashMap<>();
            event.put("type", "coverage");
            event.put("runtime", runtimeCopy());
            event.put("code", code);
            event.put("reason", reason);
            event.put("count", count);
            Map<String, Object> body = Sanitizer.sanitize(event);
            if (body != null) enqueue(body);
        } catch (RuntimeException ignored) {
            // never throw into the host app
        }
    }

    /** Reports one {@code aiwaf init} run. */
    public void reportInit(String command, String outcome, String failure, long routeCount, long incompleteRoutes,
                           Map<String, ? extends Number> incompleteReasons) {
        if (!enabled()) return;
        try {
            Map<String, Object> event = new LinkedHashMap<>();
            event.put("type", "init");
            event.put("runtime", runtimeCopy());
            event.put("command", command);
            event.put("outcome", outcome);
            event.put("failure", failure);
            event.put("route_count", routeCount);
            event.put("incomplete_routes", incompleteRoutes);
            event.put("incomplete_reasons", incompleteReasons == null ? Map.of() : new LinkedHashMap<String, Object>(incompleteReasons));
            Map<String, Object> body = Sanitizer.sanitize(event);
            if (body != null) enqueue(body);
        } catch (RuntimeException ignored) {
            // never throw into the host app
        }
    }

    /** True when nothing has decided yet: no setting, not CI, and no answer saved. */
    public boolean needsConsent() {
        return "default".equals(reason) && Consent.readConfig(configPath) == null;
    }

    /** Adds to today's count for a rule; counts are sent as daily totals. */
    public void countRule(String rule, long count, String ruleMode) {
        if (!enabled() || rule == null || ruleMode == null) return;
        try {
            synchronized (this) {
                rules.computeIfAbsent(today() + "|" + ruleMode, key -> new TreeMap<>()).merge(rule, count, Long::sum);
            }
            start();
        } catch (RuntimeException ignored) {
            // never throw into the host app
        }
    }

    /** Adds to today's count of exemptions or allow-list entries added. */
    public void addExemptions(long count, String ruleMode) {
        if (!enabled() || ruleMode == null) return;
        try {
            synchronized (this) {
                String key = today() + "|" + ruleMode;
                exemptions.merge(key, count, Long::sum);
                rules.computeIfAbsent(key, k -> new TreeMap<>());
            }
            start();
        } catch (RuntimeException ignored) {
            // never throw into the host app
        }
    }

    /** Sends everything queued now, in batches. Called in the background and at exit. */
    public void flush() {
        if (!enabled()) return;
        try {
            synchronized (sendLock) {
                maybeHeartbeat();
                drainRuleCounts();
                while (true) {
                    List<Map<String, Object>> batch = new ArrayList<>();
                    synchronized (this) {
                        while (!queue.isEmpty() && batch.size() < Sanitizer.limit("batch_events")) batch.add(queue.pollFirst());
                    }
                    if (batch.isEmpty()) return;
                    send(batch);
                }
            }
        } catch (RuntimeException ignored) {
            // never throw into the host app
        }
    }

    public void close() {
        ScheduledExecutorService running;
        synchronized (this) {
            running = scheduler;
            scheduler = null;
        }
        if (running != null) running.shutdownNow();
        flush();
    }

    Map<String, Object> envelope(Map<String, Object> body) {
        Map<String, Object> event = new LinkedHashMap<>();
        event.put("schema_version", Sanitizer.RULES.get("schema_version"));
        event.put("event_id", UUID.randomUUID().toString());
        event.put("install_id", installId);
        event.put("timestamp", ZonedDateTime.now(ZoneOffset.UTC).format(HOUR));
        event.putAll(body);
        return event;
    }

    synchronized Map<String, Object> runtimeCopy() {
        return new LinkedHashMap<>(runtime);
    }

    private static String today() {
        return ZonedDateTime.now(ZoneOffset.UTC).format(DAY);
    }

    private synchronized void maybeHeartbeat() {
        if (!enabled() || !heartbeatEnabled || today().equals(heartbeatDay)) return;
        heartbeatDay = today();
        Map<String, Object> body = Sanitizer.sanitize(Map.of("type", "heartbeat", "runtime", runtimeCopy()));
        if (body != null) enqueue(body);
    }

    private void enqueue(Map<String, Object> body) {
        Map<String, Object> event = envelope(body);
        boolean full;
        synchronized (this) {
            queue.addLast(event);
            while (queue.size() > Sanitizer.limit("queue_events")) queue.pollFirst();
            full = queue.size() >= Sanitizer.limit("batch_events");
        }
        start();
        if (full && scheduler != null) scheduler.execute(this::flush);
    }

    private void drainRuleCounts() {
        Map<String, Map<String, Long>> taken;
        Map<String, Long> takenExemptions;
        synchronized (this) {
            taken = rules;
            takenExemptions = exemptions;
            rules = new TreeMap<>();
            exemptions = new TreeMap<>();
        }
        for (Map.Entry<String, Map<String, Long>> entry : taken.entrySet()) {
            String[] key = entry.getKey().split("\\|", 2);
            Map<String, Object> event = new LinkedHashMap<>();
            event.put("type", "rule_counts");
            event.put("runtime", runtimeCopy());
            event.put("period_start", key[0]);
            event.put("mode", key[1]);
            event.put("counts", new LinkedHashMap<String, Object>(entry.getValue()));
            event.put("exemptions_added", takenExemptions.getOrDefault(entry.getKey(), 0L));
            Map<String, Object> body = Sanitizer.sanitize(event);
            if (body != null) {
                Map<String, Object> enveloped = envelope(body);
                synchronized (this) {
                    queue.addLast(enveloped);
                }
            }
        }
    }

    private void send(List<Map<String, Object>> batch) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("schema_version", Sanitizer.RULES.get("schema_version"));
        payload.put("events", batch);
        String json = Json.write(payload);
        if ("log".equals(mode)) {
            stream.println("aiwaf-telemetry (not sent): " + json);
            return;
        }
        long startedNs = System.nanoTime();
        try {
            transport.send(endpoint, json.getBytes(StandardCharsets.UTF_8));
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
        } catch (Exception ignored) {
            List<Map<String, Object>> initEvents = batch.stream()
                    .filter(event -> "init".equals(event.get("type"))).toList();
            long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startedNs);
            long remainingMs = SEND_TIMEOUT.toMillis() - elapsedMs - INIT_RETRY_DELAY_MS;
            if (!initEvents.isEmpty() && remainingMs >= 500L) {
                try {
                    Thread.sleep(INIT_RETRY_DELAY_MS);
                    byte[] retry = Json.write(Map.of("schema_version", Sanitizer.RULES.get("schema_version"),
                            "events", initEvents)).getBytes(StandardCharsets.UTF_8);
                    if (defaultTransport) {
                        httpSend(endpoint, retry, Duration.ofMillis(remainingMs));
                    } else {
                        transport.send(endpoint, retry);
                    }
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                } catch (Exception retryIgnored) {
                    // one retry only
                }
            }
        }
    }

    private void start() {
        if (!background) return;
        synchronized (this) {
            if (scheduler != null) return;
            scheduler = Executors.newSingleThreadScheduledExecutor(task -> {
                Thread thread = new Thread(task, "aiwaf-telemetry");
                thread.setDaemon(true);
                return thread;
            });
            long every = Math.max(1, flushInterval.toMillis());
            scheduler.scheduleWithFixedDelay(this::flush, every, every, TimeUnit.MILLISECONDS);
        }
        try {
            Runtime.getRuntime().addShutdownHook(new Thread(this::flush, "aiwaf-telemetry-exit"));
        } catch (IllegalStateException ignored) {
            // already shutting down
        }
    }
}
