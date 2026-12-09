package com.aiwaf.telemetry;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.regex.Pattern;

/**
 * The allowlist every event passes through before it is queued. Anything not named here is
 * dropped: unknown keys, exception messages, paths, hosts, request data. The same rules, from
 * shared/rules.json, are applied by the Python and Node.js clients and checked against the same
 * fixtures.
 */
public final class Sanitizer {
    public static final String EXTERNAL = "<external>";
    public static final String ANONYMOUS = "<anonymous>";
    public static final Map<String, Object> RULES = loadRules();

    private static final Map<String, Pattern> PATTERNS = new LinkedHashMap<>();
    private static final Map<String, Object> LIMITS = map(RULES.get("limits"));

    static {
        map(RULES.get("patterns")).forEach((name, source) -> PATTERNS.put(name, Pattern.compile((String) source)));
    }

    private Sanitizer() {
    }

    private static Map<String, Object> loadRules() {
        try (InputStream in = Sanitizer.class.getResourceAsStream("rules.json")) {
            if (in == null) throw new IllegalStateException("rules.json missing from the aiwaf-telemetry jar");
            return map(Json.parse(new String(in.readAllBytes(), StandardCharsets.UTF_8)));
        } catch (IOException ex) {
            throw new UncheckedIOException(ex);
        }
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> map(Object value) {
        return value instanceof Map<?, ?> ? (Map<String, Object>) value : null;
    }

    @SuppressWarnings("unchecked")
    static List<String> strings(String key) {
        return (List<String>) RULES.get(key);
    }

    static long limit(String key) {
        return ((Number) LIMITS.get(key)).longValue();
    }

    static boolean matches(String pattern, Object value) {
        return value instanceof String s && PATTERNS.get(pattern).matcher(s).matches();
    }

    static Long integer(Object value, long low, long high) {
        if (!(value instanceof Number n) || value instanceof Boolean) return null;
        long whole;
        if (value instanceof Long || value instanceof Integer || value instanceof Short || value instanceof Byte) {
            whole = n.longValue();
        } else {
            double d = n.doubleValue();
            if (Double.isNaN(d) || Double.isInfinite(d) || d != Math.rint(d)) return null;
            whole = (long) d;
        }
        return whole >= low && whole <= high ? whole : null;
    }

    private static Map<String, Object> runtime(Object value) {
        Map<String, Object> in = map(value);
        if (in == null || !strings("languages").contains(in.get("language"))) return null;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("language", in.get("language"));
        out.put("language_version", matches("version", in.get("language_version")) ? in.get("language_version") : null);
        out.put("aiwaf_version", matches("version", in.get("aiwaf_version")) ? in.get("aiwaf_version") : null);
        out.put("telemetry_version", matches("version", in.get("telemetry_version")) ? in.get("telemetry_version") : null);
        out.put("framework", matches("framework", in.get("framework")) ? in.get("framework") : null);
        out.put("framework_version", matches("version", in.get("framework_version")) ? in.get("framework_version") : null);
        out.put("aiwaf_mode", strings("modes").contains(in.get("aiwaf_mode")) ? in.get("aiwaf_mode") : null);
        out.put("storage_backend", strings("storage_backends").contains(in.get("storage_backend")) ? in.get("storage_backend") : null);
        Object os = in.get("os");
        out.put("os", os instanceof String s ? (strings("os").contains(s) ? s : "other") : null);
        out.put("arch", matches("arch", in.get("arch")) ? in.get("arch") : null);
        return out;
    }

    public static boolean isAiwafModule(Object module) {
        if (!matches("module", module)) return false;
        String name = (String) module;
        return strings("aiwaf_modules").contains(name) || strings("aiwaf_module_prefixes").stream().anyMatch(name::startsWith);
    }

    private static String exception(Object value) {
        if (!matches("exception", value)) return EXTERNAL;
        String name = (String) value;
        if (strings("exception_names").contains(name) || strings("exception_prefixes").stream().anyMatch(name::startsWith)) {
            return name;
        }
        return EXTERNAL;
    }

    private static List<Object> frames(Object value) {
        List<Object> out = new ArrayList<>();
        if (!(value instanceof List<?> list)) return out;
        for (Object item : list) {
            Map<String, Object> frame = map(item);
            Object module = frame == null ? null : frame.get("module");
            if (isAiwafModule(module)) {
                Map<String, Object> kept = new LinkedHashMap<>();
                kept.put("module", module);
                Object function = frame.get("function");
                kept.put("function", matches("function", function) ? function : ANONYMOUS);
                kept.put("line", integer(frame.get("line"), 0, limit("max_line")));
                out.add(kept);
            } else if (out.isEmpty() || !EXTERNAL.equals(map(out.get(out.size() - 1)).get("module"))) {
                Map<String, Object> external = new LinkedHashMap<>();
                external.put("module", EXTERNAL);
                external.put("function", null);
                external.put("line", null);
                out.add(external);
            }
        }
        int max = (int) limit("frames");
        return out.size() > max ? new ArrayList<>(out.subList(out.size() - max, out.size())) : out;
    }

    /** Token keys with non-negative integer values, sorted, at most rule_keys of them. */
    private static Map<String, Object> counts(Object value) {
        Map<String, Object> counts = new LinkedHashMap<>();
        Map<String, Object> raw = map(value);
        if (raw == null) return counts;
        for (String key : new TreeSet<>(raw.keySet())) {
            if (!matches("token", key)) continue;
            Long count = integer(raw.get(key), 0, limit("max_int"));
            if (count != null) counts.put(key, count);
            if (counts.size() >= limit("rule_keys")) break;
        }
        return counts;
    }

    /** The event reduced to its allowed fields, or null when it can't be sent at all. */
    public static Map<String, Object> sanitize(Object event) {
        Map<String, Object> in = map(event);
        if (in == null) return null;
        Map<String, Object> runtime = runtime(in.get("runtime"));
        if (runtime == null) return null;
        Object type = in.get("type");
        Map<String, Object> out = new LinkedHashMap<>();
        if ("heartbeat".equals(type)) {
            out.put("type", "heartbeat");
            out.put("runtime", runtime);
            return out;
        }
        if ("crash".equals(type)) {
            out.put("type", "crash");
            out.put("runtime", runtime);
            out.put("exception", exception(in.get("exception")));
            out.put("frames", frames(in.get("frames")));
            return out;
        }
        if ("coverage".equals(type)) {
            Object code = in.get("code");
            if (!strings("coverage_codes").contains(code)) return null;
            Long count = integer(in.get("count"), 1, limit("max_int"));
            out.put("type", "coverage");
            out.put("runtime", runtime);
            out.put("code", code);
            out.put("reason", matches("token", in.get("reason")) ? in.get("reason") : null);
            out.put("count", count == null ? 1L : count);
            return out;
        }
        if ("rule_counts".equals(type)) {
            Object period = in.get("period_start");
            Object mode = in.get("mode");
            if (!matches("date", period) || !strings("modes").contains(mode)) return null;
            Map<String, Object> counts = counts(in.get("counts"));
            counts.keySet().removeIf(key -> !strings("rule_names").contains(key));
            Long exemptions = integer(in.get("exemptions_added"), 0, limit("max_int"));
            out.put("type", "rule_counts");
            out.put("runtime", runtime);
            out.put("period_start", period);
            out.put("mode", mode);
            out.put("counts", counts);
            out.put("exemptions_added", exemptions == null ? 0L : exemptions);
            return out;
        }
        if ("init".equals(type)) {
            Object command = in.get("command");
            Object outcome = in.get("outcome");
            if (!strings("init_commands").contains(command) || !strings("init_outcomes").contains(outcome)) return null;
            Object failure = null;
            if ("failed".equals(outcome)) {
                failure = strings("init_failures").contains(in.get("failure")) ? in.get("failure") : "error";
            }
            Long routes = integer(in.get("route_count"), 0, limit("max_int"));
            Long incomplete = integer(in.get("incomplete_routes"), 0, limit("max_int"));
            out.put("type", "init");
            out.put("runtime", runtime);
            out.put("command", command);
            out.put("outcome", outcome);
            out.put("failure", failure);
            out.put("route_count", routes == null ? 0L : routes);
            out.put("incomplete_routes", incomplete == null ? 0L : incomplete);
            out.put("incomplete_reasons", counts(in.get("incomplete_reasons")));
            return out;
        }
        return null;
    }
}
