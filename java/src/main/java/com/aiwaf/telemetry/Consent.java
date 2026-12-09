package com.aiwaf.telemetry;

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Whether telemetry may send, where to, and the config file that records the operator's choice.
 * Order, first match wins: DO_NOT_TRACK; AIWAF_TELEMETRY (off/on/log, anything else off); CI;
 * the config file written by {@code aiwaf-telemetry enable}; otherwise off.
 */
public final class Consent {
    public record Decision(String mode, String reason) {
    }

    private static final Set<String> OFF = Set.of("off", "0", "false", "no");
    private static final Set<String> ON = Set.of("on", "1", "true", "yes");
    private static final Set<String> FALSY = Set.of("", "0", "false", "no", "off");
    private static final Pattern UUID_TEXT = Pattern.compile(
            "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}");
    private static final Pattern IPV4_PART = Pattern.compile("[0-9]{1,3}");

    private Consent() {
    }

    private static boolean truthy(String value) {
        return value != null && !FALSY.contains(value.trim().toLowerCase(Locale.ROOT));
    }

    public static Decision resolveMode(Map<String, String> env, Object config) {
        if (truthy(env.get("DO_NOT_TRACK"))) return new Decision("off", "do_not_track");
        String setting = env.getOrDefault("AIWAF_TELEMETRY", "");
        setting = setting == null ? "" : setting.trim().toLowerCase(Locale.ROOT);
        if (!setting.isEmpty()) {
            if (OFF.contains(setting)) return new Decision("off", "env_off");
            if (ON.contains(setting)) return new Decision("on", "env_on");
            if (setting.equals("log")) return new Decision("log", "env_log");
            return new Decision("off", "env_invalid");
        }
        for (String name : Sanitizer.strings("ci_variables")) {
            if (truthy(env.get(name))) return new Decision("off", "ci");
        }
        Map<String, Object> map = Sanitizer.map(config);
        if (map != null && Boolean.TRUE.equals(map.get("enabled"))) return new Decision("on", "config");
        return new Decision("off", "default");
    }

    static boolean isLoopback(String host) {
        if (host.equals("localhost") || host.equals("[::1]") || host.equals("::1")) return true;
        String[] parts = host.split("\\.", -1);
        if (parts.length != 4 || !parts[0].equals("127")) return false;
        for (String part : parts) {
            if (!IPV4_PART.matcher(part).matches() || Integer.parseInt(part) > 255) return false;
        }
        return true;
    }

    /** The endpoint to send to, or null when the one given isn't allowed (https, or http to localhost). */
    public static String resolveEndpoint(String value) {
        if (value == null || value.isEmpty()) return (String) Sanitizer.RULES.get("default_endpoint");
        URI uri;
        try {
            uri = new URI(value);
        } catch (URISyntaxException ex) {
            return null;
        }
        String scheme = uri.getScheme();
        String host = uri.getHost();
        if (scheme == null || host == null || host.isEmpty() || uri.getRawUserInfo() != null) return null;
        if (scheme.equals("https")) return value;
        if (scheme.equals("http") && isLoopback(host)) return value;
        return null;
    }

    public static Path configPath(Map<String, String> env) {
        String explicit = env.get("AIWAF_TELEMETRY_CONFIG");
        if (explicit != null && !explicit.isEmpty()) return Path.of(explicit);
        String appData = env.get("APPDATA");
        if (System.getProperty("os.name", "").startsWith("Windows") && appData != null && !appData.isEmpty()) {
            return Path.of(appData, "aiwaf", "telemetry.json");
        }
        String xdg = env.get("XDG_CONFIG_HOME");
        Path base = xdg != null && !xdg.isEmpty() ? Path.of(xdg) : Path.of(System.getProperty("user.home"), ".config");
        return base.resolve("aiwaf").resolve("telemetry.json");
    }

    public static Map<String, Object> readConfig(Path path) {
        try {
            return Sanitizer.map(Json.parse(Files.readString(path, StandardCharsets.UTF_8)));
        } catch (IOException | RuntimeException ex) {
            return null;
        }
    }

    /** Canonical lowercase RFC 4122/9562 UUID (v1-v8), or null. */
    static String validInstallId(Object value) {
        return value instanceof String s && UUID_TEXT.matcher(s).matches() ? s.toLowerCase(Locale.ROOT) : null;
    }

    /** The install ID saved with the operator's consent, if it is a UUID. */
    public static String installId(Object config) {
        Map<String, Object> map = Sanitizer.map(config);
        return map == null ? null : validInstallId(map.get("install_id"));
    }

    /** Saves the choice. Enabling keeps an existing install ID or makes a random one; disabling drops it. */
    public static Map<String, Object> writeConfig(Path path, boolean enabled) throws IOException {
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("enabled", enabled);
        if (enabled) {
            String existing = installId(readConfig(path));
            data.put("install_id", existing != null ? existing : UUID.randomUUID().toString());
        }
        Path dir = path.toAbsolutePath().getParent();
        Files.createDirectories(dir);
        Path tmp = Files.createTempFile(dir, ".telemetry-", ".json");
        try {
            try {
                Files.setPosixFilePermissions(tmp, PosixFilePermissions.fromString("rw-------"));
            } catch (UnsupportedOperationException ignored) {
                // Windows: the profile directory's own permissions apply.
            }
            Files.writeString(tmp, Json.write(data) + "\n", StandardCharsets.UTF_8);
            Files.move(tmp, path, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } finally {
            Files.deleteIfExists(tmp);
        }
        return data;
    }

    static List<String> disclosure() {
        return Sanitizer.strings("disclosure");
    }
}
