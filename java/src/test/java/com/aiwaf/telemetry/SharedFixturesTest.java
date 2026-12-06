package com.aiwaf.telemetry;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

class SharedFixturesTest {
    static final Path SHARED = Path.of("..", "shared").toAbsolutePath().normalize();

    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> load(String name) throws IOException {
        return (List<Map<String, Object>>) Json.parse(Files.readString(SHARED.resolve("fixtures").resolve(name)));
    }

    @Test
    void packagedRulesMatchSharedRules() throws IOException {
        assertArrayEquals(Files.readAllBytes(SHARED.resolve("rules.json")),
            Files.readAllBytes(Path.of("src/main/resources/com/aiwaf/telemetry/rules.json")));
    }

    @TestFactory
    Stream<DynamicTest> sanitize() throws IOException {
        return load("sanitize.json").stream().map(c -> DynamicTest.dynamicTest((String) c.get("name"),
            () -> assertEquals(c.get("expected"), Sanitizer.sanitize(c.get("input")))));
    }

    @TestFactory
    Stream<DynamicTest> consent() throws IOException {
        return load("consent.json").stream().map(c -> DynamicTest.dynamicTest((String) c.get("name"), () -> {
            Map<String, String> env = new LinkedHashMap<>();
            Sanitizer.map(c.get("env")).forEach((k, v) -> env.put(k, (String) v));
            Map<String, Object> expected = Sanitizer.map(c.get("expected"));
            assertEquals(new Consent.Decision((String) expected.get("mode"), (String) expected.get("reason")),
                Consent.resolveMode(env, c.get("config")));
        }));
    }

    @TestFactory
    Stream<DynamicTest> endpoint() throws IOException {
        List<DynamicTest> tests = new ArrayList<>();
        for (Map<String, Object> c : load("endpoint.json")) {
            tests.add(DynamicTest.dynamicTest((String) c.get("name"),
                () -> assertEquals(c.get("expected"), Consent.resolveEndpoint((String) c.get("value")))));
        }
        return tests.stream();
    }

    @Test
    void jsonRoundTrips() {
        Object value = Json.parse("{\"a\":[1,2.5,\"x\\n\\u00e9\",true,null],\"b\":{}}");
        assertEquals(value, Json.parse(Json.write(value)));
    }
}
