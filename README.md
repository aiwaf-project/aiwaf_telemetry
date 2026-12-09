# AIWAF Telemetry

Opt-in, anonymous crash and coverage reports for [AIWAF](https://github.com/aiwaf-project/aiwaf), sent to bouvane.com. They show where AIWAF crashes, which apps and settings it doesn't cover yet, and which rules fire or get exempted most.

There are three clients with the same rules and the same event format:

| Runtime | Package | Directory |
| --- | --- | --- |
| Python 3.10+ (as AIWAF) | `aiwaf-telemetry` on PyPI | [`python/`](python) |
| Node.js 18.17+ | `aiwaf-telemetry` on npm | [`node/`](node) |
| Java 17+ | `io.github.aiwaf-project:aiwaf-telemetry` | [`java/`](java) |

None of them has a runtime dependency.

The public privacy notice, which the consent prompt links to, is at https://bouvane.com/privacy/telemetry/.

## It is off unless the operator turns it on

The first of these that applies decides:

1. `DO_NOT_TRACK` set to a true value: **off**.
2. `AIWAF_TELEMETRY`: `off`, `0`, `false` or `no` is **off**; `on`, `1`, `true` or `yes` is **on**; `log` prints each batch to stderr instead of sending it. Any other non-empty value is **off**.
3. A CI environment (`CI`, `GITHUB_ACTIONS`, `GITLAB_CI`, `JENKINS_URL` and others in [`shared/rules.json`](shared/rules.json)): **off**.
4. The config file written by `aiwaf-telemetry enable`, with `"enabled": true`: **on**.
5. Otherwise **off**.

For a server without a terminal, set `AIWAF_TELEMETRY=on` in its deployment environment, or
enable telemetry in the shared config file before starting workers. Set
`AIWAF_TELEMETRY_INSTALL_ID` to one stable UUID per deployment if workers or containers do not
share that config file. A saved config install ID takes precedence. Invalid UUIDs are ignored.

`aiwaf-telemetry enable` shows exactly what is sent and asks before saving anything. Without a terminal to answer in, it refuses unless given `--yes`. One answer covers all three runtimes, because they share a config file:

- `AIWAF_TELEMETRY_CONFIG`, if set;
- otherwise `%APPDATA%\aiwaf\telemetry.json` on Windows;
- otherwise `$XDG_CONFIG_HOME/aiwaf/telemetry.json` or `~/.config/aiwaf/telemetry.json`.

```bash
aiwaf-telemetry status    # on or off and why, the install ID, and the privacy notice
aiwaf-telemetry enable    # shows what is sent, then asks
aiwaf-telemetry disable
aiwaf-telemetry example   # example events, exactly as they would be sent
```

The Python CLI is also `python -m aiwaf_telemetry`, and the Java one is
`java -jar aiwaf-telemetry-<version>.jar` (replace `<version>` with the jar you installed).

## What is sent

Each event has these fields:

- `schema_version`;
- a random `event_id`;
- the random `install_id` saved when the operator enabled telemetry, a stable UUID supplied through `AIWAF_TELEMETRY_INSTALL_ID`, or a new one for each process;
- a `timestamp` rounded down to the hour;
- `runtime`: language and version, AIWAF version, telemetry version, framework and version, AIWAF mode (`block` or `monitor`), storage backend (a fixed category), OS (`linux`, `darwin`, `windows` or `other`) and CPU type.

Beyond those, each event type adds its own fields:

| Type | Fields |
| --- | --- |
| `crash` | `exception`: the exception's class, kept only for standard exceptions (`ValueError`, `TypeError`, `java.lang.*` and others) and AIWAF's own (`aiwaf.*`, `com.aiwaf.*`); anything else is `<external>`. `frames`: AIWAF's own stack frames as module, function and line. Runs of other frames collapse to one `<external>` frame. At most 64 frames, and each distinct crash at most once per process (20 at most). |
| `coverage` | `code`, one of `init_no_app`, `init_unsupported_framework`, `init_failed`, `manifest_failed`, `inputs_incomplete`, `setting_unsupported`, `native_fallback`; `reason`, a lowercase token such as `esm_app`, or null; `count`. |
| `init` | One `aiwaf init` or `aiwaf manifest` run: `command`, `outcome` (`ok` or `failed`), `failure` (the step: `usage`, `app_load_failed`, `no_app`, `framework_unknown`, `build_failed`, `audit_failed`, `empty_manifest`, `write_failed` or `error`), `route_count`, `incomplete_routes`, and `incomplete_reasons` from reason code to routes. |
| `rule_counts` | Daily totals: `period_start` (a UTC date), `mode` (`block` or `monitor`), `counts` from rule name to count, and `exemptions_added`. |
| `heartbeat` | At most once per UTC day per process, with only the `runtime` fields above. |

Events are posted as `{"schema_version": 1, "events": [...]}`, at most 100 per request:

- every 60 seconds;
- when 100 are waiting;
- when the process exits.

A failed send drops count, crash, coverage and heartbeat events. A failed batch containing `init`
gets one retry containing only its `init` events and their original event IDs. The queue holds at
most 1,000 events.

## What is never sent

These are never sent:

- requests, bodies or payloads, query strings, headers or cookies;
- IP addresses (not even hashed), URLs or paths, hostnames;
- exception messages, local variables or file paths outside AIWAF;
- environment variables other than an `AIWAF_TELEMETRY_INSTALL_ID` UUID you explicitly supply, or the values of settings.

This holds by construction. Every event passes through an allowlist before it is queued ([`shared/rules.json`](shared/rules.json)):

- unknown fields are dropped;
- each kept field must match a strict pattern, or it becomes null;
- an event whose required fields fail is dropped.

All three clients are tested against the same fixtures in [`shared/fixtures/`](shared/fixtures), so they keep and drop exactly the same things.

## Endpoint

By default events go to `https://bouvane.com/api/telemetry/v1/events`. `AIWAF_TELEMETRY_ENDPOINT` changes it, and must be `https`. Plain `http` is allowed only to `localhost`, `127.0.0.0/8` or `::1`, for testing. URLs with credentials are refused, and an endpoint that isn't allowed turns telemetry off.

The receiving side is the `telemetry` app in the bouvane site. It:

- accepts `POST` with `Content-Type: application/json` and answers `202` with how many events it accepted and rejected;
- checks each event against the same rules again before storing it;
- stores no client addresses, and uses them only as a keyed hash for rate limiting;
- deletes events after 180 days when its daily `manage.py prune_telemetry` job runs.

`python3 scripts/sync_shared.py --bouvane ../bouvane` keeps its copy of the rules and fixtures in step.

## Using it from AIWAF

AIWAF's `init` (Python, Node.js and Java) already uses it when it is installed:

- `ask_consent()` / `askConsent()` asks once, in a terminal and outside CI, if nothing has decided yet, and saves the answer;
- `report_init(...)` / `reportInit({...})` reports each run.

Other code should call it only if the package is installed:

```python
try:
    import aiwaf_telemetry
except ImportError:
    aiwaf_telemetry = None

if aiwaf_telemetry:
    aiwaf_telemetry.configure(aiwaf_version=__version__, framework="django", framework_version=django.get_version())
    aiwaf_telemetry.report_coverage("init_no_app", "no_export")
    aiwaf_telemetry.count_rule("sql_injection", mode="block")
    aiwaf_telemetry.report_exception(exc)
```

```javascript
let telemetry = null;
try { telemetry = require('aiwaf-telemetry'); } catch (_) {}
telemetry?.configure({ aiwafVersion: version, framework: 'express', packageRoot: __dirname });
telemetry?.reportCoverage('init_no_app', 'esm_app');
telemetry?.countRule('sql_injection', 1, 'block');
telemetry?.reportException(error);
```

```java
AiwafTelemetry.configure("1.4.0", "spring", springVersion);
AiwafTelemetry.reportCoverage("setting_unsupported", "aiwaf_geo_block");
AiwafTelemetry.countRule("sql_injection", "block");
AiwafTelemetry.reportException(error);
```

None of these functions throws. Each one returns at once when telemetry is off.

## Releasing

Each registry has its own workflow, started by pushing a tag that matches the package's version:

| Tag | Workflow | Publishes |
| --- | --- | --- |
| `python-v0.1.1` | `python-publish.yml` | PyPI, through trusted publishing (environment `pypi`) |
| `js-v0.1.1` | `npm-publish.yml` | npm, staged for approval through trusted publishing (environment `npm-publish`) |
| `java-v0.1.1` | `java-publish.yml` | Maven Central, signed with GPG (environment `maven-publish`) |

Before publishing, each workflow checks three things: that the shared rules are in step, that the tag matches the version, and that the package passes its tests. It then smoke-tests the built package in a clean environment.

One-time setup:

1. **GitHub:** in the repository's settings, create the environments `pypi`, `npm-publish` and `maven-publish`.
2. **PyPI:** add a pending trusted publisher for the project `aiwaf-telemetry`:
   - owner `aiwaf-project`;
   - repository `aiwaf_telemetry`;
   - workflow `python-publish.yml`;
   - environment `pypi`.
3. **npm:** add a trusted publisher for `aiwaf-telemetry`, with workflow `npm-publish.yml` and environment `npm-publish`. If npm only allows that once the package exists, publish 0.1.0 by hand first. After each tagged run, approve the staged version on npm.
4. **Maven Central:** in the `maven-publish` environment, add the secrets AIWAF's Java release uses: `GPG_PRIVATE_KEY`, `GPG_PASSPHRASE`, `CENTRAL_TOKEN_USERNAME` and `CENTRAL_TOKEN_PASSWORD`. The group `io.github.aiwaf-project` is already verified on Central for aiwaf-java, so use a token from that account.

`scripts/java_central_bundle.py` is AIWAF's own Central bundle script. It signs the pom and the three jars, adds checksums, verifies the bundle against the built files, and uploads it.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

## Development

`shared/rules.json` is the source of truth. After changing it, copy it into the three packages with `python3 scripts/sync_shared.py`. CI checks the copies with `--check`.

```bash
cd python && python -m pytest
cd node && npm test
cd java && mvn test
```
