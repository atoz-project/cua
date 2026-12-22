# Alibaba Cloud ECS (`aliyun-ecs`) BYOC E2E Test Suite

Opaque-box, requirement-driven 4-tier E2E test suite plus opt-in live ECS smoke verification for the `aliyun-ecs` BYOC provider and per-connection self-hosted relay.

## Canonical Vocabulary

- **Provider Location**: `aliyun-ecs` (reserving `aliyun-sandbox` / `aliyun-agent-sandbox` for future managed services per ADR-0001).
- **Cloud Image ID**: Vendor OS image ID (`m-xxx` or official OS image ID).
- **Sandbox Image**: Cua workload family (`linux`, `linux-slim`, `windows`).
- **Direct VM Sandbox**: Single-sandbox VM running `cua-spacesd` directly on the guest OS (`--runtime native`, ADR-0002).
- **Docker-on-VM Sandbox**: Single-sandbox Linux VM running Docker to host one container (`--runtime docker`).
- **Account Relay Mode**: User account authentication with `cmt_` machine tokens, JWKS, and enrolled device sessions (ADR-0003).
- **Static Relay Mode**: Shared registration `relay_token` and per-sandbox `env_token` bearer authentication with zero `cua auth login` (ADR-0003).

## Lanes

| Lane | Gate / Requirements | Scope |
|---|---|---|
| `baseline` | None (hermetic) | Feature 1 (`#2`) auth, `cloud test/connect/status/disconnect`, live-guard, and `test_runner.py` |
| `hermetic` | None (hermetic) | All 96 Tiers 1–4 scenarios across Features F1–F8 (`AliyunConnectProxy` + `FakeAliyun` + `FakeRelay` + `FakeMirror`) |
| `live` | `--profile <name>` + `CUA_E2E_ALIYUN_LIVE=1` | Real Alibaba Cloud ECS smoke test (`#9`) + post-teardown `aliyun` CLI resource leak check |

## Environment Variables

- `CUA_BIN`: Optional path to prebuilt `cua` binary (otherwise `run.py` builds `libs/cua` with `-p cua-cli --features byoc --bin cua`).
- `CUA_E2E_ALIYUN_LIVE=1`: Explicit opt-in required for `live_ecs_smoke`.
- `CUA_E2E_ALIYUN_PROFILE`: Default `aliyun` CLI AK-mode profile for `--lanes live` (e.g. `oauth` or `webhook_manager`).
- `CUA_E2E_ALIYUN_REGION`: Region for `--lanes live` (default `cn-hangzhou`).
- `CUA_E2E_RUN`: Unique per-run tag prefix for live leak detection.

## Commands

```bash
# Runner unit tests
python3 -m unittest tests/e2e/aliyun-ecs-byoc/test_runner.py

# Opt-in live Windows desktop probe unit tests (hermetic, no live sandbox)
python3 -m unittest tests/e2e/aliyun-ecs-byoc/test_desktop_probe.py

# Include real Pillow PNG validation tests using the isolated probe-only dependency
uv run --with pillow python -m unittest tests/e2e/aliyun-ecs-byoc/test_desktop_probe.py

# Baseline lane (Feature 1 / #2 checks + runner tests)
python3 tests/e2e/aliyun-ecs-byoc/run.py --lanes baseline --strict

# Full hermetic 4-tier suite (96 scenarios)
python3 tests/e2e/aliyun-ecs-byoc/run.py --lanes hermetic --strict

# Single tier
python3 tests/e2e/aliyun-ecs-byoc/run.py --lanes hermetic --tier 1 --strict

# Opt-in live Alibaba Cloud ECS smoke test + post-teardown leak check
python3 tests/e2e/aliyun-ecs-byoc/run.py --lanes live --profile oauth --region cn-hangzhou
```

## Comparing Windows cold starts

A live comparison incurs ECS charges. Use a separate temporary Cua home for each
build and the same region, zone, instance type, image, disk size, network and
Static Relay. Use a fresh VM for each measurement. Keep the test relay token
on stdin when connecting the cloud. Set a finite TTL as a cleanup backstop.

1. Build each revision with `cargo build --locked -p cua-cli --features byoc --bin cua`
   from `libs/cua`. Use the resulting binary with `--embedded` so an existing
   daemon cannot run a different revision.
2. After connecting, time `sb create windows --on aliyun-ecs --runtime native`
   with a unique name. Keep connection setup and the first `sb exec` outside
   the timer. Record the revision, elapsed time and the UTC times of
   `resource_recorded`, `resource_created` and `resource_confirmed` from
   `<cua home>/cloud/audit.jsonl` for this instance.
3. Use `sb exec` to verify that Explorer and `cua-spacesd` share the expected
   interactive session and user. On a prewarmed image, check for exactly one
   System event 6005 since launch and the reuse and preinstalled binary markers
   in `C:\ProgramData\cua\logs\boot.log`. Event 6005 marks the event log service
   starting. It does not timestamp the first probe.
4. Remove the named sandbox and disconnect the isolated test connection with
   `--delete`. Query ECS for instances and security groups tagged with the
   test home's `cua-owner` to verify cleanup, including on failure.

Compare guest and client durations separately to avoid clock skew. Report the
sample count and the number of WTS attempts. First-probe hits do not exercise
the retry interval. One pair of launches cannot establish a typical speedup.

## Opt-in live Windows desktop probe (`desktop_probe.py`)

`desktop_probe.py` measures **T2** (first valid interactive desktop screenshot)
and **T3** (first verified UI input readback through the Cua Driver) against an
existing, caller-owned isolated Windows Direct VM Sandbox using the `cua` CLI
(`--embedded`, `--no-record`). It does not create cloud resources or manage
credentials.

### What it verifies

- **Target and home isolation**: requires an explicit isolated `CUA_HOME` (never
  default `~/.cua` or a home with `host_consented`), scrubs daemon/host env
  vars, rejects `host`/`url`/flag-like target names, and verifies `cua do switch`
  before sending any input.
- **T2 (console desktop validity + non-blank PNG)**: checks via `sb exec` that
  the interactive session matches the active console session (Session 1 by
  default), runs as the expected user with `explorer` and `cua-spacesd` on the
  `Default` input desktop, and has no blocking setup, OOBE, privacy-consent,
  lock, or UAC UI (`WWAHost`, `CloudExperienceHost`, `LogonUI`, `LockApp`,
  `UserOOBEBroker`, `OOBEHost`, `FirstLogonAnim`, `consent`) holding the
  foreground or an uncloaked visible window. Never clicks setup or consent
  controls; fails closed if blocked. Captures a screenshot to an ephemeral temp
  file, verifies PNG integrity and color diversity, and deletes the file
  immediately.
- **T3 (foreground-confirmed input readback)**: spawns a temporary WinForms
  `TextBox` in Session 1 via concurrent `sb exec`, confirms the native
  `GetForegroundWindow` handle matches the form before injecting 12 unique
  decimal digits exclusively via `cua --embedded do --no-record type` (no Enter,
  never pre-seeded in guest scripts or clipboard), verifies exact UI readback
  and form closure, and returns `t2_seconds` / `t3_seconds` relative to the
  caller's original `time.monotonic()` start including retries, plus sanitized
  failure counts only.

### Dependencies

Uses Python 3.12+ standard library plus **Pillow (`PIL`) as an isolated
probe-only dependency** for PNG integrity and color-diversity validation. If
Pillow is missing, `desktop_probe.py` fails immediately before running any
`cua` CLI command with a `missing_pillow` error explaining how to run it via
`uv run --with pillow ...` or install `pillow` into the probe environment.

### Usage

Python API (callable directly from a caller's T1/T2/T3 timer):

```python
import time
from desktop_probe import probe

t0 = time.monotonic()
# ... caller creates isolated Windows Direct VM Sandbox ...
result = probe(
    "/path/to/cua",
    "win-trial-01",
    t0,
    cua_home="/path/to/isolated-cua-home",
)
print(result.to_dict())
```

Opt-in CLI (requires `--live` or `CUA_E2E_DESKTOP_PROBE_LIVE=1`):

```bash
CUA_E2E_DESKTOP_PROBE_LIVE=1 uv run --with pillow python \
  tests/e2e/aliyun-ecs-byoc/desktop_probe.py \
  --live \
  --binary /path/to/cua \
  --sandbox win-trial-01 \
  --cua-home /path/to/isolated-cua-home \
  --started-monotonic 12345.67
```
