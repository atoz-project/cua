# Timing a Windows BYOC launch

On a connected Aliyun account with a Static Relay, run the CLI in embedded
mode to see the current build's timings on stderr. Creating a VM incurs
charges. Set a TTL and remove the sandbox after testing.

```sh
CUA_LOG=warn,cua_byoc=info cua --embedded sb create windows --on aliyun-ecs --runtime native --name boot-test --ttl 1800
```

When using a daemon, set the log filter on the daemon and read its logs.
Group events by `machine`. Use elapsed times from the same clock for each
interval. Client and guest UTC timestamps may differ due to clock skew.

## Client measurements

| Stage | Interpretation |
| --- | --- |
| `pre_launch` | Elapsed time since the provider began handling create. Includes `prepare_provision_ms`, `prepare_join_ms`, and `bootstrap_mode` (`standard`, `prewarmed` or `ecs-v1`). |
| `run_instances_request`, `run_instances_response` | One ECS launch attempt per candidate zone. `network_ms` measures network preparation and `bootstrap_mode` records the selected Windows contract. Response `elapsed_ms` measures the API call, including internal retries. |
| `provision` | Duration of the cloud provision call, including network work, launch attempts, and the follow-up metadata request. |
| `static_relay_wait_start` | Start of the authenticated readiness check and its time budget. |
| `static_relay_first_observed_success`, `static_relay_wait_end` | First successful authenticated `GetCapabilities` or failed wait. Includes elapsed time, probe attempts, cloud liveness checks and outcome. Polling can observe success after the guest joins. |
| `create_complete` | Provider total on success or after rollback. `wait_online_ms` is present when provisioning succeeded. `rollback_ms` starts after evidence collection on readiness failure. |

A provider launch can fail during validation before it reaches these stages.
Avoid adding nested durations together. For example, the ECS request time
already contributes to `provision_ms`.

## Guest measurements

Read `C:\ProgramData\cua\logs\boot.log` inside the sandbox. The
`[cua-win-boot]` lines record UTC time. UserData lines also include
milliseconds since the PowerShell bootstrap started.

- `userdata start` and `wts compiled` separate guest initialization and C# compilation.
- `session probe start` gives the wait budget. `session probe done` gives the
  outcome, attempt count and elapsed time. Bare images probe once. Prewarmed
  images probe immediately, then sleep up to 500 ms between attempts for up to
  42 seconds. One attempt means the retry interval contributed no delay.
  A prewarmed desktop must be the local console, with matching Winlogon,
  local account, WTS and Explorer identities. A timeout or mismatch stops
  setup before staging credentials. The prewarmed script contains no
  password reset, AutoLogon configuration or reboot path.
- `starting cua-spacesd in the active desktop session` precedes task dispatch.
  The separate launcher writes `task start sid=…` just before running
  `cua-spacesd join`. This marker is best effort. Check the process start time
  if the log file was unavailable.

Static Relay creation and resume share the same retry policy. Failed probes
that take less than one second wait one second before retry. Slower failures
wait two seconds. The cloud state check runs on the first failure and then at
least eight seconds after the previous check finishes. It can overlap the
retry delay. During Aliyun Windows creation, both Static and Account Relay
defer the first observed `stopped` state, even after earlier checks returned
other states. This logs `alive_deferred` and continues probing. A second
observation fails the wait. Resume has no such grace period. Account Relay
keeps its own polling schedule.

## Accelerated ECS bootstrap (`ecs-v1`)

Use a standard Windows image if you need suspend and resume. Accelerated
instances consume a single handoff on first boot. Stopping one would leave
the handoff on disk without its running process, so Cua refuses to suspend
it or restart it after an external stop. Delete it and create a new instance.

For an accelerated deployment, select `--cloud-image-id ecs-v1:m-…` on create
or `--windows-image-id ecs-v1:m-…` as the connection default. Use
`prewarmed:m-…` for a baked Cua desktop with ordinary Vminit and
`standard:m-…` for a generic Windows image. A per-create selection overrides
the connection default. Cua checks the requested mode against the selected
image before dry run or provisioning. Only the raw ID goes to ECS.

An explicitly requested private (`ImageOwnerAlias=self`) Windows image tagged
with `cr-cua-bootstrap=ecs-v1`, `cr-status=accepted`, and
`cr-cold-boot-verified=true` (with optional `cr-cua-disk=standard` or
`system-only`) switches `bootstrap_mode` to `ecs-v1`. Bare IDs keep automatic
selection. A private self-owned image tagged `cr-scenario=cua` and
`cr-session-mode=prewarmed-autologon` without an accelerated capability
selects `prewarmed`. It must also be accepted and cold-boot verified.
Incomplete or contradictory metadata stops creation. A bare ID with no
scenario metadata selects `standard`. For a required mode always supply
the prefix, including after import. When
`cr-cua-disk=system-only` is set, `DescribeImages.DiskDeviceMappings` must
declare strictly one `system` disk (missing, unknown, or attached-disk layouts
fail closed).

For `prewarmed` and `ecs-v1`, leave the system disk size unset or request
exactly the image's `Size` in GiB. The selected image determines the size
used for preflight, the price estimate and instance creation. A missing size,
a different request or a size above the connection limit stops deployment.
For more space, select a desktop tested at the larger size. The guest
does not relocate Windows Recovery to resize the disk during startup.

Both prewarmed and accelerated launches require `--no-public-ip`, an
isolated single-sandbox VM and a finite TTL.

Accelerated launches use only the system disk on `RunInstances`, preserve a fresh
per-instance `RunInstances.Password` for the Deploy Account (never placed in
the accelerated config/UserData, persistent records, or logs), and deliver a
strict v1 `[powershell]` envelope rendered by `cua-bootstrap`. Redacted guest
milestones are recorded in `C:\ProgramData\cua\logs\bootstrap.log`.

See the [cold-start comparison procedure](../../../../../tests/e2e/aliyun-ecs-byoc/README.md#comparing-windows-cold-starts)
for fresh VM measurements, Windows event 6005 and cleanup.
