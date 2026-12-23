// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Windows Task Scheduler 2.0 XML builders (zero PowerShell, zero CIM/WMI).
//!
//! All scheduled tasks invoke `C:\Program Files\Cua\bootstrap\cua-bootstrap.exe`
//! directly with fixed non-secret subcommand arguments.

use crate::session::VerifiedSession;

/// Interactive session task that runs `cua-bootstrap.exe launch-spacesd`.
pub const TASK_SPACESD: &str = "cua-spacesd";

/// `SYSTEM` Event-ID-24 task that runs `cua-bootstrap.exe tscon-recover`.
pub const TASK_TSCON_RECOVER: &str = "cua-tscon-recover";

/// `SYSTEM` periodic TTL enforcement task that runs `cua-bootstrap.exe expire-check`.
pub const TASK_EXPIRE: &str = "cua-expire";

/// `SYSTEM` boot task pre-installed on accelerated ECS images.
pub const TASK_BOOTSTRAP: &str = "cua-bootstrap";

const TASK_XMLNS: &str = "http://schemas.microsoft.com/windows/2004/02/mit/task";
const LSM_CHANNEL: &str = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational";

/// Escapes XML text content safely.
pub fn xml_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// Encodes XML text as UTF-16LE with BOM (`0xFF 0xFE`), matching native
/// `schtasks.exe /Create /XML` expectations across all Windows locales.
pub fn encode_utf16le_bom(xml: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + xml.len() * 2);
    out.extend_from_slice(&[0xFF, 0xFE]);
    for unit in xml.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

/// Formats UTC unix seconds as `YYYY-MM-DDTHH:MM:SSZ` without extra crates.
pub fn format_utc_iso8601(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let min = (secs_of_day % 3_600) / 60;
    let sec = secs_of_day % 60;

    // Howard Hinnant's civil_from_days algorithm (exact proleptic Gregorian).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Builds Task Scheduler 2.0 XML for `cua-spacesd` running interactively as
/// the verified Session Account (`LogonType=InteractiveToken`, `HighestAvailable`).
///
/// Intentionally carries NO recurring `<LogonTrigger>` so an expired, rejected,
/// or already-consumed handoff can never be re-dispatched on future logons;
/// execution is triggered solely on demand by the bootstrap coordinator.
pub fn spacesd_task_xml(bootstrap_exe: &str, session: &VerifiedSession) -> String {
    let cmd = xml_escape(bootstrap_exe);
    let principal_sid = xml_escape(&session.user_sid);
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="{TASK_XMLNS}">
  <Triggers />
  <Principals>
    <Principal id="Author">
      <UserId>{principal_sid}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>true</Hidden>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{cmd}</Command>
      <Arguments>launch-spacesd</Arguments>
    </Exec>
  </Actions>
</Task>
"#
    )
}

/// Builds Task Scheduler 2.0 XML for `cua-tscon-recover` (`SYSTEM`, triggered by
/// TerminalServices LocalSessionManager Event ID 24).
pub fn tscon_recover_task_xml(bootstrap_exe: &str) -> String {
    let cmd = xml_escape(bootstrap_exe);
    let query = format!(
        "<QueryList><Query Id='0' Path='{LSM_CHANNEL}'><Select Path='{LSM_CHANNEL}'>*[System[(EventID=24)]]</Select></Query></QueryList>"
    );
    let subscription = xml_escape(&query);
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="{TASK_XMLNS}">
  <Triggers>
    <EventTrigger>
      <Enabled>true</Enabled>
      <Subscription>{subscription}</Subscription>
    </EventTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>Queue</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>true</Hidden>
    <ExecutionTimeLimit>PT5M</ExecutionTimeLimit>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{cmd}</Command>
      <Arguments>tscon-recover</Arguments>
    </Exec>
  </Actions>
</Task>
"#
    )
}

/// Builds Task Scheduler 2.0 XML for `cua-expire` (`SYSTEM`, every 2 minutes).
pub fn expire_task_xml(bootstrap_exe: &str, start_boundary_utc: &str) -> String {
    let cmd = xml_escape(bootstrap_exe);
    let boundary = xml_escape(start_boundary_utc);
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="{TASK_XMLNS}">
  <Triggers>
    <BootTrigger>
      <Repetition>
        <Interval>PT2M</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
      <Enabled>true</Enabled>
    </BootTrigger>
    <TimeTrigger>
      <Repetition>
        <Interval>PT2M</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
      <StartBoundary>{boundary}</StartBoundary>
      <Enabled>true</Enabled>
    </TimeTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>true</Hidden>
    <ExecutionTimeLimit>PT5M</ExecutionTimeLimit>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{cmd}</Command>
      <Arguments>expire-check</Arguments>
    </Exec>
  </Actions>
</Task>
"#
    )
}
