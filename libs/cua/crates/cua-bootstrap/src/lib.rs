// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Versioned Windows guest bootstrap contract and native bootstrapper.

pub mod config;

pub use config::{
    ALIYUN_VMINIT_HEADER, CONFIG_VERSION, Config, ConfigError, DEFAULT_BOOT_TASK_NAME,
    DEFAULT_INSTALL_EXE_PATH, DEFAULT_LOG_FILE, DEFAULT_SPACESD_EXE_PATH, DEFAULT_STATE_DIR,
    ENVELOPE_BEGIN, ENVELOPE_END, MAX_ENVELOPE_JSON_BYTES, MAX_USER_DATA_BYTES,
    PROVIDER_ALIYUN_ECS, redact_url,
};
