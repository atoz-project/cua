// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Platform-native OS adapters (Windows native APIs; non-Windows fallback stubs
//! for library compilation and Linux tests).

#[cfg(windows)]
pub mod win;

#[cfg(not(windows))]
pub mod stub;
