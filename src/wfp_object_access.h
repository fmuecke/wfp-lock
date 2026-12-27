// Copyright (C) 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-or-later
// Project: https://github.com/fmuecke/wfp-lock.git

#pragma once

#include "error.h"

#include <cstddef>
#include <vector>

#include <windows.h>

namespace wfp_lock::detail
{

// P protects policy objects from inherited engine ACEs. Only SYSTEM and
// Administrators receive full control.
inline constexpr wchar_t administrative_wfp_object_dacl_sddl[] = L"D:P(A;;GA;;;SY)(A;;GA;;;BA)";

bool same_access_control_descriptor(PSECURITY_DESCRIPTOR actual, PSECURITY_DESCRIPTOR expected);

bool has_protected_dacl(PSECURITY_DESCRIPTOR descriptor);

Result<std::vector<std::byte>> wfp_object_descriptor(PSID legacy_reader = nullptr);

Result<void> verify_provider_access(
    HANDLE engine, PSECURITY_DESCRIPTOR expected, PSID legacy_reader);
Result<void> verify_sublayer_access(
    HANDLE engine, PSECURITY_DESCRIPTOR expected, PSID legacy_reader);
Result<void> verify_filter_access(
    HANDLE engine, const GUID& key, PSECURITY_DESCRIPTOR expected, PSECURITY_DESCRIPTOR legacy);

Result<void> grant_filter_enumeration(HANDLE engine);
Result<void> remove_legacy_filter_enumeration(HANDLE engine, PSID user);

} // namespace wfp_lock::detail
