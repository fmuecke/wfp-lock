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

inline constexpr GUID provider_key {
    0x9b2365a6, 0xf9b9, 0x49f9, {0xab, 0xdb, 0x19, 0x65, 0x79, 0xb1, 0x48, 0x1c}
};
inline constexpr GUID sublayer_key {
    0x42f667f1, 0x2945, 0x48bd, {0x81, 0x44, 0x0b, 0xd0, 0x21, 0xe6, 0x74, 0x31}
};

Result<void> ensure_infrastructure(HANDLE engine, const std::vector<std::byte>& object_descriptor);
Result<void> verify_infrastructure_properties(HANDLE engine);

// Returns true if any filter still references the provider or sublayer.
Result<bool> remove_unused_infrastructure(HANDLE engine);

} // namespace wfp_lock::detail
