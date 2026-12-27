// Copyright (C) 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-or-later
// Project: https://github.com/fmuecke/wfp-lock.git

#pragma once

#include "error.h"

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

#include <windows.h>

namespace wfp_lock::detail
{

Result<void> require_elevation();
Result<std::vector<std::byte>> resolve_account_sid(std::wstring_view account);
Result<std::vector<std::byte>> current_user_sid();
Result<std::wstring> sid_string(PSID sid);
Result<std::wstring> account_display_name(PSID sid);

} // namespace wfp_lock::detail
