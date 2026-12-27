// Copyright (C) 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-or-later
// Project: https://github.com/fmuecke/wfp-lock.git

#pragma once

#include "endpoint.h"
#include "error.h"

#include <string_view>

namespace wfp_lock::detail
{

enum class Change
{
    allow,
    revoke,
};

Result<void> apply_command(std::wstring_view user, const AllowSet& allowed);
Result<void> verify_command(std::wstring_view user, const AllowSet& allowed);
Result<void> change_command(std::wstring_view user, const AllowSet& endpoints, Change change);
Result<void> remove_command(std::wstring_view user);
Result<void> list_command(std::wstring_view user);

} // namespace wfp_lock::detail
