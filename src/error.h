// Copyright (C) 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-or-later
// Project: https://github.com/fmuecke/wfp-lock.git

#pragma once

#include "wfp_lock.h"

#include <cstdint>
#include <expected>
#include <string>
#include <string_view>

namespace wfp_lock::detail
{

struct Error
{
    ExitCode exit_code;
    std::uint32_t native_code;
    std::wstring message;
};

template <typename T> using Result = std::expected<T, Error>;

Error error(ExitCode exit_code, std::uint32_t native_code, std::wstring message);
Error win32_error(ExitCode exit_code, std::uint32_t code, std::wstring_view operation);

} // namespace wfp_lock::detail
