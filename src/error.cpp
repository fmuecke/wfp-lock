// Copyright (C) 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-or-later
// Project: https://github.com/fmuecke/wfp-lock.git

#include "error.h"

#include <cwctype>
#include <memory>
#include <utility>

#include <windows.h>

namespace wfp_lock::detail
{

namespace
{

std::wstring system_message(DWORD code)
{
    wchar_t* buffer = nullptr;
    const DWORD length = FormatMessageW(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr,
        code,
        0,
        reinterpret_cast<wchar_t*>(&buffer),
        0,
        nullptr);
    std::unique_ptr<void, decltype(&LocalFree)> memory(buffer, LocalFree);
    if (!length)
    {
        return L"error " + std::to_wstring(code);
    }
    std::wstring text(buffer, length);
    while (!text.empty() && std::iswspace(text.back()))
    {
        text.pop_back();
    }
    return text;
}

} // namespace

Error error(ExitCode exit_code, std::uint32_t native_code, std::wstring message)
{
    return Error {exit_code, native_code, std::move(message)};
}

Error win32_error(ExitCode exit_code, std::uint32_t code, std::wstring_view operation)
{
    return error(exit_code,
        code,
        std::wstring(operation) + L": " + system_message(code) + L" (" + std::to_wstring(code) +
            L")");
}

} // namespace wfp_lock::detail
