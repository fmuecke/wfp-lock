// Copyright (C) 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-or-later
// Project: https://github.com/fmuecke/wfp-lock.git

#include "wfp_engine.h"

namespace wfp_lock::detail
{

Result<Engine> open_engine(ExitCode exit_code)
{
    Engine engine;
    const DWORD code = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &engine.value);
    if (code != ERROR_SUCCESS)
    {
        return std::unexpected(win32_error(exit_code, code, L"Open WFP engine"));
    }
    return engine;
}

Result<void> enumerate_filters(
    HANDLE engine, const std::function<Result<void>(const FWPM_FILTER0&)>& visitor)
{
    HANDLE enumeration {};
    DWORD code = FwpmFilterCreateEnumHandle0(engine, nullptr, &enumeration);
    if (code == FWP_E_NEVER_MATCH)
    {
        return {};
    }
    if (code != ERROR_SUCCESS)
    {
        return std::unexpected(win32_error(ExitCode::wfp, code, L"Create WFP filter enumeration"));
    }
    const auto close = [&] { FwpmFilterDestroyEnumHandle0(engine, enumeration); };
    for (;;)
    {
        FWPM_FILTER0** filters {};
        UINT32 count {};
        code = FwpmFilterEnum0(engine, enumeration, 64, &filters, &count);
        if (code != ERROR_SUCCESS)
        {
            close();
            return std::unexpected(win32_error(ExitCode::wfp, code, L"Enumerate WFP filters"));
        }
        for (UINT32 index = 0; index < count; ++index)
        {
            auto result = visitor(*filters[index]);
            if (!result)
            {
                FwpmFreeMemory0(reinterpret_cast<void**>(&filters));
                close();
                return std::unexpected(result.error());
            }
        }
        FwpmFreeMemory0(reinterpret_cast<void**>(&filters));
        if (count == 0)
        {
            break;
        }
    }
    close();
    return {};
}

} // namespace wfp_lock::detail
