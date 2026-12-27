// Copyright (C) 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-or-later
// Project: https://github.com/fmuecke/wfp-lock.git

#include "wfp_object_access.h"

#include <fwpmtypes.h>
#include <fwpmu.h>

namespace wfp_lock::detail
{

namespace
{

bool has_explicit_access_ace(PACL dacl, PSID sid, DWORD mask)
{
    for (DWORD index = 0; index < dacl->AceCount; ++index)
    {
        void* entry {};
        if (!GetAce(dacl, index, &entry))
        {
            return false;
        }
        const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(entry);
        if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE || ace->Header.AceFlags != 0)
        {
            continue;
        }
        const PSID ace_sid = const_cast<PSID>(static_cast<const void*>(&ace->SidStart));
        if (ace->Mask == mask && EqualSid(ace_sid, sid))
        {
            return true;
        }
    }
    return false;
}

} // namespace

Result<void> grant_filter_enumeration(HANDLE engine)
{
    alignas(SID) std::byte everyone[SECURITY_MAX_SID_SIZE] {};
    DWORD sid_size = sizeof(everyone);
    if (!CreateWellKnownSid(WinWorldSid, nullptr, everyone, &sid_size))
    {
        return std::unexpected(win32_error(ExitCode::wfp, GetLastError(), L"Create Everyone SID"));
    }
    PSECURITY_DESCRIPTOR descriptor {};
    const DWORD read = FwpmFilterGetSecurityInfoByKey0(engine,
        nullptr,
        DACL_SECURITY_INFORMATION,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        &descriptor);
    if (read != ERROR_SUCCESS)
    {
        return std::unexpected(
            win32_error(ExitCode::wfp, read, L"Read WFP filter-container access control"));
    }
    BOOL present {};
    BOOL defaulted {};
    PACL existing {};
    if (!GetSecurityDescriptorDacl(descriptor, &present, &existing, &defaulted) || !present ||
        !existing)
    {
        FwpmFreeMemory0(reinterpret_cast<void**>(&descriptor));
        return std::unexpected(
            error(ExitCode::wfp, ERROR_INVALID_DATA, L"WFP filter container has no DACL"));
    }
    if (has_explicit_access_ace(existing, everyone, FWPM_ACTRL_ENUM))
    {
        FwpmFreeMemory0(reinterpret_cast<void**>(&descriptor));
        return {};
    }
    const DWORD addition = sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + sid_size;
    std::vector<std::byte> storage(existing->AclSize + addition);
    auto* replacement = reinterpret_cast<PACL>(storage.data());
    if (!InitializeAcl(replacement, static_cast<DWORD>(storage.size()), existing->AclRevision))
    {
        const DWORD code = GetLastError();
        FwpmFreeMemory0(reinterpret_cast<void**>(&descriptor));
        return std::unexpected(
            win32_error(ExitCode::wfp, code, L"Create WFP filter-container DACL"));
    }
    for (DWORD index = 0; index < existing->AceCount; ++index)
    {
        void* entry {};
        if (!GetAce(existing, index, &entry) || !AddAce(replacement,
                                                    replacement->AclRevision,
                                                    MAXDWORD,
                                                    entry,
                                                    static_cast<PACE_HEADER>(entry)->AceSize))
        {
            const DWORD code = GetLastError();
            FwpmFreeMemory0(reinterpret_cast<void**>(&descriptor));
            return std::unexpected(
                win32_error(ExitCode::wfp, code, L"Copy WFP filter-container access control"));
        }
    }
    if (!AddAccessAllowedAceEx(replacement, replacement->AclRevision, 0, FWPM_ACTRL_ENUM, everyone))
    {
        const DWORD code = GetLastError();
        FwpmFreeMemory0(reinterpret_cast<void**>(&descriptor));
        return std::unexpected(win32_error(ExitCode::wfp, code, L"Grant WFP filter enumeration"));
    }
    const DWORD write = FwpmFilterSetSecurityInfoByKey0(
        engine, nullptr, DACL_SECURITY_INFORMATION, nullptr, nullptr, replacement, nullptr);
    FwpmFreeMemory0(reinterpret_cast<void**>(&descriptor));
    if (write != ERROR_SUCCESS)
    {
        return std::unexpected(win32_error(ExitCode::wfp, write, L"Grant WFP filter enumeration"));
    }
    return {};
}

Result<void> remove_legacy_filter_enumeration(HANDLE engine, PSID user)
{
    // The Everyone ACE is shared by all policies and remains after removal.
    if (IsWellKnownSid(user, WinWorldSid))
    {
        return {};
    }
    PSECURITY_DESCRIPTOR descriptor {};
    const DWORD read = FwpmFilterGetSecurityInfoByKey0(engine,
        nullptr,
        DACL_SECURITY_INFORMATION,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        &descriptor);
    if (read != ERROR_SUCCESS)
    {
        return std::unexpected(
            win32_error(ExitCode::wfp, read, L"Read WFP filter-container access control"));
    }
    BOOL present {};
    BOOL defaulted {};
    PACL existing {};
    if (!GetSecurityDescriptorDacl(descriptor, &present, &existing, &defaulted) || !present ||
        !existing)
    {
        FwpmFreeMemory0(reinterpret_cast<void**>(&descriptor));
        return std::unexpected(
            error(ExitCode::wfp, ERROR_INVALID_DATA, L"WFP filter container has no DACL"));
    }
    if (!has_explicit_access_ace(existing, user, FWPM_ACTRL_ENUM))
    {
        FwpmFreeMemory0(reinterpret_cast<void**>(&descriptor));
        return {};
    }
    std::vector<std::byte> storage(existing->AclSize);
    auto* replacement = reinterpret_cast<PACL>(storage.data());
    if (!InitializeAcl(replacement, static_cast<DWORD>(storage.size()), existing->AclRevision))
    {
        const DWORD code = GetLastError();
        FwpmFreeMemory0(reinterpret_cast<void**>(&descriptor));
        return std::unexpected(
            win32_error(ExitCode::wfp, code, L"Create WFP filter-container DACL"));
    }
    for (DWORD index = 0; index < existing->AceCount; ++index)
    {
        void* entry {};
        if (!GetAce(existing, index, &entry))
        {
            const DWORD code = GetLastError();
            FwpmFreeMemory0(reinterpret_cast<void**>(&descriptor));
            return std::unexpected(
                win32_error(ExitCode::wfp, code, L"Read WFP filter-container access control"));
        }
        const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(entry);
        const PSID ace_sid = const_cast<PSID>(static_cast<const void*>(&ace->SidStart));
        if (ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && ace->Header.AceFlags == 0 &&
            ace->Mask == FWPM_ACTRL_ENUM && EqualSid(ace_sid, user))
        {
            continue;
        }
        if (!AddAce(replacement,
                replacement->AclRevision,
                MAXDWORD,
                entry,
                static_cast<PACE_HEADER>(entry)->AceSize))
        {
            const DWORD code = GetLastError();
            FwpmFreeMemory0(reinterpret_cast<void**>(&descriptor));
            return std::unexpected(
                win32_error(ExitCode::wfp, code, L"Copy WFP filter-container access control"));
        }
    }
    const DWORD write = FwpmFilterSetSecurityInfoByKey0(
        engine, nullptr, DACL_SECURITY_INFORMATION, nullptr, nullptr, replacement, nullptr);
    FwpmFreeMemory0(reinterpret_cast<void**>(&descriptor));
    if (write != ERROR_SUCCESS)
    {
        return std::unexpected(win32_error(ExitCode::wfp, write, L"Remove WFP filter enumeration"));
    }
    return {};
}

} // namespace wfp_lock::detail
