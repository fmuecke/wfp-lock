// Copyright (C) 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-or-later
// Project: https://github.com/fmuecke/wfp-lock.git

#include "wfp_object_access.h"

#include "account.h"
#include "wfp_infrastructure.h"

#include <cstring>
#include <memory>
#include <string>

#include <fwpmtypes.h>
#include <fwpmu.h>
#include <sddl.h>

namespace wfp_lock::detail
{

bool same_access_control_descriptor(PSECURITY_DESCRIPTOR actual, PSECURITY_DESCRIPTOR expected)
{
    if (!actual || !expected || !IsValidSecurityDescriptor(actual) ||
        !IsValidSecurityDescriptor(expected))
    {
        return false;
    }
    BOOL actual_present {};
    BOOL actual_defaulted {};
    PACL actual_dacl {};
    BOOL expected_present {};
    BOOL expected_defaulted {};
    PACL expected_dacl {};
    if (!GetSecurityDescriptorDacl(actual, &actual_present, &actual_dacl, &actual_defaulted) ||
        !GetSecurityDescriptorDacl(
            expected, &expected_present, &expected_dacl, &expected_defaulted) ||
        actual_present != expected_present || actual_defaulted != expected_defaulted ||
        !actual_dacl || !expected_dacl)
    {
        return false;
    }
    return actual_dacl->AclSize == expected_dacl->AclSize &&
           std::memcmp(actual_dacl, expected_dacl, actual_dacl->AclSize) == 0;
}

bool has_protected_dacl(PSECURITY_DESCRIPTOR descriptor)
{
    if (!descriptor || !IsValidSecurityDescriptor(descriptor))
    {
        return false;
    }
    SECURITY_DESCRIPTOR_CONTROL control {};
    DWORD revision {};
    return GetSecurityDescriptorControl(descriptor, &control, &revision) &&
           (control & SE_DACL_PROTECTED) != 0;
}

namespace
{

DWORD normalized_wfp_access_mask(DWORD mask)
{
    if ((mask & GENERIC_ALL) != 0)
    {
        mask = (mask & ~GENERIC_ALL) | FWPM_GENERIC_ALL;
    }
    if ((mask & GENERIC_READ) != 0)
    {
        mask = (mask & ~GENERIC_READ) | FWPM_GENERIC_READ;
    }
    return mask;
}

bool same_wfp_object_access_control_descriptor(
    PSECURITY_DESCRIPTOR actual, PSECURITY_DESCRIPTOR expected)
{
    if (!actual || !expected || !IsValidSecurityDescriptor(actual) ||
        !IsValidSecurityDescriptor(expected))
    {
        return false;
    }
    BOOL actual_present {};
    BOOL actual_defaulted {};
    PACL actual_dacl {};
    BOOL expected_present {};
    BOOL expected_defaulted {};
    PACL expected_dacl {};
    if (!GetSecurityDescriptorDacl(actual, &actual_present, &actual_dacl, &actual_defaulted) ||
        !GetSecurityDescriptorDacl(
            expected, &expected_present, &expected_dacl, &expected_defaulted) ||
        !actual_present || !expected_present || !actual_dacl || !expected_dacl)
    {
        return false;
    }

    std::vector<const ACCESS_ALLOWED_ACE*> expected_aces;
    for (DWORD index = 0; index < expected_dacl->AceCount; ++index)
    {
        void* entry {};
        if (!GetAce(expected_dacl, index, &entry))
        {
            return false;
        }
        const auto* header = static_cast<const ACE_HEADER*>(entry);
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE || (header->AceFlags & INHERITED_ACE) != 0)
        {
            return false;
        }
        expected_aces.push_back(static_cast<const ACCESS_ALLOWED_ACE*>(entry));
    }

    std::vector<const ACCESS_ALLOWED_ACE*> actual_aces;
    for (DWORD index = 0; index < actual_dacl->AceCount; ++index)
    {
        void* entry {};
        if (!GetAce(actual_dacl, index, &entry))
        {
            return false;
        }
        const auto* header = static_cast<const ACE_HEADER*>(entry);
        if ((header->AceFlags & INHERITED_ACE) != 0)
        {
            continue;
        }
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE)
        {
            return false;
        }
        actual_aces.push_back(static_cast<const ACCESS_ALLOWED_ACE*>(entry));
    }
    if (actual_aces.size() != expected_aces.size())
    {
        return false;
    }

    std::vector<bool> matched(actual_aces.size());
    for (const ACCESS_ALLOWED_ACE* expected_ace : expected_aces)
    {
        const PSID expected_sid =
            const_cast<PSID>(static_cast<const void*>(&expected_ace->SidStart));
        const DWORD expected_mask = normalized_wfp_access_mask(expected_ace->Mask);
        bool found {};
        for (std::size_t index = 0; index < actual_aces.size(); ++index)
        {
            const ACCESS_ALLOWED_ACE* actual_ace = actual_aces[index];
            const PSID actual_sid =
                const_cast<PSID>(static_cast<const void*>(&actual_ace->SidStart));
            if (!matched[index] && normalized_wfp_access_mask(actual_ace->Mask) == expected_mask &&
                EqualSid(actual_sid, expected_sid))
            {
                matched[index] = true;
                found = true;
                break;
            }
        }
        if (!found)
        {
            return false;
        }
    }
    return true;
}

std::wstring descriptor_dacl_sddl(PSECURITY_DESCRIPTOR descriptor)
{
    LPWSTR text {};
    if (!ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &text, nullptr))
    {
        return L"<unavailable>";
    }
    std::unique_ptr<void, decltype(&LocalFree)> memory(text, LocalFree);
    return text;
}

bool has_safe_shared_object_access(PSECURITY_DESCRIPTOR descriptor, PSID required_reader)
{
    if (!has_protected_dacl(descriptor))
    {
        return false;
    }
    BOOL present {};
    BOOL defaulted {};
    PACL dacl {};
    if (!GetSecurityDescriptorDacl(descriptor, &present, &dacl, &defaulted) || !present || !dacl)
    {
        return false;
    }
    SID_IDENTIFIER_AUTHORITY authority = SECURITY_NT_AUTHORITY;
    PSID system {};
    PSID administrators {};
    const BOOL system_created = AllocateAndInitializeSid(
        &authority, 1, SECURITY_LOCAL_SYSTEM_RID, 0, 0, 0, 0, 0, 0, 0, &system);
    const BOOL administrators_created = AllocateAndInitializeSid(&authority,
        2,
        SECURITY_BUILTIN_DOMAIN_RID,
        DOMAIN_ALIAS_RID_ADMINS,
        0,
        0,
        0,
        0,
        0,
        0,
        &administrators);
    if (!system_created || !administrators_created)
    {
        if (system_created)
        {
            FreeSid(system);
        }
        if (administrators_created)
        {
            FreeSid(administrators);
        }
        return false;
    }
    bool system_found {};
    bool administrators_found {};
    bool reader_found {};
    bool valid = true;
    for (DWORD index = 0; valid && index < dacl->AceCount; ++index)
    {
        void* entry {};
        if (!GetAce(dacl, index, &entry))
        {
            valid = false;
            break;
        }
        const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(entry);
        if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE || ace->Header.AceFlags != 0)
        {
            valid = false;
            break;
        }
        const PSID sid = const_cast<PSID>(static_cast<const void*>(&ace->SidStart));
        const DWORD mask = normalized_wfp_access_mask(ace->Mask);
        if (EqualSid(sid, system))
        {
            valid = !system_found && mask == FWPM_GENERIC_ALL;
            system_found = true;
        }
        else if (EqualSid(sid, administrators))
        {
            valid = !administrators_found && mask == FWPM_GENERIC_ALL;
            administrators_found = true;
        }
        else
        {
            valid = mask == FWPM_GENERIC_READ;
            if (EqualSid(sid, required_reader))
            {
                valid = valid && !reader_found;
                reader_found = true;
            }
        }
    }
    FreeSid(system);
    FreeSid(administrators);
    return valid && system_found && administrators_found && reader_found;
}

} // namespace

Result<std::vector<std::byte>> wfp_object_descriptor(PSID legacy_reader)
{
    std::wstring sddl(administrative_wfp_object_dacl_sddl);
    if (legacy_reader)
    {
        auto text = sid_string(legacy_reader);
        if (!text)
        {
            return std::unexpected(text.error());
        }
        sddl += L"(A;;GR;;;" + *text + L")";
    }
    else
    {
        static_assert((FWPM_ACTRL_READ | READ_CONTROL) == 0x20080);
        sddl += L"(A;;0x20080;;;WD)";
    }
    PSECURITY_DESCRIPTOR descriptor {};
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr))
    {
        return std::unexpected(
            win32_error(ExitCode::wfp, GetLastError(), L"Build WFP object access control"));
    }
    std::unique_ptr<void, decltype(&LocalFree)> memory(descriptor, LocalFree);
    const DWORD size = GetSecurityDescriptorLength(descriptor);
    std::vector<std::byte> result(size);
    std::memcpy(result.data(), descriptor, size);
    return result;
}

Result<void> verify_provider_access(
    HANDLE engine, PSECURITY_DESCRIPTOR expected, PSID legacy_reader)
{
    PSECURITY_DESCRIPTOR actual {};
    const DWORD code = FwpmProviderGetSecurityInfoByKey0(engine,
        &provider_key,
        DACL_SECURITY_INFORMATION,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        &actual);
    if (code != ERROR_SUCCESS)
    {
        return std::unexpected(
            win32_error(ExitCode::verification, code, L"Read wfp-lock provider access control"));
    }
    const bool matches = same_wfp_object_access_control_descriptor(actual, expected) ||
                         has_safe_shared_object_access(actual, legacy_reader);
    const std::wstring actual_sddl = matches ? L"" : descriptor_dacl_sddl(actual);
    FwpmFreeMemory0(reinterpret_cast<void**>(&actual));
    if (!matches)
    {
        return std::unexpected(error(ExitCode::verification,
            ERROR_INVALID_DATA,
            L"wfp-lock provider access control does not match: " + actual_sddl));
    }
    return {};
}

Result<void> verify_sublayer_access(
    HANDLE engine, PSECURITY_DESCRIPTOR expected, PSID legacy_reader)
{
    PSECURITY_DESCRIPTOR actual {};
    const DWORD code = FwpmSubLayerGetSecurityInfoByKey0(engine,
        &sublayer_key,
        DACL_SECURITY_INFORMATION,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        &actual);
    if (code != ERROR_SUCCESS)
    {
        return std::unexpected(
            win32_error(ExitCode::verification, code, L"Read wfp-lock sublayer access control"));
    }
    const bool matches = same_wfp_object_access_control_descriptor(actual, expected) ||
                         has_safe_shared_object_access(actual, legacy_reader);
    FwpmFreeMemory0(reinterpret_cast<void**>(&actual));
    if (!matches)
    {
        return std::unexpected(error(ExitCode::verification,
            ERROR_INVALID_DATA,
            L"wfp-lock sublayer access control does not match"));
    }
    return {};
}

Result<void> verify_filter_access(
    HANDLE engine, const GUID& key, PSECURITY_DESCRIPTOR expected, PSECURITY_DESCRIPTOR legacy)
{
    PSECURITY_DESCRIPTOR actual {};
    const DWORD code = FwpmFilterGetSecurityInfoByKey0(
        engine, &key, DACL_SECURITY_INFORMATION, nullptr, nullptr, nullptr, nullptr, &actual);
    if (code != ERROR_SUCCESS)
    {
        return std::unexpected(
            win32_error(ExitCode::verification, code, L"Read wfp-lock filter access control"));
    }
    const bool matches = same_wfp_object_access_control_descriptor(actual, expected) ||
                         same_wfp_object_access_control_descriptor(actual, legacy);
    FwpmFreeMemory0(reinterpret_cast<void**>(&actual));
    if (!matches)
    {
        return std::unexpected(error(ExitCode::verification,
            ERROR_INVALID_DATA,
            L"wfp-lock filter access control does not match"));
    }
    return {};
}

} // namespace wfp_lock::detail
