// Copyright (C) 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-or-later
// Project: https://github.com/fmuecke/wfp-lock.git

#include "wfp_infrastructure.h"

#include "wfp_engine.h"

#include <cstdint>
#include <string>

namespace wfp_lock::detail
{

namespace
{

constexpr std::uint16_t sublayer_weight = 0x8000;

Result<PACL> wfp_object_dacl(const std::vector<std::byte>& descriptor)
{
    if (descriptor.empty())
    {
        return std::unexpected(
            error(ExitCode::wfp, ERROR_INVALID_DATA, L"WFP object access control is empty"));
    }
    BOOL present {};
    BOOL defaulted {};
    PACL dacl {};
    const auto security_descriptor =
        reinterpret_cast<PSECURITY_DESCRIPTOR>(const_cast<std::byte*>(descriptor.data()));
    if (!GetSecurityDescriptorDacl(security_descriptor, &present, &dacl, &defaulted) || !present ||
        !dacl)
    {
        return std::unexpected(
            error(ExitCode::wfp, ERROR_INVALID_DATA, L"WFP object access control has no DACL"));
    }
    return dacl;
}

bool has_expected_provider_properties(const FWPM_PROVIDER0& provider)
{
    return provider.flags == FWPM_PROVIDER_FLAG_PERSISTENT;
}

bool has_expected_sublayer_properties(const FWPM_SUBLAYER0& sublayer)
{
    return sublayer.flags == FWPM_SUBLAYER_FLAG_PERSISTENT && sublayer.providerKey &&
           IsEqualGUID(*sublayer.providerKey, provider_key) && sublayer.weight >= sublayer_weight;
}

Error unexpected_sublayer_properties(ExitCode exit_code, const FWPM_SUBLAYER0& sublayer)
{
    const bool persistent = sublayer.flags == FWPM_SUBLAYER_FLAG_PERSISTENT;
    const bool expected_provider =
        sublayer.providerKey && IsEqualGUID(*sublayer.providerKey, provider_key);
    const bool minimum_weight = sublayer.weight >= sublayer_weight;
    return error(exit_code,
        ERROR_INVALID_DATA,
        L"wfp-lock sublayer does not match the policy (persistent=" + std::to_wstring(persistent) +
            L", expected-provider=" + std::to_wstring(expected_provider) + L", minimum-weight=" +
            std::to_wstring(minimum_weight) + L", weight=" + std::to_wstring(sublayer.weight) +
            L")");
}

} // namespace

Result<void> ensure_infrastructure(HANDLE engine, const std::vector<std::byte>& object_descriptor)
{
    auto dacl = wfp_object_dacl(object_descriptor);
    if (!dacl)
    {
        return std::unexpected(dacl.error());
    }
    FWPM_PROVIDER0* provider {};
    DWORD code = FwpmProviderGetByKey0(engine, &provider_key, &provider);
    if (code == ERROR_SUCCESS)
    {
        const bool properties_match = has_expected_provider_properties(*provider);
        FwpmFreeMemory0(reinterpret_cast<void**>(&provider));
        if (!properties_match)
        {
            return std::unexpected(error(ExitCode::wfp,
                ERROR_INVALID_DATA,
                L"Existing wfp-lock provider does not match the policy"));
        }
        code = FwpmProviderSetSecurityInfoByKey0(
            engine, &provider_key, DACL_SECURITY_INFORMATION, nullptr, nullptr, *dacl, nullptr);
        if (code != ERROR_SUCCESS)
        {
            return std::unexpected(
                win32_error(ExitCode::wfp, code, L"Restore wfp-lock provider access control"));
        }
    }
    else if (code == FWP_E_PROVIDER_NOT_FOUND)
    {
        FWPM_PROVIDER0 new_provider {};
        new_provider.providerKey = provider_key;
        new_provider.displayData.name = const_cast<wchar_t*>(L"wfp-lock Provider");
        new_provider.displayData.description =
            const_cast<wchar_t*>(L"Persistent per-user outbound TCP allow lists");
        new_provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
        code = FwpmProviderAdd0(engine,
            &new_provider,
            reinterpret_cast<PSECURITY_DESCRIPTOR>(
                const_cast<std::byte*>(object_descriptor.data())));
        if (code != ERROR_SUCCESS)
        {
            return std::unexpected(win32_error(ExitCode::wfp, code, L"Add wfp-lock provider"));
        }
    }
    else
    {
        return std::unexpected(win32_error(ExitCode::wfp, code, L"Read wfp-lock provider"));
    }

    FWPM_SUBLAYER0* sublayer {};
    code = FwpmSubLayerGetByKey0(engine, &sublayer_key, &sublayer);
    if (code == ERROR_SUCCESS)
    {
        const bool properties_match = has_expected_sublayer_properties(*sublayer);
        if (!properties_match)
        {
            const Error mismatch = unexpected_sublayer_properties(ExitCode::wfp, *sublayer);
            FwpmFreeMemory0(reinterpret_cast<void**>(&sublayer));
            return std::unexpected(mismatch);
        }
        FwpmFreeMemory0(reinterpret_cast<void**>(&sublayer));
        code = FwpmSubLayerSetSecurityInfoByKey0(
            engine, &sublayer_key, DACL_SECURITY_INFORMATION, nullptr, nullptr, *dacl, nullptr);
        if (code != ERROR_SUCCESS)
        {
            return std::unexpected(
                win32_error(ExitCode::wfp, code, L"Restore wfp-lock sublayer access control"));
        }
        return {};
    }
    if (code != FWP_E_SUBLAYER_NOT_FOUND)
    {
        return std::unexpected(win32_error(ExitCode::wfp, code, L"Read wfp-lock sublayer"));
    }

    FWPM_SUBLAYER0 new_sublayer {};
    new_sublayer.subLayerKey = sublayer_key;
    new_sublayer.displayData.name = const_cast<wchar_t*>(L"wfp-lock Sublayer");
    new_sublayer.displayData.description =
        const_cast<wchar_t*>(L"Per-user TCP endpoint permits above default-deny blocks");
    new_sublayer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
    new_sublayer.providerKey = const_cast<GUID*>(&provider_key);
    new_sublayer.weight = sublayer_weight;
    code = FwpmSubLayerAdd0(engine,
        &new_sublayer,
        reinterpret_cast<PSECURITY_DESCRIPTOR>(const_cast<std::byte*>(object_descriptor.data())));
    if (code != ERROR_SUCCESS)
    {
        return std::unexpected(win32_error(ExitCode::wfp, code, L"Add wfp-lock sublayer"));
    }
    return {};
}

Result<void> verify_infrastructure_properties(HANDLE engine)
{
    FWPM_PROVIDER0* provider {};
    const DWORD provider_result = FwpmProviderGetByKey0(engine, &provider_key, &provider);
    if (provider_result != ERROR_SUCCESS)
    {
        return std::unexpected(
            win32_error(ExitCode::verification, provider_result, L"Read wfp-lock provider"));
    }
    const bool provider_properties_match = has_expected_provider_properties(*provider);
    FwpmFreeMemory0(reinterpret_cast<void**>(&provider));
    if (!provider_properties_match)
    {
        return std::unexpected(error(ExitCode::verification,
            ERROR_INVALID_DATA,
            L"wfp-lock provider does not match the policy"));
    }
    FWPM_SUBLAYER0* sublayer {};
    const DWORD sublayer_result = FwpmSubLayerGetByKey0(engine, &sublayer_key, &sublayer);
    if (sublayer_result != ERROR_SUCCESS)
    {
        return std::unexpected(
            win32_error(ExitCode::verification, sublayer_result, L"Read wfp-lock sublayer"));
    }
    const bool sublayer_properties_match = has_expected_sublayer_properties(*sublayer);
    if (!sublayer_properties_match)
    {
        const Error mismatch = unexpected_sublayer_properties(ExitCode::verification, *sublayer);
        FwpmFreeMemory0(reinterpret_cast<void**>(&sublayer));
        return std::unexpected(mismatch);
    }
    FwpmFreeMemory0(reinterpret_cast<void**>(&sublayer));
    return {};
}

Result<bool> remove_unused_infrastructure(HANDLE engine)
{
    bool referenced {};
    auto enumerated = enumerate_filters(engine,
        [&](const FWPM_FILTER0& filter) -> Result<void>
        {
            referenced = referenced || IsEqualGUID(filter.subLayerKey, sublayer_key) ||
                         (filter.providerKey && IsEqualGUID(*filter.providerKey, provider_key));
            return {};
        });
    if (!enumerated)
    {
        return std::unexpected(enumerated.error());
    }
    if (referenced)
    {
        return true;
    }
    DWORD code = FwpmSubLayerDeleteByKey0(engine, &sublayer_key);
    if (code != ERROR_SUCCESS && code != FWP_E_SUBLAYER_NOT_FOUND)
    {
        return std::unexpected(
            win32_error(ExitCode::wfp, code, L"Remove unused wfp-lock sublayer"));
    }
    code = FwpmProviderDeleteByKey0(engine, &provider_key);
    if (code != ERROR_SUCCESS && code != FWP_E_PROVIDER_NOT_FOUND)
    {
        return std::unexpected(
            win32_error(ExitCode::wfp, code, L"Remove unused wfp-lock provider"));
    }
    return false;
}

} // namespace wfp_lock::detail
