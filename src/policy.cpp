// Copyright (C) 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-or-later
// Project: https://github.com/fmuecke/wfp-lock.git

#include "commands.h"

#include "account.h"
#include "wfp_engine.h"
#include "wfp_filters.h"
#include "wfp_infrastructure.h"
#include "wfp_object_access.h"
#include "wfp_rules.h"

#include <algorithm>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <sddl.h>

namespace wfp_lock::detail
{

namespace
{

class SharedInfrastructureMutex
{
  public:
    explicit SharedInfrastructureMutex(HANDLE value) : value_(value) {}

    ~SharedInfrastructureMutex()
    {
        if (value_)
        {
            ReleaseMutex(value_);
            CloseHandle(value_);
        }
    }

    SharedInfrastructureMutex(const SharedInfrastructureMutex&) = delete;
    SharedInfrastructureMutex& operator=(const SharedInfrastructureMutex&) = delete;
    SharedInfrastructureMutex(SharedInfrastructureMutex&& other) noexcept
        : value_(std::exchange(other.value_, nullptr))
    {
    }
    SharedInfrastructureMutex& operator=(SharedInfrastructureMutex&& other) noexcept
    {
        if (this != &other)
        {
            if (value_)
            {
                ReleaseMutex(value_);
                CloseHandle(value_);
            }
            value_ = std::exchange(other.value_, nullptr);
        }
        return *this;
    }

  private:
    HANDLE value_ {};
};

Result<SharedInfrastructureMutex> lock_shared_infrastructure()
{
    // The mutex is global so elevated applies from different interactive sessions
    // cannot snapshot and replace the provider/sublayer DACL concurrently.
    constexpr wchar_t mutex_name[] = L"Global\\wfp-lock-shared-infrastructure-v1";
    constexpr wchar_t mutex_dacl[] = L"D:P(A;;GA;;;SY)(A;;GA;;;BA)";
    PSECURITY_DESCRIPTOR descriptor {};
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            mutex_dacl, SDDL_REVISION_1, &descriptor, nullptr))
    {
        return std::unexpected(
            win32_error(ExitCode::wfp, GetLastError(), L"Build shared-infrastructure mutex DACL"));
    }
    std::unique_ptr<void, decltype(&LocalFree)> memory(descriptor, LocalFree);
    SECURITY_ATTRIBUTES attributes {sizeof(attributes), descriptor, FALSE};
    HANDLE mutex = CreateMutexW(&attributes, FALSE, mutex_name);
    if (!mutex)
    {
        return std::unexpected(
            win32_error(ExitCode::wfp, GetLastError(), L"Create shared-infrastructure mutex"));
    }
    const DWORD wait = WaitForSingleObject(mutex, INFINITE);
    if (wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED)
    {
        return SharedInfrastructureMutex(mutex);
    }
    const DWORD code = wait == WAIT_FAILED ? GetLastError() : ERROR_GEN_FAILURE;
    CloseHandle(mutex);
    return std::unexpected(
        win32_error(ExitCode::wfp, code, L"Wait for shared-infrastructure mutex"));
}

Result<void> clear_user_policy(PSID sid)
{
    auto infrastructure_lock = lock_shared_infrastructure();
    if (!infrastructure_lock)
    {
        return std::unexpected(infrastructure_lock.error());
    }
    auto engine = open_engine();
    if (!engine)
    {
        return std::unexpected(engine.error());
    }
    const DWORD begin = FwpmTransactionBegin0(engine->value, 0);
    if (begin != ERROR_SUCCESS)
    {
        return std::unexpected(
            win32_error(ExitCode::wfp, begin, L"Begin wfp-lock removal transaction"));
    }
    const auto identity = policy_identity(sid);
    auto deleted = delete_user_filters(engine->value, identity);
    if (!deleted)
    {
        FwpmTransactionAbort0(engine->value);
        return std::unexpected(deleted.error());
    }
    auto retained = remove_unused_infrastructure(engine->value);
    if (!retained)
    {
        FwpmTransactionAbort0(engine->value);
        return std::unexpected(retained.error());
    }
    const DWORD commit = FwpmTransactionCommit0(engine->value);
    if (commit != ERROR_SUCCESS)
    {
        FwpmTransactionAbort0(engine->value);
        return std::unexpected(
            win32_error(ExitCode::wfp, commit, L"Commit wfp-lock removal transaction"));
    }
    if (*retained)
    {
        auto descriptor = wfp_object_descriptor();
        if (!descriptor)
        {
            return std::unexpected(descriptor.error());
        }
        auto refreshed = ensure_infrastructure(engine->value, *descriptor);
        if (!refreshed)
        {
            return std::unexpected(refreshed.error());
        }
    }
    auto enumeration = remove_legacy_filter_enumeration(engine->value, sid);
    if (!enumeration)
    {
        return std::unexpected(enumeration.error());
    }
    return {};
}

Result<void> verify_policy(PSID sid, const AllowSet& allowed)
{
    auto engine = open_engine(ExitCode::verification);
    if (!engine)
    {
        return std::unexpected(engine.error());
    }
    auto properties = verify_infrastructure_properties(engine->value);
    if (!properties)
    {
        return std::unexpected(properties.error());
    }

    auto user_sd = user_condition_descriptor(sid);
    if (!user_sd)
    {
        return std::unexpected(user_sd.error());
    }
    auto object_sd = wfp_object_descriptor();
    if (!object_sd)
    {
        return std::unexpected(object_sd.error());
    }
    auto legacy_sd = wfp_object_descriptor(sid);
    if (!legacy_sd)
    {
        return std::unexpected(legacy_sd.error());
    }
    const auto descriptor = static_cast<PSECURITY_DESCRIPTOR>(object_sd->data());
    const auto legacy_descriptor = static_cast<PSECURITY_DESCRIPTOR>(legacy_sd->data());
    auto provider_access = verify_provider_access(engine->value, descriptor, sid);
    if (!provider_access)
    {
        return std::unexpected(provider_access.error());
    }
    auto sublayer_access = verify_sublayer_access(engine->value, descriptor, sid);
    if (!sublayer_access)
    {
        return std::unexpected(sublayer_access.error());
    }
    const auto identity = policy_identity(sid);
    const auto expected = build_rules(allowed);
    std::vector<bool> matched(expected.size());
    std::size_t found {};
    auto enumerated = enumerate_filters(engine->value,
        [&](const FWPM_FILTER0& filter) -> Result<void>
        {
            if (!is_owned_for(filter, identity))
            {
                return {};
            }
            ++found;
            for (std::size_t index = 0; index < expected.size(); ++index)
            {
                if (!matched[index] && matches_rule(filter, expected[index], identity, *user_sd))
                {
                    auto filter_access = verify_filter_access(
                        engine->value, filter.filterKey, descriptor, legacy_descriptor);
                    if (!filter_access)
                    {
                        return std::unexpected(filter_access.error());
                    }
                    matched[index] = true;
                    return {};
                }
            }
            return std::unexpected(error(ExitCode::verification,
                ERROR_INVALID_DATA,
                L"Installed policy contains an unexpected filter"));
        });
    if (!enumerated)
    {
        return std::unexpected(enumerated.error());
    }
    if (found != expected.size() ||
        std::find(matched.begin(), matched.end(), false) != matched.end())
    {
        return std::unexpected(error(ExitCode::verification,
            ERROR_INVALID_DATA,
            L"Installed filters do not match the requested user and allow set"));
    }
    return {};
}

// The caller holds the shared-infrastructure lock.
Result<void> apply_policy(PSID sid, const AllowSet& allowed)
{
    auto engine = open_engine();
    if (!engine)
    {
        return std::unexpected(engine.error());
    }
    auto user_sd = user_condition_descriptor(sid);
    if (!user_sd)
    {
        return std::unexpected(user_sd.error());
    }
    auto object_sd = wfp_object_descriptor();
    if (!object_sd)
    {
        return std::unexpected(object_sd.error());
    }
    auto infrastructure = ensure_infrastructure(engine->value, *object_sd);
    if (!infrastructure)
    {
        return std::unexpected(infrastructure.error());
    }
    const DWORD begin = FwpmTransactionBegin0(engine->value, 0);
    if (begin != ERROR_SUCCESS)
    {
        return std::unexpected(win32_error(ExitCode::wfp, begin, L"Begin wfp-lock transaction"));
    }
    bool active = true;
    const auto abort = [&]
    {
        if (active)
        {
            FwpmTransactionAbort0(engine->value);
            active = false;
        }
    };
    const auto identity = policy_identity(sid);
    auto deleted = delete_user_filters(engine->value, identity);
    if (!deleted)
    {
        abort();
        return std::unexpected(deleted.error());
    }
    FWP_BYTE_BLOB user_blob {
        static_cast<UINT32>(user_sd->size()), reinterpret_cast<UINT8*>(user_sd->data())
    };
    for (const Rule& rule : build_rules(allowed))
    {
        auto added = add_rule(engine->value,
            rule,
            user_blob,
            identity,
            static_cast<PSECURITY_DESCRIPTOR>(object_sd->data()));
        if (!added)
        {
            abort();
            return std::unexpected(added.error());
        }
    }
    const DWORD commit = FwpmTransactionCommit0(engine->value);
    if (commit != ERROR_SUCCESS)
    {
        abort();
        return std::unexpected(win32_error(ExitCode::wfp, commit, L"Commit wfp-lock transaction"));
    }
    active = false;
    auto enumeration = grant_filter_enumeration(engine->value);
    if (!enumeration)
    {
        return std::unexpected(enumeration.error());
    }
    return {};
}

Result<void> apply_and_verify(PSID sid, const AllowSet& allowed)
{
    auto applied = apply_policy(sid, allowed);
    if (!applied)
    {
        return std::unexpected(applied.error());
    }
    return verify_policy(sid, allowed);
}

} // namespace

Result<void> apply_command(std::wstring_view user, const AllowSet& allowed)
{
    auto elevated = require_elevation();
    if (!elevated)
    {
        return std::unexpected(elevated.error());
    }
    auto sid = resolve_account_sid(user);
    if (!sid)
    {
        return std::unexpected(sid.error());
    }
    auto infrastructure_lock = lock_shared_infrastructure();
    if (!infrastructure_lock)
    {
        return std::unexpected(infrastructure_lock.error());
    }
    return apply_and_verify(sid->data(), allowed);
}

Result<void> verify_command(std::wstring_view user, const AllowSet& allowed)
{
    auto sid = resolve_account_sid(user);
    if (!sid)
    {
        return std::unexpected(sid.error());
    }
    return verify_policy(sid->data(), allowed);
}

Result<void> change_command(std::wstring_view user, const AllowSet& endpoints, Change change)
{
    auto elevated = require_elevation();
    if (!elevated)
    {
        return std::unexpected(elevated.error());
    }
    auto sid = resolve_account_sid(user);
    if (!sid)
    {
        return std::unexpected(sid.error());
    }
    // Hold the lock from reading the installed set until the new set is
    // committed, so that concurrent changes cannot overwrite each other.
    auto infrastructure_lock = lock_shared_infrastructure();
    if (!infrastructure_lock)
    {
        return std::unexpected(infrastructure_lock.error());
    }
    auto installed = installed_allow_set(sid->data());
    if (!installed)
    {
        return std::unexpected(installed.error());
    }
    if (!*installed)
    {
        return std::unexpected(error(ExitCode::precondition,
            ERROR_NOT_FOUND,
            L"No wfp-lock policy is installed for " + std::wstring(user) + L"; use apply"));
    }
    auto& allowed = **installed;
    if (change == Change::allow)
    {
        allowed.insert(endpoints.begin(), endpoints.end());
        if (allowed.size() > max_allow_entries)
        {
            return std::unexpected(error(ExitCode::usage,
                ERROR_INVALID_PARAMETER,
                L"The policy would exceed " + std::to_wstring(max_allow_entries) + L" endpoints"));
        }
    }
    else
    {
        for (const auto& endpoint : endpoints)
        {
            allowed.erase(endpoint);
        }
    }
    return apply_and_verify(sid->data(), allowed);
}

Result<void> remove_command(std::wstring_view user)
{
    auto elevated = require_elevation();
    if (!elevated)
    {
        return std::unexpected(elevated.error());
    }
    auto sid = resolve_account_sid(user);
    if (!sid)
    {
        return std::unexpected(sid.error());
    }
    return clear_user_policy(sid->data());
}

} // namespace wfp_lock::detail
