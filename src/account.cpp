// Copyright (C) 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-or-later
// Project: https://github.com/fmuecke/wfp-lock.git

#include "account.h"

#include <cstring>
#include <memory>

#include <sddl.h>

namespace wfp_lock::detail
{

namespace
{

Result<bool> is_elevated()
{
    SID_IDENTIFIER_AUTHORITY authority = SECURITY_NT_AUTHORITY;
    PSID administrators {};
    if (!AllocateAndInitializeSid(&authority,
            2,
            SECURITY_BUILTIN_DOMAIN_RID,
            DOMAIN_ALIAS_RID_ADMINS,
            0,
            0,
            0,
            0,
            0,
            0,
            &administrators))
    {
        return std::unexpected(
            win32_error(ExitCode::precondition, GetLastError(), L"Create Administrators SID"));
    }
    BOOL member {};
    const BOOL checked = CheckTokenMembership(nullptr, administrators, &member);
    const DWORD code = checked ? ERROR_SUCCESS : GetLastError();
    FreeSid(administrators);
    if (!checked)
    {
        return std::unexpected(
            win32_error(ExitCode::precondition, code, L"Check administrator membership"));
    }
    return member != FALSE;
}

} // namespace

Result<void> require_elevation()
{
    auto elevated = is_elevated();
    if (!elevated)
    {
        return std::unexpected(elevated.error());
    }
    if (!*elevated)
    {
        return std::unexpected(error(ExitCode::precondition,
            ERROR_ACCESS_DENIED,
            L"wfp-lock must run from an elevated Administrator session"));
    }
    return {};
}

Result<std::vector<std::byte>> resolve_account_sid(std::wstring_view account)
{
    std::wstring name(account);
    DWORD sid_size {};
    DWORD domain_size {};
    SID_NAME_USE use {};
    LookupAccountNameW(nullptr, name.c_str(), nullptr, &sid_size, nullptr, &domain_size, &use);
    const DWORD first_error = GetLastError();
    if (first_error != ERROR_INSUFFICIENT_BUFFER || sid_size == 0)
    {
        return std::unexpected(
            win32_error(ExitCode::precondition, first_error, L"Resolve local account"));
    }
    std::vector<std::byte> sid(sid_size);
    std::wstring domain(domain_size, L'\0');
    if (!LookupAccountNameW(
            nullptr, name.c_str(), sid.data(), &sid_size, domain.data(), &domain_size, &use))
    {
        return std::unexpected(
            win32_error(ExitCode::precondition, GetLastError(), L"Resolve local account"));
    }
    sid.resize(sid_size);
    return sid;
}

Result<std::vector<std::byte>> current_user_sid()
{
    HANDLE token {};
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
    {
        return std::unexpected(
            win32_error(ExitCode::precondition, GetLastError(), L"Open caller token"));
    }
    const auto close = [&] { CloseHandle(token); };
    DWORD size {};
    GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    const DWORD first_error = GetLastError();
    if (first_error != ERROR_INSUFFICIENT_BUFFER || size == 0)
    {
        close();
        return std::unexpected(
            win32_error(ExitCode::precondition, first_error, L"Read caller token user"));
    }
    std::vector<std::byte> user(size);
    if (!GetTokenInformation(token, TokenUser, user.data(), size, &size))
    {
        const DWORD code = GetLastError();
        close();
        return std::unexpected(
            win32_error(ExitCode::precondition, code, L"Read caller token user"));
    }
    close();
    const auto* token_user = reinterpret_cast<const TOKEN_USER*>(user.data());
    if (!token_user->User.Sid || !IsValidSid(token_user->User.Sid))
    {
        return std::unexpected(error(ExitCode::precondition,
            ERROR_INVALID_DATA,
            L"Caller token contains an invalid user SID"));
    }
    const DWORD sid_size = GetLengthSid(token_user->User.Sid);
    std::vector<std::byte> sid(sid_size);
    std::memcpy(sid.data(), token_user->User.Sid, sid_size);
    return sid;
}

Result<std::wstring> sid_string(PSID sid)
{
    LPWSTR text {};
    if (!ConvertSidToStringSidW(sid, &text))
    {
        return std::unexpected(
            win32_error(ExitCode::precondition, GetLastError(), L"Convert SID to text"));
    }
    std::unique_ptr<void, decltype(&LocalFree)> memory(text, LocalFree);
    return std::wstring(text);
}

Result<std::wstring> account_display_name(PSID sid)
{
    DWORD name_size {};
    DWORD domain_size {};
    SID_NAME_USE use {};
    LookupAccountSidW(nullptr, sid, nullptr, &name_size, nullptr, &domain_size, &use);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || name_size == 0)
    {
        return sid_string(sid);
    }
    std::wstring name(name_size, L'\0');
    std::wstring domain(domain_size, L'\0');
    if (!LookupAccountSidW(
            nullptr, sid, name.data(), &name_size, domain.data(), &domain_size, &use))
    {
        return sid_string(sid);
    }
    if (domain.c_str()[0] == L'\0')
    {
        return std::wstring(name.c_str());
    }
    return std::wstring(domain.c_str()) + L'\\' + name.c_str();
}

} // namespace wfp_lock::detail
