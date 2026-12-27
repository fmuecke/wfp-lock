// Copyright (C) 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-or-later
// Project: https://github.com/fmuecke/wfp-lock.git

#include "wfp_lock.h"

#include "commands.h"

#include <iostream>
#include <string>
#include <utility>

#include <windows.h>

namespace wfp_lock
{

namespace
{

using detail::AllowSet;
using detail::error;
using detail::max_allow_entries;
using detail::Result;

struct PolicyInput
{
    std::wstring user;
    AllowSet allowed;
};

// Parses a comma-separated endpoint list into a sorted set without repeats.
Result<AllowSet> parse_endpoint_list(std::wstring_view list)
{
    AllowSet endpoints;
    for (;;)
    {
        const auto comma = list.find(L',');
        const auto item = list.substr(0, comma);
        auto endpoint = detail::parse_endpoint(item);
        if (!endpoint)
        {
            return std::unexpected(error(ExitCode::usage,
                ERROR_INVALID_DATA,
                L"Invalid endpoint: '" + std::wstring(item) +
                    L"'; expected <ipv4>:<port> or [<ipv6>]:<port>"));
        }
        endpoints.insert(*endpoint);
        if (endpoints.size() > max_allow_entries)
        {
            return std::unexpected(error(ExitCode::usage,
                ERROR_INVALID_PARAMETER,
                L"At most " + std::to_wstring(max_allow_entries) + L" endpoints are accepted"));
        }
        if (comma == std::wstring_view::npos)
        {
            break;
        }
        list.remove_prefix(comma + 1);
    }
    return endpoints;
}

// apply and verify: --user <account> [--allow <endpoints>]
// allow and revoke: --user <account> <endpoints>
Result<PolicyInput> parse_policy_input(
    std::span<const std::wstring_view> arguments, bool endpoints_required)
{
    const bool has_allow =
        !endpoints_required && arguments.size() == 5 && arguments[3] == L"--allow";
    const bool has_list = endpoints_required && arguments.size() == 4;
    const bool no_list = !endpoints_required && arguments.size() == 3;
    if (!(has_allow || has_list || no_list) || arguments[1] != L"--user" || arguments[2].empty())
    {
        return std::unexpected(error(ExitCode::usage,
            ERROR_INVALID_PARAMETER,
            endpoints_required ? L"Expected --user <account> <endpoints>"
                               : L"Expected --user <account> [--allow <endpoints>]"));
    }
    PolicyInput input {std::wstring(arguments[2]), {}};
    if (no_list)
    {
        return input;
    }
    auto endpoints = parse_endpoint_list(arguments.back());
    if (!endpoints)
    {
        return std::unexpected(endpoints.error());
    }
    input.allowed = std::move(*endpoints);
    return input;
}

void print_usage()
{
    std::wcerr << L"wfp-lock.exe - Restrict a user's outbound traffic to allowed TCP endpoints.\n"
               << L"Copyright (C) 2026 Florian Mücke\n"
               << L"This is free software - you are welcome to redistribute it under the terms\n"
               << L"of the GNU General Public License version 3; see LICENSE for details.\n"
               //<< L"This program comes with ABSOLUTELY NO WARRANTY.\n"
               << L"\nThe policy permits the selected account's TCP connections to the allowed\n"
               << L"endpoints and blocks its other outbound TCP and UDP traffic.\n"
               << L"\nUsage:\n"
               << L"  wfp-lock.exe apply  --user <account> [--allow <endpoints>]\n"
               << L"  wfp-lock.exe verify --user <account> [--allow <endpoints>]\n"
               << L"  wfp-lock.exe allow  --user <account> <endpoints>\n"
               << L"  wfp-lock.exe revoke --user <account> <endpoints>\n"
               << L"  wfp-lock.exe remove --user <account>\n"
               << L"  wfp-lock.exe list   [--user <account>]\n"
               << L"\nCommands:\n"
               << L"  apply   Replace the policy with the given endpoints and verify it.\n"
               << L"  verify  Check that the installed policy has exactly these endpoints.\n"
               << L"  allow   Add endpoints to the installed policy and verify it.\n"
               << L"  revoke  Remove endpoints from the installed policy and verify it.\n"
               << L"  remove  Remove this tool's policy.\n"
               << L"  list    List this tool's filters; defaults to the current user.\n"
               << L"\nOptions:\n"
               << L"  --user <account>     Local Windows account to which the policy applies.\n"
               << L"  --allow <endpoints>  Endpoints to permit. Without --allow, all outbound\n"
               << L"                       TCP and UDP is blocked.\n"
               << L"\n<endpoints> is a comma-separated list of <ipv4>:<port> or [<ipv6>]:<port>.\n"
               << L"A policy holds at most 32 endpoints. IPv4 also permits its ::ffff: form.\n"
               << L"\napply, allow, revoke, and remove require an elevated Administrator session."
                  L"\nAny user can list or verify a policy provisioned for read access.\n"
               << std::endl;
}

int finish(Result<void> result, std::wstring_view success_message)
{
    if (!result)
    {
        std::wcerr << L"Error: " << result.error().message << L'\n';
        return static_cast<int>(result.error().exit_code);
    }
    std::wcout << success_message << L'\n';
    return static_cast<int>(ExitCode::success);
}

} // namespace

int run(std::span<const std::wstring_view> arguments)
{
    if (arguments.empty())
    {
        print_usage();
        return static_cast<int>(ExitCode::usage);
    }
    if (arguments[0] == L"apply" || arguments[0] == L"verify")
    {
        auto input = parse_policy_input(arguments, false);
        if (!input)
        {
            print_usage();
            std::wcerr << L"Error: " << input.error().message << L'\n';
            return static_cast<int>(input.error().exit_code);
        }
        if (arguments[0] == L"apply")
        {
            return finish(detail::apply_command(input->user, input->allowed),
                L"wfp-lock policy applied and verified.");
        }
        return finish(detail::verify_command(input->user, input->allowed),
            L"wfp-lock policy matches the requested user and allow set.");
    }
    if (arguments[0] == L"allow" || arguments[0] == L"revoke")
    {
        auto input = parse_policy_input(arguments, true);
        if (!input)
        {
            print_usage();
            std::wcerr << L"Error: " << input.error().message << L'\n';
            return static_cast<int>(input.error().exit_code);
        }
        if (arguments[0] == L"allow")
        {
            return finish(
                detail::change_command(input->user, input->allowed, detail::Change::allow),
                L"wfp-lock endpoints allowed; policy verified.");
        }
        return finish(detail::change_command(input->user, input->allowed, detail::Change::revoke),
            L"wfp-lock endpoints revoked; policy verified.");
    }
    if (arguments[0] == L"list" && arguments.size() == 1)
    {
        return finish(detail::list_command({}), L"wfp-lock filters listed.");
    }
    if (arguments[0] == L"remove" || arguments[0] == L"list")
    {
        if (arguments.size() != 3 || arguments[1] != L"--user" || arguments[2].empty())
        {
            print_usage();
            return static_cast<int>(ExitCode::usage);
        }
        if (arguments[0] == L"remove")
        {
            return finish(detail::remove_command(arguments[2]), L"wfp-lock policy removed.");
        }
        return finish(detail::list_command(arguments[2]), L"wfp-lock filters listed.");
    }
    print_usage();
    return static_cast<int>(ExitCode::usage);
}

} // namespace wfp_lock
