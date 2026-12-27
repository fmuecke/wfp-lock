// Copyright (C) 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-or-later
// Project: https://github.com/fmuecke/wfp-lock.git

#include "commands.h"

#include "account.h"
#include "wfp_engine.h"
#include "wfp_filters.h"

#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <iterator>
#include <string>
#include <utility>

#include <winsock2.h>
#include <ws2tcpip.h>

namespace wfp_lock::detail
{

namespace
{

std::wstring address_text(const FWPM_FILTER_CONDITION0* address)
{
    if (!address)
    {
        return L"*";
    }
    wchar_t buffer[INET6_ADDRSTRLEN] {};
    if (address->conditionValue.type == FWP_UINT32)
    {
        const std::uint32_t network_address = htonl(address->conditionValue.uint32);
        std::array<UINT8, 4> bytes {};
        std::memcpy(bytes.data(), &network_address, sizeof(network_address));
        if (InetNtopW(AF_INET, bytes.data(), buffer, std::size(buffer)))
        {
            return buffer;
        }
    }
    else if (address->conditionValue.type == FWP_BYTE_ARRAY16_TYPE &&
             address->conditionValue.byteArray16 &&
             InetNtopW(AF_INET6,
                 address->conditionValue.byteArray16->byteArray16,
                 buffer,
                 std::size(buffer)))
    {
        return L"[" + std::wstring(buffer) + L"]";
    }
    return L"<invalid address>";
}

std::wstring protocol_text(const FWPM_FILTER_CONDITION0* protocol)
{
    if (!protocol || protocol->conditionValue.type != FWP_UINT8)
    {
        return L"<invalid protocol>";
    }
    if (protocol->conditionValue.uint8 == IPPROTO_TCP)
    {
        return L"tcp";
    }
    if (protocol->conditionValue.uint8 == IPPROTO_UDP)
    {
        return L"udp";
    }
    return L"<other protocol>";
}

} // namespace

Result<void> list_command(std::wstring_view user)
{
    auto sid = user.empty() ? current_user_sid() : resolve_account_sid(user);
    if (!sid)
    {
        return std::unexpected(sid.error());
    }
    auto text = account_display_name(sid->data());
    if (!text)
    {
        return std::unexpected(text.error());
    }
    auto engine = open_engine();
    if (!engine)
    {
        return std::unexpected(engine.error());
    }
    const auto identity = policy_identity(sid->data());
    std::wcout << L"wfp-lock filters for " << *text << L":\n";
    std::size_t count {};
    auto enumerated = enumerate_filters(engine->value,
        [&](const FWPM_FILTER0& filter) -> Result<void>
        {
            if (!is_owned_for(filter, identity))
            {
                return {};
            }
            ++count;
            const auto* protocol = find_condition(filter, FWPM_CONDITION_IP_PROTOCOL);
            const auto* address = find_condition(filter, FWPM_CONDITION_IP_REMOTE_ADDRESS);
            const auto* port = find_condition(filter, FWPM_CONDITION_IP_REMOTE_PORT);
            const wchar_t* layer = IsEqualGUID(filter.layerKey, FWPM_LAYER_ALE_AUTH_CONNECT_V4)
                                       ? L"ALE_AUTH_CONNECT_V4"
                                       : L"ALE_AUTH_CONNECT_V6";
            std::wcout << L"[" << filter.filterId << L"] "
                       << (filter.action.type == FWP_ACTION_PERMIT ? L"permit " : L"block ")
                       << protocol_text(protocol) << L" " << address_text(address);
            if (port && port->conditionValue.type == FWP_UINT16)
            {
                std::wcout << L":" << port->conditionValue.uint16;
            }
            std::wcout << L" at " << layer << L"\n";
            return {};
        });
    if (!enumerated)
    {
        auto failure = std::move(enumerated.error());
        if (failure.native_code == ERROR_ACCESS_DENIED)
        {
            failure.message +=
                L"\nAn elevated apply with this version provisions standard-user enumeration. "
                L"Use the policy's existing allow set when upgrading.";
        }
        return std::unexpected(std::move(failure));
    }
    if (count == 0)
    {
        std::wcout << L"(no readable filters)\n";
    }
    return {};
}

} // namespace wfp_lock::detail
