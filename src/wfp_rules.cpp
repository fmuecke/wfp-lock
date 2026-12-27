// Copyright (C) 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-or-later
// Project: https://github.com/fmuecke/wfp-lock.git

#include "wfp_rules.h"

#include <array>

#include <fwpmu.h>
#include <winsock2.h>

namespace wfp_lock::detail
{

namespace
{

constexpr std::uint64_t permit_weight = 0xF000000000000000ULL;
constexpr std::uint64_t block_weight = 0x1000000000000000ULL;

std::array<UINT8, 16> mapped_v6(std::uint32_t address_v4)
{
    return {
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0xff,
        0xff,
        static_cast<UINT8>(address_v4 >> 24),
        static_cast<UINT8>(address_v4 >> 16),
        static_cast<UINT8>(address_v4 >> 8),
        static_cast<UINT8>(address_v4)
    };
}

} // namespace

Rule tcp_permit(const Endpoint& endpoint)
{
    return Rule {
        endpoint.address_v4 ? &FWPM_LAYER_ALE_AUTH_CONNECT_V4 : &FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        FWP_ACTION_PERMIT,
        permit_weight,
        IPPROTO_TCP,
        endpoint
    };
}

std::vector<Rule> build_rules(const AllowSet& allowed)
{
    std::vector<Rule> rules;
    for (const Endpoint& endpoint : allowed)
    {
        rules.push_back(tcp_permit(endpoint));
        if (endpoint.address_v4)
        {
            // Dual-stack sockets connect to IPv4 through the mapped IPv6 form.
            rules.push_back(
                tcp_permit({std::nullopt, mapped_v6(*endpoint.address_v4), endpoint.port}));
        }
    }

    for (const GUID* layer : {&FWPM_LAYER_ALE_AUTH_CONNECT_V4, &FWPM_LAYER_ALE_AUTH_CONNECT_V6})
    {
        for (const std::uint8_t protocol :
            {static_cast<std::uint8_t>(IPPROTO_TCP), static_cast<std::uint8_t>(IPPROTO_UDP)})
        {
            rules.push_back(Rule {layer, FWP_ACTION_BLOCK, block_weight, protocol, std::nullopt});
        }
    }
    return rules;
}

} // namespace wfp_lock::detail
