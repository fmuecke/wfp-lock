// Copyright (C) 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-or-later
// Project: https://github.com/fmuecke/wfp-lock.git

#include "endpoint.h"

#include <algorithm>
#include <string>

#include <winsock2.h>
#include <ws2tcpip.h>

namespace wfp_lock::detail
{

namespace
{

std::optional<std::uint16_t> parse_tcp_port(std::wstring_view text)
{
    if (text.empty() || text.size() > 5)
    {
        return std::nullopt;
    }
    std::uint32_t value {};
    for (const wchar_t character : text)
    {
        if (character < L'0' || character > L'9')
        {
            return std::nullopt;
        }
        value = value * 10 + static_cast<std::uint32_t>(character - L'0');
    }
    if (value == 0 || value > 65535)
    {
        return std::nullopt;
    }
    return static_cast<std::uint16_t>(value);
}

} // namespace

std::optional<Endpoint> parse_endpoint(std::wstring_view text)
{
    const auto separator = text.rfind(L':');
    if (separator == std::wstring_view::npos || text.find(L'\0') != std::wstring_view::npos)
    {
        return std::nullopt;
    }
    const auto port = parse_tcp_port(text.substr(separator + 1));
    if (!port)
    {
        return std::nullopt;
    }
    const auto host = text.substr(0, separator);
    Endpoint endpoint;
    endpoint.port = *port;
    if (host.size() >= 2 && host.front() == L'[' && host.back() == L']')
    {
        const std::wstring address(host.substr(1, host.size() - 2));
        std::array<std::uint8_t, 16> bytes {};
        if (InetPtonW(AF_INET6, address.c_str(), bytes.data()) != 1)
        {
            return std::nullopt;
        }
        constexpr std::array<std::uint8_t, 12> mapped_prefix {
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff
        };
        const bool unspecified = bytes == std::array<std::uint8_t, 16> {};
        const bool multicast = bytes[0] == 0xff;
        const bool mapped = std::equal(mapped_prefix.begin(), mapped_prefix.end(), bytes.begin());
        if (unspecified || multicast || mapped)
        {
            return std::nullopt;
        }
        endpoint.address_v6 = bytes;
        return endpoint;
    }
    const std::wstring address(host);
    IN_ADDR value {};
    if (InetPtonW(AF_INET, address.c_str(), &value) != 1)
    {
        return std::nullopt;
    }
    const std::uint32_t host_order = ntohl(value.s_addr);
    const bool multicast = (host_order >> 28) == 0xE;
    if (host_order == 0 || host_order == 0xFFFFFFFF || multicast)
    {
        return std::nullopt;
    }
    endpoint.address_v4 = host_order;
    return endpoint;
}

} // namespace wfp_lock::detail
