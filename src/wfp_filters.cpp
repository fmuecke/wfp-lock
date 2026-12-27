// Copyright (C) 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-or-later
// Project: https://github.com/fmuecke/wfp-lock.git

#include "wfp_filters.h"

#include "account.h"
#include "wfp_engine.h"
#include "wfp_infrastructure.h"
#include "wfp_object_access.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>

#include <sddl.h>
#include <winsock2.h>

namespace wfp_lock::detail
{

namespace
{

// Filters written by wfp-lock 0.9 and earlier append the loopback port to the policy identity.
// They are still recognized so that apply and remove replace them.
constexpr std::size_t legacy_port_suffix = sizeof(std::uint16_t);
// The tag predates arbitrary endpoints; it is kept to identify existing policies.
constexpr std::array<UINT8, 16> policy_tag {
    'w', 'f', 'p', '-', 'l', 'o', 'o', 'p', 'b', 'a', 'c', 'k', '-', 'v', '1', 0
};

bool same_blob(const FWP_BYTE_BLOB& blob, const std::vector<UINT8>& expected)
{
    return blob.size == expected.size() && blob.data &&
           std::memcmp(blob.data, expected.data(), expected.size()) == 0;
}

bool same_user_descriptor(const FWP_BYTE_BLOB* actual, const std::vector<std::byte>& expected)
{
    return actual && actual->data &&
           same_access_control_descriptor(reinterpret_cast<PSECURITY_DESCRIPTOR>(actual->data),
               reinterpret_cast<PSECURITY_DESCRIPTOR>(const_cast<std::byte*>(expected.data())));
}

bool matches_user(const FWPM_FILTER0& filter, const std::vector<std::byte>& user_sd)
{
    const auto* user = find_condition(filter, FWPM_CONDITION_ALE_USER_ID);
    return user && user->matchType == FWP_MATCH_EQUAL &&
           user->conditionValue.type == FWP_SECURITY_DESCRIPTOR_TYPE &&
           same_user_descriptor(user->conditionValue.sd, user_sd);
}

} // namespace

std::vector<UINT8> policy_identity(PSID sid)
{
    const auto size = GetLengthSid(sid);
    std::vector<UINT8> identity(policy_tag.begin(), policy_tag.end());
    const auto* sid_bytes = static_cast<const UINT8*>(sid);
    identity.insert(identity.end(), sid_bytes, sid_bytes + size);
    return identity;
}

bool is_owned_for(const FWPM_FILTER0& filter, const std::vector<UINT8>& identity)
{
    return filter.providerKey && IsEqualGUID(*filter.providerKey, provider_key) &&
           IsEqualGUID(filter.subLayerKey, sublayer_key) && filter.providerData.data &&
           (filter.providerData.size == identity.size() ||
               filter.providerData.size == identity.size() + legacy_port_suffix) &&
           std::memcmp(filter.providerData.data, identity.data(), identity.size()) == 0;
}

const FWPM_FILTER_CONDITION0* find_condition(const FWPM_FILTER0& filter, const GUID& field)
{
    for (UINT32 index = 0; index < filter.numFilterConditions; ++index)
    {
        if (IsEqualGUID(filter.filterCondition[index].fieldKey, field))
        {
            return &filter.filterCondition[index];
        }
    }
    return nullptr;
}

Result<std::vector<std::byte>> user_condition_descriptor(PSID sid)
{
    auto text = sid_string(sid);
    if (!text)
    {
        return std::unexpected(text.error());
    }
    PSECURITY_DESCRIPTOR descriptor {};
    // This descriptor is the FWPM_CONDITION_ALE_USER_ID match value, not the
    // WFP object's management ACL. It binds each filter to the selected account
    // SID so another user's traffic cannot satisfy the rule.
    const std::wstring sddl = L"D:(A;;CC;;;" + *text + L")";
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr))
    {
        return std::unexpected(
            win32_error(ExitCode::wfp, GetLastError(), L"Build target-user condition"));
    }
    std::unique_ptr<void, decltype(&LocalFree)> memory(descriptor, LocalFree);
    const DWORD size = GetSecurityDescriptorLength(descriptor);
    std::vector<std::byte> result(size);
    std::memcpy(result.data(), descriptor, size);
    return result;
}

Result<void> add_rule(HANDLE engine, const Rule& rule, FWP_BYTE_BLOB& user_descriptor,
    const std::vector<UINT8>& data, PSECURITY_DESCRIPTOR object_descriptor)
{
    std::array<FWPM_FILTER_CONDITION0, 4> conditions {};
    UINT32 count {};
    conditions[count].fieldKey = FWPM_CONDITION_ALE_USER_ID;
    conditions[count].matchType = FWP_MATCH_EQUAL;
    conditions[count].conditionValue.type = FWP_SECURITY_DESCRIPTOR_TYPE;
    conditions[count].conditionValue.sd = &user_descriptor;
    ++count;

    conditions[count].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
    conditions[count].matchType = FWP_MATCH_EQUAL;
    conditions[count].conditionValue.type = FWP_UINT8;
    conditions[count].conditionValue.uint8 = rule.protocol;
    ++count;

    FWP_BYTE_ARRAY16 address_v6 {};
    if (rule.destination)
    {
        const auto& endpoint = *rule.destination;
        conditions[count].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
        conditions[count].matchType = FWP_MATCH_EQUAL;
        if (endpoint.address_v4)
        {
            conditions[count].conditionValue.type = FWP_UINT32;
            conditions[count].conditionValue.uint32 = *endpoint.address_v4;
        }
        else if (endpoint.address_v6)
        {
            std::memcpy(address_v6.byteArray16,
                endpoint.address_v6->data(),
                sizeof(address_v6.byteArray16));
            conditions[count].conditionValue.type = FWP_BYTE_ARRAY16_TYPE;
            conditions[count].conditionValue.byteArray16 = &address_v6;
        }
        else
        {
            return std::unexpected(
                error(ExitCode::wfp, ERROR_INVALID_DATA, L"Missing destination address"));
        }
        ++count;

        conditions[count].fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
        conditions[count].matchType = FWP_MATCH_EQUAL;
        conditions[count].conditionValue.type = FWP_UINT16;
        conditions[count].conditionValue.uint16 = endpoint.port;
        ++count;
    }

    FWP_VALUE0 weight {};
    weight.type = FWP_UINT64;
    weight.uint64 = const_cast<UINT64*>(&rule.weight);
    FWP_BYTE_BLOB provider_data {static_cast<UINT32>(data.size()), const_cast<UINT8*>(data.data())};
    FWPM_FILTER0 filter {};
    filter.displayData.name = const_cast<wchar_t*>(L"wfp-lock rule");
    filter.displayData.description =
        const_cast<wchar_t*>(L"Per-user TCP endpoint permit or default-deny rule");
    filter.flags = FWPM_FILTER_FLAG_PERSISTENT;
    filter.providerKey = const_cast<GUID*>(&provider_key);
    filter.providerData = provider_data;
    filter.layerKey = *rule.layer;
    filter.subLayerKey = sublayer_key;
    filter.weight = weight;
    filter.numFilterConditions = count;
    filter.filterCondition = conditions.data();
    filter.action.type = rule.action;
    const DWORD code = FwpmFilterAdd0(engine, &filter, object_descriptor, nullptr);
    if (code != ERROR_SUCCESS)
    {
        return std::unexpected(win32_error(ExitCode::wfp, code, L"Add wfp-lock filter"));
    }
    return {};
}

Result<void> delete_user_filters(HANDLE engine, const std::vector<UINT8>& identity)
{
    std::vector<GUID> keys;
    auto enumerated = enumerate_filters(engine,
        [&](const FWPM_FILTER0& filter) -> Result<void>
        {
            if (is_owned_for(filter, identity))
            {
                keys.push_back(filter.filterKey);
            }
            return {};
        });
    if (!enumerated)
    {
        return std::unexpected(enumerated.error());
    }
    for (const GUID& key : keys)
    {
        const DWORD code = FwpmFilterDeleteByKey0(engine, &key);
        if (code != ERROR_SUCCESS)
        {
            return std::unexpected(win32_error(ExitCode::wfp, code, L"Delete wfp-lock filter"));
        }
    }
    return {};
}

bool matches_rule(const FWPM_FILTER0& filter, const Rule& expected, const std::vector<UINT8>& data,
    const std::vector<std::byte>& user_sd)
{
    const UINT32 expected_conditions = expected.destination ? 4 : 2;
    if (!filter.providerKey || !IsEqualGUID(*filter.providerKey, provider_key) ||
        !IsEqualGUID(filter.subLayerKey, sublayer_key) ||
        !IsEqualGUID(filter.layerKey, *expected.layer) ||
        filter.flags != FWPM_FILTER_FLAG_PERSISTENT || filter.action.type != expected.action ||
        filter.weight.type != FWP_UINT64 || !filter.weight.uint64 ||
        *filter.weight.uint64 != expected.weight ||
        filter.numFilterConditions != expected_conditions ||
        !same_blob(filter.providerData, data) || !matches_user(filter, user_sd))
    {
        return false;
    }
    const auto* protocol = find_condition(filter, FWPM_CONDITION_IP_PROTOCOL);
    if (!protocol || protocol->matchType != FWP_MATCH_EQUAL ||
        protocol->conditionValue.type != FWP_UINT8 ||
        protocol->conditionValue.uint8 != expected.protocol)
    {
        return false;
    }
    if (expected.destination)
    {
        const auto& endpoint = *expected.destination;
        const auto* address = find_condition(filter, FWPM_CONDITION_IP_REMOTE_ADDRESS);
        if (!address || address->matchType != FWP_MATCH_EQUAL)
        {
            return false;
        }
        if (endpoint.address_v4 && (address->conditionValue.type != FWP_UINT32 ||
                                       address->conditionValue.uint32 != *endpoint.address_v4))
        {
            return false;
        }
        if (endpoint.address_v6 && (address->conditionValue.type != FWP_BYTE_ARRAY16_TYPE ||
                                       !address->conditionValue.byteArray16 ||
                                       std::memcmp(address->conditionValue.byteArray16->byteArray16,
                                           endpoint.address_v6->data(),
                                           16) != 0))
        {
            return false;
        }
        const auto* port = find_condition(filter, FWPM_CONDITION_IP_REMOTE_PORT);
        if (!port || port->matchType != FWP_MATCH_EQUAL ||
            port->conditionValue.type != FWP_UINT16 || port->conditionValue.uint16 != endpoint.port)
        {
            return false;
        }
    }
    return true;
}

Result<std::optional<AllowSet>> installed_allow_set(PSID sid)
{
    auto engine = open_engine();
    if (!engine)
    {
        return std::unexpected(engine.error());
    }
    const auto identity = policy_identity(sid);
    auto user_sd = user_condition_descriptor(sid);
    if (!user_sd)
    {
        return std::unexpected(user_sd.error());
    }
    bool found {};
    AllowSet endpoints;
    auto enumerated = enumerate_filters(engine->value,
        [&](const FWPM_FILTER0& filter) -> Result<void>
        {
            if (!is_owned_for(filter, identity))
            {
                return {};
            }
            found = true;
            if (filter.action.type != FWP_ACTION_PERMIT)
            {
                return {};
            }
            const auto* protocol = find_condition(filter, FWPM_CONDITION_IP_PROTOCOL);
            const auto* address = find_condition(filter, FWPM_CONDITION_IP_REMOTE_ADDRESS);
            const auto* port = find_condition(filter, FWPM_CONDITION_IP_REMOTE_PORT);
            const auto malformed = []
            {
                return std::unexpected(error(ExitCode::verification,
                    ERROR_INVALID_DATA,
                    L"Installed policy contains a malformed permit; replace it with apply"));
            };
            if (!protocol || protocol->conditionValue.type != FWP_UINT8 ||
                protocol->conditionValue.uint8 != IPPROTO_TCP || !address || !port ||
                port->conditionValue.type != FWP_UINT16)
            {
                return malformed();
            }
            Endpoint endpoint;
            bool mapped {};
            endpoint.port = port->conditionValue.uint16;
            if (IsEqualGUID(filter.layerKey, FWPM_LAYER_ALE_AUTH_CONNECT_V4) &&
                address->conditionValue.type == FWP_UINT32)
            {
                endpoint.address_v4 = address->conditionValue.uint32;
            }
            else if (IsEqualGUID(filter.layerKey, FWPM_LAYER_ALE_AUTH_CONNECT_V6) &&
                     address->conditionValue.type == FWP_BYTE_ARRAY16_TYPE &&
                     address->conditionValue.byteArray16)
            {
                std::array<UINT8, 16> bytes {};
                std::memcpy(bytes.data(), address->conditionValue.byteArray16->byteArray16, 16);
                constexpr std::array<UINT8, 12> mapped_prefix {
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff
                };
                mapped = std::equal(mapped_prefix.begin(), mapped_prefix.end(), bytes.begin());
                endpoint.address_v6 = bytes;
            }
            else
            {
                return malformed();
            }
            // Validate the original permit before treating its values as an endpoint.
            // Keep accepting the legacy identity suffix during migration.
            const std::vector<UINT8> data(
                filter.providerData.data, filter.providerData.data + filter.providerData.size);
            if (!matches_rule(filter, tcp_permit(endpoint), data, *user_sd))
            {
                return malformed();
            }
            if (!mapped)
            {
                endpoints.insert(endpoint);
            }
            return {};
        });
    if (!enumerated)
    {
        return std::unexpected(enumerated.error());
    }
    if (!found)
    {
        return std::nullopt;
    }
    return endpoints;
}

} // namespace wfp_lock::detail
