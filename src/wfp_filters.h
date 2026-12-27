// Copyright (C) 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-or-later
// Project: https://github.com/fmuecke/wfp-lock.git

#pragma once

#include "endpoint.h"
#include "error.h"
#include "wfp_rules.h"

#include <cstddef>
#include <optional>
#include <vector>

#include <windows.h>
#include <fwpmtypes.h>

namespace wfp_lock::detail
{

std::vector<UINT8> policy_identity(PSID sid);
bool is_owned_for(const FWPM_FILTER0& filter, const std::vector<UINT8>& identity);
const FWPM_FILTER_CONDITION0* find_condition(const FWPM_FILTER0& filter, const GUID& field);

Result<std::vector<std::byte>> user_condition_descriptor(PSID sid);
Result<void> add_rule(HANDLE engine, const Rule& rule, FWP_BYTE_BLOB& user_descriptor,
    const std::vector<UINT8>& data, PSECURITY_DESCRIPTOR object_descriptor);
bool matches_rule(const FWPM_FILTER0& filter, const Rule& expected, const std::vector<UINT8>& data,
    const std::vector<std::byte>& user_sd);
Result<void> delete_user_filters(HANDLE engine, const std::vector<UINT8>& identity);

// Reconstructs the allow set from the account's installed permit filters, or
// returns nullopt when the account has no wfp-lock policy. An IPv4 entry's
// mapped IPv6 permit is part of that entry. The caller verifies the result
// after reapplying it.
Result<std::optional<AllowSet>> installed_allow_set(PSID sid);

} // namespace wfp_lock::detail
