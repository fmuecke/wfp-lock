// Copyright (C) 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-or-later
// Project: https://github.com/fmuecke/wfp-lock.git

#pragma once

#include "endpoint.h"

#include <cstdint>
#include <optional>
#include <vector>

#include <windows.h>
#include <fwpmtypes.h>

namespace wfp_lock::detail
{

struct Rule
{
    const GUID* layer;
    FWP_ACTION_TYPE action;
    std::uint64_t weight;
    std::uint8_t protocol;
    std::optional<Endpoint> destination; // Default blocks cover every destination.
};

Rule tcp_permit(const Endpoint& endpoint);
std::vector<Rule> build_rules(const AllowSet& allowed);

} // namespace wfp_lock::detail
