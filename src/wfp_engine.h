// Copyright (C) 2026 Florian Mücke
// SPDX-License-Identifier: GPL-3.0-or-later
// Project: https://github.com/fmuecke/wfp-lock.git

#pragma once

#include "error.h"

#include <functional>
#include <utility>

#include <windows.h>
#include <fwpmtypes.h>
#include <fwpmu.h>

namespace wfp_lock::detail
{

struct Engine
{
    HANDLE value {};

    ~Engine()
    {
        if (value)
        {
            FwpmEngineClose0(value);
        }
    }

    Engine() = default;
    Engine(const Engine&) = delete;
    Engine& operator=(const Engine&) = delete;
    Engine(Engine&& other) noexcept : value(std::exchange(other.value, nullptr)) {}
    Engine& operator=(Engine&& other) noexcept
    {
        if (this != &other)
        {
            if (value)
            {
                FwpmEngineClose0(value);
            }
            value = std::exchange(other.value, nullptr);
        }
        return *this;
    }
};

Result<Engine> open_engine(ExitCode exit_code = ExitCode::wfp);

Result<void> enumerate_filters(
    HANDLE engine, const std::function<Result<void>(const FWPM_FILTER0&)>& visitor);

} // namespace wfp_lock::detail
