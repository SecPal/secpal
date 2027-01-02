// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Keep the Linux policy separate from the OCR headers. Bound model loading
// too, before the worker enters the stricter in-memory page policy.
#define GUARD_CONFINEMENT_IMPLEMENTATION
#include "guard-confinement.h"

int restrict_model_load(void)
{
    return close_inherited(3) || limit(RLIMIT_CORE, 0) || limit(RLIMIT_CPU, 3) ||
        limit(RLIMIT_AS, 256 * 1024 * 1024) || limit(RLIMIT_FSIZE, 0);
}
