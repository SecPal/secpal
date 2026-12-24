// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work

internal fun qualifiedApplication(name: String, version: Long, signer: String) =
    name == "io.secpal.nfc64" && version == 2026122401L &&
        signer == "2a962cccfc6708cac088804703f11704cf0c2568b563d925c42957f58899f7d2"
