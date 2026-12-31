# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

variable "GITHUB_SHA" {
  default = ""
}

group "default" {
  targets = ["reference", "web", "backend", "guard-validator"]
}

target "reference" {
  target = "runtime"
  no-cache-filter = ["web", "backend"]
  platforms = ["linux/amd64"]
  args = { REVISION = GITHUB_SHA }
  tags = ["secpal-reference:checked"]
}

target "web" {
  inherits = ["reference"]
  target = "web"
  tags = ["secpal-effective:web"]
}

target "backend" {
  inherits = ["reference"]
  target = "backend"
  tags = ["secpal-effective:backend"]
}

target "guard-validator" {
  inherits = ["reference"]
  target = "guard-validator"
  tags = ["secpal-effective:guard-validator"]
}

target "ocr-builder" {
  inherits = ["reference"]
  target = "ocr-builder"
  tags = ["secpal-effective:ocr-builder"]
}

target "runtime-ocr" {
  inherits = ["reference"]
  target = "runtime-ocr"
  tags = ["secpal-ocr:checked"]
}
