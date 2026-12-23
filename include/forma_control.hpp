#pragma once

#include "forma_api.hpp"

namespace forma_control {

// The table handed to the module. Built on first use so no dynamic initialiser
// ordering can hand a half-built table to the module's loader thread.
const forma::forma_api::Api* api();
const forma::forma_api::ApiV2* api_v2();

// Resolves forma_emu_attach in a freshly loaded module and passes the table.
// Returns false when the module does not export it, which means it is not an
// Forma module and will simply have no emu library.
bool attach(void* module);

} // namespace forma_control
