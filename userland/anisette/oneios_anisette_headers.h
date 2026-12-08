#pragma once
#include <stdbool.h>
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
bool oneios_anisette_current_identity(
    char *md_lu_out, size_t md_lu_cap,
    char *device_id_out, size_t device_id_cap,
    char *client_info_out, size_t client_info_cap,
    char *user_agent_out, size_t user_agent_cap);
void oneios_anisette_install_header_hooks(void);
#ifdef __cplusplus
}
#endif
