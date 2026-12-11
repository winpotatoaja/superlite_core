#ifndef PASSWALL_SSH_CLIENT_CAPACITY_H
#define PASSWALL_SSH_CLIENT_CAPACITY_H

#include <stdint.h>

/*
 * Capacity is budgeted from the two per-relay ring buffers currently
 * allocated by ssh-core.c: 32 KiB C2S + 256 KiB S2C.
 *
 * Keep these values in sync with C2S_RELAY_BUF_SIZE and S2C_RELAY_BUF_SIZE.
 */
#define SSH_CORE_MAX_CLIENTS_HARD_LIMIT 1024U
#define SSH_CORE_DEFAULT_MAX_CLIENTS_FALLBACK 256U
#define SSH_CORE_CLIENT_RAM_BUDGET_PERCENT 30U
#define SSH_CORE_CLIENT_FD_RESERVE 32U
#define SSH_CORE_C2S_RELAY_BUF_SIZE 32768U
#define SSH_CORE_S2C_RELAY_BUF_SIZE 262144U
#define SSH_CORE_CLIENT_BUFFER_BYTES \
    ((uint64_t)SSH_CORE_C2S_RELAY_BUF_SIZE + \
     (uint64_t)SSH_CORE_S2C_RELAY_BUF_SIZE)

/* Return the maximum client count allowed by the process soft NOFILE limit. */
static inline uint32_t ssh_core_client_capacity_by_nofile(uint64_t nofile_soft_limit) {
    uint64_t available;

    if (nofile_soft_limit == UINT64_MAX) {
        return SSH_CORE_MAX_CLIENTS_HARD_LIMIT;
    }

    available = nofile_soft_limit > SSH_CORE_CLIENT_FD_RESERVE
                    ? nofile_soft_limit - SSH_CORE_CLIENT_FD_RESERVE
                    : 1U;
    if (available > SSH_CORE_MAX_CLIENTS_HARD_LIMIT) {
        available = SSH_CORE_MAX_CLIENTS_HARD_LIMIT;
    }
    if (available == 0U) available = 1U;
    return (uint32_t)available;
}

/*
 * Use 256 clients when RAM detection is unavailable, while still respecting
 * the process file-descriptor limit and its reserved internal descriptors.
 */
static inline uint32_t ssh_core_client_capacity_fallback(uint64_t nofile_soft_limit) {
    uint32_t fd_clients = ssh_core_client_capacity_by_nofile(nofile_soft_limit);
    return SSH_CORE_DEFAULT_MAX_CLIENTS_FALLBACK < fd_clients
               ? SSH_CORE_DEFAULT_MAX_CLIENTS_FALLBACK
               : fd_clients;
}

/*
 * Allocate at most 30% of MemTotal to the per-client relay rings.
 * Integer division rounds down, so the configured buffer budget never
 * exceeds the selected percentage. The file-descriptor ceiling is applied
 * independently because each accepted SOCKS client owns a local socket.
 */
static inline uint32_t ssh_core_client_capacity_from_resources(
    uint64_t total_ram_bytes, uint64_t nofile_soft_limit) {
    uint64_t ram_budget_bytes;
    uint64_t ram_clients;
    uint32_t fd_clients;

    /* Exact floor(total_ram_bytes * 30 / 100), without multiplication overflow. */
    ram_budget_bytes = (total_ram_bytes / 100U) * SSH_CORE_CLIENT_RAM_BUDGET_PERCENT;
    ram_budget_bytes +=
        ((total_ram_bytes % 100U) * SSH_CORE_CLIENT_RAM_BUDGET_PERCENT) / 100U;

    ram_clients = ram_budget_bytes / SSH_CORE_CLIENT_BUFFER_BYTES;
    if (ram_clients == 0U) ram_clients = 1U;
    if (ram_clients > SSH_CORE_MAX_CLIENTS_HARD_LIMIT) {
        ram_clients = SSH_CORE_MAX_CLIENTS_HARD_LIMIT;
    }

    fd_clients = ssh_core_client_capacity_by_nofile(nofile_soft_limit);
    if (ram_clients > fd_clients) ram_clients = fd_clients;
    if (ram_clients == 0U) ram_clients = 1U;

    return (uint32_t)ram_clients;
}

/*
 * Convert the kernel sysinfo result into the default capacity. Keeping the
 * validation here makes the exact production fallback path testable without
 * depending on whether a test host can force sysinfo() itself to fail.
 */
static inline uint32_t ssh_core_client_capacity_from_sysinfo(
    int sysinfo_result, uint64_t totalram, uint64_t mem_unit,
    uint64_t nofile_soft_limit) {
    if (sysinfo_result != 0 || totalram == 0U || mem_unit == 0U ||
        totalram > UINT64_MAX / mem_unit) {
        return ssh_core_client_capacity_fallback(nofile_soft_limit);
    }

    return ssh_core_client_capacity_from_resources(
        totalram * mem_unit, nofile_soft_limit);
}

#endif
