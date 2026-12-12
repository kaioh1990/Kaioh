# IOSurface Kernel External Method Dispatch Table
## macOS 27 / iOS 27 — com.apple.iokit.IOSurface v402.5

Extracted from kernel kext binary on MacBook Pro M1 Max.
Entry size: **40 bytes** (IOExternalMethodDispatch2 — function + 4 sizes + flags + entitlement ptr).

### Dispatch Logic (externalMethod)
- Max selector: **63 (0x3f)**
- Two dispatch tables: `sMethodDescs` (normal) and `sMethodDescsRestricted` (sandboxed clients)
- Restriction flag at offset 0x127 in IOSurfaceRootUserClient object
- Also: `sTrapDescs` (12 traps) and `sTrapDescsRestricted`

### Full Selector Map (with accurate input/output constraints)

| Sel | Handler | ScIn | StIn | ScOut | StOut | Sandbox | Priority |
|-----|---------|------|------|-------|-------|---------|----------|
| 0 | s_create_surface | 1 | ANY | 0 | 0xc68 | YES | HIGH |
| 1 | s_release_surface | 1 | 0 | 0 | 0 | YES | LOW |
| 2 | s_lock_surface | 0 | 0xc | 0 | 0xc68 | YES | MEDIUM |
| 3 | s_unlock_surface | 0 | 0xc | 0 | 4 | YES | MEDIUM |
| 4 | s_lookup_surface | 1 | 0 | 0 | 0xc68 | **NO** | - |
| 5 | s_set_ycbcrmatrix | 2 | 0 | 0 | 0 | **NO** | - |
| 6 | s_create_surface_fast_path | 0 | 0x20 | 0 | 0xc68 | **NO** | - |
| 7 | s_create_surface_client_mem | 2 | 0 | 0 | 0xc68 | **NO** | - |
| 8 | s_get_ycbcrmatrix | 1 | 0 | 1 | 0 | **NO** | - |
| 9 | **s_set_value** | 0 | **ANY** | 0 | 4 | YES | **CRITICAL** |
| 10 | **s_get_value** | 0 | **ANY** | 0 | **ANY** | YES | **CRITICAL** |
| 11 | **s_remove_value** | 0 | **ANY** | 0 | 4 | YES | HIGH |
| 12 | s_bind_accel | 3 | 0 | 0 | 0 | YES | MEDIUM |
| 13 | s_get_limits | 0 | 0 | 0 | 0x28 | YES | LOW |
| 14 | s_inc_use_count | 2 | 0 | 0 | 0 | YES | MEDIUM |
| 15 | s_dec_use_count | 2 | 0 | 0 | 0 | YES | MEDIUM |
| 16 | s_get_use_count | 1 | 0 | 1 | 0 | **NO** | - |
| 17 | s_set_notify | 0 | 0x18 | 0 | 0 | **NO** | - |
| 18 | s_remove_notify | 0 | 0x18 | 0 | 0 | **NO** | - |
| 19 | s_log | 0 | ANY | 0 | 0 | **NO** | - |
| 20 | s_set_purgeable | 2 | 0 | 1 | 0 | YES | MEDIUM |
| 21 | s_set_ownership | 4 | 0 | 0 | 0 | **NO** | - |
| 22 | s_set_tiled | 2 | 0 | 0 | 0 | **NO** | - |
| 23 | s_is_tiled | 1 | 0 | 1 | 0 | YES | LOW |
| 24 | s_set_timestamp | 0 | ANY | 0 | 0 | **NO** | - |
| 25 | s_get_tile_format | 1 | 0 | 1 | 0 | **NO** | - |
| 26 | s_get_data_value | 0 | ANY | 0 | ANY | **NO** | - |
| 27 | s_set_bulk_attachments | 0 | 0xa0 | 0 | 0 | YES | MEDIUM |
| 28 | s_get_bulk_attachments | 1 | 0 | 0 | 0xa0 | **NO** | - |
| 29 | s_prefetch_pages | 2 | 0 | 0 | 0 | **NO** | - |
| 30 | s_gather_data | 1 | 0 | 0 | ANY | **NO** | - |
| 31 | s_set_cmp_tile_used | 3 | 0 | 0 | 0 | YES | MEDIUM |
| 32 | **s_get_gfx_comm_page** | 0 | 0 | 1 | 0 | YES | **CRITICAL** |
| 33 | s_set_indexed_ts | 3 | 0 | 0 | 0 | **NO** | - |
| 34 | s_lookup_from_port | 1 | 0 | 0 | 0xc68 | YES | HIGH |
| 35 | s_create_port | 2 | 0 | 1 | 0 | YES | HIGH |
| 36 | s_create_shared_event | 1 | 0 | 2 | 0 | YES | MEDIUM |
| 37 | s_signal_shared_event | 2 | 0 | 0 | 0 | YES | MEDIUM |
| 38 | s_query_shared_event | 1 | 0 | 4 | 0 | YES | LOW |
| 39 | s_notify_shared_event | 5 | 0 | 0 | 0 | YES | MEDIUM |
| 40 | s_add_event_port | 0 | 0 | 0 | 0 | YES | MEDIUM |
| 41 | s_remove_event_port | 1 | 0 | 0 | 0 | YES | LOW |
| 42 | s_signal_event_op | 4 | 0 | 0 | 0 | YES | MEDIUM |
| 43 | s_set_gpu_policy | 0 | ANY | 0 | 0 | **NO** | - |
| 44 | s_get_pid_gpu_policy | 1 | 0 | 0 | ANY | **NO** | - |
| 45 | s_set_detach_mode | 4 | 0 | 0 | 0 | **NO** | - |
| 46 | s_set_image_origin | 0 | 0x1c | 0 | 0 | **NO** | - |
| 47 | s_set_ownership_id | 4 | 0 | 0 | 0 | YES | MEDIUM |
| 48 | s_wait_shared_event | 3 | 0 | 0 | 0 | YES | LOW |
| 49 | s_create_mem_pool | 0 | ANY | 2 | 0 | **NO** | - |
| 50 | s_ensure_pool_mem | 1 | ANY | 0 | 0 | **NO** | - |
| 51 | s_flush_pool | 1 | ANY | 0 | 0 | **NO** | - |
| 52 | s_gather_pool_data | 1 | 0 | 0 | ANY | **NO** | - |
| 53 | **s_set_data_property** | 2 | **ANY** | 0 | 0 | YES | **CRITICAL** |
| 54 | **s_get_data_property** | 2 | 0 | 2 | **ANY** | YES | **CRITICAL** |
| 55 | s_clear_data_props | 1 | 0 | 0 | 0 | YES | MEDIUM |
| 56 | s_invalidate | 1 | 0 | 0 | 0 | YES | LOW |
| 57 | **s_set_cv_bridged** | 0 | **ANY** | 0 | 0 | YES | **HIGH** |
| 58 | s_remove_cv_bridged | 1 | 0 | 1 | 0 | YES | MEDIUM |
| 59 | s_remove_bulk_attach | 2 | 0 | 0 | 0 | YES | LOW |
| 60 | s_append_txn | 4 | 0 | 0 | 0 | YES | MEDIUM |
| 61 | s_query_txn_list | 5 | 0 | 3 | 0 | YES | LOW |
| 62 | s_prune_txn_list | 1 | 0 | 0 | 0 | YES | LOW |
| 63 | s_restricted (=sel 0) | 1 | ANY | 0 | 0xc68 | **BLOCKED** | - |

### Sandbox Attack Surface (37 selectors reachable)

**CRITICAL — arbitrary struct input (kernel parses attacker-controlled buffer):**
- Sel 9: `s_set_value` — OSUnserializeBinary dict into kernel, structIn=ANY
- Sel 10: `s_get_value` — read back serialized, structIn=ANY structOut=ANY
- Sel 11: `s_remove_value` — remove key, structIn=ANY
- Sel 53: `s_set_data_property` — raw blob, index+size, structIn=ANY
- Sel 54: `s_get_data_property` — read blob back, structOut=ANY
- Sel 57: `s_set_cv_bridged` — CoreVideo bridged keys, structIn=ANY

**HIGH — info leak / mach port operations:**
- Sel 32: `s_get_gfx_comm_page` — returns kernel address (1 scalar out)
- Sel 34: `s_lookup_from_port` — mach port to surface
- Sel 35: `s_create_port` — surface to mach port

**MEDIUM — refcount/state/event manipulation:**
- Sel 0, 1, 2, 3, 12, 13, 14, 15, 20, 23, 27, 31, 36-42, 47, 48, 55, 56, 58-62

### Blocked from Sandbox (27 selectors)
4, 5, 6, 7, 8, 16, 17, 18, 19, 21, 22, 24, 25, 26, 28, 29, 30, 33, 43, 44, 45, 46, 49, 50, 51, 52, 63

Notable losses: s_create_surface_fast_path(6), s_create_surface_client_mem(7), s_set_gpu_policy(43), s_create_mem_pool(49), s_get_data_value(26)

### Key Observations
1. Entry size is 40 bytes (IOExternalMethodDispatch2), not 24
2. Deny handler at `0x...040263a0` — single function for all blocked selectors
3. Selector 62 has a *different PAC signature* in restricted table (0x8060 vs 0x8050) — worth investigating
4. Selector 63 in normal table points to selector 0's handler — aliased `s_create_surface`
5. The serialized property path (sel 9/10/11) uses OSUnserializeBinary, NOT OSUnserializeXML
6. Data property path (sel 53/54) has hard limits: index < 6, size <= 1024 bytes
