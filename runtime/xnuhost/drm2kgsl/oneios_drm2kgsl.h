// SPDX-License-Identifier: MIT
// What drm2kgsl/patches add to Droid-VM's drm2kgsl_renderer.c for xnuhost (src/gpu3d_kgsl.c). The patches are applied
// to a copy of the file at build time (Makefile); external/virglrenderer stays at its pin.
#ifndef ONEIOS_DRM2KGSL_H
#define ONEIOS_DRM2KGSL_H
#include <stdbool.h>
#include <stdint.h>

struct virgl_context;
struct virgl_context_blob;

// set_guest_blob_fd() for a blob whose pages come as `n` dma-bufs in the blob's order, `sizes[i]` bytes each (whole
// pages): parked for the get_blob() that follows, which imports each into KGSL and binds them one after another at
// the BO's GPU address. Takes the fds, also when it fails. With n == 1 it is set_guest_blob_fd(). 0 or a negative errno.
int drm2kgsl_renderer_set_guest_blob_chunks(struct virgl_context *ctx, uint64_t blob_id, const int *fds, const uint64_t *sizes, unsigned n);
// attach_resource() for a resource made of `n` dma-bufs by another context or by the display: this context imports
// each and knows them as `res_id` (bound when the guest sends GEM_SET_IOVA). The fds stay the caller's. Nothing
// happens when the context already has the resource. 0 or a negative errno.
int drm2kgsl_renderer_attach_chunks(struct virgl_context *ctx, uint32_t res_id, const int *fds, const uint64_t *sizes, unsigned n);
// patch 0005: how often the render server's clock hold started, and the keep-alive submissions it made, since the start.
void drm2kgsl_renderer_hold_stats(uint64_t *holds, uint64_t *keepalives);
// patch 0008/0015: the GPU's level from xnuhost's policy (oneios_gpu_policy.h). `set_tier`: 0 = Governor, 1 = Interactive Mid
// (L3 boost + uclamp 384, no PWR_MAX keep-alives), 2 = Turbo Top (PWR_MAX + L3 boost + keep-alives, uclamp 640).
// `set_level(top)` is a shorthand for `set_tier(top ? 2 : 0)`. Once called, 0002-0006's rules are off.
void drm2kgsl_renderer_set_tier(int tier);
void drm2kgsl_renderer_set_level(int top);
// patch 0008: a context's class (enum og_class: its queues' KGSL priority when they are made) and, for a background context,
// whether its queues carry KGSL's lowest level (PWR_MIN) from their next submission.
void drm2kgsl_renderer_set_class(struct virgl_context *ctx, unsigned cls, bool lowest);
// patch 0007: KGSL's imports since the start, those whose flags were read back (the first 256, then every 64th), and of
// those: asked IO-coherent and kept it, asked and lost it (KGSL dropped it), asked without it, flags not readable.
void drm2kgsl_renderer_import_stats(uint64_t *imports, uint64_t *checked, uint64_t *kept, uint64_t *dropped, uint64_t *plain,
                                    uint64_t *unreadable);
// patch 0016: 3-phase get_blob (begin under renderer lock, unlocked KGSL import/bind, finish under renderer lock).
// begin returns 1 and sets *out_work when unlocked work is needed, 0 when finished synchronously, or < 0 on error.
int drm2kgsl_renderer_get_blob_begin(struct virgl_context *ctx, uint32_t res_id, uint64_t blob_id, uint64_t blob_size,
                                     uint32_t blob_flags, struct virgl_context_blob *blob, void **out_work);
void drm2kgsl_renderer_get_blob_import(void *work);
uint32_t drm2kgsl_renderer_get_blob_work_res_id(const void *work);
int drm2kgsl_renderer_get_blob_finish(void *work, bool reject_res, struct virgl_context_blob *blob, uint32_t *out_res,
                                      uint64_t *out_size);
// patch 0016: deferred object unbind/free for unref (collect under renderer lock, unbind/free unlocked, drop refs under lock).
void drm2kgsl_renderer_defer_free_begin(void **head);
void drm2kgsl_renderer_defer_free_end(void);
void drm2kgsl_renderer_defer_free_unlocked(void *head);
void drm2kgsl_renderer_defer_free_finish(void *head);
// patch 0016: 3-phase chunked attach (begin under renderer lock, unlocked KGSL import, finish/abort under lock).
int drm2kgsl_renderer_attach_chunks_begin(struct virgl_context *ctx, uint32_t res_id, const int *fds,
                                          const uint64_t *sizes, unsigned n, void **out_work);
void drm2kgsl_renderer_attach_chunks_import(void *work);
int drm2kgsl_renderer_attach_chunks_finish(void *work, bool allow, void **defer_out);
#endif
