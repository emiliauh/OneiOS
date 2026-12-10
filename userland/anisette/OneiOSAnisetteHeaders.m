/*
 * SPDX-License-Identifier: MIT
 *
 * OneiOS akd GSA header consistency hooks (part of liboneios-anisette.dylib).
 * Ensures X-Apple-I-MD-LU, X-Mme-Device-Id, and optional X-Mme-Client-Info /
 * User-Agent match the Anisette v3 identity currently active in OneiOSAnisette.m.
 */
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>

#include "oneios_anisette_headers.h"
#include "oneios_anisette_header_policy.h"

static pthread_mutex_t g_header_hook_lock = PTHREAD_MUTEX_INITIALIZER;
static IMP g_orig_addLocalUserUUIDHash = NULL;
static IMP g_orig_addDeviceUDID = NULL;
static IMP g_orig_addClientInfo = NULL;
static IMP g_orig_addDeviceSerialNumber = NULL;
static IMP g_orig_signRequestWithCommonHeaders = NULL;

static bool g_hooked_addLocalUserUUIDHash = false;
static bool g_hooked_addDeviceUDID = false;
static bool g_hooked_addClientInfo = false;
static bool g_hooked_addDeviceSerialNumber = false;
static bool g_hooked_signRequestWithCommonHeaders = false;

static void
oa_swizzle_instance_once(Class cls, SEL sel, IMP newImp, IMP *origOut, bool *hookedFlag)
{
	if (!cls || !sel || !newImp || !hookedFlag || *hookedFlag) {
		return;
	}
	Method m = class_getInstanceMethod(cls, sel);
	if (!m) {
		return;
	}
	if (origOut && !*origOut) {
		*origOut = method_getImplementation(m);
	}
	(void)method_setImplementation(m, newImp);
	*hookedFlag = true;
}

static bool
oa_host_is_empty_or_apple_auth(NSURL *url)
{
	NSString *host = url.host;
	if (host == nil || host.length == 0) {
		return true;
	}
	return oneios_anisette_host_is_apple_auth([host UTF8String]);
}

static bool
oa_host_is_strictly_apple_auth(NSURL *url)
{
	NSString *host = url.host;
	if (host == nil || host.length == 0) {
		return false;
	}
	return oneios_anisette_host_is_apple_auth([host UTF8String]);
}

static void
oa_set_header_cstr(NSMutableURLRequest *req, NSString *name, const char *val)
{
	if (!req || !name || val == NULL || val[0] == '\0') {
		return;
	}
	NSString *nsVal = [NSString stringWithUTF8String:val];
	if (nsVal != nil) {
		[req setValue:nsVal forHTTPHeaderField:name];
	}
}

static void
oa_hook_ak_addLocalUserUUIDHashHeader(id self, SEL _cmd)
{
	if (g_orig_addLocalUserUUIDHash) {
		((void (*)(id, SEL))g_orig_addLocalUserUUIDHash)(self, _cmd);
	}
	if (!self || ![self isKindOfClass:[NSMutableURLRequest class]]) {
		return;
	}
	NSMutableURLRequest *req = (NSMutableURLRequest *)self;
	if (!oa_host_is_empty_or_apple_auth(req.URL)) {
		return;
	}
	char md_lu[256];
	char device_id[256];
	char client_info[512];
	char user_agent[256];
	if (!oneios_anisette_current_identity(md_lu, sizeof(md_lu),
	                                      device_id, sizeof(device_id),
	                                      client_info, sizeof(client_info),
	                                      user_agent, sizeof(user_agent))) {
		return;
	}
	oa_set_header_cstr(req, @"X-Apple-I-MD-LU", md_lu);
}

static void
oa_hook_ak_addDeviceUDIDHeader(id self, SEL _cmd)
{
	if (g_orig_addDeviceUDID) {
		((void (*)(id, SEL))g_orig_addDeviceUDID)(self, _cmd);
	}
	if (!self || ![self isKindOfClass:[NSMutableURLRequest class]]) {
		return;
	}
	NSMutableURLRequest *req = (NSMutableURLRequest *)self;
	if (!oa_host_is_empty_or_apple_auth(req.URL)) {
		return;
	}
	char md_lu[256];
	char device_id[256];
	char client_info[512];
	char user_agent[256];
	if (!oneios_anisette_current_identity(md_lu, sizeof(md_lu),
	                                      device_id, sizeof(device_id),
	                                      client_info, sizeof(client_info),
	                                      user_agent, sizeof(user_agent))) {
		return;
	}
	oa_set_header_cstr(req, @"X-Mme-Device-Id", device_id);
}

static void
oa_hook_ak_addClientInfoHeader(id self, SEL _cmd)
{
	if (g_orig_addClientInfo) {
		((void (*)(id, SEL))g_orig_addClientInfo)(self, _cmd);
	}
	if (!self || ![self isKindOfClass:[NSMutableURLRequest class]]) {
		return;
	}
	NSMutableURLRequest *req = (NSMutableURLRequest *)self;
	if (!oa_host_is_empty_or_apple_auth(req.URL)) {
		return;
	}
	char md_lu[256];
	char device_id[256];
	char client_info[512];
	char user_agent[256];
	if (!oneios_anisette_current_identity(md_lu, sizeof(md_lu),
	                                      device_id, sizeof(device_id),
	                                      client_info, sizeof(client_info),
	                                      user_agent, sizeof(user_agent))) {
		return;
	}
	if (client_info[0] != '\0') {
		oa_set_header_cstr(req, @"X-Mme-Client-Info", client_info);
		if (user_agent[0] != '\0') {
			oa_set_header_cstr(req, @"User-Agent", user_agent);
		}
	}
}

static void
oa_hook_ak_addDeviceSerialNumberHeader(id self, SEL _cmd)
{
	if (g_orig_addDeviceSerialNumber) {
		((void (*)(id, SEL))g_orig_addDeviceSerialNumber)(self, _cmd);
	}
	if (!self || ![self isKindOfClass:[NSMutableURLRequest class]]) {
		return;
	}
	NSMutableURLRequest *req = (NSMutableURLRequest *)self;
	if (!oa_host_is_empty_or_apple_auth(req.URL)) {
		return;
	}
	char md_lu[256];
	char device_id[256];
	char client_info[512];
	char user_agent[256];
	if (!oneios_anisette_current_identity(md_lu, sizeof(md_lu),
	                                      device_id, sizeof(device_id),
	                                      client_info, sizeof(client_info),
	                                      user_agent, sizeof(user_agent))) {
		return;
	}
	[req setValue:@"0" forHTTPHeaderField:@"X-Apple-I-SRL-NO"];
}

static void
oa_hook_signRequestWithCommonHeaders(id self, SEL _cmd, id reqObj)
{
	if (g_orig_signRequestWithCommonHeaders) {
		((void (*)(id, SEL, id))g_orig_signRequestWithCommonHeaders)(self, _cmd, reqObj);
	}
	if (!reqObj || ![reqObj isKindOfClass:[NSMutableURLRequest class]]) {
		return;
	}
	NSMutableURLRequest *req = (NSMutableURLRequest *)reqObj;
	if (!oa_host_is_strictly_apple_auth(req.URL)) {
		return;
	}
	char md_lu[256];
	char device_id[256];
	char client_info[512];
	char user_agent[256];
	if (!oneios_anisette_current_identity(md_lu, sizeof(md_lu),
	                                      device_id, sizeof(device_id),
	                                      client_info, sizeof(client_info),
	                                      user_agent, sizeof(user_agent))) {
		return;
	}
	oa_set_header_cstr(req, @"X-Apple-I-MD-LU", md_lu);
	oa_set_header_cstr(req, @"X-Mme-Device-Id", device_id);
	[req setValue:@"0" forHTTPHeaderField:@"X-Apple-I-SRL-NO"];
	if (client_info[0] != '\0') {
		oa_set_header_cstr(req, @"X-Mme-Client-Info", client_info);
		if (user_agent[0] != '\0') {
			oa_set_header_cstr(req, @"User-Agent", user_agent);
		}
	}
}

void
oneios_anisette_install_header_hooks(void)
{
	pthread_mutex_lock(&g_header_hook_lock);
	Class reqCls = NSClassFromString(@"NSMutableURLRequest");
	if (reqCls != Nil) {
		oa_swizzle_instance_once(reqCls,
		                         NSSelectorFromString(@"ak_addLocalUserUUIDHashHeader"),
		                         (IMP)oa_hook_ak_addLocalUserUUIDHashHeader,
		                         &g_orig_addLocalUserUUIDHash,
		                         &g_hooked_addLocalUserUUIDHash);
		oa_swizzle_instance_once(reqCls,
		                         NSSelectorFromString(@"ak_addDeviceUDIDHeader"),
		                         (IMP)oa_hook_ak_addDeviceUDIDHeader,
		                         &g_orig_addDeviceUDID,
		                         &g_hooked_addDeviceUDID);
		oa_swizzle_instance_once(reqCls,
		                         NSSelectorFromString(@"ak_addClientInfoHeader"),
		                         (IMP)oa_hook_ak_addClientInfoHeader,
		                         &g_orig_addClientInfo,
		                         &g_hooked_addClientInfo);
		oa_swizzle_instance_once(reqCls,
		                         NSSelectorFromString(@"ak_addDeviceSerialNumberHeader"),
		                         (IMP)oa_hook_ak_addDeviceSerialNumberHeader,
		                         &g_orig_addDeviceSerialNumber,
		                         &g_hooked_addDeviceSerialNumber);
	}
	Class delCls = NSClassFromString(@"AKAppleIDServerResourceLoadDelegate");
	if (delCls != Nil) {
		oa_swizzle_instance_once(delCls,
		                         NSSelectorFromString(@"signRequestWithCommonHeaders:"),
		                         (IMP)oa_hook_signRequestWithCommonHeaders,
		                         &g_orig_signRequestWithCommonHeaders,
		                         &g_hooked_signRequestWithCommonHeaders);
	}
	pthread_mutex_unlock(&g_header_hook_lock);
}
