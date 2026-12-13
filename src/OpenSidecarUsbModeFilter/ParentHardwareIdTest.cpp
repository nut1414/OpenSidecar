#include "ParentHardwareId.h"
#include <cstdio>
using OpenSidecar::UsbModeFilter::IsExactParentMultiSz;
template<size_t N> constexpr bool Accept(const wchar_t (&ids)[N]) { return IsExactParentMultiSz(ids,N); }
static_assert(Accept(L"USB\\VID_05AC&PID_12AB\0"));
static_assert(Accept(L"usb\\vid_05ac&pid_12ab&rev_123a\0USB\\VID_05AC&PID_12AB\0"));
static_assert(!Accept(L"USB\\VID_05AC&PID_12AB&MI_00\0"));
static_assert(!Accept(L"USB\\VID_05AC&PID_12AB&REV_1234&MI_00\0"));
static_assert(!Accept(L"USB\\VID_05AC&PID_12AB\0USB\\VID_05AC&PID_12AB&MI_00\0"));
static_assert(!Accept(L"USB\\VID_05AC&PID_12AC\0"));
static_assert(!Accept(L"USB\\VID_05AC&PID_12AB&REV_123G\0"));
static_assert(!Accept(L"USB\\VID_05AC&PID_12AB&REV_123\0"));
static_assert(!Accept(L"USB\\VID_05AC&PID_12AB&REV_12345\0"));
static_assert(!Accept(L"USB\\VID_05AC&PID_12AB")); // Missing second NUL.
static_assert(!Accept(L"\0"));
static_assert(!Accept(L"USB\\VID_05AC&PID_12AB\0\0unexpected"));
static_assert(!IsExactParentMultiSz(nullptr,0));
static_assert(!IsExactParentMultiSz(L"",513));
int main() { std::puts("PASS: exact parent IDs accepted; interface IDs and malformed MULTI_SZ rejected (14 compile-time cases)."); }
