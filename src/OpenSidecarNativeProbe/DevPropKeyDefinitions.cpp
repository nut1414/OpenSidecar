// Own the Windows SDK DEVPROPKEY definitions used by the probe. The SDK
// otherwise declares them extern and this target has no system library that
// exports the property-key objects.
#include <windows.h>
#include <initguid.h>
#include <devpkey.h>
