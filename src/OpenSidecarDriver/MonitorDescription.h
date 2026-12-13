#pragma once

//
// Static description of the single OpenSidecar virtual monitor: its EDID and the mode table.
//
// The mode table is the only place display modes are defined. Monitor modes (EDID parse / default modes) and target
// modes are both generated from it, so the OS always sees an exact intersection. To add a resolution or refresh rate,
// add a row here. Refresh rates are rational so fractional rates such as 59.94 Hz (60000/1001) need no API change.
//

#include <windows.h>

namespace OpenSidecar
{
    struct DisplayMode
    {
        UINT32 Width;
        UINT32 Height;
        UINT32 RefreshNumerator;
        UINT32 RefreshDenominator;
    };

    inline constexpr DisplayMode c_DisplayModes[] =
    {
        { 1920, 1080, 60, 1 }, // Preferred; must match the EDID detailed timing descriptor
        { 1280,  720, 60, 1 },
        { 1920, 1200, 60, 1 },
        { 2048, 1536, 60, 1 },
        { 2560, 1440, 60, 1 },
        { 2732, 2048, 60, 1 }, // Native pixels for the 12.9-inch iPad display.
    };

    inline constexpr UINT c_DisplayModeCount = ARRAYSIZE(c_DisplayModes);
    inline constexpr UINT c_PreferredModeIndex = 0;

    // EDID 1.4 base block, no extensions. Manufacturer "OSC", product 0x0001, serial 1 / "OSC0001",
    // 60x34 cm, DisplayPort digital 8 bpc, sRGB. Detailed timing 1920x1080@60 (CEA-861 timing, 148.5 MHz).
    // Monitor name descriptor "OpenSidecar" (EDID limits it to 13 characters). Range limits 24-144 Hz.
    // The checksum byte (last) makes the block sum to 0 mod 256.
    inline constexpr BYTE c_Edid[128] =
    {
        0x00,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x00,0x3E,0x63,0x01,0x00,0x01,0x00,0x00,0x00,
        0x00,0x24,0x01,0x04,0xA5,0x3C,0x22,0x78,0x06,0xEE,0x91,0xA3,0x54,0x4C,0x99,0x26,
        0x0F,0x50,0x54,0x00,0x00,0x00,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,
        0x01,0x01,0x01,0x01,0x01,0x01,0x02,0x3A,0x80,0x18,0x71,0x38,0x2D,0x40,0x58,0x2C,
        0x45,0x00,0x58,0x54,0x21,0x00,0x00,0x1E,0x00,0x00,0x00,0xFC,0x00,0x4F,0x70,0x65,
        0x6E,0x53,0x69,0x64,0x65,0x63,0x61,0x72,0x0A,0x20,0x00,0x00,0x00,0xFF,0x00,0x4F,
        0x53,0x43,0x30,0x30,0x30,0x31,0x0A,0x20,0x20,0x20,0x20,0x20,0x00,0x00,0x00,0xFD,
        0x00,0x18,0x90,0x1E,0xFF,0x3C,0x01,0x0A,0x20,0x20,0x20,0x20,0x20,0x20,0x00,0x4C,
    };

    constexpr bool EdidChecksumValid()
    {
        unsigned Sum = 0;
        for (BYTE b : c_Edid)
        {
            Sum += b;
        }
        return (Sum & 0xFF) == 0;
    }
    static_assert(EdidChecksumValid(), "EDID checksum is invalid");

    // A stable container ID lets Windows recognise the same monitor across driver reloads and reboots, so it keeps
    // the user's chosen mode and desktop layout. A random ID (as in the Microsoft sample) makes it a new monitor
    // every time. {6F2B7A0E-5C1D-4E8B-9A31-0C5E2D7B4F10}
    inline constexpr GUID c_MonitorContainerId =
        { 0x6f2b7a0e, 0x5c1d, 0x4e8b, { 0x9a, 0x31, 0x0c, 0x5e, 0x2d, 0x7b, 0x4f, 0x10 } };
}
