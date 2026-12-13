#pragma once

#include <string>
#include <string_view>

namespace OpenSidecar
{
    // One atomic setting shared by the UI and the USB reader. Missing or
    // malformed settings never enable injection.
    struct SidecarInputProfile
    {
        enum class Pad { Off, Local, Swipe, Relative };
        enum class Pencil { Off, Ink, Mouse };
        enum class Level { Low, Normal, High };

        bool Keyboard = false, Mouse = false, Finger = false;
        Pad Trackpad = Pad::Off;
        Pencil Pen = Pencil::Off;
        Level Drag = Level::Normal, Swipe = Level::Normal;

        bool Enabled() const noexcept
        {
            return Keyboard || Mouse || Finger || Trackpad != Pad::Off || Pen != Pencil::Off;
        }

        unsigned HoverMs() const noexcept
        {
            return Drag == Level::Low ? 65 : Drag == Level::High ? 240 : 140;
        }

        int SwipePermille() const noexcept
        {
            return Swipe == Level::Low ? 60 : Swipe == Level::High ? 25 : 40;
        }

        static SidecarInputProfile Preset(int index) noexcept
        {
            switch (index)
            {
            case 1: return { true, true, false, Pad::Swipe, Pencil::Off }; // desk
            case 2: return { true, false, true, Pad::Off, Pencil::Ink }; // draw
            case 3: return { true, true, true, Pad::Swipe, Pencil::Ink };
            default: return {};
            }
        }

        std::string Encode() const
        {
            std::string token = "v1-";
            for (int field : { int(Keyboard), int(Mouse), int(Finger), int(Trackpad),
                    int(Pen), int(Drag), int(Swipe) })
                token += static_cast<char>('0' + field);
            return token;
        }

        static SidecarInputProfile Decode(std::string_view text)
        {
            if (text.substr(0, 3) == "\xef\xbb\xbf") text.remove_prefix(3);
            const auto start = text.find_first_not_of(" \r\n\t");
            if (start == text.npos) return {};
            text = text.substr(start, text.find_last_not_of(" \r\n\t") - start + 1);
            if (text.size() > 16) return {};
            std::string token(text);
            for (char& c : token) if (c >= 'A' && c <= 'Z') c = char(c - 'A' + 'a');
            if (token == "trackpad") return Preset(3);
            if (token == "both" || token == "all" || token == "desktop")
                return { true, true, true, Pad::Off, Pencil::Ink };
            if (token == "pointer" || token == "mouse" || token == "1" || token == "on")
                return Preset(2);
            if (token.size() != 10 || token.substr(0, 3) != "v1-") return {};
            constexpr char limits[] = "1113222";
            for (size_t i = 0; i < 7; ++i)
                if (token[i + 3] < '0' || token[i + 3] > limits[i]) return {};
            return { token[3] == '1', token[4] == '1', token[5] == '1',
                Pad(token[6] - '0'), Pencil(token[7] - '0'),
                Level(token[8] - '0'), Level(token[9] - '0') };
        }
    };
}
