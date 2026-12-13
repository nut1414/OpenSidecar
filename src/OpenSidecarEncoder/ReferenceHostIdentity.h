#pragma once

#include <cstdlib>
#include <string>

namespace OpenSidecar
{
    namespace Detail
    {
        inline std::string HostIdentityValue(const char* name, const char* fallback)
        {
#ifdef _MSC_VER
            char* allocated = nullptr;
            size_t length = 0;
            if (_dupenv_s(&allocated, &length, name) == 0 && allocated != nullptr)
            {
                std::string value(allocated);
                std::free(allocated);
                if (!value.empty())
                    return value;
            }
#else
            const char* value = std::getenv(name);
            if (value != nullptr && *value != '\0')
                return std::string(value);
#endif
            return std::string(fallback);
        }
    }

    // Values the native host advertises in Rapport systemInfo and RemoteXPC.
    //
    // The defaults are the compatibility reference used during interoperability
    // work: a hardware class, not a specific device. They are not identifiers
    // and carry no credential material. To advertise your own Mac instead, set
    // OPENSIDECAR_HOST_MODEL, OPENSIDECAR_HOST_BUILD and OPENSIDECAR_HOST_OS in
    // the environment that starts the probe.
    inline const std::string& ReferenceHostModel()
    {
        static const std::string value =
            Detail::HostIdentityValue("OPENSIDECAR_HOST_MODEL", "MacBookAir9,1");
        return value;
    }

    inline const std::string& ReferenceHostBuild()
    {
        static const std::string value =
            Detail::HostIdentityValue("OPENSIDECAR_HOST_BUILD", "23J631");
        return value;
    }

    inline const std::string& ReferenceHostOSVersion()
    {
        static const std::string value =
            Detail::HostIdentityValue("OPENSIDECAR_HOST_OS", "14.8.9");
        return value;
    }
}
