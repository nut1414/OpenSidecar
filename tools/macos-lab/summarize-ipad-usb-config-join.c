// Same-target sanitized CDC Union/service-tree join. This helper is intentionally
// separate from the existing descriptor and passive IORegistry collectors.
#include <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/usb/IOUSBLib.h>
#import <IOUSBHost/IOUSBHostDevice.h>

#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if !defined(OPEN_SIDECAR_ENABLE_BOUNDED_CONFIG_JOIN)
int main(void) {
    puts("{\"schema\":\"mac_usb_config_join_v4\",\"status\":\"service_tree_incomplete\",\"target_count\":0,\"descriptor_configuration_count\":0,\"configurations_complete\":false,\"configuration_summaries\":[],\"service_configuration_value_observed\":false,\"service_configuration_value\":0,\"active_configuration_before_observed\":false,\"active_configuration_before\":0,\"active_configuration_after_observed\":false,\"active_configuration_after\":0,\"service_interface_count\":0,\"service_interface_records\":[],\"ncm_data_node_count\":0,\"ethernet_interface_count\":0,\"descriptor_union_pair_count\":0,\"unique_union_pair_count\":0,\"union_pairs\":[],\"io_usb_host_exclusive_ownership_attempted\":false,\"io_usb_host_exclusive_ownership_established\":false,\"configuration_selection_sent\":false,\"device_reset_sent\":false,\"string_descriptors_requested\":false,\"vendor_or_class_requests_sent\":false,\"observed_at_unix_seconds\":0}");
    return 0;
}
#else
enum { MaxTargets = 16, MaxConfigurations = 16, MaxInterfaces = 256,
       MaxEndpointsPerInterface = 32, MaxUnionSlaves = 16,
       MaxIads = 32, MaxConfigurationBytes = 32768 };

typedef struct EndpointRecord {
    uint8_t Address;
    uint8_t Attributes;
    uint16_t MaxPacketSize;
    uint8_t Interval;
    uint8_t HasSuperSpeedCompanion;
    uint8_t MaxBurst;
    uint8_t CompanionAttributes;
    uint16_t BytesPerInterval;
} EndpointRecord;

typedef struct InterfaceRecord {
    uint8_t Number;
    uint8_t Alternate;
    uint8_t DeclaredEndpoints;
    uint8_t Class;
    uint8_t Subclass;
    uint8_t Protocol;
    uint8_t EndpointCount;
    EndpointRecord Endpoints[MaxEndpointsPerInterface];
    uint8_t HasUnion;
    uint8_t UnionMaster;
    uint8_t UnionSlaveCount;
    uint8_t UnionSlaves[MaxUnionSlaves];
    uint8_t NcmFunctionalDescriptorCount;
    uint16_t NcmVersionBcd;
    uint8_t NcmCapabilities;
    uint8_t EthernetFunctionalDescriptorCount;
    uint32_t EthernetStatisticsCapabilities;
    uint16_t EthernetMaxSegmentSize;
    uint16_t EthernetMulticastFilterCount;
    uint8_t EthernetPowerFilterCount;
} InterfaceRecord;

typedef struct IadRecord {
    uint8_t FirstInterface;
    uint8_t InterfaceCount;
    uint8_t Class;
    uint8_t Subclass;
    uint8_t Protocol;
} IadRecord;

typedef struct InterfaceClassTupleCountRecord {
    uint8_t Class;
    uint8_t Subclass;
    uint8_t Protocol;
    uint16_t Count;
} InterfaceClassTupleCountRecord;

typedef struct ConfigurationRecord {
    uint8_t Value;
    uint8_t DeclaredInterfaces;
    uint16_t TotalLength;
    uint16_t InterfaceCount;
    InterfaceClassTupleCountRecord InterfaceClassTupleCounts[MaxInterfaces];
    uint16_t InterfaceClassTupleCount;
    uint16_t ClassSpecificInterfaceDescriptorCount;
    uint16_t ClassSpecificInterfaceSubtypeCounts[256];
    uint16_t UnionCount;
    uint16_t NcmFunctionalDescriptorCount;
    uint16_t EthernetFunctionalDescriptorCount;
    uint16_t DescriptorCount;
    uint16_t OtherDescriptorCount;
    uint16_t DistinctInterfaceNumberCount;
    uint16_t DeclaredInterfaceMismatchCount;
    uint16_t DeclaredEndpointMismatchCount;
    uint16_t UnionMasterMismatchCount;
    uint16_t UnionMissingSlaveCount;
    uint16_t NcmDescriptorLocationMismatchCount;
    uint8_t IadCount;
    IadRecord Iads[MaxIads];
    InterfaceRecord Interfaces[MaxInterfaces];
} ConfigurationRecord;

static ConfigurationRecord g_configurations[MaxConfigurations];

static uint16_t ReadLE16(const uint8_t* p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t ReadLE32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
        ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int GetNumberProperty(io_service_t service, CFStringRef key,
                             int expected) {
    CFTypeRef value = IORegistryEntryCreateCFProperty(
        service, key, kCFAllocatorDefault, 0);
    if (!value) return 0;
    int matches = 0;
    if (CFGetTypeID(value) == CFNumberGetTypeID()) {
        int number = 0;
        matches = CFNumberGetValue((CFNumberRef)value, kCFNumberIntType,
                                   &number) && number == expected;
    }
    CFRelease(value);
    return matches;
}

static int ParseConfiguration(const uint8_t* bytes,
                              size_t availableBytes,
                              ConfigurationRecord* output) {
    if (!bytes || !output || bytes[0] < 9 || bytes[1] != 2 || bytes[5] == 0)
        return 0;
    memset(output, 0, sizeof(*output));
    output->DeclaredInterfaces = bytes[4];
    output->Value = bytes[5];
    output->TotalLength = ReadLE16(bytes + 2);
    if (output->TotalLength < bytes[0] ||
        output->TotalLength > MaxConfigurationBytes ||
        output->TotalLength > availableBytes) return 0;

    int currentInterface = -1;
    uint32_t offset = 0;
    while (offset < output->TotalLength) {
        if (output->TotalLength - offset < 2) return 0;
        const uint8_t length = bytes[offset];
        const uint8_t type = bytes[offset + 1];
        if (length < 2 || length > output->TotalLength - offset) return 0;
        const uint8_t* descriptor = bytes + offset;
        output->DescriptorCount++;

        if (type == 4) {
            if (length < 9 || output->InterfaceCount >= MaxInterfaces) return 0;
            InterfaceRecord* iface = &output->Interfaces[output->InterfaceCount++];
            memset(iface, 0, sizeof(*iface));
            iface->Number = descriptor[2];
            iface->Alternate = descriptor[3];
            iface->DeclaredEndpoints = descriptor[4];
            iface->Class = descriptor[5];
            iface->Subclass = descriptor[6];
            iface->Protocol = descriptor[7];
            uint16_t tuple = 0;
            while (tuple < output->InterfaceClassTupleCount &&
                (output->InterfaceClassTupleCounts[tuple].Class != iface->Class ||
                 output->InterfaceClassTupleCounts[tuple].Subclass != iface->Subclass ||
                 output->InterfaceClassTupleCounts[tuple].Protocol != iface->Protocol))
                tuple++;
            if (tuple == output->InterfaceClassTupleCount) {
                if (output->InterfaceClassTupleCount >= MaxInterfaces) return 0;
                InterfaceClassTupleCountRecord* record =
                    &output->InterfaceClassTupleCounts[output->InterfaceClassTupleCount++];
                record->Class = iface->Class;
                record->Subclass = iface->Subclass;
                record->Protocol = iface->Protocol;
            }
            output->InterfaceClassTupleCounts[tuple].Count++;
            currentInterface = (int)output->InterfaceCount - 1;
        } else if (type == 0x0b) {
            if (length < 8 || output->IadCount >= MaxIads) return 0;
            IadRecord* iad = &output->Iads[output->IadCount++];
            iad->FirstInterface = descriptor[2];
            iad->InterfaceCount = descriptor[3];
            iad->Class = descriptor[4];
            iad->Subclass = descriptor[5];
            iad->Protocol = descriptor[6];
        } else if (type == 5) {
            if (length < 7 || currentInterface < 0) return 0;
            InterfaceRecord* iface = &output->Interfaces[currentInterface];
            if (iface->EndpointCount >= MaxEndpointsPerInterface) return 0;
            EndpointRecord* endpoint = &iface->Endpoints[iface->EndpointCount++];
            endpoint->Address = descriptor[2];
            endpoint->Attributes = descriptor[3];
            endpoint->MaxPacketSize = ReadLE16(descriptor + 4);
            endpoint->Interval = descriptor[6];
        } else if (type == 0x30) {
            if (length < 6 || currentInterface < 0) return 0;
            InterfaceRecord* iface = &output->Interfaces[currentInterface];
            if (iface->EndpointCount == 0) return 0;
            EndpointRecord* endpoint = &iface->Endpoints[iface->EndpointCount - 1];
            if (endpoint->HasSuperSpeedCompanion) return 0;
            endpoint->HasSuperSpeedCompanion = 1;
            endpoint->MaxBurst = descriptor[2];
            endpoint->CompanionAttributes = descriptor[3];
            endpoint->BytesPerInterval = ReadLE16(descriptor + 4);
        } else if (type == 0x24) {
            if (length < 3 || currentInterface < 0) return 0;
            InterfaceRecord* iface = &output->Interfaces[currentInterface];
            output->ClassSpecificInterfaceDescriptorCount++;
            output->ClassSpecificInterfaceSubtypeCounts[descriptor[2]]++;
            if (descriptor[2] == 0x06) {
                if (length < 5 || iface->HasUnion ||
                    length - 4 > MaxUnionSlaves) return 0;
                iface->HasUnion = 1;
                iface->UnionMaster = descriptor[3];
                iface->UnionSlaveCount = (uint8_t)(length - 4);
                for (uint8_t i = 0; i < iface->UnionSlaveCount; ++i)
                    iface->UnionSlaves[i] = descriptor[4 + i];
                output->UnionCount++;
            } else if (descriptor[2] == 0x1a) {
                if (length != 6 || iface->Class != 0x02 ||
                    iface->Alternate != 0 || iface->NcmFunctionalDescriptorCount != 0)
                    return 0;
                iface->NcmFunctionalDescriptorCount++;
                output->NcmFunctionalDescriptorCount++;
                if (iface->Class != 0x02 || iface->Subclass != 0x0d)
                    output->NcmDescriptorLocationMismatchCount++;
                iface->NcmVersionBcd = ReadLE16(descriptor + 3);
                iface->NcmCapabilities = descriptor[5];
            } else if (descriptor[2] == 0x0f) {
                if (length != 13 || iface->Class != 0x02 ||
                    iface->Alternate != 0 || iface->EthernetFunctionalDescriptorCount != 0)
                    return 0;
                iface->EthernetFunctionalDescriptorCount++;
                output->EthernetFunctionalDescriptorCount++;
                iface->EthernetStatisticsCapabilities = ReadLE32(descriptor + 4);
                iface->EthernetMaxSegmentSize = ReadLE16(descriptor + 8);
                iface->EthernetMulticastFilterCount = ReadLE16(descriptor + 10);
                iface->EthernetPowerFilterCount = descriptor[12];
            }
        } else if (type != 2) {
            output->OtherDescriptorCount++;
        }
        offset += length;
    }
    for (uint16_t i = 0; i < output->InterfaceCount; ++i) {
        InterfaceRecord* iface = &output->Interfaces[i];
        int seenEarlier = 0;
        for (uint16_t j = 0; j < i; ++j) {
            if (output->Interfaces[j].Number == iface->Number &&
                output->Interfaces[j].Alternate == iface->Alternate)
                return 0;
            if (output->Interfaces[j].Number == iface->Number)
                seenEarlier = 1;
        }
        if (!seenEarlier) output->DistinctInterfaceNumberCount++;
        if (iface->DeclaredEndpoints != iface->EndpointCount)
            output->DeclaredEndpointMismatchCount++;
        if (iface->HasUnion) {
            if (iface->UnionMaster != iface->Number ||
                iface->Class != 0x02 || iface->Subclass != 0x0d)
                output->UnionMasterMismatchCount++;
            for (uint8_t s = 0; s < iface->UnionSlaveCount; ++s) {
                int found = 0;
                for (uint16_t j = 0; j < output->InterfaceCount; ++j)
                    if (output->Interfaces[j].Number == iface->UnionSlaves[s]) found = 1;
                if (!found) output->UnionMissingSlaveCount++;
            }
        }
    }
    if (output->DistinctInterfaceNumberCount != output->DeclaredInterfaces)
        output->DeclaredInterfaceMismatchCount++;
    return offset == output->TotalLength;
}


enum { MaxServiceInterfaces = 512, MaxServiceNodes = 8192,
       MaxUnionPairRecords = 65536, MaxServiceDepth = 64 };

typedef struct ServiceInterfaceRecord {
    bool ConfigurationValueObserved;
    uint8_t ConfigurationValue;
    bool NumberObserved;
    uint8_t Number;
    bool ClassObserved;
    uint8_t Class;
    bool SubclassObserved;
    uint8_t Subclass;
    bool ProtocolObserved;
    uint8_t Protocol;
    bool AlternateObserved;
    uint8_t Alternate;
    bool EndpointCountObserved;
    uint8_t EndpointCount;
    uint32_t NcmDataDescendantCount;
    uint32_t EthernetDescendantCount;
} ServiceInterfaceRecord;

typedef struct UnionPairRecord {
    uint8_t ConfigurationValue;
    uint8_t MasterInterface;
    uint8_t SlaveInterface;
    uint32_t ControlInterfaceMatches;
    uint32_t DataInterfaceMatches;
    uint32_t NcmDataDescendantCount;
    uint32_t EthernetDescendantCount;
    uint8_t NcmFunctionalDescriptorCount;
    uint16_t NcmVersionBcd;
    uint8_t NcmCapabilities;
    uint8_t EthernetFunctionalDescriptorCount;
    uint16_t EthernetMaxSegmentSize;
    const char* JoinStatus;
} UnionPairRecord;

typedef struct CaptureResult {
    const char* Status;
    uint32_t TargetCount;
    uint32_t DescriptorConfigurationCount;
    uint32_t ParsedConfigurationCount;
    bool ConfigurationsComplete;
    ServiceInterfaceRecord ServiceInterfaces[MaxServiceInterfaces];
    uint32_t ServiceInterfaceNodeCount;
    uint32_t ServiceInterfaceClassMatchCount;
    uint32_t ServiceInterfaceCount;
    uint32_t NcmDataNodeCount;
    uint32_t EthernetInterfaceCount;
    UnionPairRecord UnionPairs[MaxUnionPairRecords];
    uint32_t UnionPairCount;
    uint32_t UniqueUnionPairCount;
    bool IoUsbHostExclusiveOwnershipAttempted;
    bool IoUsbHostExclusiveOwnershipEstablished;
    bool ServiceSnapshotComplete;
    bool ServiceConfigurationObserved;
    uint8_t ServiceConfigurationValue;
    bool ActiveConfigurationBeforeObserved;
    uint8_t ActiveConfigurationBefore;
    bool ActiveConfigurationAfterObserved;
    uint8_t ActiveConfigurationAfter;
    uint32_t ServiceNodeCount;
} CaptureResult;

static CaptureResult g_result;

static void InitializeResult(void) {
    memset(&g_result, 0, sizeof(g_result));
    g_result.Status = "service_tree_incomplete";
    g_result.ServiceSnapshotComplete = true;
}

static int ReadUnsignedProperty(io_service_t service,
                                const CFStringRef* keys,
                                size_t keyCount,
                                uint32_t maximum,
                                uint32_t* output) {
    if (!output) return 0;
    for (size_t i = 0; i < keyCount; ++i) {
        CFTypeRef value = IORegistryEntryCreateCFProperty(
            service, keys[i], kCFAllocatorDefault, 0);
        if (!value) continue;
        uint64_t parsed = UINT64_MAX;
        if (CFGetTypeID(value) == CFNumberGetTypeID()) {
            int64_t signedValue = -1;
            if (CFNumberGetValue((CFNumberRef)value, kCFNumberSInt64Type,
                                 &signedValue) && signedValue >= 0)
                parsed = (uint64_t)signedValue;
        } else if (CFGetTypeID(value) == CFDataGetTypeID()) {
            CFIndex length = CFDataGetLength((CFDataRef)value);
            if (length > 0 && length <= 8) {
                const UInt8* bytes = CFDataGetBytePtr((CFDataRef)value);
                parsed = 0;
                for (CFIndex j = 0; j < length; ++j)
                    parsed |= ((uint64_t)bytes[j]) << (8u * (unsigned)j);
            }
        } else if (CFGetTypeID(value) == CFStringGetTypeID()) {
            char text[32] = {0};
            if (CFStringGetCString((CFStringRef)value, text, sizeof(text),
                                   kCFStringEncodingUTF8)) {
                char* end = NULL;
                const unsigned long long number = strtoull(text, &end, 0);
                if (end != text && *end == '\0') parsed = number;
            }
        }
        CFRelease(value);
        if (parsed <= maximum) {
            *output = (uint32_t)parsed;
            return 1;
        }
    }
    return 0;
}

static int ReadInterfaceRecord(io_service_t service,
                               ServiceInterfaceRecord* record) {
    static const CFStringRef configurationKeys[] = {
        CFSTR("bConfigurationValue"), CFSTR("USB Configuration Value"),
        CFSTR("Configuration Value")
    };
    static const CFStringRef numberKeys[] = {
        CFSTR("bInterfaceNumber"), CFSTR("USB Interface Number")
    };
    static const CFStringRef classKeys[] = {
        CFSTR("bInterfaceClass"), CFSTR("USB Interface Class")
    };
    static const CFStringRef subclassKeys[] = {
        CFSTR("bInterfaceSubClass"), CFSTR("USB Interface Subclass")
    };
    static const CFStringRef protocolKeys[] = {
        CFSTR("bInterfaceProtocol"), CFSTR("USB Interface Protocol")
    };
    static const CFStringRef alternateKeys[] = {
        CFSTR("bAlternateSetting"), CFSTR("USB Alternate Setting")
    };
    static const CFStringRef endpointKeys[] = {
        CFSTR("bNumEndpoints"), CFSTR("USB Number of Endpoints")
    };
    uint32_t config = 0, number = 0, klass = 0, subclass = 0;
    uint32_t protocol = 0, alternate = 0, endpoints = 0;
    const bool hasConfig = ReadUnsignedProperty(service, configurationKeys,
        sizeof(configurationKeys) / sizeof(configurationKeys[0]), 255, &config) != 0;
    const bool hasNumber = ReadUnsignedProperty(service, numberKeys,
        sizeof(numberKeys) / sizeof(numberKeys[0]), 255, &number) != 0;
    const bool hasClass = ReadUnsignedProperty(service, classKeys,
        sizeof(classKeys) / sizeof(classKeys[0]), 255, &klass) != 0;
    const bool hasSubclass = ReadUnsignedProperty(service, subclassKeys,
        sizeof(subclassKeys) / sizeof(subclassKeys[0]), 255, &subclass) != 0;
    const bool hasProtocol = ReadUnsignedProperty(service, protocolKeys,
        sizeof(protocolKeys) / sizeof(protocolKeys[0]), 255, &protocol) != 0;
    const bool hasAlternate = ReadUnsignedProperty(service, alternateKeys,
        sizeof(alternateKeys) / sizeof(alternateKeys[0]), 255, &alternate) != 0;
    const bool hasEndpoints = ReadUnsignedProperty(service, endpointKeys,
        sizeof(endpointKeys) / sizeof(endpointKeys[0]), 255, &endpoints) != 0;
    memset(record, 0, sizeof(*record));
    record->ConfigurationValueObserved = hasConfig;
    record->ConfigurationValue = (uint8_t)config;
    record->NumberObserved = hasNumber;
    record->Number = (uint8_t)number;
    record->ClassObserved = hasClass;
    record->Class = (uint8_t)klass;
    record->SubclassObserved = hasSubclass;
    record->Subclass = (uint8_t)subclass;
    record->ProtocolObserved = hasProtocol;
    record->Protocol = (uint8_t)protocol;
    record->AlternateObserved = hasAlternate;
    record->Alternate = (uint8_t)alternate;
    record->EndpointCountObserved = hasEndpoints;
    record->EndpointCount = (uint8_t)endpoints;
    return hasConfig && hasNumber && hasClass && hasSubclass && hasProtocol &&
        hasAlternate && hasEndpoints;
}

static void WalkServiceTree(io_service_t node,
                            int32_t interfaceIndex,
                            uint32_t depth) {
    if (depth > MaxServiceDepth ||
        g_result.ServiceNodeCount >= MaxServiceNodes) {
        g_result.ServiceSnapshotComplete = false;
        return;
    }
    g_result.ServiceNodeCount++;
    io_name_t className = {0};
    if (IOObjectGetClass(node, className) != KERN_SUCCESS) {
        g_result.ServiceSnapshotComplete = false;
    } else {
        const bool exactInterfaceClass =
            strcmp(className, "IOUSBHostInterface") == 0;
        ServiceInterfaceRecord record = {0};
        const bool completeInterfaceProperties =
            ReadInterfaceRecord(node, &record) != 0;
        if (exactInterfaceClass || completeInterfaceProperties) {
            g_result.ServiceInterfaceNodeCount++;
            if (exactInterfaceClass) g_result.ServiceInterfaceClassMatchCount++;
            if (g_result.ServiceInterfaceCount >= MaxServiceInterfaces) {
                g_result.ServiceSnapshotComplete = false;
                interfaceIndex = -1;
            } else {
                if (!completeInterfaceProperties) {
                    g_result.ServiceSnapshotComplete = false;
                    interfaceIndex = -1;
                } else {
                    interfaceIndex = (int32_t)g_result.ServiceInterfaceCount;
                    g_result.ServiceInterfaces[g_result.ServiceInterfaceCount++] = record;
                }
            }
        }
        if (strcmp(className, "AppleUSBNCMData") == 0) {
            g_result.NcmDataNodeCount++;
            if (interfaceIndex >= 0 &&
                (uint32_t)interfaceIndex < g_result.ServiceInterfaceCount) {
                g_result.ServiceInterfaces[interfaceIndex].NcmDataDescendantCount++;
            } else {
                g_result.ServiceSnapshotComplete = false;
            }
        } else if (strcmp(className, "IOEthernetInterface") == 0) {
            g_result.EthernetInterfaceCount++;
            if (interfaceIndex >= 0 &&
                (uint32_t)interfaceIndex < g_result.ServiceInterfaceCount) {
                g_result.ServiceInterfaces[interfaceIndex].EthernetDescendantCount++;
            } else {
                g_result.ServiceSnapshotComplete = false;
            }
        }
    }

    io_iterator_t children = IO_OBJECT_NULL;
    if (IORegistryEntryGetChildIterator(node, kIOServicePlane, &children) != KERN_SUCCESS) {
        g_result.ServiceSnapshotComplete = false;
        return;
    }
    for (io_service_t child = IOIteratorNext(children);
         child != IO_OBJECT_NULL; child = IOIteratorNext(children)) {
        WalkServiceTree(child, interfaceIndex, depth + 1);
        IOObjectRelease(child);
    }
    IOObjectRelease(children);
}

static int ReadConfigurationValue(io_service_t service, uint8_t* value) {
    static const CFStringRef keys[] = { CFSTR("bConfigurationValue") };
    uint32_t parsed = 0;
    if (!ReadUnsignedProperty(service, keys, 1, 255, &parsed)) return 0;
    *value = (uint8_t)parsed;
    return 1;
}

static void SnapshotServiceTree(io_service_t target) {
    WalkServiceTree(target, -1, 0);
    if (g_result.ServiceInterfaceCount == 0) {
        g_result.ServiceSnapshotComplete = false;
        return;
    }
    if (!g_result.ServiceInterfaces[0].ConfigurationValueObserved) {
        g_result.ServiceSnapshotComplete = false;
        return;
    }
    uint8_t config = g_result.ServiceInterfaces[0].ConfigurationValue;
    for (uint32_t i = 1; i < g_result.ServiceInterfaceCount; ++i) {
        const ServiceInterfaceRecord* item = &g_result.ServiceInterfaces[i];
        if (item->ConfigurationValueObserved && item->ConfigurationValue != config)
            g_result.ServiceSnapshotComplete = false;
    }
    g_result.ServiceConfigurationObserved = true;
    g_result.ServiceConfigurationValue = config;
    g_result.ActiveConfigurationBeforeObserved =
        ReadConfigurationValue(target, &g_result.ActiveConfigurationBefore) != 0;
    if (g_result.ActiveConfigurationBeforeObserved &&
        g_result.ActiveConfigurationBefore != config)
        g_result.ServiceSnapshotComplete = false;
}

static int ServiceTupleMatches(const ServiceInterfaceRecord* service,
                               uint8_t configuration,
                               const InterfaceRecord* descriptor) {
    return service->ConfigurationValueObserved && service->NumberObserved &&
        service->ClassObserved && service->SubclassObserved &&
        service->ProtocolObserved && service->AlternateObserved &&
        service->EndpointCountObserved &&
        service->ConfigurationValue == configuration &&
        service->Number == descriptor->Number &&
        service->Class == descriptor->Class &&
        service->Subclass == descriptor->Subclass &&
        service->Protocol == descriptor->Protocol &&
        service->Alternate == descriptor->Alternate &&
        service->EndpointCount == descriptor->EndpointCount;
}

static uint32_t CountInterfaceMatches(const ConfigurationRecord* config,
                                      uint8_t interfaceNumber,
                                      bool requireNcmControl,
                                      uint32_t* ncmCount,
                                      uint32_t* ethernetCount) {
    uint32_t matches = 0;
    if (ncmCount) *ncmCount = 0;
    if (ethernetCount) *ethernetCount = 0;
    for (uint16_t d = 0; d < config->InterfaceCount; ++d) {
        const InterfaceRecord* descriptor = &config->Interfaces[d];
        if (descriptor->Number != interfaceNumber) continue;
        if (requireNcmControl &&
            (descriptor->Class != 0x02 || descriptor->Subclass != 0x0d ||
             descriptor->Alternate != 0 || !descriptor->HasUnion ||
             descriptor->NcmFunctionalDescriptorCount == 0))
            continue;
        for (uint32_t s = 0; s < g_result.ServiceInterfaceCount; ++s) {
            const ServiceInterfaceRecord* service = &g_result.ServiceInterfaces[s];
            if (!ServiceTupleMatches(service, config->Value, descriptor)) continue;
            matches++;
            if (ncmCount) *ncmCount += service->NcmDataDescendantCount;
            if (ethernetCount) *ethernetCount += service->EthernetDescendantCount;
        }
    }
    return matches;
}

static int AppendUnionPair(const ConfigurationRecord* config,
                           const InterfaceRecord* control,
                           uint8_t slave) {
    if (g_result.UnionPairCount >= MaxUnionPairRecords) return 0;
    UnionPairRecord pair = {0};
    pair.ConfigurationValue = config->Value;
    pair.MasterInterface = control->UnionMaster;
    pair.SlaveInterface = slave;
    pair.NcmFunctionalDescriptorCount = control->NcmFunctionalDescriptorCount;
    pair.NcmVersionBcd = control->NcmVersionBcd;
    pair.NcmCapabilities = control->NcmCapabilities;
    pair.EthernetFunctionalDescriptorCount = control->EthernetFunctionalDescriptorCount;
    pair.EthernetMaxSegmentSize = control->EthernetMaxSegmentSize;
    pair.JoinStatus = "not_current_configuration";
    if (g_result.ServiceConfigurationObserved &&
        config->Value == g_result.ServiceConfigurationValue &&
        g_result.ServiceSnapshotComplete) {
        pair.ControlInterfaceMatches = CountInterfaceMatches(
            config, control->UnionMaster, true, NULL, NULL);
        pair.DataInterfaceMatches = CountInterfaceMatches(
            config, slave, false, &pair.NcmDataDescendantCount,
            &pair.EthernetDescendantCount);
        if (pair.ControlInterfaceMatches == 1 && pair.DataInterfaceMatches == 1) {
            pair.JoinStatus = "unique";
            g_result.UniqueUnionPairCount++;
        } else if (pair.ControlInterfaceMatches > 1 || pair.DataInterfaceMatches > 1) {
            pair.JoinStatus = "ambiguous";
        } else {
            pair.JoinStatus = "missing";
        }
    } else if (!g_result.ServiceSnapshotComplete) {
        pair.JoinStatus = "incomplete";
    }
    g_result.UnionPairs[g_result.UnionPairCount++] = pair;
    return 1;
}

static int BuildUnionPairs(void) {
    bool currentConfigurationHasUnion = false;
    bool currentConfigurationPairsUnique = true;
    bool serviceConfigurationPresent = false;
    for (uint16_t c = 0; c < g_result.DescriptorConfigurationCount; ++c) {
        const ConfigurationRecord* config = &g_configurations[c];
        if (config->Value == g_result.ServiceConfigurationValue)
            serviceConfigurationPresent = true;
        for (uint16_t i = 0; i < config->InterfaceCount; ++i) {
            const InterfaceRecord* control = &config->Interfaces[i];
            if (!control->HasUnion) continue;
            for (uint8_t s = 0; s < control->UnionSlaveCount; ++s) {
                if (!AppendUnionPair(config, control, control->UnionSlaves[s]))
                    return 0;
                if (g_result.ServiceConfigurationObserved &&
                    config->Value == g_result.ServiceConfigurationValue) {
                    currentConfigurationHasUnion = true;
                    if (strcmp(g_result.UnionPairs[g_result.UnionPairCount - 1].JoinStatus,
                               "unique") != 0)
                        currentConfigurationPairsUnique = false;
                }
            }
        }
    }
    if (!g_result.ServiceConfigurationObserved || !serviceConfigurationPresent ||
        !g_result.ServiceSnapshotComplete) return 0;
    if (g_result.NcmDataNodeCount > 0 && !currentConfigurationHasUnion) return 0;
    return currentConfigurationPairsUnique;
}

static void PrintResult(void) {
    printf("{\"schema\":\"mac_usb_config_join_v4\",\"status\":\"%s\","
           "\"target_count\":%u,\"descriptor_configuration_count\":%u,"
           "\"configurations_complete\":%s,\"configuration_summaries\":[",
           g_result.Status ? g_result.Status : "service_tree_incomplete",
           g_result.TargetCount, g_result.DescriptorConfigurationCount,
           g_result.ConfigurationsComplete ? "true" : "false");
    for (uint32_t c = 0; c < g_result.ParsedConfigurationCount; ++c) {
        const ConfigurationRecord* config = &g_configurations[c];
        uint32_t endpointCount = 0;
        for (uint16_t i = 0; i < config->InterfaceCount; ++i)
            endpointCount += config->Interfaces[i].EndpointCount;
        if (c) putchar(',');
        printf("{\"descriptor_index\":%u,\"configuration_value\":%u,"
               "\"total_length_bytes\":%u,\"declared_interface_count\":%u,"
               "\"distinct_interface_count\":%u,\"interface_descriptor_count\":%u,"
               "\"endpoint_descriptor_count\":%u,\"descriptor_count\":%u,"
               "\"class_specific_interface_descriptor_count\":%u,"
               "\"union_descriptor_count\":%u,\"ncm_functional_descriptor_count\":%u,"
               "\"ethernet_functional_descriptor_count\":%u,\"iad_descriptor_count\":%u,"
               "\"other_descriptor_count\":%u,\"interface_class_tuple_counts\":[",
               c, config->Value, config->TotalLength, config->DeclaredInterfaces,
               config->DistinctInterfaceNumberCount, config->InterfaceCount,
               endpointCount, config->DescriptorCount,
               config->ClassSpecificInterfaceDescriptorCount, config->UnionCount,
               config->NcmFunctionalDescriptorCount,
               config->EthernetFunctionalDescriptorCount, config->IadCount,
               config->OtherDescriptorCount);
        for (uint16_t i = 0; i < config->InterfaceClassTupleCount; ++i) {
            const InterfaceClassTupleCountRecord* tuple =
                &config->InterfaceClassTupleCounts[i];
            if (i) putchar(',');
            printf("{\"class\":%u,\"subclass\":%u,\"protocol\":%u,\"count\":%u}",
                   tuple->Class, tuple->Subclass, tuple->Protocol, tuple->Count);
        }
        printf("],\"class_specific_interface_subtype_counts\":[");
        bool firstSubtype = true;
        for (uint32_t subtype = 0; subtype < 256; ++subtype) {
            const uint16_t count = config->ClassSpecificInterfaceSubtypeCounts[subtype];
            if (!count) continue;
            if (!firstSubtype) putchar(',');
            printf("{\"subtype\":%u,\"count\":%u}", subtype, count);
            firstSubtype = false;
        }
        printf("]}");
    }
    printf("],\"service_configuration_value_observed\":%s,"
           "\"service_configuration_value\":%u,"
           "\"active_configuration_before_observed\":%s,"
           "\"active_configuration_before\":%u,"
           "\"active_configuration_after_observed\":%s,"
           "\"active_configuration_after\":%u,"
           "\"service_interface_node_count\":%u,"
           "\"service_interface_class_match_count\":%u,"
           "\"service_interface_count\":%u,"
           "\"service_interface_records\":[",
           g_result.ServiceConfigurationObserved ? "true" : "false",
           g_result.ServiceConfigurationValue,
           g_result.ActiveConfigurationBeforeObserved ? "true" : "false",
           g_result.ActiveConfigurationBefore,
           g_result.ActiveConfigurationAfterObserved ? "true" : "false",
           g_result.ActiveConfigurationAfter,
           g_result.ServiceInterfaceNodeCount,
           g_result.ServiceInterfaceClassMatchCount,
           g_result.ServiceInterfaceCount);
    for (uint32_t i = 0; i < g_result.ServiceInterfaceCount; ++i) {
        const ServiceInterfaceRecord* item = &g_result.ServiceInterfaces[i];
        if (i) putchar(',');
        printf("{\"configuration_value\":%u,\"number\":%u,\"class\":%u,"
               "\"subclass\":%u,\"protocol\":%u,\"alternate_setting\":%u,"
               "\"endpoint_count\":%u,\"ncm_data_descendant_count\":%u,"
               "\"ethernet_descendant_count\":%u}",
               item->ConfigurationValue, item->Number, item->Class,
               item->Subclass, item->Protocol, item->Alternate,
               item->EndpointCount, item->NcmDataDescendantCount,
               item->EthernetDescendantCount);
    }
    printf("],\"ncm_data_node_count\":%u,\"ethernet_interface_count\":%u,"
           "\"descriptor_union_pair_count\":%u,\"unique_union_pair_count\":%u,"
           "\"union_pairs\":[",
           g_result.NcmDataNodeCount, g_result.EthernetInterfaceCount,
           g_result.UnionPairCount, g_result.UniqueUnionPairCount);
    for (uint32_t i = 0; i < g_result.UnionPairCount; ++i) {
        const UnionPairRecord* pair = &g_result.UnionPairs[i];
        if (i) putchar(',');
        printf("{\"configuration_value\":%u,\"master_interface\":%u,"
               "\"slave_interface\":%u,\"control_interface_matches\":%u,"
               "\"data_interface_matches\":%u,\"ncm_data_descendant_count\":%u,"
               "\"ethernet_descendant_count\":%u,"
               "\"ncm_functional_descriptor_count\":%u,\"ncm_version_bcd\":%u,"
               "\"ncm_capabilities\":%u,\"ethernet_functional_descriptor_count\":%u,"
               "\"ethernet_max_segment_size\":%u,\"join_status\":\"%s\"}",
               pair->ConfigurationValue, pair->MasterInterface,
               pair->SlaveInterface, pair->ControlInterfaceMatches,
               pair->DataInterfaceMatches, pair->NcmDataDescendantCount,
               pair->EthernetDescendantCount,
               pair->NcmFunctionalDescriptorCount, pair->NcmVersionBcd,
               pair->NcmCapabilities, pair->EthernetFunctionalDescriptorCount,
               pair->EthernetMaxSegmentSize, pair->JoinStatus);
    }
    printf("],\"io_usb_host_exclusive_ownership_attempted\":%s,"
           "\"io_usb_host_exclusive_ownership_established\":%s,"
           "\"configuration_selection_sent\":false,\"device_reset_sent\":false,"
           "\"string_descriptors_requested\":false,"
           "\"vendor_or_class_requests_sent\":false,"
           "\"observed_at_unix_seconds\":%lld}\n",
           g_result.IoUsbHostExclusiveOwnershipAttempted ? "true" : "false",
           g_result.IoUsbHostExclusiveOwnershipEstablished ? "true" : "false",
           (long long)time(NULL));
}

static int IsDescriptorConfigurationConsistent(const ConfigurationRecord* config) {
    if (config->DeclaredInterfaceMismatchCount != 0 ||
        config->DeclaredEndpointMismatchCount != 0 ||
        config->UnionMasterMismatchCount != 0 ||
        config->UnionMissingSlaveCount != 0 ||
        config->NcmDescriptorLocationMismatchCount != 0)
        return 0;
    for (uint16_t i = 0; i < config->InterfaceCount; ++i) {
        const InterfaceRecord* iface = &config->Interfaces[i];
        if (!iface->HasUnion) continue;
        if (iface->UnionMaster != iface->Number || iface->UnionSlaveCount == 0)
            return 0;
        for (uint8_t s = 0; s < iface->UnionSlaveCount; ++s) {
            if (iface->UnionSlaves[s] == iface->Number) return 0;
            for (uint8_t prior = 0; prior < s; ++prior)
                if (iface->UnionSlaves[prior] == iface->UnionSlaves[s]) return 0;
        }
    }
    return 1;
}

int main(int argc, char** argv) {
    InitializeResult();
    if (argc != 2 || strcmp(argv[1], "--confirm-sidecar-inactive") != 0) {
        g_result.Status = "service_tree_incomplete";
        PrintResult();
        return 0;
    }

    @autoreleasepool {
        CFMutableDictionaryRef matching =
            [IOUSBHostDevice createMatchingDictionaryWithVendorID:@(0x05ac)
                                                       productID:@(0x12ab)
                                                        bcdDevice:nil
                                                      deviceClass:nil
                                                   deviceSubclass:nil
                                                   deviceProtocol:nil
                                                           speed:nil
                                                  productIDArray:nil];
        if (!matching) {
            g_result.Status = "matching_unavailable";
            PrintResult();
            return 0;
        }
        io_iterator_t iterator = IO_OBJECT_NULL;
        if (IOServiceGetMatchingServices(kIOMainPortDefault, matching,
                                         &iterator) != KERN_SUCCESS) {
            if (iterator != IO_OBJECT_NULL) IOObjectRelease(iterator);
            g_result.Status = "matching_failed";
            PrintResult();
            return 0;
        }
        io_service_t target = IO_OBJECT_NULL;
        for (io_service_t service = IOIteratorNext(iterator);
             service != IO_OBJECT_NULL; service = IOIteratorNext(iterator)) {
            if (GetNumberProperty(service, CFSTR("idVendor"), 0x05ac) &&
                GetNumberProperty(service, CFSTR("idProduct"), 0x12ab)) {
                g_result.TargetCount++;
                if (g_result.TargetCount == 1) target = service;
                else IOObjectRelease(service);
            } else {
                IOObjectRelease(service);
            }
        }
        IOObjectRelease(iterator);
        if (g_result.TargetCount == 0) {
            g_result.Status = "target_absent";
            PrintResult();
            return 0;
        }
        if (g_result.TargetCount != 1 || target == IO_OBJECT_NULL) {
            if (target != IO_OBJECT_NULL) IOObjectRelease(target);
            g_result.Status = "target_not_unique";
            PrintResult();
            return 0;
        }

        // Snapshot same-target IOService descendants before exclusive ownership.
        SnapshotServiceTree(target);
        if (!g_result.ServiceSnapshotComplete) {
            g_result.Status = "service_tree_incomplete";
            IOObjectRelease(target);
            PrintResult();
            return 0;
        }

        NSError* initializationError = nil;
        g_result.IoUsbHostExclusiveOwnershipAttempted = true;
        IOUSBHostDevice* device = [[IOUSBHostDevice alloc]
            initWithIOService:target
            options:IOUSBHostObjectInitOptionsNone
            queue:nil
            error:&initializationError
            interestHandler:nil];
        if (!device) {
            g_result.Status = "ownership_failed";
            IOObjectRelease(target);
            PrintResult();
            return 0;
        }
        g_result.IoUsbHostExclusiveOwnershipEstablished = true;

        NSUInteger deviceDescriptorLength = 18;
        NSError* descriptorError = nil;
        const IOUSBDescriptor* deviceDescriptor = [device
            descriptorWithType:(tIOUSBDescriptorType)1
            length:&deviceDescriptorLength index:0 languageID:0
            requestType:(tIOUSBDeviceRequestTypeValue)0
            requestRecipient:(tIOUSBDeviceRequestRecipientValue)0
            error:&descriptorError];
        if (!deviceDescriptor || deviceDescriptorLength != 18 ||
            ((const uint8_t*)deviceDescriptor)[0] != 18 ||
            ((const uint8_t*)deviceDescriptor)[1] != 1) {
            g_result.Status = "descriptor_incomplete";
            [device destroy];
            IOObjectRelease(target);
            PrintResult();
            return 0;
        }
        const uint8_t configurationCount = ((const uint8_t*)deviceDescriptor)[17];
        if (configurationCount == 0 || configurationCount > MaxConfigurations) {
            g_result.Status = "descriptor_incomplete";
            [device destroy];
            IOObjectRelease(target);
            PrintResult();
            return 0;
        }
        g_result.DescriptorConfigurationCount = configurationCount;
        uint8_t completed = 0;
        for (uint8_t index = 0; index < configurationCount; ++index) {
            NSUInteger descriptorLength = MaxConfigurationBytes;
            descriptorError = nil;
            const IOUSBDescriptor* descriptor = [device
                descriptorWithType:(tIOUSBDescriptorType)2
                length:&descriptorLength index:index languageID:0
                requestType:(tIOUSBDeviceRequestTypeValue)0
                requestRecipient:(tIOUSBDeviceRequestRecipientValue)0
                error:&descriptorError];
            if (!descriptor || descriptorLength < 9 ||
                descriptorLength > MaxConfigurationBytes) break;
            uint8_t* ownedBytes = (uint8_t*)malloc(descriptorLength);
            if (!ownedBytes) break;
            memcpy(ownedBytes, descriptor, descriptorLength);
            const int parsed = ParseConfiguration(ownedBytes, descriptorLength,
                &g_configurations[index]);
            free(ownedBytes);
            if (!parsed || !IsDescriptorConfigurationConsistent(&g_configurations[index]))
                break;
            int duplicateValue = 0;
            for (uint8_t previous = 0; previous < completed; ++previous)
                if (g_configurations[previous].Value == g_configurations[index].Value)
                    duplicateValue = 1;
            if (duplicateValue) break;
            completed++;
            g_result.ParsedConfigurationCount = completed;
        }
        g_result.ConfigurationsComplete = completed == configurationCount;
        if (!g_result.ConfigurationsComplete) {
            g_result.Status = "descriptor_incomplete";
            [device destroy];
            IOObjectRelease(target);
            PrintResult();
            return 0;
        }

        g_result.ActiveConfigurationAfterObserved =
            ReadConfigurationValue(target, &g_result.ActiveConfigurationAfter) != 0;
        if (g_result.ActiveConfigurationBeforeObserved &&
            g_result.ActiveConfigurationBefore != g_result.ServiceConfigurationValue) {
            g_result.Status = "join_incomplete";
            [device destroy];
            IOObjectRelease(target);
            PrintResult();
            return 0;
        }
        if (g_result.ActiveConfigurationBeforeObserved &&
            g_result.ActiveConfigurationAfterObserved &&
            g_result.ActiveConfigurationBefore != g_result.ActiveConfigurationAfter) {
            g_result.Status = "join_incomplete";
            [device destroy];
            IOObjectRelease(target);
            PrintResult();
            return 0;
        }
        if (g_result.ActiveConfigurationAfterObserved &&
            g_result.ActiveConfigurationAfter != g_result.ServiceConfigurationValue) {
            g_result.Status = "join_incomplete";
            [device destroy];
            IOObjectRelease(target);
            PrintResult();
            return 0;
        }
        if (!BuildUnionPairs()) {
            g_result.Status = "join_incomplete";
            [device destroy];
            IOObjectRelease(target);
            PrintResult();
            return 0;
        }
        g_result.Status = "complete";
        [device destroy];
        IOObjectRelease(target);
        PrintResult();
        return 0;
    }
}
#endif
