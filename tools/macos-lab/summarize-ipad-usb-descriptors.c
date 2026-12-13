#include <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>
#include <IOKit/IOCFPlugIn.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/usb/IOUSBLib.h>
#import <IOUSBHost/IOUSBHostDevice.h>

#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if !defined(OPEN_SIDECAR_ENABLE_BOUNDED_IOUSBHOST_DESCRIPTOR_READ)
int main(void) {
    puts("{\"schema\":\"mac_usb_descriptor_summary_v2\",\"status\":\"capture_disabled\"}");
    return 0;
}
#else

// Reads descriptors through IOUSBHostDevice's length-reporting descriptor API.
// It copies each returned span into owned memory before parsing, and rejects a
// declared configuration length beyond that span. It uses InitOptionsNone,
// never DeviceCapture/DeviceSeize, configure, reset, or string APIs. Creating
// the object establishes exclusive service ownership, and a cache miss may
// issue standard GET_DESCRIPTOR. Call destroy promptly on every exit.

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

typedef struct ConfigurationRecord {
    uint8_t Value;
    uint8_t DeclaredInterfaces;
    uint16_t TotalLength;
    uint16_t InterfaceCount;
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

static void PrintConfiguration(const ConfigurationRecord* config) {
    printf("{\"value\":%u,\"declared_interface_count\":%u,"
           "\"descriptor_length\":%u,\"interface_descriptor_count\":%u,"
           "\"cdc_union_descriptor_count\":%u,"
           "\"cdc_ncm_functional_descriptor_count\":%u,"
           "\"cdc_ethernet_functional_descriptor_count\":%u,"
           "\"descriptor_count\":%u,\"other_descriptor_count\":%u,"
           "\"distinct_interface_number_count\":%u,"
           "\"declared_interface_mismatch_count\":%u,"
           "\"declared_endpoint_mismatch_count\":%u,"
           "\"union_master_mismatch_count\":%u,"
           "\"union_missing_slave_count\":%u,"
           "\"ncm_descriptor_location_mismatch_count\":%u,\"iads\":[",
           config->Value, config->DeclaredInterfaces, config->TotalLength,
           config->InterfaceCount, config->UnionCount,
           config->NcmFunctionalDescriptorCount,
           config->EthernetFunctionalDescriptorCount, config->DescriptorCount,
           config->OtherDescriptorCount, config->DistinctInterfaceNumberCount,
           config->DeclaredInterfaceMismatchCount,
           config->DeclaredEndpointMismatchCount,
           config->UnionMasterMismatchCount, config->UnionMissingSlaveCount,
           config->NcmDescriptorLocationMismatchCount);
    for (uint8_t i = 0; i < config->IadCount; ++i) {
        const IadRecord* iad = &config->Iads[i];
        if (i) putchar(',');
        printf("{\"first_interface\":%u,\"interface_count\":%u,"
               "\"class\":%u,\"subclass\":%u,\"protocol\":%u}",
               iad->FirstInterface, iad->InterfaceCount, iad->Class,
               iad->Subclass, iad->Protocol);
    }
    printf("],\"interfaces\":[");
    for (uint16_t i = 0; i < config->InterfaceCount; ++i) {
        const InterfaceRecord* iface = &config->Interfaces[i];
        if (i) putchar(',');
        printf("{\"number\":%u,\"alternate\":%u,\"class\":%u,"
               "\"subclass\":%u,\"protocol\":%u,"
               "\"declared_endpoint_count\":%u,\"endpoints\":[",
               iface->Number, iface->Alternate, iface->Class,
               iface->Subclass, iface->Protocol, iface->DeclaredEndpoints);
        for (uint8_t e = 0; e < iface->EndpointCount; ++e) {
            const EndpointRecord* endpoint = &iface->Endpoints[e];
            if (e) putchar(',');
            printf("{\"address\":%u,\"attributes\":%u,"
                   "\"max_packet_size\":%u,\"interval\":%u,"
                   "\"has_superspeed_companion\":%s,\"max_burst\":%u,"
                   "\"companion_attributes\":%u,\"bytes_per_interval\":%u}",
                   endpoint->Address, endpoint->Attributes,
                   endpoint->MaxPacketSize, endpoint->Interval,
                   endpoint->HasSuperSpeedCompanion ? "true" : "false",
                   endpoint->MaxBurst, endpoint->CompanionAttributes,
                   endpoint->BytesPerInterval);
        }
        printf("],\"cdc_union\":");
        if (!iface->HasUnion) {
            printf("null");
        } else {
            printf("{\"master\":%u,\"slaves\":[",
                   iface->UnionMaster);
            for (uint8_t s = 0; s < iface->UnionSlaveCount; ++s) {
                if (s) putchar(',');
                printf("%u", iface->UnionSlaves[s]);
            }
            printf("]}");
        }
        printf(",\"ncm_functional_descriptor_count\":%u,"
               "\"ncm_version_bcd\":%u,\"ncm_capabilities\":%u,"
               "\"ethernet_functional_descriptor_count\":%u,"
               "\"ethernet_statistics_capabilities\":%u,"
               "\"ethernet_max_segment_size\":%u,"
               "\"ethernet_multicast_filter_count\":%u,"
               "\"ethernet_power_filter_count\":%u}",
               iface->NcmFunctionalDescriptorCount, iface->NcmVersionBcd,
               iface->NcmCapabilities, iface->EthernetFunctionalDescriptorCount,
               iface->EthernetStatisticsCapabilities, iface->EthernetMaxSegmentSize,
               iface->EthernetMulticastFilterCount, iface->EthernetPowerFilterCount);
    }
    printf("]}");
}

int main(int argc, char** argv) {
    if (argc != 2 || strcmp(argv[1], "--confirm-sidecar-inactive") != 0) {
        puts("{\"schema\":\"mac_usb_descriptor_summary_v2\",\"status\":\"capture_disabled\"}");
        return 0;
    }
    @autoreleasepool {
    io_iterator_t iterator = IO_OBJECT_NULL;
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
        puts("{\"schema\":\"mac_usb_descriptor_summary_v2\","
             "\"status\":\"matching_unavailable\"}");
        return 0;
    }
    const kern_return_t matchResult = IOServiceGetMatchingServices(
        kIOMainPortDefault, matching, &iterator);
    if (matchResult != KERN_SUCCESS) {
        puts("{\"schema\":\"mac_usb_descriptor_summary_v2\","
             "\"status\":\"matching_failed\"}");
        return 0;
    }

    io_service_t targets[MaxTargets];
    uint32_t targetCount = 0;
    for (io_service_t service = IOIteratorNext(iterator);
         service != IO_OBJECT_NULL; service = IOIteratorNext(iterator)) {
        const int match = GetNumberProperty(service, CFSTR("idVendor"), 0x05ac) &&
                          GetNumberProperty(service, CFSTR("idProduct"), 0x12ab);
        if (match) {
            if (targetCount < MaxTargets) targets[targetCount] = service;
            else IOObjectRelease(service);
            targetCount++;
        } else IOObjectRelease(service);
    }
    IOObjectRelease(iterator);

    if (targetCount != 1) {
        const uint32_t retainedTargets = targetCount < MaxTargets ? targetCount : MaxTargets;
        for (uint32_t i = 0; i < retainedTargets; ++i) IOObjectRelease(targets[i]);
        printf("{\"schema\":\"mac_usb_descriptor_summary_v2\","
               "\"status\":\"%s\",\"target_count\":%u,"
               "\"usb_device_open_called\":false,\"device_request_method_called\":false,"
               "\"io_usb_host_exclusive_ownership_attempted\":false,"
               "\"io_usb_host_exclusive_ownership_established\":false,"
               "\"descriptor_bus_reads_possible\":true}\n",
               targetCount ? "target_not_unique" : "target_absent", targetCount);
        return 0;
    }

    NSError* initializationError = nil;
    IOUSBHostDevice* device = [[IOUSBHostDevice alloc]
        initWithIOService:targets[0]
        options:IOUSBHostObjectInitOptionsNone
        queue:nil
        error:&initializationError
        interestHandler:nil];
    if (!device) {
        IOObjectRelease(targets[0]);
        puts("{\"schema\":\"mac_usb_descriptor_summary_v2\","
             "\"status\":\"device_interface_unavailable\",\"target_count\":1,"
             "\"usb_device_open_called\":false,\"device_request_method_called\":false,"
             "\"io_usb_host_exclusive_ownership_attempted\":true,"
             "\"io_usb_host_exclusive_ownership_established\":false,"
             "\"descriptor_bus_reads_possible\":true}");
        return 0;
    }

    NSUInteger deviceDescriptorLength = 18;
    NSError* descriptorError = nil;
    const IOUSBDescriptor* deviceDescriptor = [device
        descriptorWithType:(tIOUSBDescriptorType)1
        length:&deviceDescriptorLength
        index:0
        languageID:0
        requestType:(tIOUSBDeviceRequestTypeValue)0
        requestRecipient:(tIOUSBDeviceRequestRecipientValue)0
        error:&descriptorError];
    if (!deviceDescriptor || deviceDescriptorLength != 18 ||
        ((const uint8_t*)deviceDescriptor)[0] != 18 ||
        ((const uint8_t*)deviceDescriptor)[1] != 1) {
        [device destroy];
        device = nil;
        IOObjectRelease(targets[0]);
        puts("{\"schema\":\"mac_usb_descriptor_summary_v2\","
             "\"status\":\"configuration_metadata_unavailable\","
             "\"target_count\":1,\"usb_device_open_called\":false,"
             "\"device_request_method_called\":false,"
             "\"io_usb_host_exclusive_ownership_attempted\":true,"
             "\"io_usb_host_exclusive_ownership_established\":true,"
             "\"descriptor_bus_reads_possible\":true}");
        return 0;
    }
    const UInt8 configCount = ((const uint8_t*)deviceDescriptor)[17];
    UInt8 activeConfig = 0;
    bool activeConfigObserved = false;
    CFTypeRef activeValue = IORegistryEntryCreateCFProperty(
        targets[0], CFSTR("bConfigurationValue"), kCFAllocatorDefault, 0);
    if (activeValue && CFGetTypeID(activeValue) == CFNumberGetTypeID()) {
        int value = 0;
        if (CFNumberGetValue((CFNumberRef)activeValue, kCFNumberIntType, &value) &&
            value >= 0 && value <= 255) {
            activeConfig = (UInt8)value;
            activeConfigObserved = true;
        }
    }
    if (activeValue) CFRelease(activeValue);
    if (configCount == 0 || configCount > MaxConfigurations) {
        [device destroy];
        device = nil;
        IOObjectRelease(targets[0]);
        puts("{\"schema\":\"mac_usb_descriptor_summary_v2\","
             "\"status\":\"configuration_metadata_unavailable\","
             "\"target_count\":1,\"usb_device_open_called\":false,"
             "\"device_request_method_called\":false,"
             "\"io_usb_host_exclusive_ownership_attempted\":true,"
             "\"io_usb_host_exclusive_ownership_established\":true,"
             "\"descriptor_bus_reads_possible\":true}");
        return 0;
    }

    uint8_t completed = 0;
    for (UInt8 index = 0; index < configCount; ++index) {
        NSUInteger descriptorLength = MaxConfigurationBytes;
        descriptorError = nil;
        const IOUSBDescriptor* descriptor = [device
            descriptorWithType:(tIOUSBDescriptorType)2
            length:&descriptorLength
            index:index
            languageID:0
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
        if (!parsed) break;
        int duplicateConfigurationValue = 0;
        for (uint8_t previous = 0; previous < completed; ++previous) {
            if (g_configurations[previous].Value == g_configurations[index].Value) {
                duplicateConfigurationValue = 1;
                break;
            }
        }
        if (duplicateConfigurationValue) break;
        completed++;
    }

    if (completed == configCount && activeConfigObserved && activeConfig != 0) {
        uint8_t activeMatches = 0;
        for (uint8_t index = 0; index < completed; ++index) {
            if (g_configurations[index].Value == activeConfig) activeMatches++;
        }
        if (activeMatches != 1) {
            [device destroy];
            device = nil;
            IOObjectRelease(targets[0]);
            puts("{\"schema\":\"mac_usb_descriptor_summary_v2\","
                 "\"status\":\"configuration_metadata_unavailable\","
                 "\"target_count\":1,\"usb_device_open_called\":false,"
                 "\"device_request_method_called\":false,"
                 "\"io_usb_host_exclusive_ownership_attempted\":true,"
                 "\"io_usb_host_exclusive_ownership_established\":true,"
                 "\"descriptor_bus_reads_possible\":true}");
            return 0;
        }
    }

    printf("{\"schema\":\"mac_usb_descriptor_summary_v2\","
           "\"status\":\"%s\",\"target_count\":1,"
           "\"configuration_count\":%u,\"active_configuration_value\":%u,"
           "\"active_configuration_value_observed\":%s,"
           "\"configurations_complete\":%s,\"configurations\":[",
           completed == configCount ? "complete" : "partial",
           configCount, activeConfig, activeConfigObserved ? "true" : "false",
           completed == configCount ? "true" : "false");
    for (uint8_t i = 0; i < completed; ++i) {
        if (i) putchar(',');
        PrintConfiguration(&g_configurations[i]);
    }
    printf("],\"observed_at_unix_seconds\":%lld,"
           "\"usb_device_open_called\":false,\"device_request_method_called\":false,"
           "\"io_usb_host_exclusive_ownership_attempted\":true,"
           "\"io_usb_host_exclusive_ownership_established\":true,"
           "\"descriptor_bus_reads_possible\":true,"
           "\"configuration_selection_sent\":false,"
           "\"device_reset_sent\":false,\"string_descriptors_requested\":false}\n",
           (long long)time(NULL));

    [device destroy];
    device = nil;
    IOObjectRelease(targets[0]);
    return 0;
    }
}
#endif
