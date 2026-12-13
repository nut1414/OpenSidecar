#pragma once
#ifndef _KERNEL_MODE
#include <stddef.h>
#endif

namespace opensidecar::usb {
using uint8_t = unsigned char;
using uint16_t = unsigned short;
// A validated plan for the measured mode-3 layout, independent of IAD ordering.
// Offsets refer to a single configuration descriptor, never an entire capture.
struct ConfigPlan {
    uint16_t length;
    uint16_t interfaceOffsets[6];
    uint8_t alternate[6];
    uint16_t inactiveDataOffsets[2];
    uint8_t dataInterfaceNumbers[2]; // CDC Union subordinate, validated against measured pairs 2->3 and 4->5.
    uint8_t ncmCapabilities[2];
    uint16_t maxSegment[2];
    uint8_t bulkAddresses[6]; // Descriptor-derived IN/OUT for usbmux, NCM2, NCM4.
};

inline uint16_t Le16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}

// USB 2.0 Table 9-13: endpoint bmAttributes reserves bits 7:6 for every type. Bits 5:2
// are reserved for non-isochronous endpoints, while isochronous endpoints use
// bits 5:4 for usage and bits 3:2 for synchronization. Usage type 3 is reserved.
inline bool IsValidEndpointAttributes(uint8_t attributes) {
    if ((attributes & 0xc0) != 0) return false;
    const uint8_t transferType = attributes & 0x03;
    if (transferType == 0) return false; // Endpoint zero is implicit, not described here.
    if (transferType != 1) return (attributes & 0x3c) == 0;
    return (attributes & 0x30) != 0x30;
}

inline bool GetMeasuredNcmDataInterface(uint8_t controlInterface,
                                        uint8_t& dataInterface,
                                        uint8_t* functionIndex = nullptr) {
    if (controlInterface == 2) {
        dataInterface = 3;
        if (functionIndex) *functionIndex = 0;
        return true;
    }
    if (controlInterface == 4) {
        dataInterface = 5;
        if (functionIndex) *functionIndex = 1;
        return true;
    }
    dataInterface = 0;
    if (functionIndex) *functionIndex = 0;
    return false;
}

// Descriptor-derived CDC Union topology for one complete configuration.
// This model is deliberately independent of the measured config-5 parser
// below: interface numbers and bConfigurationValue are data, not policy.
struct CdcUnionRelation {
    uint8_t masterInterfaceNumber;
    uint8_t slaveInterfaceCount;
    uint16_t firstSlaveIndex;
    // Descriptor-shape classification only: this does not establish that the
    // NCM version/capabilities are supported or expose a complete pipe plan.
    bool isNcmFunction;
    uint16_t ncmVersion;
    uint8_t ncmCapabilities;
    uint16_t ethernetMaxSegment;
};

struct CdcUnionConfiguration {
    uint16_t descriptorLength;
    uint8_t configurationValue;
    uint8_t declaredInterfaceCount;
    uint16_t observedInterfaceCount;
    uint16_t alternateSettingCount;
    uint16_t relationCount;
    uint16_t slaveInterfaceCount;
    CdcUnionRelation relations[255];
    uint8_t slaveInterfaces[255];
    uint16_t alternateZeroOffsets[256];
    uint8_t alternateZeroClasses[256];
    uint8_t alternateZeroSubclasses[256];
    uint8_t alternateZeroProtocols[256];
};

// Compact descriptor-derived metadata for one CDC-NCM Union function. This is
// an in-memory projection of a successfully parsed configuration, not a stable
// user/kernel ABI and not proof that Windows selected or exposed the config.
struct NcmFunctionMetadata {
    uint8_t configurationValue;
    uint8_t controlInterfaceNumber;
    uint8_t dataInterfaceNumber;
    uint8_t ncmCapabilities;
    uint16_t ncmVersion;
    uint16_t ethernetMaxSegment;
};

// One bit for every (bInterfaceNumber, bAlternateSetting) tuple plus parser
// scratch state. Both this object and CdcUnionConfiguration are large; kernel
// callers must allocate them from pool, not as callback locals.
struct CdcUnionParseWorkspace {
    uint8_t alternateSettingBitmap[8192];
    uint8_t interfacePresent[256];
    uint8_t alternateZeroPresent[256];
    uint8_t interfaceClass[256];
    uint8_t interfaceSubclass[256];
    uint8_t interfaceProtocol[256];
    uint8_t unionMasterPresent[256];
    uint16_t unionSlaveOwner[256];
    uint8_t ncmDescriptorPresent[256];
    uint8_t ethernetDescriptorPresent[256];
    uint16_t ncmVersions[256];
    uint8_t ncmCapabilities[256];
    uint16_t ethernetMaxSegments[256];
    uint8_t dataAltOnePresent[256];
    uint8_t dataAltOneProtocols[256];
    uint8_t dataAltOneEndpointCount[256];
    uint8_t dataAltOneNonBulkEndpointCount[256];
    uint8_t dataAltOneBulkDirections[256];
    uint8_t dataAltZeroEndpointCount[256];
};

inline void ClearCdcUnionBytes(void* memory, size_t size) {
    uint8_t* bytes = static_cast<uint8_t*>(memory);
    for (size_t i = 0; i < size; ++i) bytes[i] = 0;
}

// Both objects are large. Kernel callers must allocate them from pool, never
// as callback locals on the limited driver stack.
// The result is valid only when this function returns true; on failure it may
// contain a partial parse and must be discarded. The input byte range must not
// overlap either output object because both are cleared before parsing begins.
inline bool ParseCdcUnionConfiguration(const uint8_t* bytes, size_t size,
                                       CdcUnionParseWorkspace& workspace,
                                       CdcUnionConfiguration& result) {
    ClearCdcUnionBytes(&result, sizeof(result));
    ClearCdcUnionBytes(&workspace, sizeof(workspace));
    for (size_t i = 0; i < 256; ++i) workspace.unionSlaveOwner[i] = 0xffff;
    if (!bytes || size < 9 || size > 0xffff || bytes[0] != 9 ||
        bytes[1] != 2 || Le16(bytes + 2) != size || bytes[4] == 0 ||
        bytes[5] == 0) return false;

    result.descriptorLength = static_cast<uint16_t>(size);
    result.configurationValue = bytes[5];
    result.declaredInterfaceCount = bytes[4];

    uint16_t currentInterface = 0x100;
    uint8_t currentAlternate = 0xff;
    uint8_t currentClass = 0;
    uint8_t expectedEndpoints = 0;
    uint16_t actualEndpoints = 0;
    uint16_t position = 9;

    while (position < size) {
        if (size - position < 2) return false;
        const uint8_t* descriptor = bytes + position;
        const size_t length = descriptor[0];
        if (length < 2 || length > size - position) return false;

        if (descriptor[1] == 4) {
            if (currentInterface != 0x100 && actualEndpoints != expectedEndpoints)
                return false;
            if (length != 9) return false;
            const uint8_t number = descriptor[2];
            const uint8_t alternate = descriptor[3];
            const size_t bitIndex = static_cast<size_t>(number) * 256 + alternate;
            const size_t byteIndex = bitIndex >> 3;
            const uint8_t bit = static_cast<uint8_t>(1u << (bitIndex & 7));
            if (workspace.alternateSettingBitmap[byteIndex] & bit) return false;
            workspace.alternateSettingBitmap[byteIndex] |= bit;

            if (!workspace.interfacePresent[number]) {
                workspace.interfacePresent[number] = 1;
                ++result.observedInterfaceCount;
            }
            if (alternate == 0) {
                if (workspace.alternateZeroPresent[number]) return false;
                workspace.alternateZeroPresent[number] = 1;
                workspace.interfaceClass[number] = descriptor[5];
                workspace.interfaceSubclass[number] = descriptor[6];
                workspace.interfaceProtocol[number] = descriptor[7];
                result.alternateZeroOffsets[number] = position;
                result.alternateZeroClasses[number] = descriptor[5];
                result.alternateZeroSubclasses[number] = descriptor[6];
                result.alternateZeroProtocols[number] = descriptor[7];
                if (descriptor[5] == 0x0a && descriptor[6] == 0)
                    workspace.dataAltZeroEndpointCount[number] = descriptor[4];
            }
            if (alternate == 1 && descriptor[5] == 0x0a &&
                descriptor[6] == 0 && descriptor[7] <= 1) {
                workspace.dataAltOnePresent[number] = 1;
                workspace.dataAltOneProtocols[number] = descriptor[7];
                workspace.dataAltOneEndpointCount[number] = descriptor[4];
            }
            ++result.alternateSettingCount;
            currentInterface = number;
            currentAlternate = alternate;
            currentClass = descriptor[5];
            expectedEndpoints = descriptor[4];
            actualEndpoints = 0;
        } else if (descriptor[1] == 5) {
            if (currentInterface == 0x100 || length < 7 ||
                ++actualEndpoints > expectedEndpoints ||
                (descriptor[2] & 0x70) != 0 || !IsValidEndpointAttributes(descriptor[3]) ||
                (descriptor[2] & 0x0f) == 0 ||
                Le16(descriptor + 4) == 0) return false;
            if (currentAlternate == 1 && currentClass == 0x0a) {
                const uint8_t number = static_cast<uint8_t>(currentInterface);
                if ((descriptor[3] & 3) == 2) {
                    const uint16_t packetField = Le16(descriptor + 4);
                    // For bulk endpoints the low 11 bits carry wMaxPacketSize;
                    // bits 15:11 are reserved (unlike high-speed isoch/interrupt).
                    if ((packetField & 0x07ff) == 0 || (packetField & 0xf800) != 0)
                        return false;
                    const uint8_t direction = static_cast<uint8_t>(
                        (descriptor[2] & 0x80) ? 1 : 2);
                    uint8_t& directions = workspace.dataAltOneBulkDirections[number];
                    if (directions & direction) return false;
                    directions = static_cast<uint8_t>(directions | direction);
                } else {
                    ++workspace.dataAltOneNonBulkEndpointCount[number];
                }
            }
        } else if (descriptor[1] == 0x24) {
            if (currentInterface == 0x100 || length < 3) return false;
            const uint8_t number = static_cast<uint8_t>(currentInterface);
            if (descriptor[2] == 0x06) { // CDC Union functional descriptor
                if (length < 5 || currentAlternate != 0 ||
                    currentClass != 0x02 ||
                    descriptor[3] != number || workspace.unionMasterPresent[number] ||
                    result.relationCount >= 255) return false;
                const uint8_t slaveCount = static_cast<uint8_t>(length - 4);
                if (result.slaveInterfaceCount + slaveCount > 255) return false;
                const uint16_t relationIndex = result.relationCount;
                CdcUnionRelation& relation = result.relations[relationIndex];
                relation.masterInterfaceNumber = number;
                relation.slaveInterfaceCount = slaveCount;
                relation.firstSlaveIndex = result.slaveInterfaceCount;
                for (uint16_t i = 0; i < slaveCount; ++i) {
                    const uint8_t slave = descriptor[4 + i];
                    if (slave == number || workspace.unionSlaveOwner[slave] != 0xffff)
                        return false;
                    for (uint16_t previous = 0; previous < i; ++previous)
                        if (descriptor[4 + previous] == slave) return false;
                    workspace.unionSlaveOwner[slave] = relationIndex;
                    result.slaveInterfaces[result.slaveInterfaceCount++] = slave;
                }
                workspace.unionMasterPresent[number] = 1;
                ++result.relationCount;
            } else if (descriptor[2] == 0x1a) { // CDC NCM functional descriptor
                if (length != 6 || currentAlternate != 0 ||
                    currentClass != 0x02 || workspace.ncmDescriptorPresent[number])
                    return false;
                workspace.ncmDescriptorPresent[number] = 1;
                workspace.ncmVersions[number] = Le16(descriptor + 3);
                workspace.ncmCapabilities[number] = descriptor[5];
            } else if (descriptor[2] == 0x0f) { // CDC Ethernet functional descriptor
                if (length != 13 || currentAlternate != 0 ||
                    currentClass != 0x02 || workspace.ethernetDescriptorPresent[number])
                    return false;
                workspace.ethernetDescriptorPresent[number] = 1;
                workspace.ethernetMaxSegments[number] = Le16(descriptor + 8);
            }
        } else if (descriptor[1] == 1 || descriptor[1] == 2) {
            return false;
        }

        position = static_cast<uint16_t>(position + length);
    }

    if (currentInterface == 0x100 || actualEndpoints != expectedEndpoints ||
        result.observedInterfaceCount != result.declaredInterfaceCount) return false;
    for (size_t i = 0; i < 256; ++i) {
        if (workspace.interfacePresent[i] && !workspace.alternateZeroPresent[i]) return false;
        if (workspace.alternateZeroPresent[i] && workspace.interfaceClass[i] == 0x02 &&
            workspace.interfaceSubclass[i] == 0x0d &&
            (!workspace.ncmDescriptorPresent[i] || !workspace.ethernetDescriptorPresent[i] ||
             !workspace.unionMasterPresent[i])) return false;
    }
    for (uint16_t i = 0; i < result.relationCount; ++i) {
        const CdcUnionRelation& relation = result.relations[i];
        if (!workspace.alternateZeroPresent[relation.masterInterfaceNumber]) return false;
        for (uint16_t j = 0; j < relation.slaveInterfaceCount; ++j) {
            const uint8_t slave = result.slaveInterfaces[relation.firstSlaveIndex + j];
            if (!workspace.interfacePresent[slave] || !workspace.alternateZeroPresent[slave])
                return false;
        }
    }
    for (size_t i = 0; i < 256; ++i) {
        if (!workspace.ncmDescriptorPresent[i]) continue;
        if (workspace.interfaceClass[i] != 0x02 || workspace.interfaceSubclass[i] != 0x0d ||
            workspace.interfaceProtocol[i] != 0 || !workspace.ethernetDescriptorPresent[i] ||
            !workspace.unionMasterPresent[i]) return false;
        CdcUnionRelation* relation = nullptr;
        for (uint16_t j = 0; j < result.relationCount; ++j) {
            if (result.relations[j].masterInterfaceNumber == i) {
                if (relation) return false;
                relation = &result.relations[j];
            }
        }
        if (!relation || relation->slaveInterfaceCount != 1) return false;
        const uint8_t dataInterface =
            result.slaveInterfaces[relation->firstSlaveIndex];
        if (workspace.interfaceClass[dataInterface] != 0x0a ||
            workspace.interfaceSubclass[dataInterface] != 0 ||
            workspace.interfaceProtocol[dataInterface] > 1 ||
            !workspace.dataAltOnePresent[dataInterface] ||
            workspace.dataAltOneEndpointCount[dataInterface] != 2 ||
            workspace.dataAltOneNonBulkEndpointCount[dataInterface] != 0 ||
            workspace.dataAltOneProtocols[dataInterface] !=
                workspace.interfaceProtocol[dataInterface] ||
            workspace.dataAltZeroEndpointCount[dataInterface] != 0 ||
            workspace.dataAltOneBulkDirections[dataInterface] != 3) return false;
        if (workspace.ethernetMaxSegments[i] < 1514) return false;
        relation->isNcmFunction = true;
        relation->ncmVersion = workspace.ncmVersions[i];
        relation->ncmCapabilities = workspace.ncmCapabilities[i];
        relation->ethernetMaxSegment = workspace.ethernetMaxSegments[i];
    }
    for (uint16_t i = 0; i < result.relationCount; ++i) {
        const uint8_t master = result.relations[i].masterInterfaceNumber;
        if (workspace.interfaceSubclass[master] == 0x0d &&
            workspace.interfaceClass[master] == 0x02 && !workspace.ncmDescriptorPresent[master])
            return false;
    }

    return true;
}

// Extract one NCM function from a successful ParseCdcUnionConfiguration
// result. This only projects parser output; it does not re-validate arbitrary
// caller-built state or enforce a supported NCM-version policy. It intentionally
// does not impose historical config-5 interface numbers; callers that need
// those pairs must apply that policy separately.
inline bool GetNcmFunctionMetadata(const CdcUnionConfiguration& configuration,
                                   uint8_t controlInterfaceNumber,
                                   NcmFunctionMetadata& result) {
    result = {};
    if (configuration.descriptorLength < 9 || configuration.configurationValue == 0 ||
        configuration.relationCount > 255 || configuration.slaveInterfaceCount > 255)
        return false;

    const CdcUnionRelation* match = nullptr;
    for (uint16_t i = 0; i < configuration.relationCount; ++i) {
        const CdcUnionRelation& relation = configuration.relations[i];
        if (relation.masterInterfaceNumber != controlInterfaceNumber) continue;
        if (match) return false;
        match = &relation;
    }
    if (!match || !match->isNcmFunction || match->slaveInterfaceCount != 1 ||
        match->firstSlaveIndex >= configuration.slaveInterfaceCount ||
        match->slaveInterfaceCount >
            configuration.slaveInterfaceCount - match->firstSlaveIndex ||
        match->ethernetMaxSegment < 1514)
        return false;

    const uint8_t dataInterfaceNumber =
        configuration.slaveInterfaces[match->firstSlaveIndex];
    if (dataInterfaceNumber == controlInterfaceNumber) return false;

    NcmFunctionMetadata metadata{};
    metadata.configurationValue = configuration.configurationValue;
    metadata.controlInterfaceNumber = controlInterfaceNumber;
    metadata.dataInterfaceNumber = dataInterfaceNumber;
    metadata.ncmCapabilities = match->ncmCapabilities;
    metadata.ncmVersion = match->ncmVersion;
    metadata.ethernetMaxSegment = match->ethernetMaxSegment;
    result = metadata;
    return true;
}

// Project every NCM function from a successful ParseCdcUnionConfiguration
// result into caller-owned bounded storage. This is descriptor topology only;
// it does not choose usbccgp collection boundaries, descriptor pointers, or
// child PNP IDs. On failure, resultCount is zero and no partial result is
// valid. The input must not be concurrently modified during this call.
inline bool GetNcmFunctionsMetadata(const CdcUnionConfiguration& configuration,
                                   NcmFunctionMetadata* results,
                                   size_t resultCapacity,
                                   size_t& resultCount) {
    resultCount = 0;
    if ((!results && resultCapacity != 0) ||
        configuration.descriptorLength < 9 || configuration.configurationValue == 0 ||
        configuration.relationCount > 255 || configuration.slaveInterfaceCount > 255)
        return false;

    size_t required = 0;
    for (uint16_t i = 0; i < configuration.relationCount; ++i) {
        const CdcUnionRelation& relation = configuration.relations[i];
        if (!relation.isNcmFunction) continue;
        NcmFunctionMetadata metadata{};
        if (!GetNcmFunctionMetadata(configuration, relation.masterInterfaceNumber, metadata))
            return false;
        ++required;
    }
    if (required > resultCapacity) return false;

    size_t written = 0;
    for (uint16_t i = 0; i < configuration.relationCount; ++i) {
        const CdcUnionRelation& relation = configuration.relations[i];
        if (!relation.isNcmFunction) continue;
        NcmFunctionMetadata metadata{};
        if (!GetNcmFunctionMetadata(configuration, relation.masterInterfaceNumber, metadata)) {
            for (size_t clear = 0; clear < written; ++clear) results[clear] = {};
            return false;
        }
        results[written++] = metadata;
    }
    resultCount = written;
    return true;
}

// Logical interface-collection plan derived from CDC Union relations.
// This is not a USBC_FUNCTION_DESCRIPTOR, PDO, or PnP ID plan: USBCCGP's
// callback ownership, alternate-setting representation, and ID composition
// must be resolved independently before materializing such objects.
struct CdcInterfaceCollection {
    uint16_t firstMemberIndex;
    uint8_t memberCount;
    bool isUnionCollection;
    uint8_t masterInterfaceNumber;
};

struct CdcInterfaceCollectionPlan {
    uint16_t interfaceCount;
    uint16_t collectionCount;
    uint16_t memberCount;
    CdcInterfaceCollection collections[255];
    uint8_t members[255];
    uint16_t collectionForInterface[256];
};

// Group each CDC Union master with all of its slaves, then represent every
// otherwise-unassigned interface as a singleton. Reject overlapping/cyclic
// ownership and malformed parser projections. The plan contains interface
// numbers only and does not imply that USBCCGP will expose these boundaries.
// The result is valid only when this function returns true; on failure the
// plan may be partial and must be discarded. Kernel callers must allocate it
// from pool rather than as a callback local.
inline bool BuildCdcInterfaceCollectionPlan(
    const CdcUnionConfiguration& configuration,
    CdcInterfaceCollectionPlan& result) {
    ClearCdcUnionBytes(&result, sizeof(result));
    for (size_t i = 0; i < 256; ++i) result.collectionForInterface[i] = 0xffff;
    if (configuration.descriptorLength < 9 || configuration.configurationValue == 0 ||
        configuration.declaredInterfaceCount == 0 ||
        configuration.observedInterfaceCount != configuration.declaredInterfaceCount ||
        configuration.relationCount > 255 || configuration.slaveInterfaceCount > 255)
        return false;

    uint16_t observedOffsets = 0;
    for (size_t i = 0; i < 256; ++i) {
        const uint16_t offset = configuration.alternateZeroOffsets[i];
        if (offset == 0) continue;
        if (offset < 9 || offset >= configuration.descriptorLength) return false;
        ++observedOffsets;
    }
    if (observedOffsets != configuration.observedInterfaceCount) return false;

    uint8_t assigned[256]{};
    const auto appendCollection = [&result](bool isUnion, uint8_t master,
        const uint8_t* members, uint16_t memberCount) {
        if (!members || memberCount == 0 || result.collectionCount >= 255 ||
            result.memberCount + memberCount > 255) return false;
        const uint16_t collectionIndex = result.collectionCount;
        CdcInterfaceCollection& collection = result.collections[collectionIndex];
        collection.firstMemberIndex = result.memberCount;
        collection.memberCount = static_cast<uint8_t>(memberCount);
        collection.isUnionCollection = isUnion;
        collection.masterInterfaceNumber = master;
        for (uint16_t i = 0; i < memberCount; ++i) {
            result.members[result.memberCount++] = members[i];
            result.collectionForInterface[members[i]] = collectionIndex;
        }
        ++result.collectionCount;
        return true;
    };

    for (uint16_t i = 0; i < configuration.relationCount; ++i) {
        const CdcUnionRelation& relation = configuration.relations[i];
        if (relation.slaveInterfaceCount == 0 ||
            relation.firstSlaveIndex >= configuration.slaveInterfaceCount ||
            relation.slaveInterfaceCount > configuration.slaveInterfaceCount -
                relation.firstSlaveIndex ||
            configuration.alternateZeroOffsets[relation.masterInterfaceNumber] == 0)
            return false;

        const uint16_t memberCount = static_cast<uint16_t>(
            relation.slaveInterfaceCount + 1);
        uint8_t members[256]{};
        members[0] = relation.masterInterfaceNumber;
        if (assigned[relation.masterInterfaceNumber]) return false;
        assigned[relation.masterInterfaceNumber] = 1;
        for (uint16_t j = 0; j < relation.slaveInterfaceCount; ++j) {
            const uint8_t slave = configuration.slaveInterfaces[
                relation.firstSlaveIndex + j];
            if (slave == relation.masterInterfaceNumber || assigned[slave] ||
                configuration.alternateZeroOffsets[slave] == 0) return false;
            assigned[slave] = 1;
            members[j + 1] = slave;
        }
        if (!appendCollection(true, relation.masterInterfaceNumber,
                members, memberCount)) return false;
    }

    for (size_t interfaceNumber = 0; interfaceNumber < 256; ++interfaceNumber) {
        if (configuration.alternateZeroOffsets[interfaceNumber] == 0) continue;
        if (assigned[interfaceNumber]) continue;
        const uint8_t member = static_cast<uint8_t>(interfaceNumber);
        if (!appendCollection(false, member, &member, 1)) return false;
        assigned[interfaceNumber] = 1;
    }

    if (result.collectionCount == 0 ||
        result.memberCount != configuration.observedInterfaceCount) return false;
    result.interfaceCount = configuration.observedInterfaceCount;
    for (size_t interfaceNumber = 0; interfaceNumber < 256; ++interfaceNumber) {
        if (configuration.alternateZeroOffsets[interfaceNumber] == 0) continue;
        if (!assigned[interfaceNumber] ||
            result.collectionForInterface[interfaceNumber] == 0xffff) return false;
    }
    return true;
}

inline bool ParseConfig5(const uint8_t* bytes, size_t size, ConfigPlan& result) {
    result = {};
    if (!bytes || size < 9 || bytes[0] != 9 || bytes[1] != 2 ||
        bytes[4] != 6 || bytes[5] != 5 || Le16(bytes + 2) != size) return false;
    ConfigPlan plan{};
    plan.length = static_cast<uint16_t>(size);
    bool altZero[6]{};
    bool seenAlternate[6][2]{};
    bool selected[6]{};
    bool unions[2]{};
    bool ncm[2]{}, ethernet[2]{};
    bool addresses[256]{};
    uint8_t current = 255, alt = 255, expected = 0;
    uint16_t actual = 0; // Wider than bNumEndpoints: malformed counts must not wrap.
    uint8_t bulkEndpoints[3]{};
    bool active = false;
    for (size_t pos = 9; pos < size;) {
        if (size - pos < 2) return false;
        const auto* d = bytes + pos;
        const size_t len = d[0];
        if (len < 2 || len > size - pos) return false;
        if (d[1] == 4) {
            if (current != 255 && actual != expected) return false;
            if (len != 9 || d[2] >= 6) return false;
            current = d[2]; alt = d[3]; expected = d[4]; actual = 0;
            const bool data = current == 3 || current == 5;
            const bool control = current == 2 || current == 4;
            // This parser is deliberately scoped to the measured config-5
            // interface layout. Ignore no unreviewed alternates: PTP, usbmux,
            // and NCM control have only alt 0; NCM data has alt 0 and alt 1.
            if (alt > 1 || (!data && alt != 0) || seenAlternate[current][alt]) return false;
            seenAlternate[current][alt] = true;
            if (alt == 0) {
                if (altZero[current]) return false;
                altZero[current] = true;
            }
            if (data && alt == 0) {
                if (expected != 0) return false;
                plan.inactiveDataOffsets[current == 3 ? 0 : 1] = static_cast<uint16_t>(pos);
            }
            if (data && (d[5] != 0x0a || d[6] != 0 || d[7] != 1)) return false;
            if (control && (d[5] != 2 || d[6] != 0x0d || d[7] != 0)) return false;
            if (current == 0 && (d[5] != 6 || d[6] != 1 || d[7] > 1)) return false;
            if (current == 1 && (d[5] != 0xff || d[6] != 0xfe || d[7] != 2)) return false;
            active = alt == (data ? 1 : 0);
            if (active) {
                if (selected[current]) return false;
                selected[current] = true;
                plan.interfaceOffsets[current] = static_cast<uint16_t>(pos);
                plan.alternate[current] = alt;
                if ((data || current == 1) && expected != 2) return false;
            }
        } else if (d[1] == 5) {
            if (len < 7 || current == 255 || ++actual > expected ||
                (d[2] & 0x70) || !IsValidEndpointAttributes(d[3]) ||
                !(d[2] & 0x0f) || Le16(d + 4) == 0) return false;
            if (active) {
                if (addresses[d[2]]) return false;
                addresses[d[2]] = true;
                if (current == 1 || current == 3 || current == 5) {
                    const int function = current == 1 ? 0 : (current == 3 ? 1 : 2);
                    if ((d[3] & 3) != 2) return false;
                    const uint16_t packetField = Le16(d + 4);
                    if ((packetField & 0x07ff) == 0 || (packetField & 0xf800) != 0)
                        return false;
                    const unsigned int direction = (d[2] & 0x80) ? 0 : 1;
                    const uint8_t bit = static_cast<uint8_t>(1u << direction);
                    if (bulkEndpoints[function] & bit) return false;
                    bulkEndpoints[function] |= bit;
                    plan.bulkAddresses[2 * function + direction] = d[2];
                }
            }
        } else if (d[1] == 0x24) {
            if (len < 3 || current == 255) return false;
            if ((current == 2 || current == 4) && alt == 0) {
                const int function = current == 2 ? 0 : 1;
                if (d[2] == 0x1a) {
                    if (len != 6 || Le16(d + 3) != 0x0100 || ncm[function]) return false;
                    ncm[function] = true;
                    plan.ncmCapabilities[function] = d[5];
                } else if (d[2] == 0x0f) {
                    if (len != 13 || Le16(d + 8) < 1514 || ethernet[function]) return false;
                    ethernet[function] = true;
                    plan.maxSegment[function] = Le16(d + 8);
                }
            }
            if (d[2] == 6 && (current == 2 || current == 4) && alt == 0) {
                uint8_t function = 0;
                uint8_t expectedDataInterface = 0;
                if (!GetMeasuredNcmDataInterface(current, expectedDataInterface, &function) ||
                    len != 5 || d[3] != current ||
                    d[4] != expectedDataInterface || unions[function]) return false;
                unions[function] = true;
                plan.dataInterfaceNumbers[function] = d[4];
            }
        } else if (d[1] == 2 || d[1] == 1) {
            return false;
        }
        pos += len;
    }
    if (current == 255 || actual != expected || !unions[0] || !unions[1] ||
        plan.dataInterfaceNumbers[0] != 3 || plan.dataInterfaceNumbers[1] != 5 ||
        !ncm[0] || !ncm[1] || !ethernet[0] || !ethernet[1] ||
        bulkEndpoints[0] != 3 || bulkEndpoints[1] != 3 || bulkEndpoints[2] != 3) return false;
    for (int i = 0; i < 6; ++i) if (!altZero[i] || !selected[i]) return false;
    result = plan;
    return true;
}

// The composite parent returns a function-specific partial configuration
// descriptor to a function driver. This plan extracts the NCM control
// metadata from that partial descriptor; the data interface may be absent
// when usbccgp exposes each interface as a separate PDO, or present with the
// control interface when a collection callback groups the CDC Union pair.
struct NcmFunctionPlan {
    uint8_t controlInterfaceNumber;
    uint8_t dataInterfaceNumber;
    uint8_t ncmCapabilities;
    uint16_t maxSegment;
    bool dataInterfacePresent;
};

inline bool ParseNcmFunctionDescriptor(const uint8_t* bytes, size_t size,
                                       uint8_t expectedControlInterface,
                                       NcmFunctionPlan& result) {
    result = {};
    NcmFunctionPlan plan{};
    uint8_t expectedDataInterface = 0;
    if (!bytes || size < 9 || bytes[0] != 9 || bytes[1] != 2 ||
        Le16(bytes + 2) != size || bytes[5] != 5 ||
        (bytes[4] != 1 && bytes[4] != 2) ||
        !GetMeasuredNcmDataInterface(expectedControlInterface,
                                     expectedDataInterface)) return false;

    bool controlSeen = false;
    bool dataSeen = false;
    bool dataAltZero = false;
    bool dataAltOne = false;
    bool ncmSeen = false;
    bool ethernetSeen = false;
    bool unionSeen = false;
    uint8_t uniqueInterfaces[2]{};
    uint8_t uniqueCount = 0;
    uint8_t currentInterface = 0xff;
    uint8_t currentAlternate = 0xff;
    uint8_t expectedEndpoints = 0;
    uint8_t actualEndpoints = 0;
    uint8_t dataBulkDirections = 0;

    for (size_t pos = 9; pos < size;) {
        if (size - pos < 2) return false;
        const uint8_t* descriptor = bytes + pos;
        const size_t length = descriptor[0];
        if (length < 2 || length > size - pos) return false;

        if (descriptor[1] == 4) {
            if (currentInterface != 0xff && actualEndpoints != expectedEndpoints)
                return false;
            if (length != 9 || descriptor[4] > 2) return false;
            currentInterface = descriptor[2];
            currentAlternate = descriptor[3];
            expectedEndpoints = descriptor[4];
            actualEndpoints = 0;
            if (currentInterface == expectedControlInterface) {
                if (currentAlternate != 0 || controlSeen || descriptor[5] != 2 ||
                    descriptor[6] != 0x0d || descriptor[7] != 0 ||
                    expectedEndpoints != (expectedControlInterface == 2 ? 1 : 0))
                    return false;
                controlSeen = true;
            } else if (currentInterface == expectedDataInterface) {
                if ((currentAlternate != 0 && currentAlternate != 1) ||
                    descriptor[5] != 0x0a || descriptor[6] != 0 ||
                    descriptor[7] != 1 ||
                    expectedEndpoints != (currentAlternate == 0 ? 0 : 2))
                    return false;
                if (currentAlternate == 0) {
                    if (dataAltZero) return false;
                    dataAltZero = true;
                } else {
                    if (dataAltOne) return false;
                    dataAltOne = true;
                }
                dataSeen = true;
            } else {
                return false;
            }

            bool known = false;
            for (uint8_t i = 0; i < uniqueCount; ++i)
                known = known || uniqueInterfaces[i] == currentInterface;
            if (!known) {
                if (uniqueCount >= 2) return false;
                uniqueInterfaces[uniqueCount++] = currentInterface;
            }
        } else if (descriptor[1] == 5) {
            if (length < 7 || currentInterface == 0xff ||
                ++actualEndpoints > expectedEndpoints ||
                (descriptor[2] & 0x70) != 0 || !IsValidEndpointAttributes(descriptor[3]) ||
                (descriptor[2] & 0x0f) == 0 ||
                Le16(descriptor + 4) == 0) return false;
            if (currentInterface == expectedDataInterface && currentAlternate == 1) {
                if ((descriptor[3] & 3) != 2) return false;
                const uint16_t packetField = Le16(descriptor + 4);
                // Bulk endpoints use only the low 11-bit packet-size field;
                // high-bandwidth transaction bits are reserved for bulk.
                if ((packetField & 0x07ff) == 0 || (packetField & 0xf800) != 0)
                    return false;
                const uint8_t direction = static_cast<uint8_t>(
                    (descriptor[2] & 0x80) ? 1 : 2);
                if ((dataBulkDirections & direction) != 0) return false;
                dataBulkDirections = static_cast<uint8_t>(dataBulkDirections | direction);
            } else if (currentInterface == expectedControlInterface &&
                       expectedControlInterface == 2) {
                // Validate the measured NCM2 notification endpoint shape
                // without pinning its address to one historical capture.
                if ((descriptor[3] & 3) != 3 || (descriptor[2] & 0x80) == 0 ||
                    Le16(descriptor + 4) != 16 ||
                    descriptor[6] != 11)
                    return false;
            }
        } else if (descriptor[1] == 0x24) {
            if (length < 3 || currentInterface == 0xff) return false;
            if (currentInterface == expectedControlInterface && currentAlternate == 0) {
                if (descriptor[2] == 0x1a) {
                    if (length != 6 || Le16(descriptor + 3) != 0x0100 || ncmSeen)
                        return false;
                    ncmSeen = true;
                    plan.ncmCapabilities = descriptor[5];
                } else if (descriptor[2] == 0x0f) {
                    if (length != 13 || Le16(descriptor + 8) < 1514 || ethernetSeen)
                        return false;
                    ethernetSeen = true;
                    plan.maxSegment = Le16(descriptor + 8);
                } else if (descriptor[2] == 6) {
                    if (length != 5 || descriptor[3] != expectedControlInterface ||
                        descriptor[4] != expectedDataInterface || unionSeen)
                        return false;
                    unionSeen = true;
                }
            }
        } else if (descriptor[1] == 2 || descriptor[1] == 11 ||
                   descriptor[1] == 1) {
            // A partial function descriptor must not contain nested device,
            // configuration, or IAD records.
            return false;
        }
        pos += length;
    }

    if (currentInterface == 0xff || actualEndpoints != expectedEndpoints ||
        uniqueCount != bytes[4] || !controlSeen || !ncmSeen || !ethernetSeen ||
        !unionSeen || plan.maxSegment < 1514 ||
        (dataSeen && (!dataAltZero || !dataAltOne || dataBulkDirections != 3)))
        return false;

    plan.controlInterfaceNumber = expectedControlInterface;
    plan.dataInterfaceNumber = expectedDataInterface;
    plan.dataInterfacePresent = dataSeen;
    result = plan;
    return true;
}
}
