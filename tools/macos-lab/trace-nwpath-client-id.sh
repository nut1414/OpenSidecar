#!/bin/sh
set -eu

# Read-only, bounded inspection of the current macOS Network.framework image.
# Targets the cache-backed framework path; it does not extract/copy the cache.
# Extracts only the requested functions' bytes from the cache-backed text
# section; a host-side Capstone decoder can disassemble them without otool.
framework=${1:-/System/Library/Frameworks/Network.framework/Network}

if ! command -v dyld_info >/dev/null 2>&1; then
    echo "dyld_info is required; no package installation is attempted." >&2
    exit 2
fi

if [ ! -e "$framework" ] && [ ! -L "$framework" ]; then
    echo "Network.framework image not found: $framework" >&2
    exit 2
fi

echo "Network.framework x86_64 exported offsets:"
dyld_info -arch x86_64 -exports "$framework" |
    awk '/_nw_path_create_evaluator_for_endpoint(_no_evaluate)?$|_nw_path_evaluator_get_client_id$/ { print }'

dyld_info -arch x86_64 -section_bytes __TEXT __text "$framework" 2>&1 |
    awk '
        BEGIN {
            targets["_nw_path_evaluator_get_client_id"] = 1
            targets["_nw_path_create_evaluator_for_endpoint"] = 1
            targets["_nw_path_create_evaluator_for_endpoint_no_evaluate"] = 1
            wanted = 3
        }
        /dyld_info: unknown option:/ {
            print
            print "This dyld_info build cannot export section bytes; install Command Line Tools or provide a supported extractor." > "/dev/stderr"
            failed = 1
            exit 2
        }
        /^[^[:space:]].*:[[:space:]]*$/ {
            label = $0
            sub(/:[[:space:]]*$/, "", label)
            printing = (label in targets)
            if (printing) {
                delete targets[label]
                found++
                count = 0
                printf "\n--- %s (section bytes; at most 4096 rows) ---\n", label
                print
            }
            next
        }
        printing {
            print
            if (++count >= 96) printing = 0
        }
        END {
            if (failed) exit 2
            if (found != wanted) {
                printf "Found %d of %d requested function labels in dyld_info section output.\n", found, wanted > "/dev/stderr"
                exit 2
            }
        }
    '
