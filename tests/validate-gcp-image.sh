#!/bin/bash
set -euo pipefail

image=${1:?Usage: validate-gcp-image.sh DISK_IMAGE}
systemd_stub_magic='#### LoaderInfo: systemd-stub 259.9-0ubuntu0.1 ####'

fail() {
  printf '%s\n' "$1" >&2
  exit 1
}

validate_efi_application() {
  local application=$1
  local description

  if ! description=$(objdump -x "$application" 2>&1); then
    fail "Not a valid PE/COFF application: $application"
  fi
  grep -Fq "file format pei-x86-64" <<< "$description" ||
    fail "Not an x86-64 PE/COFF application: $application"
  grep -Eq 'Subsystem[[:space:]]+[0-9A-Fa-f]+[[:space:]]+\(EFI application\)' \
    <<< "$description" ||
    fail "Not an EFI application: $application"
}

validate_uki() {
  local uki=$1
  local output_directory=$2
  local section
  local section_file

  validate_efi_application "$uki"
  mkdir "$output_directory"
  for section in linux initrd cmdline osrel sdmagic; do
    section_file=$output_directory/$section
    objcopy --dump-section ".$section=$section_file" "$uki" ||
      fail "UKI is missing .$section: $uki"
    [[ -s "$section_file" ]] || fail "UKI has an empty .$section: $uki"
  done

  # scripts/measure-release-image models exactly this stub's measurements.
  [[ "$(tr -d '\0' < "$output_directory/sdmagic")" == "$systemd_stub_magic" ]] ||
    fail "UKI is not built on the pinned systemd-stub: $uki"
}

uuid_from_hex() {
  local hex
  hex=$(tr '[:upper:]' '[:lower:]' <<< "$1")
  printf '%s-%s-%s-%s-%s\n' \
    "${hex:0:8}" "${hex:8:4}" "${hex:12:4}" "${hex:16:4}" "${hex:20:12}"
}

[[ -f "$image" ]] || fail "Disk image does not exist: $image"

partition_values=$(
  sfdisk --json "$image" |
    python3 -c '
import json
import sys

esp_type = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
root_type = "4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709"
root_verity_type = "2C7357ED-EBD2-46D9-AEC1-23D437EC2BF5"
partition_table = json.load(sys.stdin)["partitiontable"]
if partition_table["label"] != "gpt" or partition_table["unit"] != "sectors":
  raise SystemExit("Worker disk is not a sector-addressed GPT image")
partitions = partition_table["partitions"]

def find(partition_type, description):
  found = [partition for partition in partitions
           if partition.get("type", "").upper() == partition_type]
  if len(found) != 1:
    raise SystemExit(f"Expected one {description} partition, found {len(found)}")
  return found[0]

esp = find(esp_type, "EFI System")
root = find(root_type, "x86-64 root")
root_verity = find(root_verity_type, "x86-64 root verity")
print(esp["start"], esp["size"], partition_table["sectorsize"],
      root["uuid"], root_verity["uuid"])
'
)
read -r esp_start esp_size sector_size root_uuid root_verity_uuid \
  <<< "$partition_values"

[[ "$esp_start" =~ ^[0-9]+$ ]] || fail "Invalid EFI partition start: $esp_start"
[[ "$esp_size" =~ ^[0-9]+$ ]] || fail "Invalid EFI partition size: $esp_size"
[[ "$sector_size" =~ ^[0-9]+$ ]] || fail "Invalid disk sector size: $sector_size"
((esp_size > 0)) || fail "EFI partition is empty"
((sector_size > 0)) || fail "Disk sector size is zero"

validation_root=$(mktemp -d)
trap 'rm -rf "$validation_root"' EXIT

esp_offset=$((esp_start * sector_size))
fat_image=$image@@$esp_offset

uki=$validation_root/BOOTX64.EFI
if ! mcopy \
  -i "$fat_image" \
  '::/EFI/BOOT/BOOTX64.EFI' \
  "$uki"; then
  fail "EFI fallback UKI is missing"
fi
[[ -s "$uki" ]] || fail "EFI fallback UKI is missing or empty"
validate_uki "$uki" "$validation_root/uki"

# The measurements assume systemd-stub finds no credentials, extensions, or
# addons next to the UKI or under \loader.
if ! esp_entries=$(mdir -i "$fat_image" -/ -b '::/'); then
  fail "EFI System Partition cannot be listed"
fi
if grep -Eiq '(^|[/[:space:]])loader([/[:space:]]|$)|\.extra\.d([/[:space:]]|$)' \
    <<< "$esp_entries"; then
  fail "EFI System Partition has files systemd-stub would load"
fi

command_line=" $(tr '\0' ' ' < "$validation_root/uki/cmdline") "
[[ "$command_line" =~ [[:space:]]roothash=([0-9A-Fa-f]{64})[[:space:]] ]] ||
  fail "UKI command line has no dm-verity root hash: $uki"
root_hash=${BASH_REMATCH[1]}
[[ "$command_line" =~ [[:space:]]efi=noruntime[[:space:]] ]] ||
  fail "UKI command line leaves EFI variables readable: $uki"
[[ ! "$command_line" =~ [[:space:]]root= ]] ||
  fail "UKI command line names a root device: $uki"

# With efi=noruntime the initrd finds the verity partitions only by the
# partition UUIDs that roothash= implies: its first and last 128 bits.
[[ "$(tr '[:upper:]' '[:lower:]' <<< "$root_uuid")" == \
   "$(uuid_from_hex "${root_hash:0:32}")" ]] ||
  fail "Root partition UUID does not match the dm-verity root hash"
[[ "$(tr '[:upper:]' '[:lower:]' <<< "$root_verity_uuid")" == \
   "$(uuid_from_hex "${root_hash:32:32}")" ]] ||
  fail "Root verity partition UUID does not match the dm-verity root hash"

printf 'Validated direct EFI fallback UKI in %s\n' "$image"
