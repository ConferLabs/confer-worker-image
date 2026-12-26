import hashlib
import importlib.machinery
import importlib.util
import json
from pathlib import Path
import struct
import tempfile
import unittest
import zlib


REPOSITORY_ROOT = Path(__file__).resolve().parent.parent


def load_measurement_script():
  path = REPOSITORY_ROOT / "scripts/measure-release-image"
  loader = importlib.machinery.SourceFileLoader(
      "measure_release_image_test",
      str(path))
  specification = importlib.util.spec_from_loader(loader.name, loader)
  if specification is None:
    raise AssertionError(f"Unable to load {path}")
  module = importlib.util.module_from_spec(specification)
  loader.exec_module(module)
  return module


class ReleaseMeasurementTest(unittest.TestCase):
  @classmethod
  def setUpClass(cls):
    cls.measure = load_measurement_script()

  @staticmethod
  def create_gpt_image(path            : Path,
                       entry_size     : int = 128,
                       first_usable_lba: int = 34) -> tuple[bytes, bytes, bytes]:
    sector_size = 512
    disk = bytearray(64 * sector_size)
    entries = bytearray(4 * entry_size)
    first_entry = bytes(range(1, entry_size + 1))
    third_entry = bytes((index * 3 + 1) % 256 for index in range(entry_size))
    entries[:entry_size] = first_entry
    entries[2 * entry_size:3 * entry_size] = third_entry

    header = bytearray(struct.pack(
        "<8sIIIIQQQQ16sQIII",
        b"EFI PART",
        0x00010000,
        92,
        0,
        0,
        1,
        63,
        first_usable_lba,
        60,
        bytes(range(16)),
        2,
        4,
        entry_size,
        zlib.crc32(entries) & 0xffffffff))
    struct.pack_into("<I", header, 16, zlib.crc32(header) & 0xffffffff)
    disk[sector_size:sector_size + len(header)] = header
    disk[2 * sector_size:2 * sector_size + len(entries)] = entries
    path.write_bytes(disk)
    return bytes(header), first_entry, third_entry

  def test_gpt_event_matches_the_edk2_serialization(self):
    with tempfile.TemporaryDirectory() as directory:
      image = Path(directory) / "disk.raw"
      header, first_entry, third_entry = self.create_gpt_image(image)

      event = self.measure.get_gpt_event_data(image, 512)

    self.assertEqual(
        event,
        header + struct.pack("<Q", 2) + first_entry + third_entry)

  def test_gpt_checksums_are_required(self):
    with tempfile.TemporaryDirectory() as directory:
      image = Path(directory) / "disk.raw"
      self.create_gpt_image(image)
      disk = bytearray(image.read_bytes())
      disk[512 + 56] ^= 1
      image.write_bytes(disk)

      with self.assertRaisesRegex(
          self.measure.ReleaseMeasurementError,
          "header checksum"):
        self.measure.get_gpt_event_data(image, 512)

  def test_gpt_header_must_match_edk2_constraints(self):
    with tempfile.TemporaryDirectory() as directory:
      image = Path(directory) / "disk.raw"
      for name, entry_size, first_usable_lba in [
          ("entry size is not a power of two", 136, 34),
          ("first usable LBA overlaps entries", 128, 2),
      ]:
        with self.subTest(name=name):
          self.create_gpt_image(
              image,
              entry_size=entry_size,
              first_usable_lba=first_usable_lba)
          with self.assertRaisesRegex(
              self.measure.ReleaseMeasurementError,
              "unsupported"):
            self.measure.get_gpt_event_data(image, 512)

  @staticmethod
  def create_non_aligned_pe(directories: int = 16) -> bytes:
    image = bytearray(0x401)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 0x3c, 0x80)
    image[0x80:0x84] = b"PE\0\0"
    struct.pack_into(
        "<HHIIIHH",
        image,
        0x84,
        0x8664,
        1,
        0,
        0,
        0,
        112 + directories * 8,
        0x22)

    optional_header = 0x98
    struct.pack_into("<H", image, optional_header, 0x20b)
    struct.pack_into("<I", image, optional_header + 4, 0x200)
    struct.pack_into("<I", image, optional_header + 16, 0x1000)
    struct.pack_into("<I", image, optional_header + 20, 0x1000)
    struct.pack_into("<Q", image, optional_header + 24, 0x400000)
    struct.pack_into("<I", image, optional_header + 32, 0x1000)
    struct.pack_into("<I", image, optional_header + 36, 0x200)
    struct.pack_into("<I", image, optional_header + 56, 0x2000)
    struct.pack_into("<I", image, optional_header + 60, 0x200)
    struct.pack_into("<H", image, optional_header + 68, 10)
    struct.pack_into("<Q", image, optional_header + 72, 0x100000)
    struct.pack_into("<Q", image, optional_header + 80, 0x1000)
    struct.pack_into("<Q", image, optional_header + 88, 0x100000)
    struct.pack_into("<Q", image, optional_header + 96, 0x1000)
    struct.pack_into("<I", image, optional_header + 108, directories)

    section_header = optional_header + 112 + directories * 8
    image[section_header:section_header + 8] = b".text\0\0\0"
    struct.pack_into(
        "<IIIIIIHHI",
        image,
        section_header + 8,
        1,
        0x1000,
        0x200,
        0x200,
        0,
        0,
        0,
        0,
        0x60000020)
    for index in range(0x200):
      image[0x200 + index] = (index * 17 + 3) % 256
    image[0x400] = 0xa5
    return bytes(image)

  def test_uki_digest_matches_the_unpadded_edk2_golden(self):
    with tempfile.TemporaryDirectory() as directory:
      uki = Path(directory) / "BOOTX64.EFI"
      uki.write_bytes(self.create_non_aligned_pe())

      digest = self.measure.calculate_authenticode_digest(
          uki.read_bytes(),
          "test UKI")

    self.assertEqual(
        digest.hex(),
        # Independently cross-checked with LIEF 0.17.6
        # Binary.authentihash(ALGORITHMS.SHA_384).
        "0dcfb973dc7c1361c05fc0044c77cd67b01a42fa225e2453df5c4dfa"
        "152e485014415af8d45dfae5ac9064ea3fe44179")
    self.assertNotEqual(
        digest.hex(),
        # tdx-measure v0.0.10's synthetic 8-byte padding changes this
        # deliberately non-aligned fixture and does not match pinned EDK2.
        "7b2ff6e9097016fb0757b65ac17a854635ddbbdb1a02b77f0885655f6"
        "093f0895b83255bb105c9ade85fda5b5c54002")

  def test_uki_checksum_and_certificate_do_not_change_the_digest(self):
    unsigned = bytearray(self.create_non_aligned_pe()[:0x400])
    original_digest = self.measure.calculate_authenticode_digest(
        unsigned,
        "test UKI")
    struct.pack_into("<I", unsigned, 0x98 + 64, 0x12345678)
    self.assertEqual(
        self.measure.calculate_authenticode_digest(unsigned, "test UKI"),
        original_digest)

    certificate = bytes(range(16))
    signed = unsigned + certificate
    struct.pack_into("<II", signed, 0x98 + 144, 0x400, len(certificate))
    signed_digest = self.measure.calculate_authenticode_digest(
        signed,
        "test UKI")
    self.assertEqual(
        signed_digest.hex(),
        "1d1ca51699b2703cc6629043ca9300d73f1c16fe7ecf1fd24fac2f7059"
        "bf9e8a2c587ffe9d9d9715555f4cfa01812455")
    signed[-1] ^= 0xff
    self.assertEqual(
        self.measure.calculate_authenticode_digest(signed, "test UKI"),
        signed_digest)

  def test_uki_rejects_malformed_hashed_regions(self):
    image = bytearray(self.create_non_aligned_pe())
    section_header = 0x188
    struct.pack_into("<I", image, section_header + 20, len(image))

    with self.assertRaisesRegex(
        self.measure.ReleaseMeasurementError,
        "section is outside"):
      self.measure.calculate_authenticode_digest(image, "test UKI")

  def test_uki_rejects_section_table_outside_headers(self):
    image = bytearray(self.create_non_aligned_pe())
    struct.pack_into("<I", image, 0x98 + 60, 0x1af)

    with self.assertRaisesRegex(
        self.measure.ReleaseMeasurementError,
        "headers are invalid"):
      self.measure.calculate_authenticode_digest(image, "test UKI")

  def test_uki_rejects_overlapping_raw_sections(self):
    image = bytearray(self.create_non_aligned_pe())
    struct.pack_into("<H", image, 0x84 + 2, 2)
    section_header = 0x1b0
    image[section_header:section_header + 8] = b".data\0\0\0"
    struct.pack_into(
        "<IIIIIIHHI",
        image,
        section_header + 8,
        1,
        0x2000,
        0x100,
        0x300,
        0,
        0,
        0,
        0,
        0xc0000040)
    struct.pack_into("<I", image, 0x98 + 56, 0x3000)

    with self.assertRaisesRegex(
        self.measure.ReleaseMeasurementError,
        "raw sections overlap"):
      self.measure.calculate_authenticode_digest(image, "test UKI")

  def test_extracts_the_embedded_linux_efi_application_by_virtual_size(self):
    linux_image = self.create_non_aligned_pe()
    uki = bytearray(self.create_non_aligned_pe()[:0x200]) + linux_image
    section_header = 0x188
    uki[section_header:section_header + 8] = b".linux\0\0"
    struct.pack_into("<I", uki, section_header + 8, len(linux_image))
    struct.pack_into("<I", uki, section_header + 16, len(linux_image))

    self.assertEqual(
        self.measure.extract_embedded_linux_image(bytes(uki)),
        linux_image)

  def test_embedded_linux_must_load_without_base_relocations(self):
    linux_image = self.create_non_aligned_pe()
    uki = self.create_uki([(b".linux", linux_image, None)])
    self.measure.validate_embedded_linux_image(uki)

    relocated = bytearray(linux_image)
    struct.pack_into("<II", relocated, 0x98 + 112 + 5 * 8, 0x1000, 12)
    for linux_image in [bytes(relocated), self.create_non_aligned_pe(5)]:
      with self.subTest(), self.assertRaisesRegex(
          self.measure.ReleaseMeasurementError,
          "cannot be loaded by systemd-stub"):
        self.measure.validate_embedded_linux_image(
            self.create_uki([(b".linux", linux_image, None)]))

  @classmethod
  def create_uki(cls,
                 sections          : list[tuple[bytes, bytes, int | None]],
                 relocated_sections: tuple[int, ...] = ()) -> bytes:
    """Lays out one section per page, in order, after 1 KiB of headers.

    Each section is (name, data, VirtualSize or None for len(data)). Every
    index in relocated_sections gets one DIR64 base relocation at offset 0x10,
    carried by a trailing .reloc section.
    """
    sections = list(sections)
    if relocated_sections:
      relocations = b"".join(
          struct.pack("<IIHH", 0x1000 * (index + 1), 12, 0xa010, 0)
          for index in relocated_sections)
      sections.append((b".reloc", relocations, None))

    header_size = 0x400
    image = bytearray(header_size)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 0x3c, 0x80)
    image[0x80:0x84] = b"PE\0\0"
    struct.pack_into(
        "<HHIIIHH",
        image,
        0x84,
        0x8664,
        len(sections),
        0,
        0,
        0,
        240,
        0x22)
    optional_header = 0x98
    struct.pack_into("<H", image, optional_header, 0x20b)
    struct.pack_into("<Q", image, optional_header + 24, 0x140000000)
    struct.pack_into("<II", image, optional_header + 32, 0x1000, 0x200)
    struct.pack_into(
        "<I",
        image,
        optional_header + 56,
        0x1000 * (len(sections) + 1))
    struct.pack_into("<I", image, optional_header + 60, header_size)
    struct.pack_into("<H", image, optional_header + 68, 10)
    struct.pack_into("<I", image, optional_header + 108, 16)
    if relocated_sections:
      struct.pack_into(
          "<II",
          image,
          optional_header + 112 + 5 * 8,
          0x1000 * len(sections),
          len(sections[-1][1]))

    for index, (name, data, virtual_size) in enumerate(sections):
      raw_size = -(-len(data) // 0x200) * 0x200
      section_header = optional_header + 240 + index * 40
      image[section_header:section_header + 8] = name.ljust(8, b"\0")
      struct.pack_into(
          "<IIII",
          image,
          section_header + 8,
          len(data) if virtual_size is None else virtual_size,
          0x1000 * (index + 1),
          raw_size,
          len(image))
      image += data + bytes(raw_size - len(data))
    return bytes(image)

  @classmethod
  def create_stub_sections(cls) -> list[tuple[bytes, bytes, int | None]]:
    # Deliberately not in the stub's measurement order.
    return [
        (b".text", bytes(range(64)), None),
        (b".sdmagic", cls.measure.SYSTEMD_STUB_MAGIC, None),
        (b".sbat", b"sbat,1,SBAT Version,sbat,1\n", None),
        (b".linux", cls.create_non_aligned_pe(), None),
        (b".initrd", b"070701" * 40, None),
        (b".ucode", b"GenuineIntel.bin", None),
        (b".cmdline", b"console=ttyS0 efi=noruntime roothash=" + b"ab" * 32 + b"\0", None),
        (b".osrel", b"ID=ubuntu\nVERSION_ID=24.04\n", None),
        (b".uname", b"6.17.0-1-generic", None),
    ]

  def test_stub_measures_each_unified_section_in_its_canonical_order(self):
    sections = self.create_stub_sections()
    data = {name: content for name, content, _size in sections}

    digests = self.measure.calculate_stub_event_digests(
        self.create_uki(sections, relocated_sections=(0,)))

    expected = []
    for name in [
        b".linux",
        b".osrel",
        b".cmdline",
        b".initrd",
        b".ucode",
        b".uname",
        b".sbat",
    ]:
      expected.append(hashlib.sha384(name + b"\0").digest())
      expected.append(hashlib.sha384(data[name]).digest())
    self.assertEqual(digests, expected)

    measurements = self.measure.calculate_measurements(
        bytes(48),
        bytes(48),
        digests)
    self.assertEqual(
        measurements["rtmr2"],
        "3ea54635a15b99e02e255247cc1be45338b87b9ff6090bca"
        "e878e3ee7ffb78d9f028562b4bf30286afd5f21a643d4afb")

  def test_stub_measures_virtual_size_bytes_as_loaded(self):
    sections = self.create_stub_sections()
    cmdline = next(item for item in sections if item[0] == b".cmdline")[1]
    osrel = b"ID=ubuntu\n".ljust(0x200, b"#")
    sections = [
        (name, osrel, 0x210) if name == b".osrel"
        else (name, content, len(content) - 1) if name == b".cmdline"
        else (name, content, size)
        for name, content, size in sections
    ]

    digests = self.measure.calculate_stub_event_digests(
        self.create_uki(sections))

    self.assertEqual(digests[3], hashlib.sha384(osrel + bytes(16)).digest())
    self.assertEqual(digests[5], hashlib.sha384(cmdline[:-1]).digest())

  def test_stub_model_refuses_sections_it_does_not_model(self):
    for name in [
        b".splash",
        b".dtb",
        b".pcrsig",
        b".pcrpkey",
        b".profile",
        b".dtbauto",
        b".hwids",
        b".efifw",
    ]:
      sections = self.create_stub_sections() + [(name, b"payload", None)]
      with self.subTest(name=name), self.assertRaisesRegex(
          self.measure.ReleaseMeasurementError,
          "unsupported"):
        self.measure.calculate_stub_event_digests(self.create_uki(sections))

  def test_stub_model_requires_exactly_one_of_each_section(self):
    sections = self.create_stub_sections()
    cases = [
        ("more than one", sections + [(b".cmdline", b"init=/bin/sh\0", None)]),
        ("has no .cmdline", [item for item in sections if item[0] != b".cmdline"]),
        ("has no .initrd", [item for item in sections if item[0] != b".initrd"]),
        ("has no .linux", [item for item in sections if item[0] != b".linux"]),
    ]
    for message, case in cases:
      with self.subTest(message=message), self.assertRaisesRegex(
          self.measure.ReleaseMeasurementError,
          message):
        self.measure.calculate_stub_event_digests(self.create_uki(case))

  def test_stub_model_requires_the_pinned_stub(self):
    sections = self.create_stub_sections()
    older = b"#### LoaderInfo: systemd-stub 255.4-1ubuntu8 ####"
    for case in [
        [item for item in sections if item[0] != b".sdmagic"],
        [(b".sdmagic", older, None) if item[0] == b".sdmagic" else item
         for item in sections],
    ]:
      with self.subTest(), self.assertRaisesRegex(
          self.measure.ReleaseMeasurementError,
          "pinned systemd-stub"):
        self.measure.calculate_stub_event_digests(self.create_uki(case))

  def test_stub_model_requires_sections_loaded_exactly_from_the_file(self):
    sections = self.create_stub_sections()
    sbat = next(
        index for index, item in enumerate(sections) if item[0] == b".sbat")
    resized = [
        (name, content, 0x1001) if name == b".uname"
        else (name, content, size)
        for name, content, size in sections
    ]
    empty = [
        (name, content, 0) if name == b".uname"
        else (name, content, size)
        for name, content, size in sections
    ]
    for case in [
        self.create_uki(sections, relocated_sections=(sbat,)),
        self.create_uki(resized),
        self.create_uki(empty),
    ]:
      with self.subTest(), self.assertRaisesRegex(
          self.measure.ReleaseMeasurementError,
          "section layout is invalid"):
        self.measure.calculate_stub_event_digests(case)

  def test_rtmr_transcript_has_a_fixed_golden_result(self):
    measurements = self.measure.calculate_measurements(
        bytes(range(48)),
        bytes(range(48, 96)),
        [bytes(range(96, 144)), bytes(range(144, 192))])

    self.assertEqual(
        measurements["rtmr0Events"],
        self.measure.load_platform_profile()["rtmr0Events"])
    del measurements["rtmr0Events"]
    self.assertEqual(measurements, {
        "mrtd": (
            "8fd75eca6224a7adfb22d3c65d41cd0e8ba0e5d9a67d97f0"
            "84fafa9aa2c1eff61829137cfd58e7e3cdaa7602c58912c5"),
        "rtmr0": (
            "b5e6e113adfb7fa27c0d9883774460ffc61f234e416bb9be"
            "6f489b860c301726f7047a79e50d7d30ebe04d641ae9a703"),
        "rtmr1": (
            "59b67ee6951bf5592033e74f066a2a6cf18442271ad03e85"
            "3038d55d79efb711c7f198d4dd125df341205a0a17b94177"),
        "rtmr2": (
            "81a4c63afe35c68d9e8cc07e80f7a9f7a69d2096d1ba3449"
            "3a2dade2c58ed6729bf8ae647713c85057801679f04a8587"),
    })

  def test_rtmr_inputs_must_be_sha384_digests(self):
    for gpt_digest, uki_digest, stub_digests in [
        (bytes(47), bytes(48), [bytes(48)]),
        (bytes(48), bytes(49), [bytes(48)]),
        (bytes(48), bytes(48), [bytes(48), bytes(47)]),
        (bytes(48), bytes(48), []),
    ]:
      with self.subTest(
          gpt_bytes=len(gpt_digest),
          uki_bytes=len(uki_digest),
          stub_digests=len(stub_digests)), self.assertRaises(
              self.measure.ReleaseMeasurementError):
        self.measure.calculate_measurements(
            gpt_digest,
            uki_digest,
            stub_digests)

  def test_platform_profile_replays_the_normalized_ccel_fixture(self):
    profile = self.measure.load_platform_profile()

    self.assertEqual(profile["rtmr0"], (
        "b5e6e113adfb7fa27c0d9883774460ffc61f234e416bb9be"
        "6f489b860c301726f7047a79e50d7d30ebe04d641ae9a703"))
    self.assertEqual(len(profile["rtmr0Fixture"]["events"]), 14)

  def test_platform_profile_publishes_the_rtmr0_event_template(self):
    profile = self.measure.load_platform_profile()
    fixture = profile["rtmr0Fixture"]["events"]

    self.assertEqual(len(profile["rtmr0Events"]), len(fixture))
    for event, template in zip(fixture, profile["rtmr0Events"]):
      if "source" in event:
        self.assertEqual(template, {
            "type": event["type"],
            "description": event["description"],
            "source": event["source"],
        })
      else:
        self.assertEqual(template, event)
    self.assertEqual(
        [event.get("source") for event in profile["rtmr0Events"]],
        [None, "firmware"] + [None] * 6 + ["host"] * 3 + [None] * 3)

  def test_platform_profile_derives_rtmr0_from_the_fixture(self):
    original = self.measure.load_platform_profile()
    profile = json.loads((
        REPOSITORY_ROOT / "release/gcp-tdx-platform-profile.json"
    ).read_text(encoding="utf-8"))

    for index in [0, 1, 8]:
      changed_profile = json.loads(json.dumps(profile))
      changed_profile["rtmr0Fixture"]["events"][index]["digest"] = "0" * 96

      with self.subTest(index=index), tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "profile.json"
        path.write_text(json.dumps(changed_profile), encoding="utf-8")
        changed = self.measure.load_platform_profile(path)

        self.assertNotEqual(changed["rtmr0"], original["rtmr0"])
        if "source" in profile["rtmr0Fixture"]["events"][index]:
          self.assertEqual(changed["rtmr0Events"], original["rtmr0Events"])
        else:
          self.assertNotEqual(changed["rtmr0Events"], original["rtmr0Events"])

  def test_platform_profile_rejects_invalid_event_sources(self):
    profile = json.loads((
        REPOSITORY_ROOT / "release/gcp-tdx-platform-profile.json"
    ).read_text(encoding="utf-8"))
    unknown_source = json.loads(json.dumps(profile))
    unknown_source["rtmr0Fixture"]["events"][8]["source"] = "guest"
    no_digest = json.loads(json.dumps(profile))
    del no_digest["rtmr0Fixture"]["events"][8]["digest"]

    for case in [unknown_source, no_digest]:
      with self.subTest(), tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "profile.json"
        path.write_text(json.dumps(case), encoding="utf-8")
        with self.assertRaises(self.measure.ReleaseMeasurementError):
          self.measure.load_platform_profile(path)


if __name__ == "__main__":
  unittest.main()
