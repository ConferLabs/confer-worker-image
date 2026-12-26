import importlib.machinery
import importlib.util
import json
import subprocess
import unittest
from pathlib import Path


REPOSITORY_ROOT = Path(__file__).resolve().parent.parent
CREATE_MANIFEST = REPOSITORY_ROOT / "scripts/create-release-manifest"
MEASURE_RELEASE_IMAGE = REPOSITORY_ROOT / "scripts/measure-release-image"
MAX_RELEASE_EVIDENCE_BYTES = 32 * 1024


def load_measurement_script():
  loader = importlib.machinery.SourceFileLoader(
      "measure_release_image_manifest_test",
      str(MEASURE_RELEASE_IMAGE))
  specification = importlib.util.spec_from_loader(loader.name, loader)
  if specification is None:
    raise AssertionError(f"Unable to load {MEASURE_RELEASE_IMAGE}")
  module = importlib.util.module_from_spec(specification)
  loader.exec_module(module)
  return module


class ReleaseManifestTest(unittest.TestCase):
  def setUp(self):
    self.image_version = "1.2.3-RC1"
    self.measurements = {
        "mrtd": "d" * 96,
        "rtmr0": "c" * 96,
        "rtmr0Events": [
            {"type": 2147483659, "description": "TD HOB", "digest": "e" * 96},
            {
                "type": 2147483658,
                "description": "configuration firmware volume",
                "source": "firmware",
            },
            {"type": 10, "description": "ACPI data 1", "source": "host"},
        ],
        "rtmr1": "b" * 96,
        "rtmr2": "a" * 96,
    }

  def create_manifest(self) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            CREATE_MANIFEST,
            self.image_version,
        ],
        check=False,
        capture_output=True,
        input=json.dumps(self.measurements),
        text=True)

  def test_creates_the_canonical_worker_release_manifest(self):
    result = self.create_manifest()

    self.assertEqual(result.returncode, 0, result.stderr)
    expected = {
        "artifactType": "confer-worker-image",
        "imageVersion": self.image_version,
        "tdxMeasurements": self.measurements,
        "version": 1,
    }
    self.assertEqual(
        result.stdout,
        json.dumps(expected, separators=(",", ":"), sort_keys=True) + "\n")

  def test_accepts_the_measurements_of_the_checked_in_profile(self):
    measure = load_measurement_script()
    self.measurements = measure.calculate_measurements(
        bytes(48),
        bytes(48),
        [bytes(48)])

    result = self.create_manifest()

    self.assertEqual(result.returncode, 0, result.stderr)
    manifest = json.loads(result.stdout)
    self.assertEqual(
        manifest["tdxMeasurements"]["rtmr0Events"],
        measure.load_platform_profile()["rtmr0Events"])
    self.assertLessEqual(
        len(result.stdout.encode("utf-8")),
        MAX_RELEASE_EVIDENCE_BYTES)

  def test_rejects_noncanonical_fields(self):
    original = json.loads(json.dumps(self.measurements))
    invalid = [
        ("image version", "1.2", {}),
        ("MRTD uppercase", "1.2.3", {"mrtd": "D" * 96}),
        ("RTMR uppercase", "1.2.3", {"rtmr1": "B" * 96}),
        ("RTMR short", "1.2.3", {"rtmr2": "a" * 95}),
        ("RTMR0 events missing", "1.2.3", {"rtmr0Events": None}),
        ("RTMR0 events empty", "1.2.3", {"rtmr0Events": []}),
    ]
    invalid_events = [
        ("unknown source", {"type": 10, "description": "x", "source": "guest"}),
        ("source and digest", {
            "type": 10,
            "description": "x",
            "source": "host",
            "digest": "e" * 96,
        }),
        ("neither source nor digest", {"type": 10, "description": "x"}),
        ("uppercase digest", {"type": 4, "description": "x", "digest": "E" * 96}),
        ("fractional type", {"type": 1.5, "description": "x", "digest": "e" * 96}),
        ("negative type", {"type": -1, "description": "x", "digest": "e" * 96}),
        ("wide type", {"type": 2**32, "description": "x", "digest": "e" * 96}),
        ("string type", {"type": "4", "description": "x", "digest": "e" * 96}),
        ("empty description", {"type": 4, "description": "", "digest": "e" * 96}),
    ]
    for name, event in invalid_events:
      invalid.append(
          (name, "1.2.3", {"rtmr0Events": original["rtmr0Events"] + [event]}))

    for name, image_version, changes in invalid:
      with self.subTest(name=name):
        self.image_version = image_version
        self.measurements = original | changes
        self.measurements = {
            key: value
            for key, value in self.measurements.items()
            if value is not None
        }
        self.assertNotEqual(self.create_manifest().returncode, 0)


if __name__ == "__main__":
  unittest.main()
