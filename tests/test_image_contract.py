import json
import os
from pathlib import Path
import unittest


REPOSITORY_ROOT = Path(__file__).resolve().parent.parent


def read(path: str) -> str:
  return (REPOSITORY_ROOT / path).read_text(encoding="utf-8")


def directives(path: str) -> list[str]:
  return [
      line.strip()
      for line in read(path).splitlines()
      if line.strip() and not line.lstrip().startswith("#")
  ]


class ImageContractTest(unittest.TestCase):
  def test_worker_is_one_shot_attested_ssh(self):
    service = set(directives(
        "mkosi.skeleton/etc/systemd/system/confer-worker.service"))
    self.assertTrue({
        "ExecStart=/usr/local/libexec/confer-worker-listener",
        "ExecStopPost=-/bin/rm -f /run/confer/ready",
        "Restart=no",
        "RefuseManualStart=yes",
        "SuccessAction=poweroff-force",
        "FailureAction=poweroff-force",
        "KillMode=control-group",
        "NoNewPrivileges=yes",
        "AmbientCapabilities=CAP_SETUID",
        "ProtectSystem=strict",
        "ProtectProc=invisible",
        "ReadWritePaths=/run/confer /var/lib/confer/workspace /sys/kernel/config/tsm/report /sys/devices/virtual/misc/tdx_guest/measurements/rtmr3:sha384",
    }.issubset(service))

    ssh = set(directives("mkosi.skeleton/etc/ssh/sshd_config"))
    self.assertTrue({
        "HostKey /run/confer/ssh_host_ed25519_key",
        "AuthorizedKeysFile /run/confer/authorized_keys",
        "AuthenticationMethods publickey",
        "AllowUsers confer-job",
        "DisableForwarding yes",
        "MaxSessions 32",
        "PermitTTY no",
        "UsePAM no",
    }.issubset(ssh))

  def test_worker_listener_can_read_the_event_log(self):
    listener = read("mkosi.skeleton/usr/local/libexec/confer-worker-listener")
    self.assertIn('Path("/sys/firmware/acpi/tables/data/CCEL")', listener)

    # The ACPI table is root-only and ProtectKernelTunables= leaves /sys
    # readable; hiding any part of /sys would hide the event log.
    service = directives(
        "mkosi.skeleton/etc/systemd/system/confer-worker.service")
    self.assertIn("User=root", service)
    self.assertIn("ProtectKernelTunables=yes", service)
    self.assertFalse([
        line
        for line in service
        if line.startswith((
            "InaccessiblePaths=",
            "TemporaryFileSystem=",
            "BindPaths=",
            "BindReadOnlyPaths=",
        ))
    ])

  def test_health_endpoint_is_separate_and_bounded(self):
    socket_unit = set(directives(
        "mkosi.skeleton/etc/systemd/system/confer-worker-health.socket"))
    service = set(directives(
        "mkosi.skeleton/etc/systemd/system/confer-worker-health@.service"))
    self.assertTrue({
        "ListenStream=8080",
        "Accept=yes",
        "MaxConnections=64",
    }.issubset(socket_unit))
    self.assertTrue({
        "DynamicUser=yes",
        "StandardInput=socket",
        "StandardOutput=socket",
        "RuntimeMaxSec=5s",
    }.issubset(service))

  def test_document_worker_is_sandboxed_per_connection(self):
    socket_unit = set(directives(
        "mkosi.skeleton/etc/systemd/system/confer-document-worker.socket"))
    service = set(directives(
        "mkosi.skeleton/etc/systemd/system/confer-document-worker@.service"))
    slice_unit = set(directives(
        "mkosi.skeleton/etc/systemd/system/confer-document.slice"))
    self.assertTrue({
        "ListenStream=/run/confer-document/worker.sock",
        "Accept=yes",
        "MaxConnections=32",
        "SocketUser=confer-job",
        "SocketMode=0600",
    }.issubset(socket_unit))
    self.assertTrue({
        "Slice=confer-document.slice",
        "Environment=OMP_THREAD_LIMIT=1",
        "DynamicUser=yes",
        "StandardInput=socket",
        "StandardOutput=socket",
        "PrivateNetwork=yes",
        "IPAddressDeny=any",
        "RestrictAddressFamilies=none",
        "InaccessiblePaths=/mnt /run/confer /var/lib/confer",
        "MemoryMax=8G",
        "RuntimeMaxSec=5min",
        "ExecStart=/usr/bin/python3 -S -m confer_document_worker.main",
    }.issubset(service))
    self.assertTrue({"MemorySwapMax=0"}.issubset(slice_unit))
    self.assertTrue(any(line.startswith("MemoryMax=") for line in slice_unit))

    postinst = read("mkosi.postinst.chroot")
    self.assertIn('--requirement "$SRCDIR/document-worker/requirements-runtime.txt"', postinst)
    self.assertIn("confer_document_worker.main --check", postinst)
    self.assertIn("systemctl enable confer-document-worker.socket", postinst)

  def test_job_network_policy_rejects_blocked_connections(self):
    policy = set(directives(
        "mkosi.extra/etc/nftables.conf"))
    self.assertTrue({
        "policy drop;",
        "tcp dport { 22, 8080 } accept",
        "ip daddr 169.254.169.254 meta skuid confer-job reject with icmpx type admin-prohibited",
        "tcp dport 443 meta skuid confer-job accept",
        "meta skuid confer-job meta l4proto tcp reject with tcp reset",
        "meta skuid confer-job reject with icmpx type admin-prohibited",
    }.issubset(policy))

  def test_document_environment_is_pinned(self):
    image = set(directives("mkosi.conf"))
    packages = {
        "python3-docx",
        "python3-openpyxl",
        "python3-xlsxwriter",
        "python3-reportlab",
        "python3-pil",
        "python3-pypdf",
        "poppler-utils",
        "tesseract-ocr",
        "tesseract-ocr-eng",
        "fonts-dejavu-core",
        "fonts-liberation",
        "fonts-noto-core",
        "fonts-wqy-zenhei",
    }
    self.assertTrue(packages.issubset(image))
    self.assertEqual(
        directives("mkosi.skeleton/etc/pip.conf"),
        [
            "[global]",
            "index-url = https://pypi.org/simple/",
            "disable-pip-version-check = true",
            "no-input = true",
        ])
    requirements = read(
        "mkosi.skeleton/usr/local/share/confer/document-core-requirements.txt")
    self.assertIn("python-pptx==1.0.2", requirements)
    self.assertIn("--hash=sha256:", requirements)

  def test_image_inputs_are_reproducible(self):
    image = set(directives("mkosi.conf"))
    self.assertTrue({
        "Mirror=https://snapshot.ubuntu.com/ubuntu/20261022T000000Z",
        "SourceDateEpoch=0",
        "Seed=01379291-3258-40cc-bb5f-57a7a9c4db2e",
        "OutputDirectory=mkosi.output",
        "Bootloader=uki",
        "Format=disk",
    }.issubset(image))
    self.assertEqual(
        directives("mkosi.repart/10-root.conf"),
        [
            "[Partition]",
            "Type=root",
            "Label=root",
            "Format=squashfs",
            "CopyFiles=/",
            "Minimize=guess",
            "Verity=data",
            "VerityMatchKey=root",
        ])
    sources = read("mkosi.skeleton/etc/apt/sources.list").splitlines()
    self.assertEqual(len(sources), 3)
    for source in sources:
      self.assertIn("https://snapshot.ubuntu.com/ubuntu/20261022T000000Z/", source)
      self.assertIn("signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg", source)

  def test_systemd_stub_is_pinned(self):
    makefile = set(directives("Makefile"))
    self.assertTrue({
        "SYSTEMD_STUB_SNAPSHOT := https://snapshot.ubuntu.com/ubuntu/20261022T000000Z",
        "SYSTEMD_STUB_PACKAGE := systemd-boot-efi_259.9-0ubuntu0.1_amd64.deb",
        "SYSTEMD_STUB_PACKAGE_SHA256 := d36e67be760f93c7dbca2e865667d7b235653c1843d83aa7e21d35ace52905e3",
        "SYSTEMD_STUB_SHA256 := e3b63f011902bc1b31d6a00bdb5b0dac72526aae882a4807e85a45d49f6e2306",
        "SYSTEMD_STUB := .systemd-stub/tree/usr/lib/systemd/boot/efi/linuxx64.efi.stub",
        "build: $(SYSTEMD_STUB)",
        "echo '$(SYSTEMD_STUB_SHA256)  $(SYSTEMD_STUB)' | sha256sum --check --strict --quiet",
    }.issubset(makefile))
    self.assertIn(
        "$(SYSTEMD_STUB_SNAPSHOT)/pool/universe/s/systemd/$(SYSTEMD_STUB_PACKAGE)",
        makefile)
    self.assertIn("ExtraTrees=.systemd-stub/tree", directives("mkosi.conf"))
    self.assertIn(".systemd-stub/", directives(".gitignore"))

    magic = "#### LoaderInfo: systemd-stub 259.9-0ubuntu0.1 ####"
    self.assertIn(
        f'SYSTEMD_STUB_MAGIC = b"{magic}"',
        read("scripts/measure-release-image"))
    self.assertIn(f"'{magic}'", read("tests/validate-gcp-image.sh"))

  def test_kernel_command_line_hides_efi_variables_and_keeps_verity(self):
    command_lines = [
        line.removeprefix("KernelCommandLine=").split()
        for line in directives("mkosi.conf")
        if line.startswith("KernelCommandLine=")
    ]
    self.assertEqual(len(command_lines), 1)
    self.assertIn("efi=noruntime", command_lines[0])
    # mkosi appends roothash= only when the command line has no root=.
    self.assertFalse([
        argument
        for argument in command_lines[0]
        if argument.startswith(("root=", "roothash=", "systemd.verity"))
    ])

    validation = read("tests/validate-gcp-image.sh")
    self.assertIn("[[:space:]]efi=noruntime[[:space:]]", validation)
    self.assertIn('uuid_from_hex "${root_hash:0:32}"', validation)
    self.assertIn('uuid_from_hex "${root_hash:32:32}"', validation)

  def test_runtime_state_is_ephemeral(self):
    image = set(directives("mkosi.conf"))
    self.assertTrue({
        "RemoveFiles=/root/.cache",
        "RemoveFiles=/.cache",
        "RemoveFiles=/tmp/*",
    }.issubset(image))
    self.assertEqual(
        read("mkosi.extra/etc/resolv.conf"),
        "nameserver 169.254.169.254\n")
    self.assertEqual(
        directives("mkosi.skeleton/etc/fstab"),
        [
            "tmpfs  /tmp                    tmpfs  mode=1777,strictatime,nosuid,nodev,size=2G  0 0",
            "tmpfs  /var/log                tmpfs  mode=0755,strictatime,nosuid,nodev,size=256M  0 0",
            "tmpfs  /var/lib/confer         tmpfs  mode=0711,strictatime,nosuid,nodev,size=8G  0 0",
        ])

  def test_guest_programs_are_executable(self):
    for path in [
        "mkosi.skeleton/usr/local/libexec/confer-worker-config",
        "mkosi.skeleton/usr/local/libexec/confer-worker-health",
        "mkosi.skeleton/usr/local/libexec/confer-worker-listener",
    ]:
      self.assertTrue(os.access(REPOSITORY_ROOT / path, os.X_OK), path)

  def test_release_profile_is_replayable(self):
    profile = json.loads(read("release/gcp-tdx-platform-profile.json"))
    self.assertEqual(profile["version"], 1)
    self.assertEqual(profile["rtmr0Fixture"]["platform"], {
        "provider": "GCP",
        "region": "us-central1",
        "machineType": "c3-standard-8",
        "confidentialInstanceType": "TDX",
        "shieldedInstanceConfig": {
            "secureBoot": False,
            "virtualTpm": True,
            "integrityMonitoring": True,
        },
    })
    events = profile["rtmr0Fixture"]["events"]
    self.assertEqual(len(events), 14)
    self.assertTrue(all(len(event["digest"]) == 96 for event in events))

    # The configuration firmware volume and ACPI events carry a source instead
    # of a digest; every other event, including the boot variables, is pinned
    # to its digest.
    self.assertEqual(
        [
            (event["description"], event["source"])
            for event in events
            if "source" in event
        ],
        [
            ("configuration firmware volume", "firmware"),
            ("ACPI data 1", "host"),
            ("ACPI data 2", "host"),
            ("ACPI data 3", "host"),
        ])

  def test_release_workflow_signs_and_publishes_immutably(self):
    workflow = read(".github/workflows/release.yml")
    self.assertIn("workflow_dispatch:", workflow)
    self.assertIn("https://fulcio.sigstage.dev", workflow)
    self.assertIn("https://fulcio.sigstore.dev", workflow)
    self.assertIn(
        "worker-releases@conferlabs.iam.gserviceaccount.com",
        workflow)
    self.assertIn("cosign sign-blob", workflow)
    self.assertIn("x-goog-if-generation-match: 0", workflow)
    self.assertIn("nix develop --command make prepare-release", workflow)
    self.assertGreater(
        workflow.rfind("upload SHA256SUMS text/plain"),
        workflow.rfind("upload manifest.bundle.json application/json"))


if __name__ == "__main__":
  unittest.main()
