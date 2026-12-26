.PHONY: help test test-linux-policy build validate-gcp-image gcp-archive prepare-release clean

SHELL_SCRIPTS := \
	mkosi.postinst.chroot \
	mkosi.prepare \
	mkosi.skeleton/usr/local/libexec/confer-worker-config \
	mkosi.skeleton/usr/local/libexec/confer-worker-health \
	scripts/create-release-manifest \
	tests/test-guest-scripts.sh \
	tests/validate-gcp-image.sh \
	tests/test-linux-policy.sh

IMAGE_VERSION ?= $(shell sed -n 's/^ImageVersion=//p' mkosi.conf)
RAW_IMAGE := mkosi.output/confer-worker-image_$(IMAGE_VERSION).raw
GCP_ARCHIVE := confer-worker-image_$(IMAGE_VERSION).tar.gz

# mkosi assembles the UKI from the stub at this path in the image, so the tree
# under .systemd-stub/tree (mkosi.conf ExtraTrees=) replaces Ubuntu 24.04's.
SYSTEMD_STUB_SNAPSHOT := https://snapshot.ubuntu.com/ubuntu/20261022T000000Z
SYSTEMD_STUB_PACKAGE := systemd-boot-efi_259.9-0ubuntu0.1_amd64.deb
SYSTEMD_STUB_PACKAGE_SHA256 := d36e67be760f93c7dbca2e865667d7b235653c1843d83aa7e21d35ace52905e3
SYSTEMD_STUB_SHA256 := e3b63f011902bc1b31d6a00bdb5b0dac72526aae882a4807e85a45d49f6e2306
SYSTEMD_STUB := .systemd-stub/tree/usr/lib/systemd/boot/efi/linuxx64.efi.stub

help:
	@echo "make test         Test the one-shot worker listener"
	@echo "make test-linux-policy  Parse the guest sshd and nftables policy on Linux"
	@echo "make build        Build the measured worker disk image"
	@echo "make validate-gcp-image  Verify the built disk has its boot artifacts"
	@echo "make gcp-archive  Package disk.raw for Compute Engine import"
	@echo "make prepare-release  Build the archive, measurements, and manifest"
	@echo "make clean        Remove generated build artifacts"

test:
	bash -n $(SHELL_SCRIPTS)
	bash tests/test-guest-scripts.sh
	PYTHONDONTWRITEBYTECODE=1 \
		python3 -m unittest discover -s tests -p 'test_*.py'

test-linux-policy:
	test "$$(uname -s)" = Linux
	bash tests/test-linux-policy.sh

$(SYSTEMD_STUB): Makefile
	rm -rf .systemd-stub
	mkdir -p .systemd-stub
	curl --fail --silent --show-error --proto '=https' \
		--output .systemd-stub/$(SYSTEMD_STUB_PACKAGE) \
		$(SYSTEMD_STUB_SNAPSHOT)/pool/universe/s/systemd/$(SYSTEMD_STUB_PACKAGE)
	echo '$(SYSTEMD_STUB_PACKAGE_SHA256)  .systemd-stub/$(SYSTEMD_STUB_PACKAGE)' \
		| sha256sum --check --strict --quiet
	dpkg-deb --fsys-tarfile .systemd-stub/$(SYSTEMD_STUB_PACKAGE) \
		| tar -xOf - ./usr/lib/systemd/boot/efi/linuxx64.efi.stub \
		> .systemd-stub/linuxx64.efi.stub
	install -D -m 0644 .systemd-stub/linuxx64.efi.stub $@

build: $(SYSTEMD_STUB)
	echo '$(SYSTEMD_STUB_SHA256)  $(SYSTEMD_STUB)' | sha256sum --check --strict --quiet
	sudo $$(which mkosi) --force --image-version=$(IMAGE_VERSION)

validate-gcp-image: build
	bash tests/validate-gcp-image.sh $(RAW_IMAGE)

gcp-archive: validate-gcp-image
	rm -rf .gcp-stage
	mkdir -p .gcp-stage
	cp $(RAW_IMAGE) .gcp-stage/disk.raw
	tar --format=oldgnu \
		--sort=name \
		--mtime=@0 \
		--owner=0 \
		--group=0 \
		--numeric-owner \
		-C .gcp-stage \
		-Scf - disk.raw | gzip -n > $(GCP_ARCHIVE)
	rm -rf .gcp-stage
	gzip --test $(GCP_ARCHIVE)
	test "$$(tar -tzf $(GCP_ARCHIVE))" = disk.raw
	test "$$(sha256sum $(RAW_IMAGE) | cut -d' ' -f1)" = "$$(tar -xOzf $(GCP_ARCHIVE) disk.raw | sha256sum | cut -d' ' -f1)"
	@echo "Created $(GCP_ARCHIVE)"

prepare-release: gcp-archive
	sha256sum $(GCP_ARCHIVE) > SHA256SUMS
	scripts/measure-release-image $(RAW_IMAGE) \
		| scripts/create-release-manifest $(IMAGE_VERSION) \
		> manifest.json

clean:
	rm -rf mkosi.output mkosi.cache .gcp-stage .systemd-stub
	rm -f confer-worker-image_*.raw confer-worker-image_*.qcow2
	rm -f confer-worker-image_*.tar.gz confer-worker-image_*.efi
	rm -f SHA256SUMS manifest.json manifest.bundle.json
