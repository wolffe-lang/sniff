FROM docker.io/library/ubuntu:24.04@sha256:534baea6a22c03a63003dbc8dbe78fe34bc0d7e595d9a9dc9834884ff530eb55
ARG BUILD_CPUS=0
ENV DEBIAN_FRONTEND=noninteractive
# The image fetches nothing: it is built with no network. Every .deb it installs is a file of ci/oracle-inputs.lock,
# named by its size and SHA512 from Ubuntu's signed Packages indexes for the snapshot ci/apt-snapshot names (the live
# archive's for versions still current), and QEMU's release tarball is that lock's too, by the SHA-256
# sniff-oracle.toml pins. tools/in-container has ci/oracle-inputs fetch them into ci/inputs/debs/ first (the Actions
# cache, the archive's pool, Launchpad's librarian, or the URI the lock names), and no other bytes are taken.
COPY ci/inputs/debs/*.deb /pins/debs/
RUN taskset -c "$BUILD_CPUS" sh -ec ' \
  apt-get update; \
  apt-get install -y --no-install-recommends /pins/debs/*.deb; \
  dpkg-query -W | tr "\t" "=" | sort > /opt/oracle-packages.txt; \
  for tool in gdb llvm-dwarfdump-18 readelf gcc clang gdbserver; do command -v "$tool"; "$tool" --version | head -n 1; sha256sum "$(readlink -f "$(command -v "$tool")")"; done > /opt/oracle-binaries.txt; \
  rm -rf /var/lib/apt/lists/* /pins'
# QEMU for the remote rows: the release tarball from the locked inputs, held to the digest sniff-oracle.toml names,
# read twice, and built with the configure line it names; only --prefix and --python are the image's own. Its Python
# build tools (meson, pycotap, qemu.qmp) are wheels inside the tarball, and --disable-download keeps them so.
COPY ci/inputs/debs/qemu-11.1.2.tar.xz /tmp/qemu.tar.xz
RUN taskset -c "$BUILD_CPUS" sh -ec ' \
  for read in 1 2; do printf "%s  %s\n" 731b5681e4bb18be313231579b8efd0296c5b015fa36dc533874b639ba838016 /tmp/qemu.tar.xz | sha256sum -c -; done; \
  mkdir -p /tmp/qemu; tar -xJf /tmp/qemu.tar.xz -C /tmp/qemu --strip-components=1; \
  cd /tmp/qemu; ./configure --prefix=/opt/qemu-11.1.2 --python=/usr/bin/python3 --target-list=x86_64-softmmu --enable-slirp --disable-docs --disable-werror --disable-download; \
  ninja -C build -j"$(nproc)"; ninja -C build install; \
  cd /; rm -rf /tmp/qemu /tmp/qemu.tar.xz; \
  ln -s /opt/qemu-11.1.2/bin/qemu-system-x86_64 /usr/local/bin/qemu-system-x86_64; \
  for tool in qemu-system-x86_64; do command -v "$tool"; "$tool" --version | head -n 1; sha256sum "$(readlink -f "$(command -v "$tool")")"; done >> /opt/oracle-binaries.txt'
WORKDIR /work
