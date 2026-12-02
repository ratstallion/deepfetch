#!/bin/sh
# Run with: docker run --rm -v "$PWD":/out debian:bookworm-slim sh /out/make.sh
# Build an 8 MiB raw disk (MBR, one FAT12 partition with known files) and convert
# it to VHD fixed, VHD dynamic, VHDX, VMDK monolithicSparse and streamOptimized.
set -e
apt-get -qq update >/dev/null && apt-get -qq install -y qemu-utils dosfstools mtools fdisk xz-utils >/dev/null
cd /out
rm -f disk.raw part.img
truncate -s 8M disk.raw
printf 'label: dos\nstart=2048, size=14336, type=1\n' | sfdisk -q disk.raw
truncate -s 7M part.img
mkfs.fat -n VDISK part.img >/dev/null
head -c 50000 /dev/urandom > big.bin
printf 'hello from a virtual disk\n' > hello.txt
mmd -i part.img ::/docs
mcopy -i part.img big.bin ::/big.bin
mcopy -i part.img hello.txt ::/docs/hello.txt
dd if=part.img of=disk.raw bs=512 seek=2048 conv=notrunc status=none
qemu-img convert -f raw -O vpc -o subformat=fixed disk.raw fixed.vhd
qemu-img convert -f raw -O vpc -o subformat=dynamic disk.raw dynamic.vhd
qemu-img convert -f raw -O vhdx disk.raw disk.vhdx
qemu-img convert -f raw -O vmdk -o subformat=monolithicSparse disk.raw sparse.vmdk
qemu-img convert -f raw -O vmdk -o subformat=streamOptimized disk.raw stream.vmdk
sha256sum big.bin hello.txt > files.sha256
for f in fixed.vhd dynamic.vhd disk.vhdx sparse.vmdk stream.vmdk; do qemu-img info $f | head -3; done
ls -la
rm -f part.img big.bin hello.txt
