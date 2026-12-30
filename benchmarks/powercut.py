"""一次性 QEMU 来宾测试。输入为空 ext4 镜像的 gzip 副本，永不挂载宿主设备。"""

import argparse
import gzip
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

INIT = """#!/bin/sh
set -eu
export PATH=/bin:/sbin
/bin/busybox --install -s /bin
mkdir -p /proc /sys /dev /tmp /tern-disk
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
modprobe virtio_blk
modprobe crc32c_generic
ln -s /bin/kmod /insmod
for module in crc16 mbcache jbd2 ext4; do
    /insmod "/$module.ko"
done
mount -t ext4 /dev/vda /tern-disk
for opt in $(cat /proc/cmdline); do
    case "$opt" in
        ternphase=*) export TERN_VM_PHASE="${opt#*=}" ;;
    esac
done
export GOMAXPROCS=1 GOMEMLIMIT=32MiB
set -- /tern.test -test.v -test.run='^TestVirtualDisk$' -test.timeout=80s
if [ "$TERN_VM_PHASE" = sync ] || [ "$TERN_VM_PHASE" = meta ]; then
    # 已有数据库打开时同步两次，第三和第四次分别对应测试请求的数据页和元数据页。
    at=3
    if [ "$TERN_VM_PHASE" = meta ]; then at=4; fi
    LD_LIBRARY_PATH=/ /strace -f -e signal=none -e trace=fdatasync -e inject=fdatasync:error=EIO:when=$at -o /trace "$@" || { cat /trace; exit 1; }
    grep INJECTED /trace
    test "$(grep -c 'EIO.*INJECTED' /trace)" = 1
else
    "$@"
fi
umount /tern-disk
echo "TERN-DONE-$TERN_VM_PHASE"
sleep 30
""".encode("utf-8")


def entry(name, data, ino):
    # Linux initramfs 的 newc 记录。额外内容只写入来宾内存。
    name = name.encode("ascii") + b"\0"
    fields = [ino, 0o100755, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name), 0]
    header = b"070701" + b"".join(b"%08x" % n for n in fields) + name
    return header + b"\0" * (-len(header) % 4) + data + b"\0" * (-len(data) % 4)


def initrd(lab, dest, sync):
    with dest.open("xb") as out:
        out.write((lab / "initramfs-virt").read_bytes())
        out.write(b"\0" * (-out.tell() % 4))
        for i, name in enumerate(("crc16.ko", "mbcache.ko", "jbd2.ko", "ext4.ko"), 1):
            out.write(entry(name, (lab / "mod" / name).read_bytes(), i))
        out.write(entry("tern.test", (lab / "store.test").read_bytes(), 5))
        out.write(entry("tern-init", INIT, 6))
        if sync:
            files = ("strace", "libdw.so.1", "libelf.so.1", "libbz2.so.1", "libz.so.1",
                     "liblzma.so.5", "libzstd.so.1", "libfts.so.0")
            for i, name in enumerate(files, 7):
                out.write(entry(name, (lab / "trace" / name).read_bytes(), i))
        out.write(entry("TRAILER!!!", b"", 20))


def boot(args, work, phase):
    marker = "TERN-" + ("CUT-" if phase in ("before", "after") else "DONE-") + phase
    cmd = [args.qemu, "-accel", "tcg,tb-size=8", "-m", "224", "-smp", "1",
           "-display", "none", "-nodefaults", "-no-reboot", "-nic", "none",
           "-monitor", "none", "-serial", "file:" + phase + ".log",
           "-kernel", "vmlinuz-virt", "-initrd", "trial.cpio",
           "-append", "console=ttyS0 quiet panic=1 rdinit=/tern-init ternphase=" + phase,
           "-drive", "file=disk.raw,format=raw,if=virtio,cache=writeback"]
    if args.firmware:
        cmd.extend(["-L", "."])
    log = work / (phase + ".log")
    log.write_bytes(b"")
    proc = subprocess.Popen(cmd, cwd=work, stdin=subprocess.DEVNULL)
    deadline = time.monotonic() + 100
    try:
        while time.monotonic() < deadline:
            output = log.read_bytes().decode("utf-8", errors="replace")
            if marker in output.splitlines():
                if "=== RUN   TestVirtualDisk" not in output or "FAIL" in output or (
                        "DONE" in marker and "\nPASS" not in output):
                    raise RuntimeError(output[-2400:])
                # 收到事务边界标记后直接结束本次模拟器进程，不执行来宾关机。
                proc.kill()
                print(phase, output[output.index("=== RUN"):].strip(), flush=True)
                return
            if proc.poll() is not None:
                break
            time.sleep(0.02)
        raise RuntimeError(phase + " failed:\n" + output[:2800])
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=10)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lab", type=Path, required=True)
    ap.add_argument("--sync-error", action="store_true", help="inject an EIO in the guest using strace")
    ap.add_argument("--qemu", default="qemu-system-x86_64")
    ap.add_argument("--firmware", type=Path, help="directory with bios-256k.bin, linuxboot_dma.bin and kvmvapic.bin")
    args = ap.parse_args()
    args.lab = args.lab.resolve(strict=True)
    if os.path.dirname(args.qemu):
        args.qemu = str(Path(args.qemu).resolve(strict=True))
    with tempfile.TemporaryDirectory(prefix="tern-vm-") as name:
        work = Path(name)
        shutil.copyfile(args.lab / "vmlinuz-virt", work / "vmlinuz-virt")
        if args.firmware:
            for f in ("bios-256k.bin", "linuxboot_dma.bin", "kvmvapic.bin"):
                shutil.copyfile(args.firmware / f, work / f)
        with gzip.open(args.lab / "blank.raw.gz", "rb") as src, (work / "disk.raw").open("xb") as out:
            for _ in range(32):
                chunk = src.read(1 << 20)
                if len(chunk) != 1 << 20:
                    raise ValueError("expected 32 MiB image")
                out.write(chunk)
            if src.read(1):
                raise ValueError("oversized image")
        initrd(args.lab, work / "trial.cpio", args.sync_error)
        phases = ["full", "before", "after", "verify"]
        if args.sync_error:
            phases[1:1] = ["sync", "meta"]
        for phase in phases:
            boot(args, work, phase)
    print("All guest phases passed")


if __name__ == "__main__":
    main()
