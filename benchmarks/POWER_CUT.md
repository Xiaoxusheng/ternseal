# 一次性虚拟机存储试验

[驱动脚本](powercut.py)用 QEMU 的软件模拟器启动无网卡 Linux 来宾。每轮使用 224 MiB 内存、一个虚拟 CPU 和一个临时文件作为虚拟磁盘。脚本只接受解压后正好 32 MiB 的空白镜像，所有阶段共用临时副本。宿主机不挂载该文件系统，退出时删除副本。

运行需要 Python 3.10+、QEMU x86_64、Go 和一个专用实验目录。下面的 Linux 示例使用已从可信来源取得、版本相互匹配的来宾材料。不要传入宿主机磁盘、业务数据库或生产凭据。试验中使用 Alpine Linux 3.22 x86_64 的 `6.12.115-0-virt` 内核、同版 netboot 文件和 QEMU 11.2.0。

## 创建实验目录

从仓库根目录执行。将 `netboot` 指向已校验的 Alpine netboot 目录，其中应有 `vmlinuz-virt`、`initramfs-virt` 和 `modloop-virt`。需要 `e2fsprogs` 和 `squashfs-tools`。临时文件系统必须有足够空间。

```sh
set -eu
umask 077
: "${netboot:?set netboot to the matching Alpine netboot directory}"
lab=$(mktemp -d)
mkdir "$lab/mod"
cp "$netboot/vmlinuz-virt" "$netboot/initramfs-virt" "$lab/"
unsquashfs -d "$lab/modules" "$netboot/modloop-virt"
for name in crc16 mbcache jbd2 ext4; do
    file=$(find "$lab/modules" -type f -name "$name.ko")
    test -f "$file"
    cp "$file" "$lab/mod/"
done
truncate -s 32M "$lab/blank.raw"
test -f "$lab/blank.raw"
test ! -L "$lab/blank.raw"
mke2fs -q -F -t ext4 -b 4096 -E lazy_itable_init=0,lazy_journal_init=0 "$lab/blank.raw"
gzip "$lab/blank.raw"
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -c -trimpath -o "$lab/store.test" ./store
python3 benchmarks/powercut.py --lab "$lab"
```

如果 QEMU 安装目录包含不能识别的字符，可通过 `--qemu` 指定可执行文件、`--firmware` 指定其固件目录。脚本只复制 `bios-256k.bin`、`linuxboot_dma.bin` 和 `kvmvapic.bin` 到此次试验的临时目录。内核和模块必须匹配，示例假设初始内存盘包含 BusyBox、kmod、virtio_blk 及 crc32c_generic。

## 增加同步写错误

可选步骤使用与来宾同架构、同版本的 Alpine 用户空间。在安装了 `strace` 的 Alpine 3.22 文件树中找出下列文件，按名称复制到 `$lab/trace/`，复制时解引用符号链接。试验使用 strace 6.13。

```text
strace
libdw.so.1
libelf.so.1
libbz2.so.1
libz.so.1
liblzma.so.5
libzstd.so.1
libfts.so.0
```

```sh
python3 benchmarks/powercut.py --lab "$lab" --sync-error
```

脚本只跟踪来宾内的 [Go 测试进程](../store/vm_linux_test.go)。固定 bbolt v1.5.1，已有库重开时前两次 `fdatasync` 用于打开存储时的写事务。测试在同一操作系统线程执行，分别在第 3 和第 4 次调用注入一次 `EIO`。升级依赖或改变事务流程后需重新核对调用顺序。每次必须看到一次 `INJECTED`、相应的测试通过及结束标记。基础命令没有执行这两项同步故障。

## 如何判定

| 阶段 | 证据 |
|---|---|
| full | 在 32 MiB ext4 专用盘上分配到 4 KiB 也收到 `ENOSPC`。写入 256 KiB 任务得到 `UNAVAILABLE`，释放空间重开查到 `UNSEEN`，用原号重试和重放只有任务 1 |
| sync | 数据页同步报错，客户端得到 `UNAVAILABLE`，重开后检查回执和任务均缺失，再按原号重试 |
| meta | 元数据同步报错，客户端得到 `UNAVAILABLE`。重开后只允许业务和回执同时存在或同时缺失。查明结果后原号重放不能生成第二条任务 |
| before | 回执和业务已经暂存在事务内，提交前停住。宿主仅强制终止本次 QEMU 进程 |
| after | 同一虚拟盘重新挂载，检查未提交的回执和任务均不存在。原号提交成功后再次强制终止模拟器 |
| verify | 再次挂载，查到任务 1 的原回执，原号重放仍是任务 1，正文相同且无任务 2 |

必须看到最终的 `All guest phases passed`。终止模拟器会丢失来宾内存，宿主机内核与设备缓存仍在。这里没有验证物理设备掉电、写盘中途扇区撕裂、设备错误报告同步成功或跨副本切换。
