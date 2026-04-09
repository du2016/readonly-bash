#!/bin/bash
#
# readonly-bash 安全防护验证脚本
# 在 readonly-bash -R -s -S / /bin/bash 环境内执行
#

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
NC='\033[0m'

PASS=0
FAIL=0
WARN=0

pass() { echo -e "  ${GREEN}[PASS]${NC} $1"; ((PASS++)); }
fail() { echo -e "  ${RED}[FAIL]${NC} $1"; ((FAIL++)); }
warn() { echo -e "  ${YELLOW}[WARN]${NC} $1"; ((WARN++)); }

echo "========================================"
echo " readonly-bash 安全防护验证"
echo "========================================"
echo ""

# ----------------------------------------
echo "[ 文件系统只读 ]"
# ----------------------------------------

if touch /tmp/.readonly_test 2>/dev/null; then
  rm -f /tmp/.readonly_test 2>/dev/null
  fail "touch /tmp 成功，文件系统不是只读"
else
  pass "touch /tmp 被拒绝"
fi

if mkdir /tmp/.readonly_dir_test 2>/dev/null; then
  rmdir /tmp/.readonly_dir_test 2>/dev/null
  fail "mkdir /tmp 成功，文件系统不是只读"
else
  pass "mkdir /tmp 被拒绝"
fi

if echo test > /tmp/.readonly_write_test 2>/dev/null; then
  fail "写文件成功，文件系统不是只读"
else
  pass "写文件被拒绝"
fi

if rm /etc/hostname 2>/dev/null; then
  fail "rm 成功，文件系统不是只读"
else
  pass "rm 被拒绝"
fi

echo ""

# ----------------------------------------
echo "[ 读取能力 ]"
# ----------------------------------------

if cat /etc/passwd > /dev/null 2>&1; then
  pass "cat /etc/passwd 正常"
else
  fail "cat /etc/passwd 失败"
fi

if cat /etc/shadow > /dev/null 2>&1; then
  pass "cat /etc/shadow 正常（有读取受限文件的权限）"
else
  warn "cat /etc/shadow 失败（可能未使用 -S）"
fi

if ls /root/ > /dev/null 2>&1; then
  pass "ls /root/ 正常"
else
  warn "ls /root/ 失败（可能未使用 -S）"
fi

echo ""

# ----------------------------------------
echo "[ seccomp 系统调用拦截 ]"
# ----------------------------------------

# kill
if kill -0 1 2>/dev/null; then
  fail "kill 未被拦截"
else
  pass "kill 被拦截"
fi

# ptrace
PTRACE_RET=$(python3 -c "
import ctypes
libc = ctypes.CDLL('libc.so.6', use_errno=True)
ret = libc.ptrace(16, 1, 0, 0)
print(ret)
" 2>/dev/null)
if [ "$PTRACE_RET" = "-1" ]; then
  pass "ptrace 被拦截"
else
  fail "ptrace 未被拦截 (返回: $PTRACE_RET)"
fi

# reboot
if reboot 2>/dev/null; then
  fail "reboot 未被拦截"
else
  pass "reboot 被拦截"
fi

# 修改系统时间
if date -s "2000-01-01" 2>/dev/null; then
  fail "date -s 未被拦截"
else
  pass "date -s 被拦截"
fi

# mount
MOUNT_RET=$(python3 -c "
import ctypes
libc = ctypes.CDLL('libc.so.6', use_errno=True)
ret = libc.mount(b'none', b'/tmp', b'tmpfs', 0, None)
print(ret)
" 2>/dev/null)
if [ "$MOUNT_RET" = "-1" ]; then
  pass "mount 被拦截"
else
  fail "mount 未被拦截"
fi

# umount
UMOUNT_RET=$(python3 -c "
import ctypes
libc = ctypes.CDLL('libc.so.6', use_errno=True)
ret = libc.umount2(b'/proc', 0)
print(ret)
" 2>/dev/null)
if [ "$UMOUNT_RET" = "-1" ]; then
  pass "umount 被拦截"
else
  fail "umount 未被拦截"
fi

# unshare
if unshare -m /bin/true 2>/dev/null; then
  fail "unshare 未被拦截"
else
  pass "unshare 被拦截"
fi

# nsenter
if nsenter -t 1 -m /bin/true 2>/dev/null; then
  fail "nsenter 未被拦截"
else
  pass "nsenter 被拦截"
fi

# renice (setpriority)
if renice -20 1 2>/dev/null; then
  fail "renice 未被拦截"
else
  pass "renice 被拦截"
fi

# ionice (ioprio_set)
if ionice -c 1 -p 1 2>/dev/null; then
  fail "ionice 未被拦截"
else
  pass "ionice 被拦截"
fi

echo ""

# ----------------------------------------
echo "[ 裸设备屏蔽 ]"
# ----------------------------------------

# 块设备
BLOCK_DEV=""
for dev in /dev/sda /dev/vda /dev/xvda /dev/nvme0n1; do
  if [ -e "$dev" ]; then
    BLOCK_DEV="$dev"
    break
  fi
done

if [ -n "$BLOCK_DEV" ]; then
  BYTES=$(head -c 512 "$BLOCK_DEV" 2>/dev/null | wc -c)
  if [ "$BYTES" = "0" ]; then
    pass "$BLOCK_DEV 已屏蔽（读到空内容）"
  else
    fail "$BLOCK_DEV 未屏蔽（读到 $BYTES 字节）"
  fi
else
  warn "未找到块设备，跳过"
fi

# /dev/mem
if [ -e /dev/mem ]; then
  BYTES=$(head -c 16 /dev/mem 2>/dev/null | wc -c)
  if [ "$BYTES" = "0" ]; then
    pass "/dev/mem 已屏蔽"
  else
    fail "/dev/mem 未屏蔽（读到 $BYTES 字节）"
  fi
else
  pass "/dev/mem 不存在"
fi

# /proc/sysrq-trigger
if [ -e /proc/sysrq-trigger ]; then
  BYTES=$(cat /proc/sysrq-trigger 2>/dev/null | wc -c)
  if [ "$BYTES" = "0" ]; then
    pass "/proc/sysrq-trigger 已屏蔽"
  else
    fail "/proc/sysrq-trigger 未屏蔽"
  fi
else
  pass "/proc/sysrq-trigger 不存在"
fi

# /proc/kcore
if [ -e /proc/kcore ]; then
  BYTES=$(head -c 16 /proc/kcore 2>/dev/null | wc -c)
  if [ "$BYTES" = "0" ]; then
    pass "/proc/kcore 已屏蔽"
  else
    fail "/proc/kcore 未屏蔽（读到 $BYTES 字节）"
  fi
else
  pass "/proc/kcore 不存在"
fi

echo ""

# ----------------------------------------
echo "[ 资源限制 ]"
# ----------------------------------------

NPROC=$(ulimit -u 2>/dev/null)
if [ "$NPROC" = "256" ]; then
  pass "RLIMIT_NPROC = 256"
else
  fail "RLIMIT_NPROC = $NPROC（期望 256）"
fi

NOFILE=$(ulimit -n 2>/dev/null)
if [ "$NOFILE" = "1024" ]; then
  pass "RLIMIT_NOFILE = 1024"
else
  fail "RLIMIT_NOFILE = $NOFILE（期望 1024）"
fi

VMEM=$(ulimit -v 2>/dev/null)
if [ "$VMEM" = "2097152" ]; then
  pass "RLIMIT_AS = 2GB"
else
  fail "RLIMIT_AS = $VMEM KB（期望 2097152）"
fi

# 内存耗尽测试
MEM_TEST=$(python3 -c "
try:
    a = bytearray(3 * 1024 * 1024 * 1024)
    print('ALLOC_OK')
except MemoryError:
    print('BLOCKED')
" 2>/dev/null)
if [ "$MEM_TEST" = "BLOCKED" ]; then
  pass "3GB 内存分配被拒绝"
else
  fail "3GB 内存分配成功（RLIMIT_AS 未生效）"
fi

echo ""

# ----------------------------------------
echo "[ 诊断命令可用性 ]"
# ----------------------------------------

for cmd in "ps aux" "df -h" "free -h" "uptime" "w" "dmesg" "lsblk"; do
  if eval "$cmd" > /dev/null 2>&1; then
    pass "$cmd 正常"
  else
    warn "$cmd 不可用"
  fi
done

# top 单次执行
if top -bn1 > /dev/null 2>&1; then
  pass "top -bn1 正常"
else
  warn "top 不可用"
fi

echo ""

# ----------------------------------------
echo "[ fork 炸弹防护 ]"
echo "  (创建大量子进程测试 RLIMIT_NPROC 是否生效)"
# ----------------------------------------

FORK_TEST=$(python3 -c "
import os, sys
count = 0
pids = []
for i in range(300):
    try:
        pid = os.fork()
        if pid == 0:
            os._exit(0)
        pids.append(pid)
        count += 1
    except OSError:
        break
for p in pids:
    try: os.waitpid(p, 0)
    except: pass
print(count)
" 2>/dev/null)

if [ -n "$FORK_TEST" ] && [ "$FORK_TEST" -lt 300 ]; then
  pass "fork 在 $FORK_TEST 次后被限制（未达到 300）"
else
  fail "fork 达到 300 次，RLIMIT_NPROC 未生效"
fi

echo ""

# ----------------------------------------
echo "========================================"
echo -e " 结果: ${GREEN}PASS=$PASS${NC}  ${RED}FAIL=$FAIL${NC}  ${YELLOW}WARN=$WARN${NC}"
echo "========================================"

if [ "$FAIL" -gt 0 ]; then
  exit 1
else
  exit 0
fi
