# readonly-bash

在 Linux 服务器上启动一个完全只读的 shell 环境。你可以正常执行所有读操作（cat、top、ps、ls、grep 等），但任何写操作都会被内核拒绝。

## 为什么需要这个工具

在 AIOps 场景中，AI Agent 需要登录到生产服务器执行诊断命令来排查问题（查看日志、检查进程状态、分析系统指标等）。但直接给 AI 一个普通 shell 存在严重的安全风险：

- AI 可能执行破坏性命令（误删文件、修改配置、终止关键进程）
- AI 的行为不完全可预测，幻觉可能导致危险操作
- 一旦 AI 拥有写权限，攻击面会显著扩大（prompt 注入 → 任意命令执行）

readonly-bash 解决了这个矛盾：让 AI 能自由地读取系统中的任何诊断信息，同时从内核层面杜绝一切写操作。这不是靠规则约束或命令白名单，而是利用 Linux mount namespace 将整个文件系统 remount 为只读，由内核强制执行。即使 AI 尝试 `rm -rf /`，内核也会直接返回 `EROFS`。

典型的 AIOps 集成方式：

```
用户/告警 → AI Agent → SSH 登录（ForceCommand readonly-bash -R -s -S） → 只读 shell → 执行诊断命令 → 返回分析结果
```

AI 可以自由执行 `cat /var/log/syslog`、`top -bn1`、`ps aux`、`df -h`、`netstat -tlnp`、`dmesg` 等所有读操作，但无法对系统造成任何修改。可根据需要追加 `-n`（网络隔离）和 `-i`（IPC 隔离）进一步收窄攻击面。

## 核心原理

Linux 系统中，`/` 下面存在多个独立的挂载点（`/home`、`/tmp`、`/proc`、`/sys` 等），每个都是单独挂载的。仅将 `/` 设为只读并不能阻止对其他挂载点的写入。

readonly-bash 的做法：

1. **创建 mount namespace**：调用 `unshare(CLONE_NEWNS)` 创建一个独立的挂载命名空间。在这个命名空间内的所有挂载操作对宿主系统完全不可见。

2. **切断挂载传播**：通过 `mount("", "/", NULL, MS_REC | MS_PRIVATE, NULL)` 将所有挂载点标记为 private。这确保后续的 remount 操作不会通过 shared subtree 机制传播回宿主。

3. **递归只读 remount**：解析 `/proc/mounts` 获取系统中所有挂载点的列表，从最深的路径开始，逐个执行 `mount("", mountpoint, NULL, MS_RDONLY | MS_REMOUNT | MS_BIND, NULL)`。这三个 flag 的含义：
   - `MS_REMOUNT`：修改已有挂载的属性，不是新建挂载
   - `MS_BIND`：表明操作对象是 bind mount（remount 时必须带上）
   - `MS_RDONLY`：设为只读

   remount 之后，内核会拦截所有对该挂载点的写操作（open with O_WRONLY、mkdir、unlink、rename 等），返回 `EROFS`（Read-only file system）。

4. **exec 用户 shell**：所有挂载点变为只读后，通过 `execvp` 启动用户指定的 shell。此时 shell 内的所有进程都继承了这个只读的 mount namespace。

退出 shell 后，mount namespace 随进程销毁，宿主系统不受任何影响。

## 环境要求

- Linux 内核 3.10+
- root 权限
- libcap 开发库（`-S` 功能需要）：`yum install libcap-devel` 或 `apt install libcap-dev`

## 编译安装

```bash
git clone <repo-url>
cd readonly-bash/src
make
sudo make install    # 安装到 /usr/local/bin/readonly-bash，自动设置 setuid
```

## 使用方法

```bash
# 进入只读 shell
readonly-bash -R / /bin/bash

# 只读 + 网络隔离
readonly-bash -R -n / /bin/bash

# 只读 + IPC 隔离
readonly-bash -R -i / /bin/bash

# 只读 + 网络隔离 + IPC 隔离
readonly-bash -R -n -i / /bin/bash

# AIOps 推荐：只读 + 网络隔离 + IPC 隔离 + seccomp（禁止 kill 等危险操作）
readonly-bash -R -n -i -s / /bin/bash

# AIOps 需要读取 /root 等受限目录时：保持 root + seccomp 保护
readonly-bash -R -n -i -s -S / /bin/bash
```

进入后的效果：

```
[nsroot] Entered read-only mode. All write operations will be denied.
[readonly] root@hostname /$ cat /etc/passwd    # 正常
[readonly] root@hostname /$ top                # 正常
[readonly] root@hostname /$ touch /tmp/test
touch: cannot touch '/tmp/test': Read-only file system
[readonly] root@hostname /$ echo hello > /tmp/x
bash: /tmp/x: Read-only file system
```

输入 `exit` 退出只读环境，回到正常 shell。

## 选项说明

| 选项 | 说明 |
|------|------|
| `-R, --read-only-all` | 将所有挂载点 remount 为只读（核心功能） |
| `-n, --net` | 同时创建独立的网络命名空间 |
| `-i, --ipc` | 同时创建独立的 IPC 命名空间 |
| `-s, --seccomp` | 启用 seccomp 过滤器，禁止 kill/ptrace/reboot/模块加载等危险系统调用 |
| `-S, --keep-root` | 保持文件读取权限（通过 DAC_READ_SEARCH capability），可读取 /root 等受限目录。必须配合 `-s` 使用 |
| `-h, --help` | 显示帮助信息 |

## 适用场景

### AIOps / AI Agent 排障

这是 readonly-bash 最核心的使用场景。当 AI Agent 需要登录服务器排查问题时：

- 给 AI Agent 提供一个安全的诊断环境，能读取所有系统信息但无法修改任何内容
- 配合 `-n` 隔离网络，防止 AI 被 prompt 注入后发起对外请求或横向移动
- 配合 `-i` 隔离 IPC，防止 AI 通过共享内存、信号量等方式影响其他进程
- 通过 SSH ForceCommand 集成，AI Agent 只需要标准的 SSH 连接即可使用，无需额外 SDK

### 其他场景

- 给运维人员提供只读的服务器巡检环境
- 防止误操作（rm -rf、误改配置等）
- 安全审计时的只读取证环境
- 限制 SSH 用户只能以只读方式访问服务器

### 安全边界说明

readonly-bash 提供多层隔离保护，以下是各参数组合的防护范围：

#### 已防护（通过 `-R -s -S` + ulimit）

| 威胁 | 防护机制 |
|------|----------|
| 文件写入、删除、重命名、修改权限 | `-R` 只读 mount namespace，内核返回 EROFS |
| kill 进程、ptrace 注入 | `-s` seccomp 拦截 kill/tkill/tgkill/ptrace |
| reboot、加载内核模块、修改系统时间 | `-s` seccomp 拦截 |
| remount 回读写、卸载挂载点 | `-s` seccomp 拦截 mount/umount2 |
| namespace 逃逸 | `-s` seccomp 拦截 unshare/setns |
| 调度优先级攻击 | `-s` seccomp 拦截 ioprio_set/sched_setscheduler/setpriority |
| 内核密钥环操作 | `-s` seccomp 拦截 keyctl/add_key/request_key |
| LD_PRELOAD 等环境变量注入 | 启动时主动清理危险环境变量 |
| 子进程提权 | PR_SET_NO_NEW_PRIVS 阻止 |
| fork 炸弹 / 进程数耗尽 | `-s -S` 模式下降回真实 uid，RLIMIT_NPROC=256 由内核强制执行 |
| 内存资源耗尽 | `-s` 启用时自动设置 RLIMIT_AS=2GB，防止触发 OOM killer |
| 裸设备读取（/dev/sda、/dev/mem 等） | `-s` 启用时自动将危险设备文件 bind mount 为 /dev/null。注意：`fdisk -l`、`blkid` 等需要直接读块设备头部的命令会受影响，但 `df -h`、`du -sh`、`lsblk` 等常用磁盘统计命令不受影响 |
| /proc/sysrq-trigger、/proc/kcore | `-s` 启用时自动 bind mount 为 /dev/null |
| eBPF 程序加载 | `-s` seccomp 拦截 bpf 系统调用 |

#### 可选防护（按需启用）

| 威胁 | 防护机制 |
|------|----------|
| 网络外传敏感数据、横向移动 | `-n` 网络命名空间隔离 |
| IPC 干扰（共享内存、信号量） | `-i` IPC 命名空间隔离 |

#### 残余风险（readonly-bash 无法防护）

以下风险需要通过外部机制补充：

| 风险 | 说明 | 缓解建议 |
|------|------|----------|
| `/proc` 敏感信息泄露 | `/proc/*/environ` 暴露所有进程的环境变量（可能含密码、API Key） | 使用 hidepid=2 挂载 /proc，或用 grsecurity 补丁 |

建议在生产环境中组合使用 `-R -s -S` 作为基础配置，按需追加 `-n`（网络隔离）和 `-i`（IPC 隔离），并通过 hidepid=2 挂载选项保护 `/proc` 下的进程信息。

## 配置 SSH 用户强制只读登录

让指定用户通过 SSH 登录后自动进入只读环境：

### 1. 配置 sshd

`make install` 已自动设置 setuid 权限。编辑 `/etc/ssh/sshd_config`，添加：

```
Match User testrb
    ForceCommand /usr/local/bin/readonly-bash -R -s -S / /bin/bash
    PermitTTY yes
    AllowTcpForwarding no
    X11Forwarding no
```

将 `testrb` 替换为实际的用户名。多个用户可以用逗号分隔：`Match User user1,user2`。

如需更严格的隔离，可追加 `-n`（网络隔离）和 `-i`（IPC 隔离）：

```
    ForceCommand /usr/local/bin/readonly-bash -R -n -i -s -S / /bin/bash
```

### 2. 重启 sshd

```bash
systemctl restart sshd
```

之后该用户 SSH 登录后会自动进入只读 shell，无法修改服务器上的任何文件。
