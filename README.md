# readonly-bash

在 Linux 服务器上启动一个完全只读的 shell 环境。你可以正常执行所有读操作（cat、top、ps、ls、grep 等），但任何写操作都会被内核拒绝。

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

## 编译安装

```bash
git clone <repo-url>
cd readonly-bash
make
make install    # 安装到 /usr/local/bin/readonly-bash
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
| `-h, --help` | 显示帮助信息 |

## 适用场景

- 给运维人员提供只读的服务器巡检环境
- 防止误操作（rm -rf、误改配置等）
- 安全审计时的只读取证环境
