"""pytest 测试框架 - fixtures 和辅助函数"""

import base64
import json
import os
import re
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
import yaml

from .config import (
    BUILD_DIR,
    CONFIG_DIR,
    DAEMON_PATH,
    KERNEL_MODULE_PATH,
    PROC_BANS,
    PROC_CONFIG,
    PROC_DIR,
    PROC_STATS,
    PROC_WHITELIST,
    PROCFS_SYNC_DELAY,
)

# ============================================================================
# 内核模块管理
# ============================================================================


def is_module_loaded() -> bool:
    """检查内核模块是否已加载"""
    result = subprocess.run(["lsmod"], capture_output=True, text=True)
    return any(line.startswith("firewall") for line in result.stdout.splitlines())


# 测试专用 state 文件：模块默认的 /var/lib/firewall/state 会在卸载时保存本轮封禁，
# 下次加载又恢复；测试若用默认路径，上一轮（甚至上一次 make test）残留的封禁会被
# 带进来，表现为 current_bans 与用例预期不一致。每次加载前删掉临时文件，保证从空表起步。
TEST_STATE_FILE = Path("/tmp/fw_test_kernel_state.tmp")


def load_module(params: str = "") -> bool:
    """加载内核模块"""
    unload_module()
    time.sleep(0.3)

    # 显式指定测试专用 state 文件，并先删除残留；调用方自己给了 state_file 时尊重之。
    if "state_file=" not in params:
        TEST_STATE_FILE.unlink(missing_ok=True)
        params = f"state_file={TEST_STATE_FILE} {params}".strip()

    cmd = ["insmod", str(KERNEL_MODULE_PATH)]
    if params:
        cmd.extend(params.split())

    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        return False

    # 验证模块加载成功
    for _ in range(10):
        if is_module_loaded():
            return True
        time.sleep(0.2)
    return False


def unload_module() -> bool:
    """卸载内核模块"""
    if not is_module_loaded():
        return True

    result = subprocess.run(["rmmod", "firewall"], capture_output=True, text=True)
    if result.returncode != 0:
        return False

    time.sleep(0.3)
    return not is_module_loaded()


def check_module_ready() -> bool:
    """检查模块是否完全就绪"""
    if not is_module_loaded():
        return False
    if not PROC_DIR.is_dir():
        return False
    if not os.access(str(PROC_BANS), os.W_OK):
        return False
    return True


# ============================================================================
# 内核租约卫生
# ============================================================================

# 本轮用例是否起过 daemon。内核把「单守护进程」实现为 `portid + 30 秒活动超时`
# （src/kernel-module/fw_netlink.c 的 FW_NL_DAEMON_TIMEOUT），daemon 侧与内核侧都
# 没有注销消息，因此 daemon 退出（含被 SIGKILL）后租约仍被占住最多 30 秒：这期间
# 任何新 daemon 都会收到 `Refused`，并按既有裁定以非零码退出。唯一可靠的立即释放
# 手段是重载模块，故只在确实起过 daemon 的轮次付这次代价。
_daemon_launched = False


def mark_daemon_launched() -> None:
    """标记本轮已起过 daemon。

    任何新增的 daemon 启动点都必须调用它，否则该轮次结束后租约会残留，污染下一个
    用例（表现为新 daemon 以非零码退出、用例断言失败）。
    """
    global _daemon_launched
    _daemon_launched = True


def release_kernel_lease() -> None:
    """重载模块以清空内核侧的守护进程租约；本轮未起过 daemon 时是空操作。

    必须在用例**之后**调用：重载会一并清掉封禁/白名单/速率等模块内状态。卸载或
    加载失败时不抛错，后续用例的 `check_module_ready` 会照常跳过。
    """
    global _daemon_launched
    if not _daemon_launched:
        return
    _daemon_launched = False
    load_module()
    time.sleep(0.3)


def terminate_process(proc: subprocess.Popen, timeout: float = 3.0) -> None:
    """先 SIGTERM 再兜底 SIGKILL，并等到进程真正退出。

    SIGTERM 让 daemon 走完自己的清理路径（状态回写、关库、删 PID 文件）；直接
    SIGKILL 会留下半写状态。等待退出还保证后续步骤看到的进程表是稳定的。
    """
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=timeout)
        return
    except subprocess.TimeoutExpired:
        pass
    proc.kill()
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        pass


# ============================================================================
# Procfs 辅助函数
# ============================================================================


def wait_procfs():
    """等待 procfs 处理完成"""
    time.sleep(PROCFS_SYNC_DELAY)


def get_stat(name: str) -> int:
    """获取 procfs 统计值"""
    try:
        content = PROC_STATS.read_text()
        for line in content.splitlines():
            if name in line:
                parts = line.split()
                if len(parts) >= 2:
                    return int(parts[1])
    except (FileNotFoundError, ValueError, PermissionError):
        pass
    return 0


def count_bans() -> int:
    """获取封禁列表条目数。

    /proc/firewall/bans 带两行头部与两行尾部汇总（Total: ...），直接数非空行会稳定
    多出 4 行；这里只数以地址开头的条目行。
    """
    try:
        lines = PROC_BANS.read_text().splitlines()
    except (FileNotFoundError, PermissionError):
        return 0
    return len([l for l in lines if re.match(r"^[0-9a-fA-F:.]+(?:/\d+)?\s", l)])


def count_whitelist() -> int:
    """获取白名单行数"""
    try:
        lines = PROC_WHITELIST.read_text().strip().splitlines()
        return len([l for l in lines if l.strip()])
    except (FileNotFoundError, PermissionError):
        return 0


def ban_ip(ip: str):
    """封禁 IP"""
    PROC_BANS.write_text(ip)
    wait_procfs()


def ban_ip_with_time(ip: str, seconds: int):
    """封禁 IP 带时长"""
    PROC_BANS.write_text(f"{ip} {seconds}")
    wait_procfs()


def ban_ip_permanent(ip: str):
    """永久封禁 IP"""
    PROC_BANS.write_text(f"{ip} 0")
    wait_procfs()


def unban_ip(ip: str):
    """解封 IP"""
    PROC_BANS.write_text(f"unban {ip}")
    wait_procfs()


def ban_multiple(*ips: str):
    """批量封禁"""
    for ip in ips:
        try:
            PROC_BANS.write_text(ip)
        except PermissionError:
            pass
    wait_procfs()


def unban_multiple(*ips: str):
    """批量解封"""
    for ip in ips:
        try:
            PROC_BANS.write_text(f"unban {ip}")
        except PermissionError:
            pass
    wait_procfs()


def ip_is_banned(ip: str) -> bool:
    """检查 IP 是否在封禁列表中。

    bans 每行形如 "<ip>  (expires in N seconds)" 或 "<ip>  (permanent)"，
    网段条目是 "<cidr>/<前缀>"。整行比较会把所有条目都判成不存在，故按第一列比对；
    网段条目不算精确命中。
    """
    try:
        content = PROC_BANS.read_text()
    except (FileNotFoundError, PermissionError):
        return False
    for line in content.splitlines():
        fields = line.split()
        if fields and fields[0] == ip:
            return True
    return False


def whitelist_add(subnet: str):
    """添加白名单"""
    PROC_WHITELIST.write_text(f"add {subnet}")
    wait_procfs()


def whitelist_remove(subnet: str):
    """移除白名单"""
    PROC_WHITELIST.write_text(f"remove {subnet}")
    wait_procfs()


# ============================================================================
# 数据重置
# ============================================================================


def reset_all_data():
    """重置所有测试数据"""
    # 清空封禁列表
    try:
        content = PROC_BANS.read_text()
        ips = re.findall(r"^\d+\.\d+\.\d+\.\d+", content, re.MULTILINE)
        # 也匹配 IPv6
        ipv6s = re.findall(r"^[0-9a-fA-F:]+(?::[0-9a-fA-F]+)+", content, re.MULTILINE)
        for ip in ips + ipv6s:
            try:
                PROC_BANS.write_text(f"unban {ip}")
            except PermissionError:
                pass
        if ips or ipv6s:
            wait_procfs()
    except (FileNotFoundError, PermissionError):
        pass

    # 清空手动白名单
    try:
        content = PROC_WHITELIST.read_text()
        manual_entries = re.findall(
            r"^(\S+)\s+.*\b(manual|restored)\s*$", content, re.MULTILINE
        )
        for entry in manual_entries:
            subnet = entry[0] if isinstance(entry, tuple) else entry
            try:
                PROC_WHITELIST.write_text(f"remove {subnet}")
            except PermissionError:
                pass
        if manual_entries:
            wait_procfs()
    except (FileNotFoundError, PermissionError):
        pass

    # 清理临时文件
    for pattern in ["/tmp/fw_test_*.log", "/tmp/fw_test_*.yaml",
                    "/tmp/fw_test_*.conf", "/tmp/fw_test_*.tmp",
                    "/tmp/fw_test_*.db", "/tmp/test_bans.db"]:
        import glob
        for f in glob.glob(pattern):
            try:
                os.remove(f)
            except OSError:
                pass


def cleanup_state():
    """清理模块状态文件与残留的 daemon 进程"""
    try:
        os.remove("/var/lib/firewall/state")
    except FileNotFoundError:
        pass
    # 只按「测试专用配置路径」定位进程，避免误伤真实 daemon；先 SIGTERM 让其优雅
    # 退出，短暂等待后再对仍存活的补 SIGKILL。
    pattern = "firewall-daemon -c /var/log/firewall_test_"
    pids = subprocess.run(
        ["pgrep", "-f", pattern], capture_output=True, text=True
    ).stdout.split()
    for pid in pids:
        subprocess.run(["kill", "-TERM", pid], capture_output=True)
    if pids:
        time.sleep(0.5)
        for pid in pids:
            subprocess.run(["kill", "-KILL", pid], capture_output=True)


# ============================================================================
# 守护进程辅助函数
# ============================================================================


def daemon_starts_ok(cmd: list[str]) -> tuple[bool, int]:
    """运行守护进程，接受 0/124/137/超时 为正常退出码。

    用 Popen + communicate 而不是 `subprocess.run(timeout=...)`：后者超时会直接
    SIGKILL 掉守护进程，留下最多 30 秒不释放的内核租约（见 release_kernel_lease）。
    """
    mark_daemon_launched()
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        proc.communicate(timeout=2)
        rc = proc.returncode
        return rc in (0, 124, 137, -9), rc
    except subprocess.TimeoutExpired:
        terminate_process(proc)
        return True, 124


def run_daemon_then_append_log(
    cmd: list[str], log_path: str, content: str, startup_wait: float = 1.0, ban_wait: float = 12.0
) -> int:
    """启动 daemon，在观察期内反复追加新行，直到出现封禁或超时。

    SourceReader.OpenAtEnd 在启动时把偏移定位到文件末尾（历史内容不回放），因此
    「先写日志再起 daemon」的用例永远看不到新行。慢环境里 daemon 完成装载的时间
    不确定，单次追加可能落在它定位之前；重复追加让「定位完成后的第一行」一定能被读到。
    """
    mark_daemon_launched()
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        time.sleep(startup_wait)
        deadline = time.monotonic() + ban_wait
        count = 0
        while time.monotonic() < deadline:
            with open(log_path, "a", encoding="utf-8") as handle:
                handle.write(content)
                handle.flush()
            time.sleep(0.6)
            count = count_bans()
            if count > 0:
                break
        return count
    finally:
        terminate_process(proc)


def is_daemon_running() -> bool:
    """检查守护进程是否运行。

    用 `pgrep -x`（精确进程名）而非 `-f`：`-f` 匹配任意命令行里含
    "firewall-daemon" 的进程（例如跑 pytest 的包装 shell），会把「没起 daemon」
    误判为在跑，使本应 skip 的用例变成失败。
    """
    result = subprocess.run(["pgrep", "-x", "firewall-daemon"], capture_output=True)
    return result.returncode == 0


def get_daemon_pid() -> str:
    """获取守护进程 PID（`-x` 精确匹配，理由同 is_daemon_running）。"""
    result = subprocess.run(
        ["pgrep", "-x", "firewall-daemon"],
        capture_output=True, text=True,
    )
    if result.returncode == 0:
        return result.stdout.strip().splitlines()[0]
    return ""


def daemon_http_port() -> int:
    """从仓库默认配置读取 daemon 的 HTTP 监听端口。

    Web UI / JSON API / SSE / Prometheus metrics 共用同一监听地址
    （见 docs/*/architecture/README.md），端口取 `defaults.metrics_port`。
    """
    try:
        data = yaml.safe_load((CONFIG_DIR / "default.yaml").read_text())
        return int(data["defaults"]["metrics_port"])
    except (OSError, KeyError, TypeError, ValueError):
        return 9119


def daemon_credentials() -> tuple[str, str] | None:
    """读取 daemon 的 HTTP Basic 凭据；未启用认证时返回 None。

    取值路径与 `daemon_http_port()` 同源：夹具约定读 `CONFIG_DIR`（即仓库的 `config/`，
    装到 `/etc/firewall` 的就是这一份）的 `default.yaml` 的 `defaults` 段。凭据只在运行时
    读出，不写进代码、测试常量或断言消息。

    语义照契约（`contract/http.fwidl` 的 `auth` 段）：`metrics_username` 与
    `metrics_password` **两项都为空**才是「未配置认证并放行」；只填一项是非法配置，
    daemon 侧对 `auth = required` 的整组端点一律 401（`internal/http/auth.go` 的
    `alwaysUnauthorized`）。所以这里不做任何回落：任一为空就按裸请求处理，让配置问题
    原样暴露成 401，而不是被夹具悄悄绕开。
    """
    try:
        defaults = yaml.safe_load((CONFIG_DIR / "default.yaml").read_text())["defaults"]
    except (OSError, KeyError, TypeError):
        return None
    username = str(defaults.get("metrics_username") or "")
    password = str(defaults.get("metrics_password") or "")
    if not username or not password:
        return None
    return username, password


def _curl_config_value(value: str) -> str:
    """按 curl 配置文件的语法写一个值：加引号，并转义引号与反斜杠。"""
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def run_curl(opts: list[str], url: str, timeout: float = 5.0) -> subprocess.CompletedProcess | None:
    """跑一次 curl；部署配置带凭据时自动补 Basic 认证。

    凭据经 `--config -` 从 stdin 注入，**不进 argv、也不拼进 URL**：`-u user:pass`
    和 `?access_token=<base64>` 都会让密码（base64 只是编码）出现在命令行参数里，
    而 pytest 打印异常时会带上命令行。认证头是契约里 `scheme = Basic` 的首选通道
    （`internal/http/auth.go` 的 `requestCredentials` 是「请求头优先、query 兜底」），
    query 兜底只是给设不了请求头的浏览器 `EventSource` 用的，curl 用不上。

    `curl` 不存在或整体超时返回 None，由调用方决定失败形状。
    """
    argv = ["curl"]
    stdin: str | None = None
    credentials = daemon_credentials()
    if credentials is not None:
        token = base64.b64encode(
            f"{credentials[0]}:{credentials[1]}".encode()
        ).decode()
        argv += ["--config", "-"]
        stdin = f"header = {_curl_config_value(f'Authorization: Basic {token}')}\n"
    try:
        return subprocess.run(
            argv + opts + [url],
            input=stdin, capture_output=True, text=True, timeout=timeout,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return None


def _split_status_and_body(stdout: str) -> tuple[int, str]:
    """拆 `curl -w %{http_code} -o /dev/stdout` 的输出：末三位是状态码，其余是响应体。"""
    body = stdout[:-3] if len(stdout) > 3 else ""
    try:
        code = int(stdout[-3:]) if len(stdout) >= 3 else 0
    except ValueError:
        code = 0
    return code, body


def http_request(method: str, url: str, data: dict | None = None, timeout: float = 5.0) -> tuple[int, str]:
    """发一次 HTTP 请求，返回 (状态码, 响应体)；不可达时状态码为 0。"""
    opts = ["-s", "-w", "%{http_code}", "-o", "/dev/stdout"]
    if method.upper() != "GET":
        opts += ["-X", method]
    if data is not None:
        opts += ["-H", "Content-Type: application/json", "-d", json.dumps(data)]
    result = run_curl(opts, url, timeout)
    if result is None:
        return 0, ""
    return _split_status_and_body(result.stdout)


def get_prometheus_metrics(port: int = 9119) -> str:
    """获取 Prometheus 指标（`/metrics` 在契约里是 `auth = required`）"""
    result = run_curl(["-s"], f"http://localhost:{port}/metrics")
    return result.stdout if result is not None else ""


def parse_metric(metrics: str, name: str) -> float:
    """解析 Prometheus 指标值"""
    for line in metrics.splitlines():
        if line.startswith(f"{name} "):
            return float(line.split()[1])
    return 0.0


def wait_for_daemon_http(port: int, timeout: float = 10.0) -> bool:
    """等到自起 daemon 的 /metrics 端点可读。

    daemon 先装配日志读取链路，再启动 HTTP；端点可读说明 ingest 已就绪，后续向日志
    追加的行不会落在 OpenAtEnd 定位之前。
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        text = get_prometheus_metrics(port)
        if text.strip() and ("# HELP" in text or "firewall_" in text):
            return True
        time.sleep(0.3)
    return False


def free_tcp_port() -> int:
    """取一个当前空闲的本机 TCP 端口，供自起 daemon 独占使用。

    绑定端口 0 让内核分配后立即释放。相比写死 9119，可避免与真实 daemon 或其它
    用例抢端口。
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_for_metric(
    port: int,
    name: str,
    predicate,
    timeout: float = 8.0,
    interval: float = 0.2,
) -> float:
    """轮询 Prometheus 指标直到 `predicate(value)` 成立或超时，返回最后一次读到的值。

    事件驱动等待：daemon 的重载/轮转/周期任务在主循环 poll 超时分支执行，落地时刻
    不确定，固定 `sleep` 既可能过短（偶发失败）也可能过长（拖慢套件）。超时返回最后
    值，由调用方断言并给出可读的失败信息。
    """
    deadline = time.monotonic() + timeout
    value = parse_metric(get_prometheus_metrics(port), name)
    while not predicate(value) and time.monotonic() < deadline:
        time.sleep(interval)
        value = parse_metric(get_prometheus_metrics(port), name)
    return value


def wait_until(predicate, timeout: float = 8.0, interval: float = 0.2) -> bool:
    """轮询 `predicate()` 直到为真或超时；返回最后一次结果，由调用方断言。

    与 `wait_for_metric` 同一思路：自起 daemon 的重载/轮转落地时刻不确定，固定
    `sleep` 既可能过短（偶发失败）也可能过长（拖慢套件）。超时不抛错，让调用方带着
    自己的上下文写出可读的失败信息。
    """
    deadline = time.monotonic() + timeout
    while True:
        ok = bool(predicate())
        if ok or time.monotonic() >= deadline:
            return ok
        time.sleep(interval)


def http_basic_request(
    port: int,
    method: str,
    path: str,
    credentials: tuple[str, str] | None = None,
    body: dict | None = None,
    timeout: float = 8.0,
) -> tuple[int, str]:
    """向 `127.0.0.1:<port>` 发一次请求，返回 (状态码, 响应体)；不可达时状态码 0。

    与 `run_curl` 的区别：凭据由调用方显式给出，不读部署配置——认证锁定用例需要
    分别发出「错误凭据」与「锁定期间的正确凭据」，而锁定账本是进程级状态，不能拿
    外部 daemon 去试。凭据只进请求头，不进 argv/URL，异常信息里也不回显。
    """
    url = f"http://127.0.0.1:{port}{path}"
    request = urllib.request.Request(url, method=method.upper())
    if credentials is not None:
        token = base64.b64encode(
            f"{credentials[0]}:{credentials[1]}".encode()
        ).decode()
        request.add_header("Authorization", f"Basic {token}")
    if body is not None:
        request.add_header("Content-Type", "application/json")
        request.data = json.dumps(body).encode()
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read().decode(errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode(errors="replace")
    except (urllib.error.URLError, OSError):
        return 0, ""


def start_daemon(cfg_path: str, env: dict | None = None) -> subprocess.Popen:
    """起一个测试用 daemon 进程（stdout/stderr 收进管道），返回 Popen。

    调用方必须先确认没有外部 daemon 持有内核租约（单守护进程约束）。这里调用
    `mark_daemon_launched()`：会话收尾的 `release_kernel_lease` 依赖它重载模块，
    否则内核租约要 30 秒才超时释放。收尾一律用 `terminate_process`。
    """
    mark_daemon_launched()
    return subprocess.Popen(
        [str(DAEMON_PATH), "-c", str(cfg_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )


def wait_http_ready(
    proc: subprocess.Popen,
    port: int,
    path: str = "/api/v2/health",
    timeout: float = 8.0,
) -> None:
    """轮询 daemon 的就绪端点；进程提前退出或超时直接判失败（附退出码与 stderr）。"""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            _out, err = proc.communicate()
            pytest.fail(
                "daemon 启动即退出（检查内核模块、租约与配置）: "
                f"rc={proc.returncode} stderr={err.decode(errors='replace')[:200]}"
            )
        code, _ = http_basic_request(port, "GET", path, None)
        if code == 200:
            return
        time.sleep(0.1)
    pytest.fail(f"daemon HTTP 端点 {path} 未在 {timeout}s 内就绪")


def run_daemon_captured(cmd: list[str], timeout: int = 5):
    """运行守护进程，超时视为正常（长运行服务）。

    超时后用 SIGTERM 停掉并等其退出，不用 `subprocess.run(timeout=...)` 的 SIGKILL：
    后者会留下未释放的内核租约，见 release_kernel_lease。
    """
    mark_daemon_launched()
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        terminate_process(proc)


def daemon_run_probe(cmd: list[str], timeout: int = 3) -> tuple[int | None, bytes]:
    """起 daemon 观察 `timeout` 秒：仍在运行返回 `(None, b"")`，提前退出返回 `(退出码, stderr)`。

    供「守护进程不应因某个配置而退出」这类用例使用。与 `subprocess.run(timeout=...)`
    的区别同 run_daemon_captured：超时走 SIGTERM 并等待退出，不残留内核租约。
    """
    mark_daemon_launched()
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        _out, err = proc.communicate(timeout=timeout)
        return proc.returncode, err
    except subprocess.TimeoutExpired:
        terminate_process(proc)
        return None, b""


# 断言「某个 IP 不应被封」的用例必须在配置里显式写 threat_feeds.enabled: false：
# 内置情报源默认开启，命中即直封（src/daemon/internal/runtime/pipeline.go 的
# feedBanConfidence=0.8），会盖掉本地判据。test_22 的集群用例按这条约定写。
#
# max_retries 的上限：窗口只保留 detect.MaxTimestampsPerIP(100) 条时间戳，阈值还要叠加
# 高峰 +2 与内网 +3，超过 95 的阈值永远达不到，daemon 会拒绝启动（config/parser.go）。
MAX_RETRIES_CEILING = 95


def generate_test_yaml(
    file_path: str,
    log_file: str,
    max_retries: int = 1,
    findtime: int = 1,
    ban_time: int = 5,
    metrics_port: int | None = None,
    jail_name: str = "sshd",
):
    """生成测试用 YAML 配置。

    metrics_port 缺省时取 free_tcp_port()：自起 daemon 的用例必须独占一个空闲端口，
    否则会在 daemon-up 形态（外部 daemon 监听 9119）或与其它用例并发时撞端口。
    端口约定见 tests/README.md「两种测试形态」。
    """
    if metrics_port is None:
        metrics_port = free_tcp_port()
    config = {
        "defaults": {
            "max_retries": max_retries,
            "findtime": findtime,
            "ban_time": ban_time,
            "interval": 1,
            "metrics_port": metrics_port,
        },
        "jails": {
            jail_name: {
                "enabled": True,
                "log_files": [log_file],
                "max_retries": max_retries,
                "findtime": findtime,
                "ban_time": ban_time,
                "regexes": {"default": {"pattern": ""}},
            }
        },
    }
    Path(file_path).parent.mkdir(parents=True, exist_ok=True)
    with open(file_path, "w") as f:
        yaml.dump(config, f, default_flow_style=False)


# ============================================================================
# Pytest Fixtures
# ============================================================================


@pytest.fixture(scope="session", autouse=True)
def session_setup():
    """会话级设置：尽力加载模块，失败时不跳过整场。

    会话级 pytest.skip 会把标记 no_module 的用例一起跳过，降级环境于是
    「0 个断言、退出码 0」——CI 假绿正是这么来的。模块是否可用交由每个
    用例的 test_isolation 判断。
    """
    module_ready = False
    if os.geteuid() == 0 and KERNEL_MODULE_PATH.exists():
        module_ready = check_module_ready()
        if not module_ready:
            module_ready = load_module()
            if module_ready:
                time.sleep(1)

    yield

    if module_ready:
        reset_all_data()
        unload_module()


@pytest.fixture(autouse=True)
def test_isolation(request):
    """每个测试前后的数据隔离。

    no_module 用例不碰 procfs，降级环境（模块不可加载）也要真实执行。
    """
    if "no_module" in request.node.keywords:
        yield
        return

    if os.geteuid() != 0:
        pytest.skip("需要 root 权限运行测试")

    reset_all_data()
    time.sleep(0.3)

    if not check_module_ready():
        if not load_module():
            pytest.skip("模块未就绪且重新加载失败")
        time.sleep(0.5)

    yield

    cleanup_state()
    # 起过 daemon 的轮次必须重载模块：内核租约没有注销消息，30 秒内新 daemon 会被拒。
    release_kernel_lease()

    if not check_module_ready():
        load_module()
        time.sleep(0.5)


@pytest.fixture
def clean_bans():
    """确保封禁列表为空的 fixture"""
    reset_all_data()
    wait_procfs()
    yield
    reset_all_data()


@pytest.fixture
def daemon_binary():
    """确保守护进程二进制存在"""
    if not DAEMON_PATH.exists():
        pytest.skip(f"守护进程不存在: {DAEMON_PATH}")
    return DAEMON_PATH


@pytest.fixture
def check_daemon():
    """检查守护进程是否存在，不存在则跳过测试。

    共享 fixture，供需要 daemon 二进制的测试使用。
    与 daemon_binary 功能相同，命名更清晰。
    """
    if not DAEMON_PATH.exists():
        pytest.skip(f"守护进程不存在: {DAEMON_PATH}")
    return DAEMON_PATH


@pytest.fixture
def running_daemon():
    """确保有 daemon 在运行，否则跳过测试。

    用于 test_15/16/17/19 等需要外部 daemon 的测试。
    """
    if not is_daemon_running():
        pytest.skip("需要外部 daemon 运行")


@pytest.fixture
def tmp_config(tmp_path):
    """创建临时配置目录的 fixture"""
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    return config_dir
