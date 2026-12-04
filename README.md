# Codex CLI KBenchSYZ 修复实验

使用 Codex CLI 生成 Linux 内核修复补丁，由 `platform/` 构建内核并在 QEMU 中验证。每个 case 先检查未打补丁的基线，基线通过后最多验证 3 轮候选补丁，修复成功即结束。

## 环境配置

以下命令均在项目根目录执行。主机需要 Ubuntu x86_64、支持用户命名空间的 Bubblewrap，以及可用的 Docker。Conda 只是推荐的环境管理方式；GCC/G++ 和 Make 用于构建 syzkaller，Go 可由 Conda 或系统环境提供。

### 1. 创建本项目的 Conda 环境

项目使用独立的 `kcodex` 环境，其中固定 Python、Go 和 platform 依赖：

```bash
conda env create -f environment.yml
conda activate kcodex

python --version
go version
python -c "import src.controller; from platform.src.syzrun.api import RunOptions; print('environment OK')"
```

已有同名环境时更新依赖：

```bash
conda env update -n kcodex -f environment.yml --prune
conda activate kcodex
```

后续命令可在任意已安装项目依赖的 Python 环境中执行；如果使用 Conda，请先激活对应环境，环境名不作限制。`run.sh` 只检查 `python` 命令是否存在。

### 2. 安装宿主机依赖

```bash
sudo apt-get update
sudo apt-get install -y python3 git bubblewrap curl openssh-client patch build-essential qemu-system-x86
docker info
```

- 准备 `.codex-cli/` 中的 Codex CLI，版本和校验值见 [cli-lock.json](cli-lock.json)。
- 准备包含 case 所需提交的 `private/linux.git`，以及 `data/manifest.json` 和对应的案例输入。如果尚未导出数据，可运行 `./run.sh export --cache "$PWD/work/cache/downloads"`。
- 已有 `platform/toolchains/` 和 `work/cache/rootfs/` 可直接使用。需要从头准备时运行 `./platform/scripts/start.sh all`。

### 3. 准备平台资产和 Docker 镜像

本机缺少构建镜像时执行以下命令。v2 用作默认镜像，部分 case 使用 v1。

```bash
docker build -t syzrun-kernel-build:v1 platform/containers/kernel-build-v1
docker build -t syzrun-kernel-build:v2 platform/containers/kernel-build-v2
```

首次配置时执行 `cp .env.example .env`，然后填写模型服务配置。`PLATFORM_KERNEL_BUILD_IMAGE` 保持为已构建的镜像名。模型服务需兼容 Responses API，程序会在 `OPENAI_BASE_URL` 后追加 `/responses`。

```dotenv
OPENAI_API_KEY="你的 API 密钥"
OPENAI_BASE_URL=https://your-endpoint.example/v1
CODEX_MODEL=gpt-6.1-sol
CODEX_REASONING_EFFORT=medium
PLATFORM_KERNEL_BUILD_IMAGE=syzrun-kernel-build:v2
# 无可用 KVM 时，取消下一行注释以使用软件虚拟化
# PLATFORM_DISABLE_KVM=1
```

## 运行

```bash
./run.sh verify
./run.sh list
```

从列表选择一个标记为 `ready` 且未尝试过的 case，将 `CASE_ID` 替换为实际 ID。以下两条运行命令任选一条。

```bash
./run.sh run CASE_ID            # 默认无 Oracle
./run.sh run CASE_ID --oracle   # 提供官方补丁涉及的文件路径
```

批量运行时，设置 `START_ID` 后，以下命令从该 ID（含该 ID）开始，按列表顺序执行未尝试的 `ready` case，默认无 Oracle。单个 case 返回非零退出码时，打印提示并继续。

```bash
START_ID="0084fd109a7a10011e183a357715c91cff2cacb0"
started=0
while read -r case_id status; do
  if (( ! started )); then
    [[ "$case_id" == "$START_ID" ]] || continue
    started=1
  fi
  [[ "$status" == ready ]] || continue
  [[ -e "work/runs/$case_id/attempt.started" || -e "work/$case_id/runs/attempt.started" || -e "runs/$case_id/attempt.started" ]] && continue
  if ! ./run.sh run "$case_id" </dev/null; then
    printf 'Case %s 返回非零退出码，继续。\n' "$case_id" >&2
  fi
done < <(./run.sh list)

if (( ! started )); then
  printf '未找到起始 ID %s。\n' "$START_ID" >&2
  exit 1
fi
```

每个 case 只允许尝试一次。`./run.sh selftest` 使用临时源码和本地模拟 API 检查 Codex CLI、隔离与进程清理。

## 查看结果

- `work/runs/CASE_ID/report.json` 记录基线、逐轮结果和最终状态。
- `work/runs/CASE_ID/log/` 保存隔离检查、基线和每轮日志。
- `work/runs/CASE_ID/rounds/NN/candidate.patch` 保存每轮候选补丁，验证结果以报告为准。
- `work/logs/` 保存跨 case 汇总 `multiround-results.jsonl` 和自测结果 `selftest.json`。
