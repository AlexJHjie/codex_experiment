# Codex CLI KBenchSYZ 修复实验

该项目仅支持用 codex 生成补丁，而不能构建内核和创建 QUME 进行动态验证。

## 安装

在支持 Bubblewrap 用户命名空间的 Linux 环境中运行。安装系统依赖（Ubuntu / Debian）：

```bash
sudo apt-get update
sudo apt-get install -y python3 git bubblewrap
```

实验固定使用 **`codex-cli 0.162.0-alpha.17.2`**，默认路径为项目内的 `.codex-cli/0.162.0-alpha.17.2/x86_64-unknown-linux-musl/bin/codex`。版本、SHA-256 和官方 npm 包来源记录在 `cli-lock.json`；启动时校验版本和哈希，不会自动切换到系统或 VS Code 的其他版本。

以下命令均在 `codex_experiment` 目录下执行。

## 配置

首次使用时复制配置模板；已有 `.env` 时直接编辑：

```bash
cp .env.example .env
```

填写 `.env` 中的四个必填项：

```dotenv
OPENAI_API_KEY=你的API密钥
OPENAI_BASE_URL=https://你的API地址/v1
CODEX_MODEL=gpt-6.1-sol
CODEX_REASONING_EFFORT=medium
```

API 需兼容 Codex CLI 的 Responses 协议，程序会在地址后追加 `/responses`。公网地址使用 HTTPS；私网或回环 IP 可使用 HTTP。同名环境变量优先于 `.env`。

运行前需准备好：

- `private/linux.git`：包含故障提交的本地 Linux Git 镜像。
- `data/manifest.json` 及对应的元数据、崩溃报告和 reproducer；使用 `--oracle` 时还需对应的 Oracle 文件。

已有数据可直接使用。`config.json` 固定为每个 case 一次尝试、1200 秒，不编译、不重放；修改这些设置会被控制器拒绝。

## 实验设置：防作弊隔离环境

隔离由 `isolation.py` 实现，使用 **Bubblewrap（`bwrap`）和 Codex CLI 自带命令沙箱**，不使用 Docker。

- **外层**：Linux 的 Bubblewrap（bwrap）—— 隔离文件系统和进程，只放入当前案例的源码、输入及必要运行程序。
- **内层**：Codex CLI 命令沙箱 —— 限制工具执行的命令，禁止命令联网，限制写入范围。

```dot
实验中的 Codex 主要能看到：
/input/                 当前案例输入，只读
/workspace/source/      故障源码，可修改
/workspace/source/.git/ 合成基线的 Git 信息，只读
/tmp/                   临时目录
```

项目的 data/、其他案例、旧补丁、宿主机上的密钥等没有挂载进去，因此不能直接读取。Codex 自身调用模型 API 则由外部代理转发，不是让它执行的 Shell 命令联网。

## 使用

1. 检查运行环境并列出 case：

   ```bash
   ./run.sh verify
   ./run.sh list
   ```

2. 选择标记为 `ready` 且尚未尝试的 case，将 `CASE_ID` 替换为实际 ID：

   ```bash
   # 单条 case，默认不提供 Oracle
   ./run.sh run CASE_ID

   # 提供原官方补丁修改的文件路径提示（原实验方式）
   ./run.sh run CASE_ID --oracle

   # 批量执行，默认不提供 Oracle；如需提供，在 run 命令末尾加 --oracle
   for case_id in $(./run.sh list | awk '$2 == "ready" {print $1}'); do
   [ ! -f "runs/$case_id/attempt.started" ] || continue
   ./run.sh run "$case_id"
   done
   ```

3. 查看结果：

   - `outputs/CASE_ID.patch`：候选补丁。
   - `runs/CASE_ID/metrics.json`：状态、耗时和运行指标。
   - `runs/CASE_ID/events.jsonl`：会话和工具日志。
   - `logs/results.jsonl`：各 case 的汇总结果。

每个 case 只能尝试一次，失败或超时也计入。运行结束后会删除该 case 的源码目录，保留补丁和日志。候选补丁未经编译或重放验证。

默认模式不向 `/input` 复制 `oracle.json`，提示词也不提及 Oracle；指定 `--oracle` 才提供文件和读取说明。`data/oracles/` 可以保留，无需重新导出数据。
