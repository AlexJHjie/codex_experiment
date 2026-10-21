# Codex CLI KBenchSYZ 修复实验

## 安装

在支持 Bubblewrap 用户命名空间的 Linux 环境中运行。安装系统依赖（Ubuntu / Debian）：

```bash
sudo apt-get update
sudo apt-get install -y python3 git bubblewrap
```

Python 代码仅使用标准库，无需安装 pip 依赖。另需可用的 Codex CLI；脚本会从 `PATH` 或 VS Code 的 OpenAI 扩展中查找，也可手动指定：

```bash
export CODEX_CLI_PATH=/绝对路径/codex
```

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
- `data/manifest.json` 及对应的元数据、Oracle、崩溃报告和 reproducer。

已有数据可直接使用。`config.json` 固定为每个 case 一次尝试、1200 秒，不编译、不重放；修改这些设置会被控制器拒绝。

## 使用

1. 检查运行环境并列出 case：

   ```bash
   ./run.sh verify
   ./run.sh list
   ```

2. 选择标记为 `ready` 且尚未尝试的 case，将 `CASE_ID` 替换为实际 ID：

   ```bash
   # 单条 case
   ./run.sh run CASE_ID

   # 批量执行
   for case_id in $(./run.sh list | awk '$2 == "ready" {print $1}'); do
   ./run.sh run "$case_id"
   done
   ```

   如需提前准备源码，可先运行 `./run.sh prepare CASE_ID`。使用其他配置文件时：

   ```bash
   ./run.sh run CASE_ID --env-file /绝对路径/配置文件 > candidate.patch
   ```

3. 查看结果：

   - `candidate.patch` / `outputs/CASE_ID.patch`：候选补丁。
   - `runs/CASE_ID/metrics.json`：状态、耗时和运行指标。
   - `runs/CASE_ID/events.jsonl`：会话和工具日志。
   - `logs/results.jsonl`：各 case 的汇总结果。

每个 case 只能尝试一次，失败或超时也计入。运行结束后会删除该 case 的源码目录，保留补丁和日志。候选补丁未经编译或重放验证。
