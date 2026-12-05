# dsh-plugin-workspace-guard

DeepSeek Harness (dsh) 插件：**工作区安全护栏**。

在每一次工具调用真正执行前，检查参数里的路径与 shell 命令：

- 敏感文件写入拦截：`.env`、`*.pem` / `*.key`、`id_rsa*`、`.ssh/**`、`.aws/**`、`*.npmrc`、云凭据 JSON 等；
- 危险命令拦截：`rm -rf /`、`git push --force`、`DROP DATABASE`、`curl | sh`、`format X:`、`reg delete` 等；
- 只读操作默认放行受保护文件（可配 `blockReads: true` 改成读也拦）；
- 每次拦截写一行 JSONL，`/guard-log` 随时回看；
- 有拦截记录时，在系统提示里提醒模型先自查。

插件只做判定和拒绝，**不执行、不删除、不改写任何文件**。

## 安装

```bash
dsh plugin --profile web add "https://github.com/121212165/dsh-plugin-workspace-guard"
```

或在 profile 的 `cordis.patch.yml` 里加：

```yaml
- insert:
    - id: workspace-guard
      name: dsh-plugin-workspace-guard
      config:
        enabled: true
```

## 命令

| 命令 | 作用 |
|---|---|
| `/guard` | 查看护栏状态、规则数量、日志位置、今日拦截次数 |
| `/guard-check <路径\|cmd:命令>` | 预演判定，不会真正执行 |
| `/guard-log [条数]` | 最近拦截记录（默认 10，最多 50） |

## 工具

`workspace_guard_check({ target, kind? })`

- `target`：要检查的路径或命令；命令建议加 `cmd:` 前缀
- `kind`：`auto`（默认）/ `path` / `command`

返回是否会被拦截、命中的规则和原因。写文件、删文件、执行命令前可先自查。

## 配置

| 字段 | 默认 | 说明 |
|---|---|---|
| `enabled` | `true` | 总开关 |
| `dataPath` | `~/.dsh/workspace-guard` | JSONL 日志目录 |
| `protectedGlobs` | `[]`（用内置默认） | 受保护路径 glob，写入/执行时拒绝 |
| `denyGlobs` | `[]` | 硬拒绝 glob，任何工具都拒绝 |
| `allowGlobs` | `[]` | 放行 glob，可重新打开受保护文件；不能覆盖硬拒绝 |
| `dangerousPatterns` | `[]`（用内置默认） | 危险命令正则，作用于 shell 类工具 |
| `blockReads` | `false` | 受保护文件是否连只读也拦 |
| `promptAlerts` | `true` | 有拦截时是否在系统提示里提醒 |
| `order` | `640` | 系统提示片段顺序 |

判定优先级：`denyGlobs` > `allowGlobs` > `protectedGlobs`。

内置受保护 glob：

```
**/.env  **/.env.*  **/*.pem  **/*.key  **/*.p12  **/*.pfx
**/id_rsa*  **/id_ed25519*  **/.ssh/**  **/.aws/**  **/.gnupg/**
**/.npmrc  **/.netrc  **/*credential*.json  **/*secret*.json  **/service-account*.json
```

内置危险命令模式见 [src/policy.ts](src/policy.ts) 的 `DEFAULT_DANGEROUS_PATTERNS`。

## 示例

```text
/guard-check .env
→ 拦截 · protected-glob:**/.env · 路径属于受保护文件，当前操作会写入/执行

/guard-check cmd:rm -rf ~
→ 拦截 · danger:rm\s+-[a-z]*(rf|fr)... · 命令命中危险模式

/guard-log 3
→ 最近 3 条拦截记录
```

## 验证

装好插件后，在任意工作区按顺序执行：

1. `/guard-check .env`：应返回 `判定：拦截`，规则为 `protected-glob:**/.env`；再试 `/guard-check src/index.ts` 应返回 `判定：放行`。
2. 让模型写 `.env`（例如让它用写文件工具把 `A=1` 写进 `.env`）：工具调用应被拒绝，返回 `[workspace-guard] 路径属于受保护文件…`，文件不会被创建或修改。
3. `/guard-log`：应列出上一步的拦截记录（工具名、规则、目标路径），末行给出 `violations.jsonl` 的实际路径；`/guard` 里的“今日拦截”计数同步加一。

## 边界

- 这是**策略护栏**，不是沙箱：只覆盖经过 dsh 工具管线的操作；
- 默认规则刻意保守，避免误伤日常开发；需要更严格时自行加 `denyGlobs` / `dangerousPatterns`；
- 日志只记录路径/命令与规则，不记录文件内容。

## 开发

```bash
npm install
npm run check          # typecheck + test + build
```

许可证：MIT。
