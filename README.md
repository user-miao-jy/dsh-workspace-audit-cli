# DSH 工作区审计 CLI（dsh-workspace-audit-cli）

> **作者**：user-miao-jy　·　**制作工具**：DeepSeek Harness（`deepseek-flash`）　·　**AI 生成，人工审阅**
>
> 程序每次启动的第一行都会打印这句声明；exe 的 Windows 文件属性（详细信息）里也写入了作者、产品名、版权与 AI 生成说明。
>
> 仓库：<https://github.com/user-miao-jy/dsh-workspace-audit-cli>  
> 下载：<https://github.com/user-miao-jy/dsh-workspace-audit-cli/releases/tag/v0.1.0>（`dsh-audit.exe`）

一个独立的 Windows x86-64 命令行程序（不是 DSH 插件，不需要 DSH 运行）：

1. **自动检测** DSH 工作区，并能列出/扫描其他工作区；
2. 列出工作区里**仍然存在的对话**（标题、会话 id、最后活动、消息与工具调用数）；
3. 列出**没有被任何对话使用的文件与目录**；
4. 用 `delete -d <编号>` 删除未使用文件/目录，用 `delete -s <编号>` 删除存活对话，输入 `DELETE` 确认；
5. 删除统一通过交互命令 `delete` 管理；
6. 默认移入本工具自己的回收站，可随时恢复。

可执行文件：`dist/dsh-audit.exe`（约 89 MB，Node 24 单文件封装，不需要额外安装 Node）。
也可以直接用 Node 运行源码：`node src/cli.cjs`。

## 使用

在工作区目录（或它的任意子目录）里运行：

```powershell
cd "C:\Users\wwwaf\Documents\deepseek-harness\default-workspace"
.\dsh-workspace-audit-cli\dist\dsh-audit.exe
```

如果当前目录匹配 `$DSH_HOME\storages\workspace.json` 里的某个工作区，会自动选中它；没有匹配且只有一个工作区时也会自动选中；有多个时列出编号让你选择。也可以用 `--workspace <目录>` 指定。

### 其他工作区

```powershell
dsh-audit.exe --list-workspaces        # 列出全部工作区（含未在 workspace.json 登记、从会话日志里发现的）
dsh-audit.exe --workspace "C:\Users\wwwaf\Documents\New" --list
```

`--list-workspaces` 会显示每个工作区的路径、对话数量和是否已登记。程序会扫描会话日志的 `cwd`，所以即使某个工作区没出现在 `workspace.json` 里也能被发现（目录不存在时会标注）。

### 删除（`delete` 统一命令）

在交互提示符（或 `--shell`）下：

| 命令 | 作用 |
|---|---|
| `delete -d <编号>` | 从“未使用候选”列表删除文件/目录 |
| `delete -s <编号>` | 从“存活对话”列表删除对话 |
| `delete -d` / `delete -s` | 不带编号时进入交互选择 |
| 编号格式 | `1,3-5` 或 `ALL` |

- 删除对话会把会话日志目录、投影缓存、`workspace.json` 里的会话归属/归档/置顶记录一并移入回收站，可 `--restore` 恢复。
- 当前正在运行的会话（`DSH_SESSION_ID`）会被标记为“不可删除”，选择时自动跳过。
- **建议删除对话前先关闭 DSH**：运行中的 DSH 可能用内存里的旧列表覆盖 `workspace.json`，或占住日志文件导致移动失败。
- 确认时必须输入 `DELETE`（或“删除”）。

### 双击运行

可以直接在资源管理器里双击 `dist\dsh-audit.exe`：程序结束时会显示“按回车键退出...”，窗口不会一闪而过。  
**关于 SmartScreen 警告**：文件属性里的“作者”来自版本信息，不是代码签名——Windows 的“发布者”只认证 Authenticode 数字签名，所以未签名的 exe 仍可能被 SmartScreen 拦截。继续运行：点“更多信息 → 仍要运行”；若文件是从网上复制的，可先右键属性 → 解除锁定（或执行 `Unblock-File .\dsh-audit.exe`）。要彻底去掉警告，需要用受信任的代码签名证书签名（见下文“代码签名”）。如果双击后仍然没有窗口，请在 PowerShell 里运行它，以便看到具体错误。

### 交互命令

无参数运行（双击或在终端直接运行）时，扫描报告后会停在 `>` 命令提示符：

| 命令 | 作用 |
|---|---|
| `scan` / `rescan` / `list` | 重新扫描当前工作区 |
| `delete -d <编号>` | 删除“未使用候选”中的文件/目录 |
| `delete -s <编号>` | 删除“存活对话”列表中的对话 |
| `workspaces` | 列出所有 DSH 工作区 |
| `use <编号\|目录>` | 切换当前工作区并重新扫描 |
| `restore [批次号]` | 恢复回收站中的文件或对话批次 |
| `help` | 显示命令帮助 |
| `quit` / `exit` | 退出 |

提示符支持 **Tab 补全**：补全命令名；`delete ` 后补全 `-s`/`-d`；`use ` 后补全工作区编号；`restore ` 后补全回收站批次号。

显式传入 `--list`、`--json` 等参数时按一次性模式执行，不进入交互提示符；`--shell` 可强制进入。

### 常用参数

| 参数 | 说明 |
|---|---|
| `--workspace <目录>` | 指定工作区；不指定则自动检测 |
| `--list` | 只列出对话与候选，不进入删除流程 |
| `--json` | 输出 JSON（含完整候选列表），适合脚本或二次处理 |
| `--select <编号>` | 预先选定编号，如 `"1,3-5"` 或 `ALL`；仍会要求确认 |
| `--all` / `-a` | 选中全部候选 |
| `--yes` / `-y` | 跳过 `DELETE` 确认（配合 `--all` 或 `--select`） |
| `--permanent` | 直接永久删除，不使用回收站（谨慎） |
| `--include-caller` | 把触发本命令的对话也算作证据（默认排除） |
| `--deep` | 连子目录里单个未使用文件也列出（默认只列根目录文件 + 整目录） |
| `--list-workspaces` | 列出所有 DSH 工作区（含未登记的）后退出 |
| `--shell` | 强制进入交互命令提示符 |
| `--exclude <名称,...>` | 额外跳过目录/文件名 |
| `--restore [批次号]` | 恢复回收站中的一批；不给批次号时交互选择 |
| `--help` / `--version` | 帮助 / 版本 |

### 交互示例

```text
作者: user-miao-jy  ·  制作工具: DeepSeek Harness (deepseek-flash)  ·  AI 生成，人工审阅

DSH 工作区审计  v0.1.0
DSH_HOME   C:\Users\wwwaf\.dsh
工作区     C:\Users\wwwaf\Documents\deepseek-harness\default-workspace
扫描       17 个对话 · 500 个文件 · 640 ms

存活对话（17）
    1. 数组与循环课件笔记总结 (1)          aa502536  2026-12-09 15:22  消息 8 · 工具 50
    ...

未使用候选（35 项，约 772 MB）
    1. 2026-12-07      73 KB  screen1.png  [仅出现在列表/输出中]
   ...
   36. [目录] reimagined  3503 文件  524.4 MB

输入编号选择要删除的项目（例：1,3-5；ALL 全选；q 退出）: 1,3-5
输入 DELETE 确认移入回收站（其他内容取消）: DELETE

已移入回收站 4 项，约 1.2 MB
回收站: C:\Users\wwwaf\.dsh\workspace-audit-trash\20261214-213000
恢复: dsh-audit.exe --restore 20261214-213000
```

## 判定口径

- **对话**：只统计仍保存在 `$DSH_HOME/sessions` 里的会话。标题来自投影缓存或 `session/title` 事件。
- **证据**：`user/message` 正文和 `tool/call` 的参数。只有文件路径（或覆盖它的 glob）出现在这些内容里，才算“被使用”。
- **仅列出**：只在工具输出（目录列表、grep 结果）或 assistant 文本里出现过的文件不算使用，会标为“仅出现在列表/输出中”。
- **目录级引用**：`reimagined\` 这类目录路径出现在调用里，也会被视为该目录已被使用，避免整目录误判为垃圾。
- **调用会话排除**：通过 DSH 的 shell 运行时，环境里有 `DSH_SESSION_ID`，工具默认排除该会话，避免“检查文件时提到的文件名”把文件算成被用过；`--include-caller` 可关闭这个排除。
- **路径匹配**：根目录文件要求路径片段是工作区目录本身或 `$ws` 一类的变量；子目录文件要求上下文带有其相对目录。
- **Zstandard**：DSH 压缩会话日志是多帧 zstd JSONL，程序逐帧解压读取完整历史。

## 删除与恢复

- 默认把选中项**移动**到回收站，不是直接删除：
  - 首选 `$DSH_HOME\workspace-audit-trash\<批次>\`；
  - 若不可写（例如在 DSH 沙箱里运行），回退到工作区下的 `.dsh-audit-trash\<批次>\`（审计时自动跳过）。
- 每批带 `manifest.json`，`dsh-audit.exe --restore` 可以整批恢复；目标已存在时跳过。
- 文件批次恢复文件；对话批次会恢复会话日志目录、投影缓存，并恢复 `workspace.json` 里的会话归属、归档/置顶标记。
- 输入 `ALL` 全选；确认时必须输入 `DELETE`（或“删除”）。
- `--permanent` 不走回收站，删除后不可恢复。
- 只会删除工作区内的路径；程序自身目录、`.git`、`node_modules`、`.dsh-audit-trash` 等会自动跳过。
- 被系统占用的文件会跳过并在输出中说明，不会中断整批操作。

## 限制

- 只能看到仍然存在的会话，**已被删除会话留下的文件会显示为未使用**；这些文件无法归属到具体对话。
- 目前只在 Windows x86-64 上验证；路径处理按 Windows 的分隔符和大小写规则编写。
- 会话日志读取失败会在头部提示；出现无法读取的日志时，结果应保守对待。
- exe 的 Authenticode 签名已按 Node SEA 的要求移除（版本信息里的作者不是数字签名）。

## 代码签名

如果已经有代码签名证书（`.pfx`），可以在构建后、发布前执行：

```powershell
signtool sign /f your-cert.pfx /p your-password /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 dist\dsh-audit.exe
```

签名后 SmartScreen 会显示证书中的发布者名称；没有证书时只能点“仍要运行”，或在本机把该文件加入允许列表。自签名证书虽然能在本机显示发布者，但其他机器仍会提示不受信任，不建议用于分发。

## 从源码构建

要求：Node 22.15+（推荐 24，内置 zstd），pnpm。

```powershell
cd dsh-workspace-audit-cli
pnpm install
node build.cjs
```

`build.cjs` 会：
1. 用 `node --experimental-sea-config sea-config.json` 生成 SEA blob；
2. 复制当前 `node.exe` 到 `dist/dsh-audit.exe`；
3. 用 rcedit 写入 Windows 文件属性（作者 `user-miao-jy`、产品名、版权、AI 生成说明、版本 0.1.0）；
4. 清除原签名（避免运行时提示 “The signature seems corrupted!”）；
5. 用 `postject` 注入 blob。

只修改 `src/cli.cjs` 后重新执行 `node build.cjs` 即可更新 exe。

## 文件结构

```text
src/cli.cjs        全部逻辑（单文件，CJS）
build.cjs          单文件 exe 构建脚本
sea-config.json    Node SEA 配置
dist/dsh-audit.exe 构建产物
```
