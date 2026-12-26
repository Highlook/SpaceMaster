# SpaceSniffer Cleaner｜技师深度扫描、交互重构与清理安全改版

> 交给 Gemini 的实施任务书 · Windows / .NET 8 / WPF · 基线：2026-12-26 本地项目。本文是改版要求，不是已实现清单。项目根目录：`D:\Desktop\Antigravity\spacesniffer_cleaner`。

## 0. 给 Gemini 的开工说明

请在现有解决方案上分批落地，不要另写一套空壳 UI，也不要把“更激进”简单实现成扩大删除白名单。先复现第 1 节的风险并补失败测试，再修清理计划，接着做第 2 至 5 节的扫描、界面与报告。每批说明修改文件、行为变化、构建测试结果、仍未验证的能力。不要仅返回一份设计方案。

**核心定位：让上门维修技师在陌生的 C/D/E 盘上，快速说清“谁占空间、最近为什么变大、哪些确实可处理、处理后能马上腾出多少”。** 深度模式要主动发现普通清理软件看不见的占用；扫描到的项目不等于可删项目，不能靠多勾选、多报 GB 营造效果。

- 第一优先级：切盘不错盘、目录不越界、重复组留一份、回收与清空互斥；未过回归前，新增检测器只读展示。
- 第一个能体现差异的版本：无 SpaceSniffer 也能分析数据盘，发现小文件堆积和已搬家的应用缓存，按实际收益反查目录，给出证据和不确定性。第二个版本再加快照增长和增量复扫。
- 保留 WPF、Core、CLI、SpaceSniffer 导出/交互式矩形树图、现有保护机制与审计能力。测试只用合成目录、模拟命令和模拟回收站；不要在客户真实磁盘试删、清空回收站、跑系统维护或自行提升权限。保留原发布程序，测试构建另放。
- 上次产物：[可操作的离线交互原型与评审](../SpaceSniffer-UX-Review/体验评审与改版演示.html) · [脱敏首屏标注图](../SpaceSniffer-UX-Review/首屏问题标注.png)。这些是同级目录的参考材料，不是项目依赖。单独转发本文也可实施。UI 示例数值均为演示。

### 证据边界

发布版实机仅验证了标准用户首屏、盘符菜单及扫描选项的部分操作；因窗口切到前台暂停。未完成真实盘的完整扫描、结果勾选或预览，不声称测过真盘速度、误删或实际释放量。以下“合成测试”使用真实 Core 和 MainViewModel 逻辑，临时 DriveC / DriveD、模拟注册表、SpaceSniffer、命令和回收服务；确认模型通过回调截取，执行请求均为 Dry-Run。临时验证工程已移除，下面的用例需要正式加入测试项目。源码行号对应评审基线，修改后按符号定位。

### 现版本为什么看起来扫得不够深

| 现状（源码基线） | 对实际操作的影响 | 入口 |
|---|---|---|
| 规则目录静态计数 122 个构造项，L1 为 105、L2 为 17；已有 Chrome / Edge、微信、剪映、WPS、Steam、npm / pip、GPU、更新及部分旧版本判断。 | 不是完全缺规则。模板主要围绕已知位置；`CreateForDrive` 从系统盘收集用户配置文件，解析后又限制在目标盘。D 盘自定义目录和便携软件不能仅靠新增几条 C 盘模板。 | [CleanupRuleCatalog.cs:57-326](src/SpaceSnifferCleaner.Core/Rules/CleanupRuleCatalog.cs#L57-L326)、[CleanupRuleCatalog.cs:329-389](src/SpaceSnifferCleaner.Core/Rules/CleanupRuleCatalog.cs#L329-L389)、[CleanupRuleCatalog.cs:1105-1153](src/SpaceSnifferCleaner.Core/Rules/CleanupRuleCatalog.cs#L1105-L1153) |
| 导出默认使用 Grouped by folder，超时 120 秒；未归类大项只取导出结果，单项至少 500 MiB、最多 50 项。另一个空间列表只投影前 300 条。 | 50 是候选生成截断，300 是显示截断，二者不能混淆。导出超时后常规规则还工作，却未必有大项视图。 | [LocalScanCoordinator.cs:13-46](src/SpaceSnifferCleaner.Core/Analyzers/LocalScanCoordinator.cs#L13-L46)、[LocalScanCoordinator.cs:66-110](src/SpaceSnifferCleaner.Core/Analyzers/LocalScanCoordinator.cs#L66-L110)、[LocalScanCoordinator.cs:630-701](src/SpaceSnifferCleaner.Core/Analyzers/LocalScanCoordinator.cs#L630-L701)、[MainViewModel.cs:651-655](src/SpaceSnifferCleaner.App/ViewModels/MainViewModel.cs#L651-L655) |
| 重复默认 ≥10 MiB，已有大小分桶、头尾各 64 KiB 预筛、全量 SHA-256。旧文件默认 180 天，常规分支看 `.tmp/.dmp/.log`，另有大于 50 MiB 的 `.msi/.exe/.iso` 及启动时间特例。 | 许多重复小包、分片和成千上万的碎缓存漏出视野；最后修改不代表最后使用。保留已有分级哈希，不要重写成全盘逐个算。 | [SystemModels.cs:64-70](src/SpaceSnifferCleaner.Core/Models/SystemModels.cs#L64-L70)、[DuplicateAndDeadFileAnalyzer.cs:17-34](src/SpaceSnifferCleaner.Core/Analyzers/DuplicateAndDeadFileAnalyzer.cs#L17-L34)、[DuplicateAndDeadFileAnalyzer.cs:314-365](src/SpaceSnifferCleaner.Core/Analyzers/DuplicateAndDeadFileAnalyzer.cs#L314-L365)、[DuplicateAndDeadFileAnalyzer.cs:369-456](src/SpaceSnifferCleaner.Core/Analyzers/DuplicateAndDeadFileAnalyzer.cs#L369-L456) |
| 直接选盘后四个开关默认都开，多个阶段按固定比例推进；候选 ID 是按来源生成。 | 轻量清理也要等重任务；同一文件可能出现在多个列表并重复计量。 | [MainViewModel.cs:322-325](src/SpaceSnifferCleaner.App/ViewModels/MainViewModel.cs#L322-L325)、[LocalScanCoordinator.cs:59-163](src/SpaceSnifferCleaner.Core/Analyzers/LocalScanCoordinator.cs#L59-L163)、[MainViewModel.cs:829-851](src/SpaceSnifferCleaner.App/ViewModels/MainViewModel.cs#L829-L851) |

## 1. 上次评审发现的功能问题：先做回归再改

P0 表示可能违背用户对盘符、受保护内容、保留副本或恢复能力的预期。P1 同样需要修复，不允许以 UI 改色代替状态修正。

### P0-01　切到 D 盘，确认对象仍是 C 盘

- **证据（合成测试 · 已复现）：** 给界面加载模拟 C 盘报告并选中项目，改选 D 盘，不重扫，调用预览。预览与清理命令仍可用，确认模型的目标仍为 DriveC。确认框会显示旧目标，并非无提示自动清理；但操作者若按顶部盘符判断，就可能确认错盘。
- **改法：** 绑定一次扫描的卷标识、根路径、选项和报告版本。切盘立即清空可执行结果及勾选；扫描中锁定目标，旧任务迟到不能覆盖新结果。即使还有历史记录，执行器也要独立校验当前卷和报告代次。
- **验收：** C 扫完换 D、D 扫描取消、同盘符换移动盘，三种情况都不能继续执行 C 的计划。
- **定位：** [MainViewModel.cs:395-405](src/SpaceSnifferCleaner.App/ViewModels/MainViewModel.cs#L395-L405)、[MainViewModel.cs:576-638](src/SpaceSnifferCleaner.App/ViewModels/MainViewModel.cs#L576-L638)、[MainViewModel.cs:903-962](src/SpaceSnifferCleaner.App/ViewModels/MainViewModel.cs#L903-L962)

### P0-02　选择父目录时，受保护的子文件进入回收列表

- **证据（模拟大目录 + 真实测试文件 · 已复现）：** 用模拟导出把一个普通备份目录标成 600 MiB，内部建立 WeChat Files 下的 4 KiB 测试文件。父目录作为大项出现且校验通过；单独检验该文件被拦，但调用真实递归收集函数时它在回收列表中。没有调用系统回收站。
- **改法：** 先把未归类大目录限定为只读定位；对允许清理的目录，展开为逐文件清单，按来源规则验证每个对象。遇到受保护目录立即剪枝。回收和永久删除复用同一份计划，执行前再校验。
- **验收：** 单独选子项、选择上层、同一目录其他入口、回收及永久模式，受保护文件进入操作队列的次数均为 0。
- **定位：** [LocalScanCoordinator.cs:630-701](src/SpaceSnifferCleaner.Core/Analyzers/LocalScanCoordinator.cs#L630-L701)、[PathGuard.cs:353-417](src/SpaceSnifferCleaner.Core/Safety/PathGuard.cs#L353-L417)、[CleanupExecutor.cs:321-341](src/SpaceSnifferCleaner.Core/Execution/CleanupExecutor.cs#L321-L341)、[CleanupExecutor.cs:666-715](src/SpaceSnifferCleaner.Core/Execution/CleanupExecutor.cs#L666-L715)

### P0-03　保留副本能从另一分类选中，空间也被重复计算

- **证据（合成测试 · 已复现）：** 两份内容相同的 12 MiB 日志均设置为 200 天前修改。从重复项选中一份，再从旧文件选中两份，摘要显示“3 项 / 36.00 MB”。只有两个不同的文件，合计 24 MiB；若兑现至少留一份的承诺，最多只能处理 12 MiB，且不一定立即释放。
- **改法：** 所有分类指向相同的文件记录；按卷、文件标识与规范化路径识别同一对象，处理硬链接和父子重叠。锁定保留份，跨分类、目录清理和执行器都要守住每组至少一份。
- **验收：** 从任意分类组合勾选该样例，最终只能有一份可处理、12 MiB 唯一逻辑大小，且执行前重新确认保留份仍存在。
- **定位：** [LocalScanCoordinator.cs:171-247](src/SpaceSnifferCleaner.Core/Analyzers/LocalScanCoordinator.cs#L171-L247)、[MainViewModel.cs:669-699](src/SpaceSnifferCleaner.App/ViewModels/MainViewModel.cs#L669-L699)、[MainViewModel.cs:829-851](src/SpaceSnifferCleaner.App/ViewModels/MainViewModel.cs#L829-L851)

### P0-04　同一批可能先移入回收站，再清空回收站

- **证据（模拟计划顺序已复现 · 实际后果为推断）：** 只勾选一份重复文件和同盘的“清空回收站”，保留普通 L2 默认回收方式。模拟计划的实际顺序是“重复文件 → 移至回收站”，之后“回收站 → 永久删除”。真实执行若都成功，新放入的文件也可能一起失去恢复机会。
- **改法：** 把清空回收站、还原点等不可逆操作拆成独立维护任务。UI 与执行器双重拒绝回收和清空混排，不能只调整排序；预览按每项最终处理方式展示，不笼统承诺 L2 可恢复。
- **验收：** 无论选择先后或候选大小，只要同盘计划同时含回收和清空，就拒绝提交，提示先单独核实。
- **定位：** [LocalScanCoordinator.cs:270-273](src/SpaceSnifferCleaner.Core/Analyzers/LocalScanCoordinator.cs#L270-L273)、[CleanupExecutor.cs:39-61](src/SpaceSnifferCleaner.Core/Execution/CleanupExecutor.cs#L39-L61)、[CleanupExecutor.cs:252-262](src/SpaceSnifferCleaner.Core/Execution/CleanupExecutor.cs#L252-L262)、[SpecialCleanupHandlers.cs:257-292](src/SpaceSnifferCleaner.Core/Execution/SpecialCleanupHandlers.cs#L257-L292)

### P1-05　预览可以切换为实删，未确认项又混入预估

- **证据（确认框源码 + 合成预览）：** 模拟预览与真实执行共用可切换复选框。取消勾选后按钮会变红、改字，但已从只读变为可执行；主确认还是默认按钮。未勾选高风险确认时，本例 4 个项目全部拦截，预估仍有 37,781,504 字节。
- **改法：** 让预览入口在后端固定只读，不要求先同意实删才能看影响。区分待授权、权限不足、保护拦截和可执行。真正执行单独确认，不用 Enter 默认触发不可逆动作。
- **验收：** 预览无任何可转为实删的路径；4 项被拦时，可执行量为 0，仍可查到 4 个原因和原始选中量。
- **定位：** [ConfirmationDialog.xaml:70-143](src/SpaceSnifferCleaner.App/ConfirmationDialog.xaml#L70-L143)、[ConfirmationDialog.xaml.cs:59-104](src/SpaceSnifferCleaner.App/ConfirmationDialog.xaml.cs#L59-L104)、[CleanupExecutor.cs:53-129](src/SpaceSnifferCleaner.Core/Execution/CleanupExecutor.cs#L53-L129)

### P1-06　刚创建的临时文件也落入默认永久删除范围

- **证据（合成测试 · 默认设置已复现）：** 在模拟用户临时目录放入新建的 8192 字节文件，该目录按 L1 默认勾选且估算包含它，确认模型的 L1 默认是永久删除。并未验证文件占用时的实际删除结果。
- **改法：** 区分可重建缓存、近期临时文件与诊断记录。先排除活跃和近期写入文件，按应用给出保留期；默认优先可恢复，无法回收则跳过。如选择永久清理，要显示不可恢复的数量和大小。
- **验收：** 近期写入样例不入默认计划；文件在扫描后被改写或变成正在使用时，跳过并给原因。
- **定位：** [CleanupRuleCatalog.cs:61-82](src/SpaceSnifferCleaner.Core/Rules/CleanupRuleCatalog.cs#L61-L82)、[MainViewModel.cs:88-93](src/SpaceSnifferCleaner.App/ViewModels/MainViewModel.cs#L88-L93)、[MainViewModel.cs:917-930](src/SpaceSnifferCleaner.App/ViewModels/MainViewModel.cs#L917-L930)

### P1-07　SpaceSniffer 超时被写成已回退，实际覆盖范围不同

- **证据（模拟外部导出超时 · 已复现）：** 注入导出超时后，常规候选仍有 6 项，但导出列表和未归类大项都为 0。内置规则仍能工作，却不能根据这两个 0 推断磁盘没有大项。此处没有测量本机真实扫描耗时。
- **改法：** 在结果页顶端展示“常规扫描已完成；空间分布未完成”，提供“仅重试空间分析”。权限不足、未启用、真正的零结果分开显示。扫描器未完成的部分不显示为绿色成功。
- **验收：** 模拟超时后，报告保留其他结果，大项区域明确显示“分析未完成”，支持单独重跑。
- **定位：** [LocalScanCoordinator.cs:66-110](src/SpaceSnifferCleaner.Core/Analyzers/LocalScanCoordinator.cs#L66-L110)、[LocalScanCoordinator.cs:630-640](src/SpaceSnifferCleaner.Core/Analyzers/LocalScanCoordinator.cs#L630-L640)、[MainViewModel.cs:719-731](src/SpaceSnifferCleaner.App/ViewModels/MainViewModel.cs#L719-L731)

### P1-08　中途取消可能没有本轮报告

- **证据（取消模拟任务 + 源码）：** 在第一个进度回调发出取消信号，测试捕获取消异常，指定审计目录没有生成报告。执行器在循环正常结束后才写报告。真实作业中若已有部分完成，界面只说“已取消”不足以判断哪些内容已处理。
- **改法：** 逐项写入完成状态，取消或异常时生成部分报告，明确已完成、跳过、未开始，不承诺回滚。新扫描开始时，旧审计移入历史，标上盘符、时间和预览/执行类型。
- **验收：** 在第二项前取消，用模拟服务验证首项结果仍有记录，重开报告可区分取消、失败、已完成。
- **定位：** [CleanupExecutor.cs:53-61](src/SpaceSnifferCleaner.Core/Execution/CleanupExecutor.cs#L53-L61)、[CleanupExecutor.cs:195-249](src/SpaceSnifferCleaner.Core/Execution/CleanupExecutor.cs#L195-L249)、[MainViewModel.cs:974-1004](src/SpaceSnifferCleaner.App/ViewModels/MainViewModel.cs#L974-L1004)

## 2. 扫描增强：两种主入口，深度模式内提供“技师穷举”

首页仍只有「快速扫描」「深度分析」两个按钮。深度分析默认主动发现，展开可切「技师穷举」。档位改变发现范围和计算预算，不改变权限、保护规则、默认删除策略。以下数值是首版建议参数，不是实测最佳值；集中为可存取、可复位且带版本的 `ScanProfile`，不得散落在 XAML、CLI 与 Core。

| 维度 | 快速扫描 | 深度分析（差异化主功能） | 技师穷举（显式开启） |
|---|---|---|---|
| 遍历 | 只访问目标盘上已知缓存根和允许的规则目标 | 对允许范围做一次流式元数据遍历，按应用和目录汇总 | 同样遍历，补查非标准路径、搬迁、旧版、碎片、稀疏文件与历史增长 |
| 大文件 / 大目录提示 | 不全盘找 | ≥128 MiB / ≥256 MiB | ≥32 MiB / ≥64 MiB；可调至 8 MiB，另保留按盘占比排序 |
| 小文件堆积 | 规则内按应用归组 | 单文件 <1 MiB；同一归属总计 ≥64 MiB 或 ≥2,000 个 | ≥16 MiB 或 ≥500 个；按数量、占用和增长三种排序 |
| 重复内容 | 默认关闭 | ≥2 MiB；同大小候选才读内容 | ≥256 KiB；更小文件默认按目录统计，指定范围后才做内容比对 |
| 旧文件线索 | 只用各规则保留期 | 30 / 90 / 180 天分桶 | 7 / 30 / 90 / 180 / 365 天；按类型筛选 |
| SpaceSniffer | 按需 | 可用时补充空间视图；失败不阻塞内置结果 | 允许限定目录重试、按盘调节超时，保留原生交互入口 |
| 系统分析 | 不默认启动 DISM | 系统盘可选，只做分析 | 仍需明确选择，非系统盘不展示无效操作 |
| 展示 | 首条有效结果即显示 | 首屏 100 个分组，按需加载，显示总数 | 虚拟化、分页、搜索、按应用或目录导出全部符合条件的结果 |

阈值只用于提示和筛选，不用于截断索引。目录总计不因单文件小于提示门槛而遗漏；同时符合多个维度的对象只保留一份记录、多个原因。100 条只是首屏，不是全局上限。新规则初始只读或需核实，不继承 `CleanupRule` 中默认选中值。

### 2.1 优先落地的六条发现路径

| 优先 | 检测方向 | 如何识别，展示什么 | 动作边界 |
|---|---|---|---|
| A1 | **数据盘自定义安装、便携应用、迁移缓存** | 结合注册安装位置、应用公开配置中的缓存根、已知目录结构、版本标记及同级程序文件。按证据归属应用和卷，区分安装本体与外置缓存。例：D 盘游戏库旁的着色器缓存、剪辑软件自定义渲染缓存。 | 不因为路径含 Cache、Temp 或同名厂商就清空。安装本体、来源不明、规则冲突一律仅定位；仅经正反例验证的精确缓存规则可进入复核。 |
| A2 | **海量小文件堆积** | 单次遍历累计文件数、逻辑量、已知分配量、修改时间直方图。按最近的可解释应用根或同类子树聚合，显示“小文件 25,000 个，每个 64 KiB，合计约 1.53 GiB”，可穿透到扩展名和样例。 | 父目录只作为聚合视图。父子同时命中不累计两遍；一万个小文件不能生成一万个默认勾选行。 |
| A3 | **升级残留、卸载残留与孤立下载分片** | 活跃版本与旧版本并列，结合版本指向、安装记录、运行状态、最后变更、同名完成文件等；识别 `.crdownload`、`.part`、`.download`、轮转日志。最近仍增长的任务给“正在写入”。 | 注册表缺项不等于已卸载；无活动证据不等于没用。缺少有效版本证据、下载状态或卸载证据时不提供批量清空。 |
| A4 | **重复组与重复目录** | 对合规范围先按大小分桶，再预筛与全量哈希。按内容组列出各路径、修改时间、链接数、保留理由。目录可按相对路径和文件清单聚合为“疑似重复目录”，区分完全相同与部分重叠。 | 同名、同尺寸或局部一致不判为重复。完全相同也不意味着可删；目录相似只查看，不自动合并。保护项不因重复而解锁。 |
| A5 | **谁把磁盘又写满了** | 用户选择保留本地基线后，按同卷、同范围和兼容规则版本比较两次快照。列出新增、增长、缩小、迁移与未知项，如“应用日志 +3.2 GiB / 7 天”。显示上次清理后重新增长的根。 | 无基线时只报本次占用，不猜增长。范围变化、权限缺失或卷更换时标注不可比；默认不在客户机永久留存文件名和路径。 |
| A6 | **空间去向与估算差异** | 同时采集卷总量/可用量、已解释的唯一分配量、稀疏/压缩文件、硬链接、已知回收站与系统保留线索。输出“剩余未解释空间”和可能原因及覆盖率。 | 未解释量不是可删量。不能将无权统计的目录当 0；公式出现负差额时显示统计冲突，不伪装成 100% 覆盖。 |

### 2.2 扩展规则包：覆盖普通清理软件容易忽略的地方

先从 `CleanupRuleCatalog.AllRules` 导出机器可比的“应用 × 精确子路径 × 规则 ID × 处理方式”清单，再比对缺口。表中有些应用已有规则，任务是补齐缺少的版本、盘符或子目录并收紧过宽规则，不是全部重做。

| 规则包 | 值得主动查的内容 | 必须区分或保留 |
|---|---|---|
| 浏览器 / WebView2 / Electron | Chrome、Edge、夸克、多配置文件、各应用子分区的 HTTP / Code / GPU 缓存和崩溃上报暂存 | 历史、书签、Cookie、凭据、Local Storage、IndexedDB、扩展数据、离线网页；不得整清 User Data、Service Worker 或整个配置目录 |
| 微信、QQ、会议及办公 | 已知 Web 缓存、过期插件版本、更新残包、SDK 日志、崩溃文件、WPS 安装器缓存 | 聊天记录、附件、FileStorage、收发文件、自动保存、文档备份、个人目录及受保护子树；可提示占用，不进入清理计划 |
| 剪映、Adobe、OBS、直播伴侣 | 预览、渲染或媒体缓存、旧日志、异常终止产生的暂存；显示所属工程是否可确认 | 草稿、源素材、录制、成片、代理文件、项目数据库；可重建性不明则仅分析，优先引导应用内清理 |
| 游戏和显卡 | Steam、各启动器下载暂存、过期补丁、浏览器缓存、DirectX / NVIDIA / AMD 着色器或安装残余 | 游戏本体、存档、模组、创意工坊、地图及正在更新的内容；说明着色器重建可能产生首启卡顿，不放宽原有保护目录 |
| 开发工具与包管理器 | npm、pnpm、pip、NuGet、Gradle、Maven、Rust、语言服务器、IDE 目录按应用汇总，区分共享包和构建产物 | 源码、配置、虚拟环境、离线依赖、项目内 `node_modules`、`.git`、构建输出、共享 store 不做通配删除。优先给官方管理入口 |
| 虚拟化、容器、本地 AI | VHDX / VMDK、Docker / WSL 磁盘、模拟器、模型权重和共享模型缓存；显示宿主分配量与表观大小 | 仅定位与提供应用自带管理入口；不挂载、不直接删虚拟盘或模型、不自动运行 prune 或压缩。相同模型的多个硬链接不能算多份 |
| 网盘、下载、归档及备份 | 网盘本地缓存、失败分片、大型 ZIP / 7z / RAR / ISO / 安装器的年龄和重复情况 | 云端占位文件不触发下载，不把同步删除当本地释放；备份、未完成任务、用户下载默认只查看，不递归解包 |
| Windows 与故障诊断 | WER、旧转储、更新下载、传递优化、Windows.old、组件存储、回收站和还原点分别报告 | 日志与转储可能用于维修举证，近期故障默认留存。WinSxS、Installer、驱动库、页面文件、休眠文件等不直接删。只提供受支持的独立维护动作 |

每一条新规则必须给出：稳定 `RuleId`、版本、适用应用与系统、发现根来源、允许相对路径、拒绝子树、文件模式、活跃判定、最短保留期、证据、影响、是否可重建、是否可回收、默认勾选、验证样本。规则只描述匹配与权限范围，不允许外部规则直接执行任意命令。签出或启用新规则时跑正例、同名反例、嵌套保护、占用和权限受限样例。

### 2.3 让技师能解释“为什么能清”

- 每个分组给四句话：**归谁**（应用/版本/盘符）、**为何发现**（哪项证据、年龄、数量、增长）、**处理影响**（能否重建、下次启动或下载成本）、**建议动作**（仅查看 / 排除 / 交给应用 / 加入核对）。证据不足就写“来源未确认”，不伪造精确概率。
- 初始保留策略建议：通用临时文件最近 7 天先排除；轮转日志至少 30 天且保留最近两份；诊断转储、分片、旧安装包默认不勾选；过期版本必须有已验证的现用版本和明确的旧版规则。阈值为建议值，按应用实测调整。更激进的 7 天发现桶不等同于 7 天可删除。
- 只读定位与清理资格分两条通路。受保护个人数据最多显示必要汇总，默认不读取内容做哈希；只在用户明确指定内容分析范围后再做只读比对，仍不可清理。未提供权限时不绕过 ACL，不跟随链接或跨卷挂载。
- 首页做三张榜单：**可立即腾出最多**（不含回收、待确认与重叠）、**占用最大但需核对**、**近期增长最快**。无快照时第三张改成小文件堆积。排序同时考虑重建成本，不能把操作系统、虚拟盘、个人视频放在“垃圾”榜首。

## 3. 工程实现：让空间发现不依赖单个外部工具

下列组件名为建议新增或抽取的职责，不代表现有项目已经定义它们。先以最小改动接入，再拆大类；不强制引入新框架。

### 3.1 一次内置遍历，多种分析复用

```text
捕获选项和卷身份 → ScanSession（每次扫描生成新代次）
 ├─ 精确规则：优先输出已知位置的结果
 ├─ 内置元数据索引：文件 → 目录聚合 → 应用归属 → 旧文件 / 小文件堆积 / 大项
 │                                    └→ 重复预筛 → 完整校验 → 保留组
 └─ 可选 SpaceSniffer：空间树、交叉验证、打开原生视图；不赋予删除权
                    ↓ 合并证据、记录缺失区域、标注数据源与阶段状态
统一项目视图 → 选择 → 展开到文件 → 保护检查与冲突检查 → 只读计划 → 单独确认
```

1. **ScanSession**：固定 `SessionId / Generation / VolumeId / CanonicalRoot / Profile / OptionsRevision / RulesVersion / StartedUtc`。盘符用于显示，不是唯一身份；优先用卷 GUID、卷序列号和根路径组合。不可可靠核对时允许分析但禁止旧计划执行。切盘、重新扫描、权限改变、规则变更、目标卷掉线均撤销旧计划和待执行勾选。新报告成功前不复活旧结果。
2. **VolumeInventory**：按需读取文件 ID、链接数、逻辑长度、已分配字节、时间、属性、可访问状态、归属和证据；只给当前页面创建行对象。文件夹自底向上聚合，用目录 ID 和相对名减少重复字符串。已知规则先扫过的子树可复用元数据，避免规则、重复、旧文件、目录大小四遍独立遍历。外部导出是额外 I/O，不能声称只有一次物理扫描。
3. **优雅处理缺失**：枚举是惰性的，把异常处理覆盖到 `foreach` / `MoveNext`，不可只包住 `EnumerateFiles` 调用。单目录拒绝访问、坏链接、文件消失只影响该分支；取消异常向上传递。`IsReparsePointSafe` 遇到属性失败当前会返回 false，新增三态“普通 / 重解析 / 未知”；未知不可下钻或删除，挂载点、联接、符号链接不跟随。
4. **资源预算**：先按盘限制读取并发，建议 HDD 1、SSD 2 起测，允许降速，UI 分批刷新（如 200 ms）。切换阶段时可只取消哈希或外部扫描。大索引用有上限的内存分页或本地临时分片，超预算标注“未完成”，不能静默丢弃后面的文件。对极大量同尺寸桶分批处理。缓存命中只优化发现，执行前不能信任旧哈希、旧大小。
5. **SpaceSniffer**：保留现有导出解析、超时和交互式 Treemap。导出只有目录、被过滤、超时、解析为空、不完整或版本格式变化时，内置索引仍独立计算榜单；按来源展示状态，允许“仅重试空间分析”。`SpaceSniffer 过滤` 限定外部范围，明确标注“外部视图已过滤”；另设本地结果筛选。外部路径必须重新规范化、核对同卷、存在性和保护规则，不能直接进入计划。
6. **空间含义**：当前 `ComputeSummaryFromEntries` 有文件时取文件和，否则取最大目录，是导出估算而非真实全盘占用。不要把它、父目录合计和子文件相加。文件系统不支持分配量或文件 ID 时显示未知/估计；硬链接按物理文件去重，扫描范围外可能仍有链接时不许承诺释放。稀疏、压缩、在线占位、块共享的情况单独标注。
7. **快照差分**：第一版先做完整扫描与快照比较；后续才考虑可选的 NTFS 增量读取。卷变更、记录断档、规则/范围改变时重建，不强求提权，不把只比较目录修改时间当成可靠增量。便携模式默认会话级缓存，显式保存时按客户及卷隔离、提供过期删除；不把客户 A 的排除或历史自动套给 B。

定位：[LocalScanCoordinator.cs:59-111](src/SpaceSnifferCleaner.Core/Analyzers/LocalScanCoordinator.cs#L59-L111)、[LocalScanCoordinator.cs:249-283](src/SpaceSnifferCleaner.Core/Analyzers/LocalScanCoordinator.cs#L249-L283)、[LocalScanCoordinator.cs:758-829](src/SpaceSnifferCleaner.Core/Analyzers/LocalScanCoordinator.cs#L758-L829)、[DuplicateAndDeadFileAnalyzer.cs:114-195](src/SpaceSnifferCleaner.Core/Analyzers/DuplicateAndDeadFileAnalyzer.cs#L114-L195)、[DuplicateAndDeadFileAnalyzer.cs:815-825](src/SpaceSnifferCleaner.Core/Analyzers/DuplicateAndDeadFileAnalyzer.cs#L815-L825)、[SpaceSnifferExportParser.cs:313-368](src/SpaceSnifferCleaner.Core/SpaceSniffer/SpaceSnifferExportParser.cs#L313-L368)、[SpaceSnifferRunner.cs:108-151](src/SpaceSnifferCleaner.Core/SpaceSniffer/SpaceSnifferRunner.cs#L108-L151)。

### 3.2 一张清单决定所有页面，不能只修 UI

| 建议模型 | 关键字段与约束 |
|---|---|
| `InventoryEntry` | 卷身份 + 文件 ID 构成物理键；每个规范化路径另有目录项键，用于界面和具体动作。硬链接不同路径可以展示为别名，但不当作多份内容副本。记录扫描时间、大小、最后写入、文件属性和数据质量。 |
| `Finding` | 一个实体可有多条 `Reasons`、规则 ID、来源、归属、保护原因、活跃标记、默认建议。`dup:` / `dead:` 等只作证据键，不能作为唯一计费或选中键。内容相同但路径不同的一般副本仍是独立文件。 |
| `SelectionStore` | 各页面映射到同一记录；选 A、在 B 页取消，所有视图同步。全局排除与保留组优先于任何推荐；未知目录只能下钻。规则同时命中时取较保守的处理方式，不以风险分数抵消保护。 |
| `CleanupPlan` | 只读计划：卷、会话、选项版本、清单版本、逐文件快照及最终动作、所需权限、待核实、拒绝原因、唯一逻辑量、可立即释放估计、回收量。勾选、策略或目标发生改变即失效。 |
| `Audit` | 关联计划与扫描；分开记录已移回收站、永久删除、引导系统工具、失败、跳过、拦截和未开始。特殊维护的一次成功调用不能记成删除了一个文件。 |

**计划生成与执行必须共用以下约束：**

1. 在 Core 强制校验所选卷与报告身份，任何冲突直接拒绝。重扫、扫描失败/取消、盘符复用、提权重启、历史报告都不能绕过。对话框显示卷标、盘符、扫描时间、勾选总数和实际处理清单。
2. 先展开允许的规则目录和模式，再对每个文件应用同一套保护。规则只能在授权的子路径生效；保护子树、用户排除、未知/不可读路径要剪枝。改造回收和永久分支，不允许预览后重新按根目录递归删除；扫描后新出现的文件不在清单中。执行前重新核对最终路径、卷、文件标识、最后写入、大小、链接和占用，变动则跳过或要求重建计划。
3. 目录、单文件及规则交叠时按明细去重。内容组保留副本可改选，但必须有一份不同物理对象仍可用，不要把硬链接别名当备份。保留副本消失或变更时该组暂停，不能把顺序当作保护。
4. **只读核对与执行分离**：预览不得通过改复选框变实删。预览列出“准备处理、待本人确认、需管理员权限、不可处理”的数量和大小，不伪造已确认标记；真实执行仍检查保护和确认。特殊维护与普通文件任务分开。拒绝回收和清空同批；长路径回收失败默认跳过，禁止静默回退永久删除。
5. **L1 不等于一定可删**：复核用户临时、Windows 日志、崩溃转储和环境变量临时路径，不准把任意自定义 TEMP 根全部当垃圾。建议项默认可恢复；无法回收时说明原因，需要立即释放空间可另选“仅永久删除已核实可重建缓存”，列明代价并二次确认；选择“技师穷举”本身不能勾选此项。
6. 特殊操作如清空回收站、还原点、DISM、Windows.old 单独列出实际后果、是否仅引导和权限条件。按有效处理方式显示，不一概叫“L2 可还原”。取消时保留部分审计与恢复说明，不能暗示自动回滚。

**统计口径**：单独显示已选唯一逻辑量、被拦截/需权限/待核实量、拟移入回收站量、预计立即释放量、实际卷可用空间变化。立即释放只估算通过校验、明确永久处理、可确认不再保留其他链接的本地唯一分配量；不确定部分另列。实际净变化 = 同一卷操作后可用量 − 操作前可用量，允许为负，注明后台并发写入影响。回收站中的文件仍占本卷，不把源目录变小叫作实际腾出空间。

## 4. UI 改版：按操作流程分，而不是按底层模块分

### 4.1 首屏与扫描中

- 未扫描不显示巨大空表。磁盘卡片展示盘符、卷标、总量、可用、使用比例；目标已选时不再提示“请选择盘符”。系统盘与数据盘入口同等重要。主按钮“快速扫描”、次按钮“深度分析”，提示“扫描不会删除文件”。
- 高级设置收纳过滤表达式（附示例和作用范围）、阈值、保留期、去重、内容比对授权、外部工具和组件检查。标题栏只保留程序名、权限状态和设置；把完整程序路径、软件清单、保护清单、管理员重启放到诊断区。需要权限时再提示，不强制重启。
- 正在扫描时锁定目标范围或提供明确“取消并换盘”；一次点击只能启动一个会话。阶段名改成“正在统计目录 / 查找重复 / 生成空间图”，显示已处理文件数、读取量、时长、跳过量、当前阶段可取消状态。没有可靠分母用不定进度，不要长时间卡在固定 80%。
- 首次查到结果就允许查看，不允许针对尚未稳定的选择执行。状态区区分“正在分析 / 已完成 / 部分完成 / 未启用 / 无结果 / 拒绝访问 / 导出失败 / 已取消”；失败项明确重试入口。

### 4.2 结果视图及底栏

```text
C: 系统盘 · 扫描时间 · 已统计占用 / 未覆盖区域             [重新扫描] [诊断]
推荐清理 | 需核实 | 占用分析 | 重复组 | 旧文件 | 已选       搜索应用、项目或路径
选择   项目 / 应用               占用 ↓      最终处理方式      依据 / 影响
 □     浏览器旧缓存              800 MiB      可回收           可重建，需关闭应用
 —     备份目录                    6 GiB      仅查看           含受保护内容
       展开：完整路径、最近写入、规则、影响、排除原因、打开位置、复制路径
─────────────────────────────────────────────────────────────────────
C:  已选 0 项 · 待核实 0 · 回收 0 B · 预计立即释放 0 B     [仅选推荐] [清空] [核对计划]
```

- 从目前的 4 个模块页中抽出公共底栏。无论在哪个分类、开了什么筛选，都能看到全局已选量和隐藏在筛选外的已选数，点“已选”即可核对。全部取消要全局生效。
- “全选 L1”当前是追加，合成测试先选 3 个 L2 后再点它变为 L1=1、L2=3。主操作换成“仅选推荐”（替换旧勾选，明确移除手动项），可另设“追加推荐”。“筛选内全选”要显示范围，不选受保护、需人工逐项判断或保留副本。0 项时命令与按钮都禁用，不等点击后弹提示。
- 原九列固定宽约 1264 个 WPF 单位，默认窗口宽 1280，未算边距。改成五列，冻结关键列，详情抽屉或行展开；长路径中间省略，可一键复制、打开位置、排除此项/目录、撤销排除。按字节数值排序，例如 `SortMemberPath="Item.EstimatedBytes"`；不同模型绑定各自的数值属性，不能对 `FormattedSize` 字符串排序。
- 顶部展示按应用、目录、空间占比和变化排序的榜单，条形图与原生 Treemap 互补。大项能下钻，重复组折叠并注明保留项、判定理由和最多可处理量。筛选条件与当前卷关联，换盘后清空过期勾选。
- 技术细节折叠：L1→“推荐核对”，L2→“需确认”，Dry-Run→“只读预览”，SHA256→“内容相同（查看校验依据）”，“僵尸文件”→“超过 N 天未修改”。状态不用颜色单独表达。禁用态统一对比度；键盘 Tab、空格勾选、Esc 返回可用。

### 4.3 核对、执行与恢复

- 工作流固定为「选盘 → 扫描 → 筛选 → 只读核对 → 单独确认 → 执行 → 结果」。预览与真实清理不再并列；执行前显示准确盘符、操作类型、处理数量、不可恢复项、需要权限项和受保护项。没有永久操作不能写“永久删除”；不可逆操作不作为 Enter 的默认按钮。
- 示例：选中 3.2 GiB 已验证可重建缓存和 1.5 GiB 待回收文件；若全部回收，预计立即释放约 0；若明确确认永久处理前者且分配量相符，写“永久处理 3.2 GiB、移入回收站 1.5 GiB、预计立即释放约 3.2 GiB”，不能把二者都算成立即释放。
- 结果使用独立报告页或可扩展抽屉，不把报告塞进高度仅 135 的表格。“已删/跳过”目前只绑定 `DeletedFiles`，分成独立计数。按状态筛选，给失败原因、重试未处理、打开回收站、打开审计和恢复指引。新扫时清走旧报告，历史带盘符、时间和模拟标记。
- 技师配置可保存阈值、视图、扫描偏好和规则包版本；排除列表按客户与卷隔离。导出一份客户版简明报告与一份技术版 JSON / Markdown，默认脱敏用户名、私人路径和完整文件名；不包含密码、令牌或文件内容。

界面定位：[MainWindow.xaml:5-11](src/SpaceSnifferCleaner.App/MainWindow.xaml#L5-L11)、[MainWindow.xaml:56-114](src/SpaceSnifferCleaner.App/MainWindow.xaml#L56-L114)、[MainWindow.xaml:117-202](src/SpaceSnifferCleaner.App/MainWindow.xaml#L117-L202)、[MainWindow.xaml:211-325](src/SpaceSnifferCleaner.App/MainWindow.xaml#L211-L325)、[MainWindow.xaml:329-418](src/SpaceSnifferCleaner.App/MainWindow.xaml#L329-L418)、[MainWindow.xaml:420-525](src/SpaceSnifferCleaner.App/MainWindow.xaml#L420-L525)、[MainWindow.xaml:527-571](src/SpaceSnifferCleaner.App/MainWindow.xaml#L527-L571)、[MainViewModel.cs:347-353](src/SpaceSnifferCleaner.App/ViewModels/MainViewModel.cs#L347-L353)、[MainViewModel.cs:854-901](src/SpaceSnifferCleaner.App/ViewModels/MainViewModel.cs#L854-L901)、[MainViewModel.cs:980-1004](src/SpaceSnifferCleaner.App/ViewModels/MainViewModel.cs#L980-L1004)、[ConfirmationDialog.xaml:61-143](src/SpaceSnifferCleaner.App/ConfirmationDialog.xaml#L61-L143)。

## 5. 给 Gemini 的实施顺序和交付要求

| 批次 | 改动范围 | 交付与退出条件 |
|---|---|---|
| 1. 清理安全 | [ScanModels.cs](src/SpaceSnifferCleaner.Core/Models/ScanModels.cs)、[CleanupModels.cs](src/SpaceSnifferCleaner.Core/Models/CleanupModels.cs)、[PathGuard.cs](src/SpaceSnifferCleaner.Core/Safety/PathGuard.cs)、[ProtectedPathCatalog.cs](src/SpaceSnifferCleaner.Core/Safety/ProtectedPathCatalog.cs)、[CleanupExecutor.cs](src/SpaceSnifferCleaner.Core/Execution/CleanupExecutor.cs)、[SpecialCleanupHandlers.cs](src/SpaceSnifferCleaner.Core/Execution/SpecialCleanupHandlers.cs)、[RecycleBinService.cs](src/SpaceSnifferCleaner.Core/Execution/RecycleBinService.cs) | 先补 P0-01 至 P0-04 回归，统一计划校验；再补 P1-05、06、08。保护不只作用于 UI。清理器不接受范围不明的目录。 |
| 2. 扫描差异化最小版 | [LocalScanCoordinator.cs](src/SpaceSnifferCleaner.Core/Analyzers/LocalScanCoordinator.cs)、[DuplicateAndDeadFileAnalyzer.cs](src/SpaceSnifferCleaner.Core/Analyzers/DuplicateAndDeadFileAnalyzer.cs)、[SystemModels.cs](src/SpaceSnifferCleaner.Core/Models/SystemModels.cs)、[CleanupRuleCatalog.cs](src/SpaceSnifferCleaner.Core/Rules/CleanupRuleCatalog.cs)、[SpaceSnifferExportParser.cs](src/SpaceSnifferCleaner.Core/SpaceSniffer/SpaceSnifferExportParser.cs)、[SpaceSnifferRunner.cs](src/SpaceSnifferCleaner.Core/SpaceSniffer/SpaceSnifferRunner.cs) | 做档位、内置索引、数据盘发现、碎文件聚合、完整分页、来源标注与 P1-07。先交付无外部工具也可复现的结果，保留现有导出条目与内置结果的来源区别。 |
| 3. 高频交互 | [MainWindow.xaml](src/SpaceSnifferCleaner.App/MainWindow.xaml)、[MainViewModel.cs](src/SpaceSnifferCleaner.App/ViewModels/MainViewModel.cs)、[ConfirmationDialog.xaml](src/SpaceSnifferCleaner.App/ConfirmationDialog.xaml)、[ConfirmationDialog.xaml.cs](src/SpaceSnifferCleaner.App/ConfirmationDialog.xaml.cs) | 首页、全局选择、键盘操作、应用归组、只读核对与单独确认。提交空状态、扫描中、部分失败、已选、预览、报告六种状态截图。 |
| 4. 专项检测 | 扩展第 2 节规则包、重复目录、版本和活动判断 | 每个应用提交正反样例与时间边界。优先数据盘、浏览器、剪辑、游戏，再扩展开发工具、虚拟化及模型。新增匹配证据不足时限于分析。 |
| 5. 长期诊断与交付 | [AuditReportWriter.cs](src/SpaceSnifferCleaner.Core/Execution/AuditReportWriter.cs)、[Program.cs:117-162](src/SpaceSnifferCleaner.Cli/Program.cs#L117-L162)、[Abstractions.cs](src/SpaceSnifferCleaner.Core/Models/Abstractions.cs) | 快照差分、技师配置、客户报告、性能对照、兼容旧 CLI 和说明文档。先完成同范围基线对比，再考虑增量扫描。 |

CLI 当前保持只读。建议新增 `--profile quick/deep/exhaustive` 三选一、`--large-file-mib`、`--duplicate-min-kib`、`--age-days`；这些是待实现参数，不是现有命令。未传档位时保留原有脚本行为，已有 `--no-duplicates`、`--no-dead-files`、`--no-spacesniffer`、`--no-dism` 等显式关闭项优先。GUI 和 CLI 共用校验与预览统计，不增加无人值守永久删除入口。输出保留旧字段并新增版本、来源、覆盖状态、跳过原因和估算口径。

### 5.1 必交回归集

将第 1 节 8 项分别做成自动化测试，再加以下场景。复用 [SyntheticWorkspaceFixture.cs](tests/SpaceSnifferCleaner.Tests/Fixtures/SyntheticWorkspaceFixture.cs) 与模拟服务；大容量、硬链接、网络/云标志和访问错误优先用元数据夹具，避免为验证分配真实数百 GiB。现有测试项目只引用 Core，界面状态测试可提取纯状态逻辑到 Core，或单建引用 App 的 Windows 测试项目。

| 编号 | 构造与动作 | 必须断言 |
|---|---|---|
| T01 | 模拟 D 盘 350 个独立大文件，每个 600 MiB，在第 301 个位置放唯一名称 | 检索得到第 301 项，总数 350；前 50、前 300 和首屏分页都不丢数据；占用名单不自动转成可清理量。 |
| T02 | 允许扫描的非标准缓存根下 4 个子目录，各 1,024 个 32 KiB 文件 | 汇总 4,096 个、128 MiB 逻辑量。父子展开汇总不翻倍；另一组 2,048 个 1 KiB 文件也能因数量被发现。 |
| T03 | 模拟数据盘同名两个 Cache，一个具有经验证的应用目录结构，另一个在个人项目中 | 首个归属应用且有证据；另一个不可凭名称推荐。系统盘内容不得计入 D 盘。 |
| T04 | 模拟导出超时、缺失、无效文本及仅返回目录，内置盘有 200 MiB 文件 | 深度分析在所有情形仍能定位文件。导出为空可保留，内置结果独立，外部状态符合原因；不能回退后只显示零。 |
| T05 | 同尺寸、头尾相同但中间不同的两份文件；另有相同 512 KiB 副本组 | 前者不成重复组；后者在穷举模式可发现，深度默认不读其内容；保留组不会因切页失效。 |
| T06 | 两个硬链接指向同一物理文件，另有逻辑 20 GiB、分配 1 GiB 的稀疏盘文件 | 前者不能算两份空间，不将别名当独立备份；后者显示两种大小、只定位。未知分配量不按逻辑量承诺。 |
| T07 | 限时、拒绝访问、联接环、跨卷链接、属性读取失败、在线占位 | 不遍历链接、不触发下载或跨盘处理；显示未覆盖与跳过原因，其他可读目录继续。 |
| T08 | 扫描后替换同路径文件、添加新文件、保留副本消失、改变选项、长路径回收失败 | 旧计划失效或相关项跳过，新增文件不处理，无永久删除回退。预览中按 Enter 不执行真实动作。 |
| T09 | 同一卷两次快照，日志由 100 MiB 增至 460 MiB；另模拟同盘符换卷、权限变化 | 首组只报增长 360 MiB；后两组提示不可比较，不把少扫的文件报为已清理。 |
| T10 | 零项、跨页选择、过滤后隐藏已选、仅选推荐、全部取消、重扫 | 底栏始终一致；0 项不可提交；仅选推荐移除旧 L2；大小 900 KiB、20 MiB、2 GiB 数值排序正确。 |
| T11 | 同一模拟会话向回收站移动 500 MiB、永久处理 100 MiB 的唯一普通缓存，模拟报告盘净增 80 MiB | 分栏显示 500、100、80 MiB；不宣称立即释放 600 MiB。受阻和需权限项单列，不混入可执行量。 |
| T12 | 快扫、深扫与穷举在同样夹具上对照，禁用外部工具后复测 | 快扫不跑全盘哈希和 DISM；相同授权下穷举覆盖深度的全部可见线索且阈值新增样本可见。发现更广不得增加默认永久删除项。 |

### 5.2 验证命令和现场验收

以下为后续实施者在项目根目录执行的建议命令，本次文档交付未运行该构建或测试集。先核对新增测试不含真实卷操作。现有 [RealDriveDryRunTests.cs](tests/SpaceSnifferCleaner.Tests/RealDriveDryRunTests.cs) 包含真实盘；[SpaceSnifferParserTests.cs](tests/SpaceSnifferCleaner.Tests/SpaceSnifferParserTests.cs#L170-L193) 中也有调用真实工具的用例，先排除这两处，后续建议用 `Trait` 显式区分集成测试。

```powershell
dotnet build .\SpaceSnifferCleaner.sln -c Release
dotnet test .\tests\SpaceSnifferCleaner.Tests\SpaceSnifferCleaner.Tests.csproj -c Release --no-build --filter "FullyQualifiedName!~RealDriveDryRunTests&FullyQualifiedName!~SpaceSnifferRunner_KillsProcessTreeOnTimeout_WhenExecutableAvailable"
```

- [ ] 在同一数据集、同一权限和同一机器上测旧版、快扫、深扫与穷举。记录首条结果时间、总时长、枚举数、内容读取量、峰值内存、取消耗时、跳过原因、误报和漏报。冷热缓存分开，重复 3 次报告中位数，附样本规模和盘型。
- [ ] 用人工标注的正反样本对比发现率和误报率；汇报新增可解释占用、需人工核实量和可立即释放量，三者不求和。固定夹具中受保护文件误入计划、同一对象重复计费、跨盘执行均为 0。
- [ ] 合成测试中平稳阶段取消后目标 1 秒内停止排入新任务；外部调用阻塞时区分“取消中”和“已取消”。百万条元数据压力测试检查响应、分页、内存和取消，不为每个文件创建 WPF 行控件。
- [ ] 1366×768（100%）、1920×1080（125% / 150%）、最小窗口下，盘符、已选、核对、返回和取消可见，无横向滚动依赖。只用键盘走通核对与返回。
- [ ] 只在专用测试卷和授权环境验证真实导出、普通用户权限、暂停/取消、恢复指引和实际可用空间变化。对未验证内容写“未测”，不把模拟结果当成真机成功。

### 5.3 每批反馈给项目负责人的内容

1. 本批编号、解决的问题和变更文件；标明哪些为新能力、哪些只是建议值。
2. 复现样例、修复前后对比与自动化测试结果；测试失败不删断言，不跳过失败假装通过。
3. 实机截图或明确的未验证项目，提供独立输出目录、回退步骤、兼容性变化。
4. 第一版演示请先选一个模拟数据盘，关闭外部导出，找到第 301 个大项和 4,096 个碎文件的归属；切盘后旧计划失效。通过后再演示阈值、空间树和界面美化。

## 附录：上次合成测试关键输出

这是历史复现记录，便于建立失败测试；不是新版本应保持的行为。原日志中 MB 单位保留程序原文。

```text
pair: beta.log:DuplicateLargeFile, alpha.log:DeadFile, beta.log:DeadFile
new tmp default: L1_SafeCleanup:selected=True:8192
mock 600MiB directory: surfaced=True, parent=Allowed, direct child=BlockedBlacklist, child in recycle list=True
zero: preview=True cleanup=True
label=默认保留副本（不删） also selected in stale=True
both tabs: 已选 3 项 (L1=0, L2=3) | 预估可释放 36.00 MB
selector=D report=DriveC preview=True cleanup=True count=3 bytes=37748736 dry=True L1=PermanentDelete L2=MoveToRecycleBin
after all L1: 已选 4 项 (L1=1, L2=3) | 预估可释放 36.01 MB
preview confirm=False deleted=0 blocked=4 estimate=37781504 status=DuplicateLargeFile:Blocked/MoveToRecycleBin,DeadFile:Blocked/MoveToRecycleBin,DeadFile:Blocked/MoveToRecycleBin,RecycleBin:Blocked/PermanentDelete
preview confirm=True deleted=0 blocked=0 estimate=37781504 status=DuplicateLargeFile:DryRun/MoveToRecycleBin,DeadFile:DryRun/MoveToRecycleBin,DeadFile:DryRun/MoveToRecycleBin,RecycleBin:DryRun/PermanentDelete
mixed default order: DuplicateLargeFile/MoveToRecycleBin/DryRun -> RecycleBin/PermanentDelete/DryRun
mixed handler real calls: 0
cancel requested at first progress: observed=1, audit files=0
timeout: fallback=True entries=0 large=0 general=6 summary=SpaceSniffer 未产出导出（已安全回退至内置 .NET 本地分析引擎）。
all test files still exist: True
```
