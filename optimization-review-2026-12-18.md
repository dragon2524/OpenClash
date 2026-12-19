# OpenClash / little 优化梳理报告

日期：2026-12-18
范围：`luci-app-openclash`（LuCI 插件 + 启动脚本）、`little`（Clash fallback/smart 规则 + zashboard 配置 + LightGBM 训练脚本）
结论口径：**线上代理配置（yaml / zashboard json / Lua 线上逻辑）只给建议，需在设备或 OpenWrt 交叉编译环境验证**；**训练脚本的低风险健壮性问题已直接修改并实测验证**（见第 5 节）。

---

## 0. 摘要

两仓库的问题性质不同，优先级也不同：

| 层 | 最要紧的一件事 | 性质 |
|---|---|---|
| little / 训练脚本 | 训练端做特征缩放、推理端不做，模型阈值与输入错位，预测基本失效（实测 R² 0.98 → **-0.57**） | 功能性缺陷，**已修复并验证** |
| little / Clash 规则 | `secret: "123456"` + `external-controller: 0.0.0.0:9090` + `allow-lan: true`，控制面默认对全网开放；`fake-ip-range` 用了公网段 | 安全 + 可用性，给建议 |
| little / zashboard | 237 KB 的图标表里只有 49 份唯一图标；导出文件里带着别人的明文密码与内网地址 | 可维护性 + 敏感信息 |
| OpenClash / 脚本 | `start_fail()` 以 `exit 0` 收场——启动失败对外仍报成功；`kill_clash` 一律 `kill -9` | 健壮性，给建议 |
| OpenClash / 结构 | `set_firewall()` 单函数 1539 行、nft/iptables 两套逻辑混写；init.d 用 40 个位置参数调 `yml_change.sh` | 可维护性，给建议 |

总量参考：init.d 3205 行、controller 3768 行 / 83 个函数 / 93 个 `entry()`；little 侧 6 份 yaml 共 2912 行、其中大半是互相复制。

---

## 1. 优先级总表

| # | 优先级 | 仓库 | 位置 | 问题 | 处置 |
|---|---|---|---|---|---|
| 1 | P0 | little | `train/train.py` | 训练时缩放、推理不缩放，模型输入错位 | **已改** |
| 2 | P0 | little | `yaml/*.yaml:120` | `secret` 弱口令 + 控制面对 LAN 全开 | 建议 |
| 3 | P0 | OpenClash | `root/etc/init.d/openclash:285` | `start_fail()` 失败仍返回 0 | 建议 |
| 4 | P1 | little | `yaml/*.yaml:130` | `fake-ip-range: 198.20.0.1/16` 是公网段 | 建议 |
| 5 | P1 | little | `yaml/clash-all-fallback-smart.yaml:488` | Telegram 规则被前面的同名规则遮蔽，成死规则 | 建议 |
| 6 | P1 | OpenClash | `luasrc/controller/openclash.lua:803` | 订阅响应体拼进 `echo '...'`，远端可控命令注入 | 建议 |
| 7 | P1 | OpenClash | `root/etc/init.d/openclash:1245` | `set_firewall()` 1539 行巨石函数 | 建议（重构） |
| 8 | P1 | OpenClash | `root/etc/init.d/openclash:2984` | 40 个位置参数调 `yml_change.sh` | 建议（重构） |
| 9 | P1 | little | `zashboard/*.json` | 导出文件含明文密码/内网 IP，图标表 5 倍冗余 | 建议 |
| 10 | P2 | 两者 | 多处 | 6 份 yaml 各自演化、脚本错误被整体静默 | 建议 |

---

## 2. OpenClash：LuCI 插件与启动脚本

### 2.1 结构问题

**S1（P1）`set_firewall()` 是 1539 行的巨石函数**
`root/etc/init.d/openclash:1245-2784`，内部 `nft` 调用 294 处、`iptables` 调用 172 处，FW4 / 旧防火墙两套分支在同一函数里逐段 if/else 交织。后果：改一处重定向逻辑要在两个分支各改一次，漏改即"nft 生效、iptables 不生效"的隐性 bug；函数无法单测。
建议：按"公共解析（网段/端口/ACL）→ nft 实现 → iptables 实现"拆成 `firewall_nft.sh` / `firewall_ipt.sh`，主脚本只做分派。目标是把单文件降到 600 行量级。**需在设备上逐条比对 `nft list ruleset` 结果后再落地。**

**S2（P1）init.d → yml_change.sh 用 40 个位置参数通信**
`root/etc/init.d/openclash:2966-2973` 连续传 40 个 `"$var"`，`yml_change.sh` 内读到 `${41}`（`${11}`=内核类型、`${31}`=stack 等）。中间插一个参数就会让后面全部错位，且没有任何编译期/运行期校验——错位表现为"某开关静默不生效"，极难定位。
建议：`yml_change.sh` 开头已经 `config_load openclash`，直接在里面 `config_get` 取需要的键，删掉位置参数；过渡期至少加 `[ $# -lt 40 ] && exit 1` 与命名变量表。

**S3（P2）YAML 由 shell 拼装 + 内嵌 Ruby 混用**
`yml_change.sh` 用 `echo` 把 DNS 片段写进 `/tmp/yaml_config.namedns.yaml`、`.falldns.yaml`、`.defaultdns.yaml` 等 6 个侧文件，再靠 `grep -q "^ \{0,\}nameserver:$"` 判断是否已存在，最后由 `ruby -e "..."` 的字符串字面量合并。两条路径（文本拼接 / YAML AST）职责重叠，且 Ruby 代码里出现 `$` 会被 shell 先展开。建议统一走 Ruby（或设备上可用的 yq），shell 只负责取值。

**S4（P2）`luasrc/openclash.lua` 是 LuCI `luci.fs` 的整份拷贝**
文件头还留着 "LuCI - Filesystem tools / Copyright 2008 Steven Barth"，只有 `filename()`、`filesize()`、`lanip()` 是自加的。上游 `luci.fs` 仍存在（已依赖 `+luci-compat`），长期会与上游行为漂移。建议改为 `require "luci.fs"`，把 3 个自加函数放进独立小模块。

**S5（P2）controller 单文件承担全部领域**
`luasrc/controller/openclash.lua` 3768 行、83 个函数、93 个 `entry()`，配置管理、订阅、内核升级、DLer 登录、流媒体解锁、Clash API 代理全在一处；`settings.lua` 1315 行、`servers-config.lua` 1155 行。建议按 `openclash/config`、`openclash/sub`、`openclash/update`、`openclash/api` 拆 controller，CBI 拆分时可复用现成的 `tblsection` 视图。

### 2.2 健壮性

**R1（P0）启动失败仍返回成功**
```sh
start_fail()
{
   kill_clash
   stop
   exit 0        # ← 失败路径返回 0
}
```
`root/etc/init.d/openclash:285-290`。`start_service` 末尾还有无条件 `echo "OpenClash Already Start!"`（:3035）。后果：`/etc/init.d/openclash start` 退出码为 0，LuCI 页面、开机脚本、自动化都判断不出失败，问题被推迟到"用户发现没网"。建议 `exit 1` 并让 `start_service` 依据核心存活状态输出成功/失败。**改动会影响 LuCI 的启停提示，需在设备上验证页面表现。**

**R2（P1）`kill_clash` 直接 `kill -9`，无优雅退出**
`root/etc/init.d/openclash:271-283`：拿到 pid 立刻 `kill -9`，`profile.store-selected` / `store-fake-ip` 没有落盘机会，重启后节点选择与 fake-ip 缓存可能丢；循环 10 次 × `sleep 1` 的忙等也白等（进程早已死）。同函数里 `clash_pids=$(pidof clash |sed 's/$//g')` 的 `sed` 是空操作（死代码）。建议 `kill -TERM` → 最多等 5 s → 再 `kill -9`。

**R3（P1）23 处整段重定向 `} >/dev/null 2>&1` 吞掉全部错误**
`start_run_core`、`kill_clash`、`upnp_exclude`、`set_firewall`、`reload_service` 等。函数体里 `ulimit`、`modprobe tun`、`nft`、`chown` 的失败全部不可见；现场排障只能靠猜。建议只对"确实无意义"的输出重定向，关键步骤失败时 `LOG_INFO` 一行。

**R4（P1）文件锁删除自身，互斥形同虚设**
21 个脚本用 `exec 88x>"/tmp/lock/*.lock"` + `flock`，但 `del_lock` 里 `rm -rf` 了锁文件（如 `openclash.sh:12-16`、`clash_version.sh:5-11`）。已打开该文件的其他进程持有的是旧 inode，新建的锁文件是另一个对象 → 互斥窗口打开，且 `2>/dev/null` 把"目录不存在导致加锁失败"也一并吞掉（脚本自身没有 `mkdir -p /tmp/lock` 兜底）。
建议：不删锁文件；加锁失败时明确 `LOG_INFO` 并降级为串行重试。

**R5（P1）watchdog 整个主循环丢弃 stderr，且等待无上限**
`openclash_watchdog.sh` 末尾 `done 2>/dev/null`——循环内任何命令报错都不留痕；`while [ -n "$(unify_ps_pids "/etc/init.d/openclash")" ]; do sleep 1; done` 无超时，init 卡住则 watchdog 永久停摆；日志清理用 `LOGSIZE=$(ls -l /tmp/openclash.log | awk ...)`，文件不存在时 `LOGSIZE` 为空，`[ "" -gt N ]` 每分钟报一次错（正好被 `2>/dev/null` 吃掉）。建议改用 `stat -c %s` + `-f` 判断，等待加最大轮次。

**R6（P2）下载非原子写入**
`openclash_curl.sh` 直接 `-o "$DOWNLOAD_PATH"` 写目标文件，只有 curl 返回非 0 才 `rm`。进程被 kill 或设备断电时，目标路径会留下截断文件——而它可能是 `/etc/openclash/config/*.yaml`。建议写 `*.tmp` 后 `mv`。同文件 `rm -rf $DOWNLOAD_PATH`（:58、:72）与 `yml_proxys_set.sh:1623-1641` 等 9 处 `rm -rf $VAR` 未加引号，变量值来自订阅名（可含空格），有误删风险。

**R7（P2）死代码与不一致的 shell 方言**
init.d 头是 `#!/bin/sh`，却含 `[[ ... =~ ... ]]`（:926、:1012、:1027、:2905-2906）——ash 下 `[[` 不是关键字，这几行实际是靠后面 `|| grep` 兜底才"看起来能用"；`yml_change.sh:189`、`yml_groups_set.sh` 同款写法。建议统一改 `case`/`grep -q`，去掉双写。

**R8（P2）重复实现**
`openclash_update.sh:217-231` 重新定义了 `LOG_OUT` / `SLOG_CLEAN`（与 `log.sh` 同名不同实现）；`log.sh` 只有 29 行，是 25 个脚本的公共依赖，却没有任何加载保护（重复 source 会重复定义）。

### 2.3 安全

**SEC1（P1）订阅响应体拼进 shell**
```lua
info = luci.sys.exec("echo '%s' |grep 'subscription-userinfo'" %info)
```
`luasrc/controller/openclash.lua:803`。`info` 是机场订阅服务器返回的 HTTP 头（`string.lower` 后），单引号内一旦出现 `'` 就能闭合并执行任意命令——**恶意/被入侵的订阅源可直接拿 shell**。
同类：`:397` `"/usr/.../download_rule_list.sh \"%s\""`（双引号内 `$()`、反引号照样展开）、`:435` `openclash.sh '%s'`、`:386-387` `cdn_url`、`:500/526/530/635` DLer 表单值。
建议：Lua 侧不再拼 shell——HTTP 头解析用 `string.match` 就地完成（这几行本来就是"用 echo 转发给 grep"，纯属多余）；必须调脚本时走 `fs.exec` 传数组或先 `%q` 转义 + 白名单校验（文件名 `^[%w%-_%. ]+$`、URL `^https?://`）。

**SEC2（P2）ACL 与真实权限不匹配**
`root/usr/share/rpcd/acl.d/luci-app-openclash.json` 只声明 `uci openclash` 读写，但插件实际还会改 `dhcp`/`firewall` 的 uci、写 `/etc/openclash/*`、重启服务。当前靠"传统 Lua dispatcher 以 root 运行"兜底，属于隐式特权，建议把真实所需权限写进 ACL 并说明。

### 2.4 构建

**B1（P2）Makefile 的 20 行 `cp` 备份清单**
`Makefile:66-80` 每个 custom 文件一行 `cp -f ... >/dev/null 2>&1`，新增一个自定义文件必须同步改 Makefile，漏改即"升级后该文件没备份"。建议 `$(CP) root/etc/openclash/custom/* backup/` 通配 + 循环。
**B2（P2）`conffiles` 为空**（`Makefile:90-91`）：`/etc/config/openclash` 未被声明为配置文件，升级时 opkg 直接覆盖，只能依赖 `preinst` 的手工备份兜底；两者语义冲突，建议二选一。
**B3（P2）`PKG_VERSION:=0.46.137` 硬编码且无 `PKG_RELEASE`**：同一版本号重复构建出不同 IPK，无法从包名区分产物；`postrm` 还会 `sed -i` 改 LuCI 的 `http.lua` / `network.lua` / `http.uc`（:153-155），属对系统文件的侵入式打补丁，重装/升级顺序敏感，建议在 README 里显式记录。

---

## 3. little：Clash fallback / smart 规则

### 3.1 安全与可用性

**Y1（P0）控制面与 DNS 默认对局域网全开 + 弱口令**
6 份 yaml 全部是：
```yaml
external-controller: 0.0.0.0:9090
secret: "123456"
allow-lan: true
dns: { listen: 0.0.0.0:7874, ... }
```
`secret` 是公开的弱口令、控制面绑 `0.0.0.0`、`allow-lan` 又开着——同网段任何设备都能改节点/读连接。DNS 监听 `0.0.0.0:7874` 还构成开放解析器（可被反射放大）。
建议：`external-controller: 127.0.0.1:9090`（面板走反代/内网 ACL），`secret` 改成随机值并让用户自行填写，`dns.listen: 0.0.0.0` 降级为 `0.0.0.0` 仅在确有必要时开启。**这是线上配置，必须逐台验证后再改。**

**Y2（P1）`fake-ip-range: 198.20.0.1/16` 落在公网段**
`yaml/*.yaml:130`。`198.20.0.0/16` 不是 RFC1918、也不是保留测试段，属于可路由的公网地址块；fake-ip 会把这些真实 IP 劫持到本地，导致对应公网站点/服务不可达，且与上游 DNS 返回冲突时行为不确定。
建议改为 `198.18.0.1/16`（RFC 2544 保留测试段，Clash 社区惯例）。

**Y3（P1）死规则：Telegram 规则被前面的同名规则遮蔽**
`clash-all-fallback-smart.yaml:459-460` 先把 `Telegram / Domain`、`Telegram / IP` 指向 `Telegram` 组，`:488-489` 又把同样两条指向 `国外`。mihomo 自上而下匹配，后两条永不命中——属于"看起来分流了、其实没生效"的典型。
建议删掉 488-489，或者把前面的目标改成 `国外`；同时建议在 CI 里加一条"同一 rule-set 不得出现在两处目标不同"的检查（本次已用脚本验证过，6 份文件里只有这一组）。

**Y4（P1）6 份 yaml 互相复制、能力已分叉**
顶层 section 存在实质差异（脚本比对结果）：

| 文件 | 缺 |
|---|---|
| `clash-all-fallback-smart.yaml` | sniffer、tcp-concurrent、unified-delay、geox-url、bind-address、keep-alive-* |
| `clash-all-fallback.yaml` | 同上 + external-ui* |
| `clash-all-noicon.yaml` | 同上 |
| `clash-all-smart.yaml` | 同上 |
| `clash-fallback-smart-std.yaml` | 同上 |
| `clash-fallback-std.yaml` | 仅缺 external-ui-url（**最完整**） |

即 `*-std` 系列有 sniffer/tcp-concurrent/unified-delay，`all-*` 系列完全没有——不是"风格差异"而是功能缺失。6 份里 proxy-providers 9/9/9/9/9/**10**、rule-providers 46/46/46/46/41/42，也各不相同。
建议：以 `clash-fallback-std.yaml` 为单一源，把"是否 fallback / 是否 smart / 是否带图标"做成三个开关，用脚本生成其余 5 份（或直接用 OpenClash 的 `yml_groups_set.sh` 侧配置）。在改成生成式之前，至少把 sniffer/tcp-concurrent/unified-delay 三段补进 `all-*`。

**Y5（P2）定义了但不用的 rule-provider**
`clash-all-fallback-smart.yaml`: `Twitter / Domain`；`clash-all-fallback.yaml`: `Copilot`、`Crunchyroll`、`Gemini`、`Nvidia`、`Reddit`；`clash-all-noicon.yaml`: 上述 + `Block / Domain`；`clash-all-smart.yaml`: `Copilot`、`Crunchyroll`、`Gemini`、`Reddit`。每个都是每 24 小时一次无意义下载 + 解析开销。

**Y6（P2）未知顶层键与自相矛盾的 IPv6**
6 份文件都有非 mihomo 字段的顶层键 `default:`（锚点容器）和 `rule-anchor:`（`clash-all-fallback-smart.yaml:197`、`:501`）。当前 mihomo 忽略未知键，但任何严格校验（`-t` 的不同实现、第三方面板导入）都可能报错。
更实际的问题：`dns.ipv6: true`（:128）与顶层 `ipv6: false`（:175，位置还写在"DNS 设置"区块内）并存，语义上"DNS 允许 AAAA，但全局 IPv6 关闭"，极易被误读为笔误。建议把 `ipv6` 移出 DNS 注释块、显式说明。

**Y7（P2）smart 组参数两套写法**
`clash-all-fallback-smart.yaml:260` `policy-priority: "香港:1.2;牛逼:0.8"`，而 `clash-fallback-smart-std.yaml` 用 `.*牛逼.*:0.8;.*(香港|HK).*:1.2`。前者按正则解释，"香港"只能匹配节点名里含该词的，而组名是 `香港-故转/香港-智选`——是否命中完全取决于机场命名，属于"必须实测"的隐式假设。建议统一成显式正则，并在 README 注明匹配对象是节点名而非组名。

**Y8（P2）按机场改 DNS 过滤**
`fake-ip-filter` 里混入 10 余家机场的订阅域名（`yaml/*.yaml:133-173`），改一次要同步 6 份文件。建议抽成 `proxy-providers` 的 `proxy: 直连` 已解决的场景，仅保留必要的 `+.lan`、`geosite:cn`。

**Y9（P3）换行符混乱**
6 份 yaml 中 5 份是 CRLF、`clash-all-noicon.yaml` 是 LF；`train/train.py`、`train/transform.go` 也是 CRLF。mihomo 能解析，但 `sed`/`awk`/`yq` 处理时 `\r` 会污染取值（如 `$NF` 带 `\r`），也让 `transform.go` 这类上游补丁文件的 diff 全是噪音。建议 `.gitattributes` 统一：`*.yaml text eol=lf`、`*.go text eol=lf`、`*.bat text eol=crlf`。

---

## 4. little：zashboard 配置

`zashboard/zashboard-20250417.json`，82 个键，317 KB，其中 3 个键占了 89%：

| 键 | 大小 | 实测内容 |
|---|---|---|
| `config/icon-reflect-list` | 237 KB | 102 条记录，但只有 **49 份唯一图标**；99/102 是 base64 `data:` 内联 SVG |
| `config/ipv6-map` | 43 KB | 按"机场节点全名"逐条记录 IPv6 开关 |
| `config/collapse-group-map` | 2.2 KB | 156 个键，其中 55 个是旧命名（`✨ AI`、`所有-自动`、`香港-自动`），与当前组名不匹配 |

**Z1（P1）导出文件带敏感信息**
`setup/api-list` 里是 `{"host":"192.168.3.1","port":"9090","password":"123456"}`——作者的明文密码与内网地址随配置一起分发。任何人导入这份配置都会把自己的面板指向该地址并沿用该口令。建议导出前清空 `setup/api-list`（或至少 `password` 置空）。

**Z2（P1）图标表 5 倍冗余**
102 条 → 49 份唯一 payload，重复的原样 base64 约 120 KB。同名的 `AI`/`✨ AI`、`Github`/`GitHub` 并存说明是按组名逐条粘贴。建议：图标改外链（OpenClash 本身就是把图标放在 `rule_provider` 目录），或抽成 `id → icon` 字典 + `name → id` 映射。

**Z3（P2）陈旧的状态映射**
`collapse-group-map` 共 156 个键，其中 55 个是旧版本命名（`✨ AI`、`所有-自动`、`香港-自动`、`🚀 节点选择`…），当前 yaml 用的是 `所有-智选`、`香港-故转`，这些键永远不会命中；`ipv6-map` 的键是具体机场节点名，对任何其他用户都无意义。建议发布前清空这两个用户态键，只保留主题/布局类配置。

**Z4（P3）`setup/active-uuid` 固定值**
同一 UUID 被所有导入者复用，多设备导入时面板会互相覆盖配置。建议同样清空。

---

## 5. 已直接修改的脚本（低风险，均已实测）

改动仅限 `little/train`，共 2 个文件。yaml / zashboard json **仍未改动**（依团队约定，这些需在设备或交叉编译环境验证后再落地）；OpenClash 的代码级修复见第 8 节。

### 5.1 `train/train.py`

| # | 改动 | 原因 |
|---|---|---|
| 1 | 删除 `import numpy as np` | 全文未使用 |
| 2 | 删除 `apply_feature_transforms()` 及 `STD/ROBUST_SCALER_FEATURES` 配置 | **训练/推理特征空间错位**（见下） |
| 3 | `main()` 返回 0/1，入口 `sys.exit(main())` | 原来失败也返回 0，`train.bat`/CI 无法判断 |
| 4 | `save_model()` 改返回 bool，失败不再吞异常 | 原来"保存失败"后仍打印"可进行生产环境部署" |
| 5 | 加载后校验：文件为空、缺 `weight` 列、清洗后 < `MIN_TRAIN_ROWS`(50) | 原来缺列会以 `KeyError` 崩在 `dropna`，报错不可读 |
| 6 | 步骤重编号（原 7 步 → 6 步） | 跟随 #2 |

**#2 的依据（本次实测）**
`transform.go:107-114` 只有在模型文件末尾找到 `[transforms]` 段才启用缩放；而脚本只调 `booster_.save_model()`，产物尾部就是 `end of parameters`（已用 `grep -c transforms Model.bin` 确认 = 0）。于是训练在缩放后的空间里学分裂阈值，运行时 `ApplyTransforms` 直接 return 原值 → **阈值与输入错位**。LightGBM 对单调缩放不敏感，所以正确做法就是去掉 Python 端缩放（若要保留，必须同时把 `[transforms]` 段写进模型，两边一致）。

用 600 行合成数据（21 特征，`random_state=42`）对比：

| 模型 | 输入 | R² |
|---|---|---|
| 改前产物 | 缩放后特征（训练时的空间） | 0.9840 |
| 改前产物 | 原始特征（**transform.go 实际喂的**） | **-0.5696** |
| 改后产物 | 原始特征 | 0.9846 |
| 改前 / 改后（test 集口径） | — | 0.9450 / 0.9478 |

失败路径也验证过：数据文件缺失、缺 `weight` 列均返回退出码 1。

### 5.2 `train/train.bat`

```bat
@echo off
python train.py
if errorlevel 1 (
    echo.
    echo [ERROR] Training failed, check the messages above.
    pause
    exit /b 1
)
pause
```
原来只有 `python train.py` + `pause`，训练失败也会"正常结束"。

---

## 6. 建议的落地顺序

**第一批（不动线上，纯仓库内）**
1. `train.py` / `train.bat` —— 已完成。
2. `.gitattributes` 统一换行符（Y9）。
3. zashboard 导出文件清理 `setup/api-list.password`、`collapse-group-map`、`ipv6-map`、`active-uuid`（Z1/Z3/Z4）。
4. 删除 yaml 中未使用的 rule-provider（Y5）、修掉 Telegram 死规则（Y3）——改完先跑 `mihomo -t` 再提交。
5. OpenClash SEC1：把 `echo '%s' | grep` 换成 `string.match`，脚本调用加 `%q` 与白名单。**需在设备上回归一遍订阅信息显示。**

**第二批（需设备验证）**
6. yaml 安全项：`secret`、`external-controller`、`dns.listen`、`fake-ip-range`（Y1/Y2）。
7. 以 `clash-fallback-std.yaml` 为源补齐 `all-*` 的 sniffer / tcp-concurrent / unified-delay（Y4）。
8. OpenClash `start_fail` 退出码、`kill_clash` 优雅退出、锁文件不自删、watchdog 不再吞 stderr（R1/R2/R4/R5）。**每项单独验证：起停、断电重启、并发两次订阅更新。**

**第三批（结构性重构，需交叉编译 + 真机）**
9. `set_firewall` 拆分 nft / iptables 双实现（S1）。
10. `yml_change.sh` 去位置参数，改为 `config_get`（S2）。
11. controller 按领域拆分（S5），Makefile 备份清单通配化（B1）。
12. yaml 六份生成式单源化（Y4 终态）。

---

## 7. 附：不建议在本轮做的事

- **不要**为了"看起来更规范"给 yaml 加 `proxy-groups` 里没有的组、或调整规则顺序——顺序即语义，任何重排都要拿真实流量验证。
- **不要**直接给 `train.py` 加命令行参数/配置文件来"提升可扩展性"：当前 `train.bat` + 固定文件名的工作流是作者的教学路径，加参数会破坏视频教程与用户既有习惯；把路径写成常量即可。
- **不要**把 OpenClash 的 `log.sh` 之类公共函数改成"更现代"的实现——它被 25 个脚本 source，行为差异会以极难定位的方式扩散。

---

## 8. 落地记录

| 批次 | 仓库 | commit | 内容 |
|---|---|---|---|
| 一 | little | `4e37199` | `train/train.py`、`train/train.bat` 的改动（见第 5 节）。该提交是会话初始化时的整仓快照提交，train 的两个文件在其中以新文件形式落地，工作区已无待提交差异 |
| 二 | OpenClash | `8acc090` | 命令注入修复 + 启动状态返回码（下表） |

### 8.1 8acc090 的改动清单

| 文件 | 位置 | 改动 |
|---|---|---|
| `luasrc/controller/openclash.lua` | 新增 helper | `shell_quote()`（单引号闭合转义 `'\''`）、`json_escape()` |
| 同上 | `core_download()` | `cdn_url` 先做 `^https?://` 白名单，再经 `shell_quote()` |
| 同上 | `download_rule()` | `filename` 经 `shell_quote()`；空值返回 0（对齐脚本"0=失败"约定） |
| 同上 | `action_update_config()` | `filename` 经 `shell_quote()` |
| 同上 | `dler_login()` | email/passwd/token 走 `json_escape()`；`sub_info[v]` 走 `shell_quote()` |
| 同上 | `sub_info_get()` | `sub_ua`/`sub_url` 经 `shell_quote()`；`subscription-userinfo` 行改为纯 Lua `string.match` 提取，删除 `echo '%s' \| grep` |
| 同上 | `action_switch_rule_mode()` | 增加 `rule/global/direct/script` 白名单，非法值与空值返回 400 |
| `luasrc/model/cbi/openclash/config-subscribe-edit.lua` | 模板列表 | 删除 `echo '%s' \| awk`，改 `l:match("^([^,]*)")`，并补 `io.open` 失败保护 |
| `root/etc/init.d/openclash` | `start_fail()` | `exit 0` → `exit 1`，失败信息写在 `stop` 之后（`stop_service` 会清空 start log） |
| 同上 | `start_service()` | 末尾由无条件 `echo "OpenClash Already Start!"` 改为：等最多 5 s 让 procd 拉起核心，按 `pidof clash` 输出成功/失败并 `return 0/1` |

### 8.2 验证方式

- `sh -n root/etc/init.d/openclash` 通过（busybox 兼容语法未破坏）。
- `controller/openclash.lua`、`config-subscribe-edit.lua` 经 luaparser AST 解析通过（`luasrc/openclash.lua` 的解析失败为改动前既有现象，与本次无关）。
- 在真实 Lua 运行时（Lua 5.5）跑过 helper 自测：
  - `shell_quote("/etc/openclash/config/my config.yaml")` → `'/etc/openclash/config/my config.yaml'`（正常值不变）；
  - `shell_quote("x';reboot;'")` → `'x'\'';reboot;'\'''`；并在 bash 里实测：旧写法会执行 `touch /tmp/pwned`，新写法只把它当字面量打印；
  - `json_escape('a"b\c\nd')` → `a\"b\\c d`；
  - 订阅头提取结果与旧 `grep` 逐字节一致（`upload=123456` / `expire=1900000000` 正确解析）；
  - 白名单对 `rule/global/direct/script` 放行，对 `rule"; reboot; #` 与 `nil` 拒绝。

### 8.3 仍需设备验证（本轮未验证）

1. 面板"下载规则""更新配置""切换运行模式"三条链路的功能回归（注入修复直接改了这三处）。
2. 订阅信息弹窗能否正常显示流量/到期时间（改动替换了取数实现）。
3. `/etc/init.d/openclash start` 在"配置缺失""核心缺失""正常启动"三种情况下的退出码与 LuCI 提示是否符合预期；尤其要确认 procd 异步拉起场景下 5 s 的等待是否足够（低端设备可观察是否误报失败）。
4. DLer 登录/添加订阅（`dler_login`）在真实账号下是否仍能成功写入 uci。

### 8.4 仍然只给建议、未改动的部分

- `yaml/*.yaml` 的 `fake-ip-range`、`secret`、`external-controller`、Telegram 死规则（Y1–Y3/Y6）。
- `zashboard/zashboard-20250417.json` 的敏感信息与冗余图标（Z1–Z4）。
- OpenClash 的结构性重构（S1/S2/S5）与 `kill_clash` 优雅退出、锁文件、watchdog（R2/R4/R5）。

---

## 9. 第二轮：注入面复扫与工具基线（2026-12-19）

### 9.1 提交

| 仓库 | commit | 内容 |
|---|---|---|
| OpenClash | `5681149` | 剩余注入面 + Lua 非法转义 + watchdog 判断失效 + 循环变量 |
| little | `31035ac` | `tools/check_yaml.py` 只读一致性检查脚本 |

### 9.2 本轮新发现并修复的真实缺陷

| 位置 | 问题 | 影响 |
|---|---|---|
| `luasrc/openclash.lua:280/283/286` | `grep -Eo 'inet [0-9\.]+'` 中 `\.` 是 **Lua 非法转义** | 该文件无法通过任何 Lua 编译器 → `require "luci.openclash"` 直接失败。改为 `\\.`，运行时字符串仍是 `[0-9\.]`，行为不变 |
| `openclash_watchdog.sh:299` | `[ -n "$(...)" "]"` 缺空格 | `[` 报 `missing ]`，返回 2 → **UPnP 排除分支永不执行**，且每轮 watchdog 打一行错误 |
| `controller:3011`、`config-subscribe-edit:117` | 给 `for` 控制变量赋值 | Lua 5.4+ 下编译失败（"assign to const variable"）。改为局部变量 |

已核实**不是**缺陷：`yml_proxys_set.sh:2088` 的 `${UCI_SET}rule_source="1"` 看似大小写笔误，实际 `rule_source` 是全局 `openclash.config` 的"启用第三方规则"开关（`config-overwrite.lua:349`、`openclash_rule.sh:138` 均按全局读取），保持原样。

### 9.3 剩余注入面（已修 / 未修）

本轮已修：`coreup`、`action_one_key_update`、`action_switch_dashboard`、PAC 的 `mkdir/chmod/find`、`config_file/backup_file` 的 `cp/mv/chmod/chown`、DLer 登录/签到日志（`info.msg`、`info.data.checkin` 来自远端 JSON）。

仍保留（低风险，未改，理由附后）：

| 位置 | 形态 | 未改原因 |
|---|---|---|
| `controller:427,917,948,999,1022,1095,1096,2511` | `-H "Authorization: Bearer %s"` 中的 `dase`（secret） | 值来自本机 uci，攻击者需先控制配置；改成 `-H %s` 是一次性 8 处机械替换，建议与下一次功能改动合并 |
| `controller:1112` | `cat /proc/%s/status` 的 pid | 来自 `pidof`，纯数字 |
| `rule-providers-settings.lua:112,169`、`rule-providers-manage.lua:53-60`、`game-rules-manage.lua:53,55` | `grep '...,%s$' /usr/share/openclash/res/*.list` | 值来自随包发布的静态清单，非外部输入 |
| `yml_rules_change.sh:20-21` | `eval "$cache_var=\"$(cat '$file')\""` | 变量名与文件路径均由脚本自身构造，`/tmp` 下缓存文件名不含引号 |
| `controller:3554` 起的 heredoc 脚本 | `dirname '%s'` | 同上，路径来自 uci 配置 |

### 9.4 shellcheck 基线（0.10.0，33 个 shell 文件）

| 时点 | 总数 | error | warning | info | style |
|---|---|---|---|---|---|
| 修复前 | 1326 | 102 | 502 | 425 | 297 |
| 修复后 | 1362 | 98 | 512 | 435 | 317 |

总数上升是因为 watchdog 的语法错误修好后，shellcheck 才继续分析该文件其余部分。error 级里 57 条 SC2281 + 39 条 SC2271 集中在 `yml_proxys_set.sh:2088-2100` 的 `${uci_set}xxx=...` 动态变量名写法，属有意的 hack，不是缺陷。

**CI 可行性**：可接入，但不建议一上来就全量 gate。推荐阶梯：
1. 先 gate `sh -n` / `bash -n` 语法（当前 100% 通过，零误报）；
2. 再对 **改动文件** 跑 `shellcheck --severity=error --exclude=SC2271,SC2281`；
3. 最后逐步消减 SC2086（318 条未加引号）后放开 `--severity=warning`。

### 9.5 luacheck 基线

本环境装不上 luacheck（无 root、无 luarocks，`codeload.github.com` 拉源码只返回 14 字节），**未取得 luacheck 数据，不做推测**。改用真实 Lua 编译器做等价基线：`load()` 全量编译 `luasrc/**/*.lua`，**改前 20/23 通过，改后 23/23 通过**。CI 里 `sudo apt install lua-check` 或 `luarocks install luacheck` 即可，但要先写 `.luacheckrc` 声明 `luci`、`nixio`、`fs` 等全局，否则 undefined global 会淹没输出。

### 9.6 set_firewall 拆分可行性

实测：单函数 **1540 行**，`nft` 245 处、`iptables` 135 处，内部只有 **3 个 `FW4` 判断**（不是两套完整并行的实现），引用 105 次全局配置变量（端口/`interface_name`/`en_mode` 等）。函数内已有清晰的注释分节：china ip route / lan_ac / wan ac / local / common ports / bypass gateway / intranet allowed / tcp / udp / router self proxy udp。

结论：**可行，但要分三步，且必须保持单进程**（用 `source` 拆文件，不能用子进程，否则 105 个全局变量要重新传参）。

- 第 1 步（零行为风险）：按注释分节原地抽成 `fw_nft_route()` / `fw_nat_ac()` / `fw_port_rules()` 等，1540 → 5~6 个 200~300 行函数，仍在一个文件里。
- 第 2 步：把 nft 与 iptables 两段各自移到 `firewall_nft.sh` / `firewall_ipt.sh`，公共取值抽成 `fw_common_*` getter。
- 第 3 步（不建议现在做）：规则表驱动化。

风险点：规则**顺序即语义**（ACL 与 bypass 的先后）；nft 与 iptables 需同步改（现在同函数内可见性好，拆开后容易漏改）；`} >/dev/null 2>&1` 会掩盖拆分引入的路径错误；验证必须对比拆分前后 `nft list ruleset` 与 `iptables-save` 的完整输出，覆盖 IPv4/IPv6、旁路由、mwan3 三类场景。
