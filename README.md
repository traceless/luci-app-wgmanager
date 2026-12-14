# luci-app-wgmanager

类似 wg-easy 的 WireGuard 服务端管理插件，原生 LuCI 实现，零额外常驻进程。

- 版本：1.0.0-r19
- 源码目录：`luci-app-wgmanager/`
- 编译产物：`bin/packages/<arch>/base/luci-app-wgmanager-1.0.0-r19.apk`（约 20KB）
- 菜单入口：网络 → WireGuard Manager
- 界面语言：简体中文 / English（跟随 LuCI 系统语言，不做繁体）
- 许可证：Apache-2.0

## 零、在固件源码树中引入

作为 feed 引入（推荐，便于跟随更新）：

```sh
echo 'src-git wgwebui https://github.com/traceless/wg-webui.git' >> feeds.conf.default
./scripts/feeds update wgwebui
./scripts/feeds install luci-app-wgmanager
```

或直接把 `luci-app-wgmanager/` 复制到固件源码树的 `package/` 下。

## 一、整体架构

```
浏览器
  └─ LuCI 页面 (overview.js, JS)
       └─ ubus (rpcd)
            └─ /usr/libexec/rpcd/luci.wgmanager  (shell 分发)
                 └─ /usr/share/wgmanager/wgmanager.uc  (业务逻辑)
                      ├─ uci 读写 /etc/config/network   (接口/peer)
                      ├─ uci 读写 /etc/config/wgmanager  (元数据/客户端私钥)
                      ├─ uci 读写 /etc/config/firewall   (放行规则/区域/转发)
                      ├─ wg genkey / genpsk / pubkey     (密钥)
                      ├─ wg show <if> dump               (运行状态)
                      └─ ifup / fw4 reload               (应用配置)
```

设计原则：

1. 不引入新守护进程，后端按需由 rpcd 拉起，空闲内存占用为 0。
2. 运行时配置写进 `/etc/config/network` 的标准 `proto wireguard`，与官方 `luci-proto-wireguard` 页面共存、互不冲突。
3. 密钥与元数据单独存 `/etc/config/wgmanager`，随 sysupgrade 一起备份。

## 二、已实现功能

### 服务器

| 功能 | 说明 |
|---|---|
| 多实例管理 | 支持 `wg0`/`wg1`… 多个 WireGuard 实例，页面顶部下拉切换管理对象 |
| 新建实例 | 输入实例名即可创建，自动分配未占用的 `10.x.0.1/24` 网段与递增端口 |
| 删除实例 | 二次确认后一次性清理接口、全部客户端（含私钥）、防火墙段与 NAT 规则 |
| 启用/停用 | 对应接口 `disabled` |
| 监听端口 | UDP，默认 51820 |
| 隧道地址 | CIDR 格式，默认 `10.8.0.1/24`，校验网段合法性 |
| IPv6 隧道地址 | 可选，`/64` 前缀（如 `fd00:8::1/64`）；填写后客户端同时分配 `fd00:8::x/128` |
| 客户端 DNS | 下发到客户端配置，可留空 |
| 公网地址 | 客户端 Endpoint 使用，可填 IPv4、IPv6 或 DDNS 域名；IPv6 自动加方括号；留空取 WAN 的 IPv4，没有则取 WAN 的 IPv6 |
| MTU | 可选，576–1500 |
| NAT | 开启后客户端可经本机访问互联网（zone masq） |
| 服务端公钥 | 状态区展示，支持一键复制 |
| 配置备份 / 恢复 | 按实例导出服务器与全部客户端（含私钥）为一份 JSON，可一键恢复到当前实例 |

首次保存时自动完成：创建对应接口、生成服务器私钥、放行 UDP 端口、创建 `wgmanager_<实例>` 防火墙区域与 wg→wan、wg→lan 转发。

### 客户端

| 功能 | 说明 |
|---|---|
| 添加 | 自动生成密钥对 + 预共享密钥，自动分配隧道地址（2–254） |
| 启用/禁用 | 保留配置，只切换 `disabled` |
| 删除 | 同时清理运行时 peer 与私钥记录 |
| 二维码 | 前端 `uqr` 渲染 SVG，手机 WireGuard App 扫码即用 |
| 配置导出 | 弹窗显示完整 `.conf` 文本，提供「复制配置」与「下载 .conf」 |
| 配置导入 | 粘贴客户端 `.conf`，自动解析私钥/地址/DNS/AllowedIPs 并创建 peer |
| 客户端编辑 | 修改名称、客户端 `AllowedIPs`（全局 / 仅隧道 / 内网+隧道 / 自定义）、单独 DNS |
| 到期时间 | 按日期设置，到期后自动禁用（cron 每 5 分钟检查一次） |

### 状态

| 字段 | 来源 |
|---|---|
| 在线/离线 | 最近握手时间 180 秒内视为在线 |
| 最近握手 | `wg show dump` 第 5 列 |
| 接收/发送 | `wg show dump` 第 6、7 列，前端做单位换算 |
| 自动刷新 | 前端每 15 秒轮询一次状态，无需手动刷新页面 |
| 分流 | 展示每个客户端的 `AllowedIPs`，多网段换行显示 |
| 到期 | 显示在「最近握手」列内（`到期：YYYY-MM-DD`），已过期标红 |

## 三、依赖

| 依赖 | 用途 |
|---|---|
| `luci-base` | LuCI 框架 |
| `luci-lib-uqr` | 客户端配置二维码渲染 |
| `wireguard-tools` | `wg genkey`/`genpsk`/`pubkey`/`show` |
| `kmod-wireguard` | 内核 WireGuard 模块 |
| `ucode` + `ucode-mod-fs` + `ucode-mod-uci` | 后端脚本、进程调用、UCI 读写 |

额外隐式依赖（系统已有）：`rpcd`、`firewall4`/`nftables`、`ubus`、`netifd`。

## 四、配置文件与数据结构

### /etc/config/network

```
config interface 'wg0'
	option proto 'wireguard'
	option private_key '...'
	option listen_port '51820'
	list addresses '10.8.0.1/24'
	list addresses 'fd00:8::1/64'

config wireguard_wg0
	option description 'phone'
	option public_key '...'
	option preshared_key '...'
	list allowed_ips '10.8.0.2/32'
	option route_allowed_ips '0'
	option persistent_keepalive '25'
```

### /etc/config/wgmanager

```
config server 'server'          # wg0 沿用旧段名，其余实例为 server_<实例>
	option interface 'wg0'
	option dns '1.1.1.1'
	option endpoint 'example.com'
	option nat '1'

config client 'c_xxxxxxxx'
	option interface 'wg0'
	option name 'phone'
	option public_key '...'
	option private_key '...'
	option preshared_key '...'
	option address '10.8.0.2'
	option address6 'fd00:8::2'
	option expires '1798732799'
```

`server` 段用 `interface` 字段关联具体接口，`client` 段的 `interface` 字段用于区分实例；r12 及更早写入的客户端没有该字段，按任意实例通配（公钥本身唯一）。

防火墙按实例生成独立段名：`wgmanager_rule_<实例>`、`wgmanager_zone_<实例>`（zone 名 `wgmanager_<实例>`）、`wgmanager_fwd_wan_<实例>`、`wgmanager_fwd_lan_<实例>`；NAT 规则写入 `/etc/nftables.d/90-wgmanager-<实例>.nft`，链名 `wgmanager_snat_<实例>`。旧版固定段名（`wgmanager_rule` 等）与旧 SNAT 文件在首次保存 `wg0` 时自动清理。

私钥只存在服务器端配置里，用于重新导出客户端配置；文件权限为 root 只读。

## 五、RPC 接口

| 方法 | 参数 | 说明 |
|---|---|---|
| `list_instances` | 无 | 列出所有 WireGuard 实例（地址、端口、客户端数、运行状态） |
| `create_instance` | `name` | 新建实例，自动分配网段与端口 |
| `delete_instance` | `iface` | 删除实例及其客户端、防火墙段、NAT 规则 |
| `status` | `iface` | 服务器运行状态 + 客户端列表（握手、流量） |
| `get_config` | `iface` | 读取服务器设置 |
| `save_server` | `data`（含 `iface`） | 保存服务器设置并应用 |
| `add_client` | `iface`、`name` | 新建客户端，返回配置文本 |
| `del_client` | `iface`、`pubkey` | 删除客户端 |
| `toggle_client` | `iface`、`pubkey`、`disabled` | 启用/禁用客户端 |
| `update_client` | `iface`、`pubkey`、`name`、`allowed_ips`、`dns`、`expires` | 编辑客户端名称/分流/DNS/到期时间 |
| `import_client` | `iface`、`config`、`name` | 从 `.conf` 文本导入客户端 |
| `export_client` | `iface`、`pubkey` | 返回客户端 `.conf` 文本 |
| `export_backup` | `iface` | 导出该实例服务器与全部客户端配置（含私钥） |
| `import_backup` | `iface`、`data` | 从 JSON 备份恢复到该实例，覆盖该实例现有客户端 |
| `enforce_expiry` | `iface`（可省略） | 禁用已到期客户端，省略则遍历全部实例，供 cron 调用 |

`iface` 均可省略：省略时回退到旧行为（优先 `wg0`，否则取第一个 WireGuard 接口），保证旧调用方式与 r12 及更早的数据兼容。

调试命令：

```sh
ubus call luci.wgmanager list_instances
ubus call luci.wgmanager status '{"iface":"wg0"}'
ubus call luci.wgmanager get_config '{"iface":"wg1"}'
ubus -v list luci.wgmanager
```

## 六、安装与使用

方式一：整包刷机（已加入 `.config`，随固件一起安装）

方式二：单独安装 apk

```sh
scp luci-app-wgmanager-1.0.0-r19.apk root@<设备IP>:/tmp/
ssh root@<设备IP> 'apk add --allow-untrusted /tmp/luci-app-wgmanager-1.0.0-r19.apk'
```

使用流程：

1. 打开「网络 → WireGuard 管理」
2. 填写监听端口、隧道地址、DNS、公网地址，按需开 NAT，保存并应用
3. 输入客户端名称点「添加」，扫码或点「下载 .conf」保存配置到手机/电脑
4. 需要分流时点客户端行的「编辑」，设置该客户端的 `AllowedIPs` 与 DNS
5. 已有配置可用「导入配置」粘贴 `.conf` 直接纳管
6. 页面每 15 秒自动刷新，握手时间与流量会自行更新

## 七、已知限制

- 分流目前是“客户端级”的：每个客户端可单独设置 `AllowedIPs` 与 `DNS`，但不支持按域名/应用分流
- 分流目前只处理 IPv4：客户端 `AllowedIPs` 支持 v6 写法但不做预设，隧道内 IPv6 仅用于直连访问隧道内地址
- 已存在的客户端不会自动补发 IPv6 地址（地址在新增/导入时分配），需要时删除重建或重新导入
- 无流量曲线，仅显示累计收发字节
- 公网地址需手动填写；DDNS 场景需自己保持域名解析更新
- 界面为简/英双语，按 LuCI 系统语言切换；系统语言为繁体时显示简体
- 英文界面下，后端（`wgmanager.uc`）返回的错误提示仍是中文；菜单项名称固定为 `WireGuard Manager`，不随语言变化

## 八、后续开发计划

### P1（体验完善）

1. ~~客户端详情编辑：改名、改分流网段（`AllowedIPs` 自定义）、改 DNS~~（r5 已完成）
2. ~~服务器配置备份/恢复（导出整份 `network`/`wgmanager` 相关配置并支持回填；单客户端 `.conf` 导入已在 r6 完成）~~（r8 已完成）
3. ~~二维码弹窗增加下载 `.conf` 文件~~（r5 已完成）
4. ~~服务端公钥展示与复制~~（r7 已完成）
5. ~~页面自动刷新（15 秒轮询）~~（r5 已完成）

### P2（功能增强）

1. ~~支持多 WireGuard 实例（wg0/wg1…），可切换管理对象~~（r13 已完成）
2. ~~IPv6 隧道地址与双栈客户端~~（r17 已完成隧道内 IPv6 与 IPv6 接入；v6 分流未做）
3. ~~客户端到期时间，到期自动禁用~~（r9 已完成）

### P3（可选）

1. **待开发**：客户端「允许访问内网」开关 —— 按客户端设置 `route_allowed_ips` 与防火墙联动，只放行该客户端到 LAN 的流量（当前需手动改该客户端的 `AllowedIPs`）
2. 服务器多端口/多协议共存（WireGuard + AmneziaWG）—— **已评估，暂不做**：多端口需为同一实例额外开 nftables DNAT 入口（可行、零新依赖）；多协议需 `kmod-amneziawg` + `amneziawg-tools` + `luci-proto-amneziawg`，属第三方内核模块依赖，需随内核版本自行维护编译，暂不引入
3. ~~简繁英多语言（po 化，改为 `luci-i18n-wgmanager-*` 分包）~~（r18 已完成简英双语，前端内置字典，不做繁体）
4. ~~单元测试脚本（ucode 纯函数拆分 + host 侧测试）~~（r19 已完成）
5. 服务端到客户端侧子网的路由（site-to-site）—— **已评估，暂缓**：需为每个客户端增加「客户端侧子网」，合并进服务端 peer 的 `allowed_ips` 并加路由，同时补 LAN→wg 转发；客户端侧仍需自行配置转发与 `AllowedIPs`，且存在多客户端子网重叠导致路由冲突的风险

## 九、开发注意事项

- apk 包管理器要求版本号不带连字符，`PKG_VERSION` 只用数字和点
- 修改 feed 内文件会在 `scripts/feeds update` 时被覆盖；本仓库作为 feed 引入后，`feeds/wgwebui/` 下的内容同样会被覆盖，改动应回到本仓库提交
- ucode 后端改动后需 `/etc/init.d/rpcd reload` 才会生效
- 纯函数在 `luci-app-wgmanager/root/usr/share/wgmanager/wgmanager_lib.uc`（不依赖 uci / 文件系统 / 外部命令），单元测试在 `tests/test_lib.uc`
- 跑测试：`staging_dir/hostpkg/bin/ucode package/luci-app-wgmanager/tests/test_lib.uc`（host 侧，测试文件不随包安装）
- 前端改动后需清 LuCI 缓存（删除 `/tmp/luci-indexcache.*`）或强刷浏览器

## 十、变更记录

### 1.0.0-r19（纯函数拆分与单元测试）

- 把不依赖 uci / 文件系统 / 外部命令的纯函数抽到 `/usr/share/wgmanager/wgmanager_lib.uc`，`wgmanager.uc` 通过 `import` 引用
- 新增 `tests/test_lib.uc`：62 条用例，覆盖 CIDR 校验、IPv6 展开与取前缀、AllowedIPs 校验、客户端 `.conf` 解析、地址/网段/端口自动分配
- 重构（便于测试）：`ip_used(c, iface, ip)` → `ip_used(peers, ip)`；`next_free_subnet(c)` / `next_free_port(c)` 改为接收实例列表
- 实测：host 侧 `62 项通过，0 项失败`；设备上装 r19 后 `list_instances`/`status`/`get_config`/`add_client`/`del_client` 均正常
- 测试文件不随包安装；运行方式见「开发注意事项」

### 1.0.0-r18（简英双语）

- 前端全部界面文案支持简体中文 / English，按 LuCI 系统语言（`L.env.lang` 以 `en` 开头视为英文）自动切换
- 实现方式为前端内置字典 `T('中文', 'English')`，不引入 `po`/`.lmo` 分包，保持单包安装
- 覆盖范围：标题、实例下拉、服务器设置全部标签与说明、客户端表格表头、状态文案、二维码/编辑/导入/备份恢复弹窗、确认框与通知提示
- 菜单项标题固定为 `WireGuard Manager`，兼容中英文界面
- 未做繁体：系统语言为繁体中文时按简体显示
- 后端 `wgmanager.uc` 的错误提示未做翻译，英文界面下仍显示中文

### 1.0.0-r17（IPv6 隧道与接入）

- 服务器设置新增「IPv6 隧道地址」：可选、`/64` 前缀，留空即纯 IPv4 隧道
- 客户端新增/导入时同时分配 IPv6 地址（`allowed_ips` 增加 `/128`），导出配置为 `Address = 10.8.0.2/32, fd00:8::2/128`
- NAT 规则增加 `ip6 saddr <隧道 v6 段> ... masquerade`，与 v4 规则同文件
- 接入方式支持 IPv6：Endpoint 可填 IPv6（自动加方括号），留空时先取 WAN IPv4，没有则取 WAN IPv6（`wan6`/`wan` 的全局地址，忽略 `fe80::`）
- `get_config` 增加 `address6`、`subnet`、`subnet6`；`status`/`list_instances` 增加 `address6`，客户端列表「地址」列双栈换行显示
- 客户端分流仍只做 IPv4，预设按钮只生成 v4 网段
- 备份/恢复包含 `address6`，旧备份（无该字段）按纯 IPv4 恢复

### 1.0.0-r14（删除实例）

- 页面「管理实例」新增「删除实例」按钮，二次确认后删除当前实例
- 新增 `delete_instance`：清理接口、该实例全部客户端（含私钥记录）、防火墙段与 NAT 规则文件，并 `ifdown` + 网络重载 + `fw4 reload`
- 与其他实例完全隔离：删除只影响目标实例，其余实例的客户端与规则不变

### 1.0.0-r13（多实例支持）

- 新增多实例：页面顶部下拉切换管理对象，可管理 `wg0`/`wg1`… 任意 WireGuard 接口
- 新增「新建实例」：输入实例名后自动生成密钥、分配未占用的 `10.x.0.1/24` 网段与递增端口
- 所有 RPC 增加可选 `iface` 参数；新增 `list_instances`、`create_instance`
- 防火墙按实例独立建段：`wgmanager_rule_<实例>`、zone `wgmanager_<实例>`、转发 `wgmanager_fwd_*_<实例>`
- NAT 规则按实例独立文件 `/etc/nftables.d/90-wgmanager-<实例>.nft`，链名 `wgmanager_snat_<实例>`
- 备份/恢复改为按当前实例维度，恢复不再影响其他实例
- 到期检查遍历全部实例（cron 无需改动）
- 兼容 r12 数据：旧 `server` 段按 `interface` 字段匹配，旧固定防火墙段名与旧 SNAT 文件在保存 `wg0` 时自动迁移

### 1.0.0-r12（列表布局调整）

- 「分流」列多个网段改为换行显示
- 去掉「DNS」列
- 去掉「到期」列，到期日期合并到「最近握手」列内换行显示（`到期：YYYY-MM-DD`），已过期标红

### 1.0.0-r11（时间格式统一）

- 调整：最近握手时间改为按天显示（`YYYY-MM-DD`），与到期时间格式一致；无握手时仍显示“从未”

### 1.0.0-r10（交互修复）

- 修复：编辑客户端保存后不再自动弹出二维码弹窗，只提示“已更新客户端配置”并刷新列表
- 修复：二维码弹窗按 ESC 会触发下载。原因是 LuCI 的 `cancelModal()` 在 ESC 时点击 `.right` 里的第一个按钮，而「下载 .conf」当时是 `<a download>` 且排在最前；改为普通按钮（点击时才动态创建临时 `<a>`），并把「关闭」移到第一位

### 1.0.0-r9（客户端到期时间）

- 新增客户端级 `expires`（Unix 时间戳）：编辑弹窗里按日期选择，留空表示永久有效
- 到期后自动禁用：新增 `enforce_expiry` RPC，由 `/usr/share/wgmanager/expire.sh` + cron 每 5 分钟调用一次，检测到过期就把 peer 置为 `disabled` 并 `ifup`
- 安装时自动向 `/etc/crontabs/root` 追加该任务（幂等），卸载时自动移除
- 保存已过期的日期会立即禁用该客户端
- 列表新增「到期」列，已过期标红；备份/恢复会保留 `expires`
- 计划调整：不再做流量配额、流量曲线与 DDNS 联动

### 1.0.0-r8（配置备份与恢复）

- 新增 `export_backup` / `import_backup`：把服务器设置、服务器私钥、全部客户端（私钥/PSK/分流/DNS/禁用状态）导出为一份 JSON，可整体恢复
- 恢复会覆盖现有服务器与客户端，并按恢复内容重建防火墙规则、NAT masquerade 与接口
- 前端：服务器设置区新增「备份配置」（下载 `wgmanager-backup-<时间>.json`）与「恢复配置」（粘贴 JSON 或选择文件，恢复后自动刷新）
- 重构：防火墙写入逻辑抽为 `apply_firewall()`，`save_server` 与恢复共用
- 提示：备份文件含私钥，导出时页面会明确提醒妥善保管

### 1.0.0-r7（界面收尾）

- 新增：服务器状态区展示服务端公钥，支持一键复制
- 新增：客户端列表增加「分流」「DNS」两列，直接看到每个客户端的 `AllowedIPs` 与 DNS
- 新增：客户端配置弹窗增加「复制配置」按钮
- 复制实现做了降级：HTTPS/localhost 下用 `navigator.clipboard`，局域网 HTTP 下回退 `document.execCommand('copy')`，失败时提示手动选择

### 1.0.0-r6（配置导入）

- 新增 `import_client`：粘贴客户端 `.conf` 文本即可导入，复用原 PrivateKey/PresharedKey/Address
- 导入逻辑：解析 `[Interface]`/`[Peer]` 段，校验密钥格式与公钥是否重复；配置里的 `Address` 若落在隧道子网且未被占用则沿用，否则自动分配；`AllowedIPs`/`DNS` 写入元数据作为该客户端的分流设置
- 修复：ucode 正则字符类中 `[^\n\r]` 被解释为“排除字母 n 和 r”，导致密钥只匹配到前几个字符、误报“PrivateKey 无效”；改为按行查找 `key = value` 解析
- 实测：导入后地址 `10.8.0.9`、`AllowedIPs = 192.168.5.0/24,10.8.0.0/24`、`DNS = 223.5.5.5` 均正确落盘与导出

### 1.0.0-r5（客户端编辑与分流、下载配置、自动刷新）

- 新增 `update_client`：编辑客户端名称、客户端级 `AllowedIPs`（分流）、客户端级 `DNS`，保存后即时返回新配置，无需重启接口
- 新增客户端级元数据字段 `client_allowed_ips` / `client_dns`，导出时优先于全局 DNS 与 `0.0.0.0/0`
- 前端：客户端行增加「编辑」按钮，弹窗内提供「全局代理 / 仅隧道网段 / 内网+隧道」预设
- 前端：二维码弹窗增加「下载 .conf」按钮（`data:` URL，浏览器直接保存）
- 前端：`poll.add(..., 15)` 每 15 秒自动刷新状态与客户端列表，握手/流量/在线状态实时更新

### 1.0.0-r4（旁路由上网修复）

- 问题：客户端能连上但无法上网。原因是设备作旁路由时，客户端流量源地址为 `10.8.0.x`，直接发往上游网关（`192.168.5.1`），上游无回程路由
- 修复：勾选 NAT 时，额外生成 `/etc/nftables.d/90-wgmanager.nft`，在 postrouting 对隧道网段做 masquerade（`oifname != wg0`），覆盖旁路由与普通路由两种场景；取消 NAT 或停用服务时自动删除该文件
- 验证：`nft list ruleset` 可见 `chain wgmanager_snat` 与 masquerade 规则

### 1.0.0-r3（前端修复）

- 修复：`rpc.declare` 的 `expect` 参数会只保留指定字段，`status` 声明了 `expect: { peers: [] }` 导致前端拿到的是数组而不是完整状态对象，表现为“服务器状态显示未启用、客户端列表为空”
- 改进：服务器状态行改为动态节点，保存/刷新时同步更新，不再需要整页刷新
- 改进：状态获取失败时弹出错误通知，便于定位

### 1.0.0-r2（设备实测通过）

- 修复：ucode 不存在 `string()` 函数，`save_server` 调用即崩溃（改用字符串拼接）
- 修复：`/etc/config/wgmanager` 不存在时 UCI 写入静默失败，导致客户端私钥与服务器元数据丢失、无法导出配置；现在后端会自动创建该文件，包内也随带一份
- 改进：未填写公网地址且 WAN 无 IPv4 时，Endpoint 回退到 LAN IP，便于内网先验证
- 实测通过的方法：`status`、`get_config`、`save_server`、`add_client`、`del_client`、`toggle_client`、`export_client`
- 实测结果：`wg0` 正常建立、UDP 51820 监听、peer 正确下发、启停与导出正常

### 实测记录（2026-12-14，CMCC XR30 NAND）

- 服务器：`wg0` 建立，`10.8.0.1/24`，UDP 51820 监听，nft 放行规则与 `wgmanager` 区域生效
- 客户端：3 个客户端密钥与内核 peer 一致（私钥推导公钥比对通过），地址 10.8.0.2–4 无冲突
- 握手：`diag2` 客户端实际连入，`latest handshake: 48 seconds ago`，`transfer: 7.52 KiB received, 2.23 KiB sent`，数据面正常
- 环境注意：设备 WAN 未获取 IPv4，外网访问需在上级路由把 UDP 51820 转发到本机

### 多实例实测（r13，同设备）

- `create_instance wg1` → 自动分配 `10.9.0.1/24`、端口 51821，`wg show interfaces` 同时出现 `wg0 wg1`
- `wg1` 独立新增客户端后，`wg0` 的 3 个客户端与备份内容不受影响（列表、peer 数、`export_backup` 均正确）
- 按实例恢复：向 `wg1` 恢复空客户端备份后，`wg0` 的 3 条客户端私钥记录保持不变
- 防火墙迁移：保存 `wg0` 后旧段 `wgmanager_rule`/`wgmanager_zone` 等被清理，替换为 `*_wg0`；`/etc/nftables.d/90-wgmanager.nft` 变为 `90-wgmanager-wg0.nft`，`fw4 check` 通过
- 调试完成后已删除测试实例 `wg1`，设备回到单 `wg0` 状态

### 删除实例实测（r14，同设备）

- `delete_instance wg2`：`network`/`wgmanager`/`firewall` 中 `wg2` 相关残留均为 0，`/etc/nftables.d/90-wgmanager-wg2.nft` 已删除，`wg show interfaces` 不再出现 `wg2`
- 同批次创建的 `wg3` 删除后同样无残留，`wg0` 的客户端与规则不受影响
- 异常入参：删除不存在的实例返回「实例 wg9 不存在」，非法名字返回「实例名无效」

### IPv6 实测（r15–r17，同设备）

- 保存 `fd00:8::1/64` 后 `uci get network.wg0.addresses` 为 `10.8.0.1/24 fd00:8::1/64`，接口出现 `inet6 fd00:8::1/64`
- NAT 文件新增 `ip6 saddr fd00:8:0:0::/64 oifname != "wg0" masquerade`，`fw4 check` 通过
- 临时实例测试：Endpoint 填 `2408:8207:1234:5678::1` 时客户端配置为 `Endpoint = [2408:8207:1234:5678::1]:51899`
- 客户端双栈地址：`Address = 10.99.0.2/32, fd00:99::2/128`（隧道 v6 地址按压缩写法生成）
- 本机 WAN 的 `wan6` 处于 `up: false`（无上游 IPv6），自动取 WAN IPv6 的分支无法在设备上实测

