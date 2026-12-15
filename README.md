# luci-app-wgmanager

类似 wg-easy 的 WireGuard 服务端管理插件，原生 LuCI 实现，零额外常驻进程。

- 版本：1.1.0-r4
- 源码目录：`luci-app-wgmanager/`
- 编译产物：`bin/packages/<arch>/base/luci-app-wgmanager-1.1.0-r4.apk`（约 32KB）；23.05/24.10 源码树内编译得到 `luci-app-wgmanager_1.1.0-r4_all.ipk`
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
                 └─ /usr/share/wgmanager/       (ucode，按职责分层，单向依赖)
                      ├─ wgmanager.uc         入口：读取方法名与参数，分发到下列模块
                      ├─ wgmanager_rpc.uc     传输层：respond/fail、参数解析、版本读取
                      ├─ wgmanager_server.uc  服务器与实例：状态、设置、多实例增删
                      ├─ wgmanager_client.uc  客户端：增删改、启停、导入导出、到期检查
                      ├─ wgmanager_backup.uc  备份恢复：整实例导出、校验后恢复
                      ├─ wgmanager_check.uc   配置自检与修复（check_config / repair_config）
                      ├─ wgmanager_fw.uc      防火墙段与 nftables（区域、转发、NAT、隔离链）
                      ├─ wgmanager_store.uc   uci 读写、实例/peer/密钥元数据、网段判断
                      └─ wgmanager_lib.uc     纯函数（无 uci/文件系统依赖，可 host 侧单测）
```

依赖方向固定为 `入口 → 业务(server/client/backup/check) → fw/store → lib`，`rpc` 只被业务导入，不反向引用；`WG_IFACE`/`NET`/`META`/`FW`/`DEFAULT_*` 常量只在 store 定义一次，其他模块统一 import。

后端实际操作：

| 操作 | 位置 |
|---|---|
| uci 读写 `/etc/config/network`（接口/peer）、`/etc/config/wgmanager`（元数据/私钥）、`/etc/config/firewall` | store / fw |
| `wg genkey` / `genpsk` / `pubkey` | store |
| `wg show <if> dump`（运行状态与自检） | 主文件 / check |
| `ifup` / `fw4 reload` | 主文件 |

设计原则：

1. 不引入新守护进程，后端按需由 rpcd 拉起，空闲内存占用为 0。
2. 运行时配置写进 `/etc/config/network` 的标准 `proto wireguard`，与官方 `luci-proto-wireguard` 页面共存、互不冲突。
3. 密钥与元数据单独存 `/etc/config/wgmanager`，随 sysupgrade 一起备份。

## 二、已实现功能

### 服务器

| 功能 | 说明 |
|---|---|
| 多实例管理 | 支持 `wg0`/`wg1`… 多个 WireGuard 实例，页面顶部下拉切换管理对象 |
| 新建实例 | 输入实例名即可创建，自动分配未占用的 `10.x.0.1/24` 网段（避让已有实例与 LAN）与递增端口，同时建好防火墙区域、放行规则与转发 |
| 删除实例 | 二次确认后一次性清理接口、全部客户端（含私钥）、防火墙段与 NAT 规则 |
| 启用/停用 | 对应接口 `disabled` |
| 监听端口 | UDP，默认 51820 |
| 隧道地址 | CIDR 格式，默认 `10.8.0.1/24`；目前仅支持 `/24`（客户端地址池按 /24 计算），已有客户端时不允许修改网段 |
| IPv6 隧道地址 | 可选，`/64` 前缀（如 `fd00:8::1/64`）；填写后客户端同时分配 `fd00:8::x/128` |
| 客户端 DNS | 下发到客户端配置，可留空 |
| 公网地址 | 客户端 Endpoint 使用，可填 IPv4、IPv6 或 DDNS 域名；IPv6 自动加方括号；留空取 WAN 的 IPv4，没有则取 WAN 的 IPv6 |
| MTU | 可选，576–1500 |
| NAT | 开启后客户端可经本机访问互联网（对隧道网段做 masquerade，仅作用于出非 wg 接口的流量） |
| 允许访问路由器 | 默认关闭。关闭时 zone `input` 为 `REJECT`，客户端不能访问 LuCI/SSH 等路由器服务；把隧道地址当客户端 DNS 时需开启 |
| 客户端隔离 | 默认关闭。开启后生成 `wgmanager_isolate_<实例>` 链阻断客户端互访（含彼此声明的对端网段），已建立的连接保留 |
| 服务端公钥 | 状态区只显示前 10 个字符（悬停看完整值），「复制」复制完整公钥 |
| 配置备份 / 恢复 | 按实例导出服务器与全部客户端（含私钥）为一份 JSON，可一键恢复到当前实例 |
| 配置自检 / 一键修复 | 页面加载时检查接口运行态、防火墙段（含 UDP 规则 `src`/`proto`、接口是否被其他 zone 引用）、NAT/隔离链、跨实例网段重叠、路由与客户端元数据；发现问题在顶部提示，托管项可一键修复，共用项只报差异 |

首次保存时自动完成：创建对应接口、生成服务器私钥、放行 UDP 端口、创建 `wgmanager_<实例>` 防火墙区域与 wg→wan、wg→lan、lan→wg 转发。

### 客户端

| 功能 | 说明 |
|---|---|
| 添加 | 点击筛选行右侧的「添加客户端」按钮，弹出与编辑一致的完整表单（名称、分流、DNS、客户端侧子网、到期时间），自动生成密钥对 + 预共享密钥并分配隧道地址（2–254），保存后弹出二维码 |
| 启用/禁用 | 保留配置，只切换 `disabled` |
| 删除 | 同时清理运行时 peer 与私钥记录 |
| 二维码 | 前端 `uqr` 渲染 SVG，手机 WireGuard App 扫码即用 |
| 配置导出 | 弹窗显示完整 `.conf` 文本，提供「复制配置」与「下载 .conf」 |
| 数据源 | 隧道地址与名称以 `network` 中的 peer 为准（`allowed_ips` / `description`），元数据仅作兜底；手工在 LuCI 修改后按实际值显示 |
| 列表分页与过滤 | 默认每页 10 条（可选 10/20/50/100），按名称、隧道地址、分流与对端网段即时过滤；顺序为客户端创建顺序 |
| 配置导入 | 粘贴客户端 `.conf`，自动解析私钥/地址/DNS/AllowedIPs 并创建 peer；配置里的隧道地址（IPv4 需在网段内且未占用、IPv6 需前缀一致且未占用）优先沿用，否则重新分配 |
| 客户端编辑 | 修改名称、客户端 `AllowedIPs`（全局 / 仅隧道 / 内网+隧道 / 自定义）、单独 DNS |
| 客户端侧子网（site-to-site） | 为单个客户端声明对端路由器后面的网段（逗号分隔，v4/v6 均可），写入 peer 的 `allowed_ips` 并自动建路由，本机 LAN 可直接访问；对端路由器需自行开启转发 |
| 到期时间 | 按日期设置，到期后自动禁用（cron 每 5 分钟检查一次） |

### 状态

| 字段 | 来源 |
|---|---|
| 在线/离线 | 最近握手时间 180 秒内视为在线 |
| 最近握手 | `wg show dump` 第 5 列 |
| 接收/发送 | `wg show dump` 第 6、7 列，前端做单位换算 |
| 自动刷新 | 前端每 15 秒轮询一次状态，无需手动刷新页面 |
| 分流 | 展示每个客户端的 `AllowedIPs`，多网段换行显示；有对端网段时下方追加「对端网段」 |
| 到期 | 显示在「最近握手」列内（`到期：YYYY-MM-DD`），已过期标红 |
| 插件版本 | 页面标题右侧小号灰字（`v1.1.0-r2`），取自 `/usr/share/wgmanager/version`（打包时写入），与「当前状态」行分开显示 |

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
	list allowed_ips '192.168.10.0/24'
	option route_allowed_ips '1'
	option persistent_keepalive '25'
```

`allowed_ips` 第一条是客户端隧道地址，其余为客户声明的对端网段；`route_allowed_ips '1'` 让 netifd 按 `allowed_ips` 自动建立到对端网段的路由（r20 起新写入的 peer 都是 `1`，旧 peer 在编辑保存后升级）。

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

防火墙按实例生成独立段名：`wgmanager_rule_<实例>`、`wgmanager_zone_<实例>`（zone 名 `wgmanager_<实例>`，`input` 由「允许访问路由器」决定 ACCEPT/REJECT，不启用 `masq`）、`wgmanager_fwd_wan_<实例>`、`wgmanager_fwd_lan_<实例>`、`wgmanager_fwd_lan2wg_<实例>`（LAN→wg，启用时总是创建，供 site-to-site 使用）；NAT 与客户端隔离写入 `/etc/nftables.d/90-wgmanager-<实例>.nft`，链名分别为 `wgmanager_snat_<实例>` 与 `wgmanager_isolate_<实例>`（只对隧道网段出非 wg 接口的流量做 masquerade；隔离链先放行已建立连接再 drop 同实例转发）。旧版固定段名（`wgmanager_rule` 等）与旧 SNAT 文件在首次保存 `wg0` 时自动清理。

私钥只存在服务器端配置里，用于重新导出客户端配置；文件权限为 root 只读。

## 五、RPC 接口

| 方法 | 参数 | 说明 |
|---|---|---|
| `list_instances` | 无 | 列出所有 WireGuard 实例（地址、端口、客户端数、运行状态） |
| `create_instance` | `name` | 新建实例，自动分配网段与端口 |
| `delete_instance` | `iface` | 删除实例及其客户端、防火墙段、NAT 规则 |
| `status` | `iface` | 服务器运行状态 + 客户端列表（握手、流量、对端网段） |
| `get_config` | `iface` | 读取服务器设置 |
| `save_server` | `data`（含 `iface`） | 保存服务器设置并应用 |
| `add_client` | `iface`、`name`、`allowed_ips`、`dns`、`expires`、`remote_subnets`（后四项可选） | 新建客户端，返回配置文本 |
| `del_client` | `iface`、`pubkey` | 删除客户端 |
| `toggle_client` | `iface`、`pubkey`、`disabled` | 启用/禁用客户端 |
| `update_client` | `iface`、`pubkey`、`name`、`allowed_ips`、`dns`、`expires`、`remote_subnets` | 编辑客户端名称/分流/DNS/到期时间/客户端侧子网 |
| `import_client` | `iface`、`config`、`name`、`remote_subnets`（可选） | 从 `.conf` 文本导入客户端 |
| `export_client` | `iface`、`pubkey` | 返回客户端 `.conf` 文本 |
| `export_backup` | `iface` | 导出该实例服务器与全部客户端配置（含私钥） |
| `import_backup` | `iface`、`data` | 从 JSON 备份恢复到该实例，覆盖该实例现有客户端 |
| `enforce_expiry` | `iface`（可省略） | 禁用已到期客户端，省略则遍历全部实例，供 cron 调用 |
| `check_config` | `iface` | 只读自检，返回 `issues[]`（`level`/`code`/`scope`/`client`/`detail`/`fix`） |
| `repair_config` | `iface` | 幂等修复托管项与元数据差异，返回 `fixed[]` 与复查后的 `issues[]` |

`iface` 均可省略：省略时回退到旧行为（优先 `wg0`，否则取第一个 WireGuard 接口），保证旧调用方式与 r12 及更早的数据兼容。

调试命令：

```sh
ubus call luci.wgmanager list_instances
ubus call luci.wgmanager status '{"iface":"wg0"}'
ubus call luci.wgmanager get_config '{"iface":"wg1"}'
ubus call luci.wgmanager check_config '{"iface":"wg0"}'
ubus -v list luci.wgmanager
```

## 六、安装与使用

方式一：整包刷机（已加入 `.config`，随固件一起安装）

方式二：单独安装（25.12 / apk）

```sh
scp luci-app-wgmanager-1.1.0-r4.apk root@<设备IP>:/tmp/
ssh root@<设备IP> 'apk add --allow-untrusted /tmp/luci-app-wgmanager-1.1.0-r4.apk'
```

方式三：23.05 / 24.10（opkg）

这两个版本使用 opkg，产物是 `.ipk`，且必须在对应版本的源码树内编译（不能把 25.12 的 `.apk` 装到 24.10）：

```sh
# 把 luci-app-wgmanager/ 放进 23.05/24.10 源码树的 package/ 或 feeds/luci/applications/
# 在该源码树根目录执行：
make package/luci-app-wgmanager/compile V=s
# 产物：
# bin/packages/<arch>/base/luci-app-wgmanager_1.1.0-r4_all.ipk

scp bin/packages/<arch>/base/luci-app-wgmanager_1.1.0-r4_all.ipk root@<设备IP>:/tmp/
ssh root@<设备IP> 'opkg install /tmp/luci-app-wgmanager_1.1.0-r4_all.ipk'
```

依赖 `luci-base`、`luci-lib-uqr`、`wireguard-tools`、`kmod-wireguard`、`ucode`、`ucode-mod-fs`、`ucode-mod-uci` 在 23.05/24.10 均存在；`opkg` 会自动拉取。不支持 21.02 及更早版本（默认 fw3，没有 `/etc/nftables.d` 与 fw4 的 zone 模型）。

使用流程：

1. 打开「网络 → WireGuard 管理」
2. 填写监听端口、隧道地址、DNS、公网地址，按需开 NAT，保存并应用
3. 输入客户端名称点「添加」，扫码或点「下载 .conf」保存配置到手机/电脑
4. 需要分流时点客户端行的「编辑」，设置该客户端的 `AllowedIPs` 与 DNS
5. 需要对端子网互通（site-to-site）时，在同一个「编辑」弹窗里填写「客户端侧子网」（如 `192.168.10.0/24`），对端路由器需开启转发并放行该网段
6. 已有配置可用「导入配置」粘贴 `.conf` 直接纳管
7. 页面每 15 秒自动刷新，握手时间与流量会自行更新

## 七、已知限制

- 分流目前是“客户端级”的：每个客户端可单独设置 `AllowedIPs` 与 `DNS`，但不支持按域名/应用分流
- 分流目前只处理 IPv4：客户端 `AllowedIPs` 支持 v6 写法但不做预设，隧道内 IPv6 仅用于直连访问隧道内地址
- IPv4 隧道地址目前只支持 `/24`（客户端地址池、`allowed_ips` 的 `/32` 判定都按 /24 语义实现），IPv6 只支持 `/64`
- 已有客户端时不能修改隧道网段：已分配的地址、对端路由与 NAT 规则都会失配，需要先删除全部客户端或新建实例
- 已存在的客户端不会自动补发 IPv6 地址（地址在新增/导入时分配），需要时删除重建或重新导入；为已有客户端启用 IPv6 也属于修改隧道网段，会被拒绝
- site-to-site 只负责服务端这一侧：客户端侧路由器需自行开启转发并在其 WireGuard 接口放行对应网段；同一实例内不同客户端声明的对端网段不能重叠，也不能与本机隧道网段或 LAN 网段重叠（保存时已做校验）
- 手动修改 `/etc/config` 或 LuCI 其他页面不会被实时同步：自检在页面加载、保存、切换实例时执行，改动后点「配置自检」或保存一次即可发现差异
- 孤儿元数据（peer 已删除但私钥记录残留）只提示、不自动删除，需人工确认后清理
- 「允许访问路由器」关闭时，VPN 内无法访问 LuCI/SSH 等路由器服务；若把路由器隧道地址作为客户端 DNS，需要开启该开关，否则解析会失败（自检会提示）
- 无流量曲线，仅显示累计收发字节
- 公网地址需手动填写；DDNS 场景需自己保持域名解析更新
- 界面为简/英双语，按 LuCI 系统语言切换；系统语言为繁体时显示简体
- 最低支持 23.05（fw4 + `/etc/nftables.d`）；25.12 使用 apk，23.05/24.10 使用 opkg，需在对应版本源码树内编译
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
5. ~~服务端到客户端侧子网的路由（site-to-site）~~（r20 已完成：客户端可声明对端网段，写入 peer `allowed_ips` 并按 `route_allowed_ips` 自动建路由，同时补 LAN→wg 转发；对端路由器仍需自行开启转发并放行该网段）
6. ~~配置漂移的检测与修复~~（r22 已完成：`check_config` 只读自检 + `repair_config` 一键修复；**不做**常驻进程实时同步——UCI 无变更事件，且"谁覆盖谁"的语义不成立）

## 九、开发注意事项

- apk 包管理器要求版本号不带连字符，`PKG_VERSION` 只用数字和点
- 修改 feed 内文件会在 `scripts/feeds update` 时被覆盖，自研代码放在 `package/` 下不受影响
- ucode 后端改动后需 `/etc/init.d/rpcd reload` 才会生效
- 纯函数在 `root/usr/share/wgmanager/wgmanager_lib.uc`（不依赖 uci / 文件系统 / 外部命令），单元测试在 `tests/test_lib.uc`
- 后端分层：入口 `wgmanager.uc` 只做方法分发；业务在 `wgmanager_server.uc` / `wgmanager_client.uc` / `wgmanager_backup.uc` / `wgmanager_check.uc`；`wgmanager_rpc.uc` 是传输层（respond/fail/参数/版本）；`wgmanager_fw.uc`（防火墙）、`wgmanager_store.uc`（uci 与元数据）、`wgmanager_lib.uc`（纯函数）；新增文件必须同步 `Makefile` 的 `INSTALL_DATA`，否则运行期 import 失败（表现为 ubus 无响应）
- 跑测试：`staging_dir/hostpkg/bin/ucode luci-app-wgmanager/tests/test_lib.uc`（host 侧，测试文件不随包安装）
- 前端改动后需清 LuCI 缓存（删除 `/tmp/luci-indexcache.*`）或强刷浏览器

## 十、变更记录

### 1.1.0-r4（后端继续拆分 server/client/backup 与传输层）

- 入口 `wgmanager.uc` 从 1151 行降到 64 行，只剩 import 与方法分发，新增方法不必再翻业务代码
- 新增 `wgmanager_rpc.uc`（42 行）：`respond` / `fail` / `read_args` / `pkg_version`；业务模块从这里取传输函数，不再反向依赖入口文件
- 新增 `wgmanager_server.uc`（373 行，状态/设置/实例增删）、`wgmanager_client.uc`（447 行，客户端增删改、启停、导入导出、到期检查）、`wgmanager_backup.uc`（304 行，备份与恢复）
- `peer_allowed`（组装 peer 的 `allowed_ips`）从客户端模块移到 `wgmanager_lib.uc`：client 与 backup 都用到，且本身是纯函数；补 3 项单测（109 → 112）
- `Makefile` 安装清单新增四个文件；回归时发现 backup 调不到 client 内未导出的 `peer_allowed`（表现为 ubus 无响应），迁到 lib 后修复
- 验证：112 项单测通过；设备上 17 个 RPC 全部回归（`wg0` 只读 + 临时实例 `wg8` 全写操作）：备份恢复到 `wg8` 得到 1 个客户端、导出的 `.conf` 地址正确、`update`/`toggle`/`import`/`del`/`save`/`enforce_expiry` 均正常；`wg0` 仍 4 客户端、自检 0 问题，`wg8` 删除后 firewall 残留为 0

### 1.1.0-r3（后端按职责拆分模块）

- `wgmanager.uc` 从 1932 行降到 1152 行，按职责拆出三个模块（唯一行为变化是自检结果由入口统一 `respond`）：
  - `wgmanager_store.uc`（316 行）：uci 读写、实例/peer/密钥元数据、`iface_cidrs` 进程级缓存、`subnet_error` / `subnet_of` 等共享判断；`WG_IFACE` / `NET` / `META` / `FW` / `DEFAULT_*` 常量只在此定义
  - `wgmanager_fw.uc`（130 行）：`apply_firewall`、`snat_sync`、`fw_section`、`fw_digest`
  - `wgmanager_check.uc`（397 行）：`issue`、6 类检查、`collect_issues`、`check_config`、`repair_config`
- 依赖单向 `业务 → check → fw/store → lib`，无循环导入；`check_config` / `repair_config` 改为返回结果对象，不再依赖 `respond`/`fail`，因此自检模块可独立演进
- `Makefile` 安装清单同步新增三个 `.uc`；漏加会表现为 ubus 调用无响应
- 验证：109 项单测通过；设备上 17 个 RPC 逐一回归（`wg0` 只读，写操作全部放在临时实例 `wg8`）：`list_instances`/`status`/`get_config`/`check_config`/`export_backup`/`import_backup`（1 客户端往返）/`export_client`/`update_client`/`toggle_client`/`import_client`/`del_client`/`save_server`/`enforce_expiry`/`create_instance`/`delete_instance` 全部正常；`wg0` 仍 4 个客户端、自检 0 问题，`wg8` 删除后 firewall 中残留为 0

### 1.1.0-r2（页面显示版本号）

- 打包时把 `$(PKG_VERSION)-r$(PKG_RELEASE)` 写入 `/usr/share/wgmanager/version`，`get_config` 增加 `version` 字段
- 页面标题右侧以小号灰字显示 `v1.1.0-r2`；不放在「当前状态」行里，避免与运行状态混淆，也不新增占位行
- 版本文件缺失（旧包或手工拷贝）时前端不显示，不影响其他功能

### 1.1.0-r1（缺陷排查修复：P1 五项 + P2 六项）

P1（功能错误）：

- 导入客户端沿用配置里的地址：IPv4 在隧道网段内且未被占用时保留；IPv6 增加前缀校验（与服务器隧道 /64 前缀一致）与占用校验，一致且空闲时沿用，此前总是重新分配，导致导入后配置里的地址与 peer `allowed_ips` 不一致
- 「内网+隧道」预设不再硬编码 `192.168.5.0/24`：`get_config` 新增 `lan_cidrs`，前端取本机 LAN 的第一个 IPv4 网段并归一成网络地址（`192.168.5.5/24` → `192.168.5.0/24`），没有 LAN 时不显示该按钮
- 保存服务器时若隧道网段变化且已有客户端，直接拒绝并提示（IPv4 比网络地址、IPv6 比 /64 前缀）；此前会静默改写，造成已分配地址、对端路由与 NAT 规则失配
- `next_client_ip` 把服务器自身隧道地址计入已用，避免把服务器地址分给客户端
- `next_free_subnet` 支持额外网段参数，新建实例时避让本机 LAN 网段，不再生成与 LAN 冲突的 `10.x`

P2（健壮性与防护）：

- 恢复备份做完整校验：客户端公钥重复、地址重复、地址不在隧道网段内、地址与服务器地址冲突、IPv6 前缀与隧道网段不一致时整份拒绝并提示具体客户端；此前会静默改写或写出越界地址
- 服务器 IPv4 隧道前缀限制为 `/24`（保存与恢复都校验），与地址池、`ip_in_subnet` 的 /24 语义对齐
- `create_instance` 同时创建防火墙区域、UDP 放行规则与三个转发段，并写入 `allow_router`/`isolate_clients` 默认值；此前新建实例后要再点一次保存才有防火墙规则
- 前端状态轮询失败只在第一次弹通知，成功一次后复位，避免设备异常时每 15 秒刷一条
- 后端拼接 shell 命令前做校验：接口名走白名单（`valid_iface_name`）再参与 `ifup`/`wg show`/nft 链名，公钥/私钥走 Base64 格式校验，`subnet_of` 先用 `valid_cidr4/6` 校验再交给 `ipcalc.sh`；`iface_section`/`wireguard_ifaces` 也过滤非法段名
- 已过期客户端禁止手动启用，需先延长有效期；此前可以绕过到期禁用

单测从 99 项增至 109 项（新增服务器地址占用、额外网段避让、IPv6 前缀与占用判定）。

### 1.0.0-r31（rpcd 签名补全与 23.05/24.10 安装文档）

- 补全 `/usr/libexec/rpcd/luci.wgmanager` 的 `list` 签名：`add_client` 增加 `allowed_ips`/`dns`/`expires`/`remote_subnets`，`update_client` 增加 `remote_subnets`，与实现保持一致，避免旧版 rpcd 丢弃未声明参数
- README 增加 23.05/24.10 的 opkg 构建与安装步骤、产物命名与最低版本说明

### 1.0.0-r30（客户端区域布局精简）

- 去掉「添加客户端」标题行与说明文字，「添加客户端」「导入配置」两个按钮移到筛选输入框右侧，同一行展示
- 筛选输入框宽度定为 200px

### 1.0.0-r29（添加流程、列表交互与 IPv6 地址修复）

- 「添加客户端」改为按钮，点击弹出与「编辑客户端」一致的完整表单（名称、客户端 AllowedIPs、DNS、客户端侧子网、到期时间）；保存后自动生成密钥并弹出配置二维码
- `add_client` 支持 `allowed_ips` / `dns` / `expires` / `remote_subnets` 参数，校验规则与 `update_client` 一致；到期时间早于当前时直接创建为禁用状态
- 客户端列表：过滤框左侧新增「筛选」标题；分页控件移到表格下方；每页条数选择框宽度收窄
- 修复 IPv6 客户端地址处理：`hosts_of_allowed` 改为返回完整 `/128` 地址（此前只取末段），修正四处问题——导出配置的 `Address` 出现 `2/128`、列表 IPv6 地址只显示末段、编辑客户端会把 `allowed_ips` 写成 `2/128`、对端网段列表把自己 v6 地址误算进去
- 单测增至 99 项

### 1.0.0-r28（状态配色与分页默认值）

- 「当前状态」中运行状态单独着色：`运行中` 为绿色加粗，其余状态保持默认颜色
- 客户端列表默认每页 10 条，可选 10 / 20 / 50 / 100

### 1.0.0-r27（客户端列表分页）

- 客户端列表新增分页：每页 20 / 50 / 100（默认 20），提供「上一页 / 下一页」与「第 x / y 页 · 共 N 个」统计；过滤、翻页、增删客户端后自动校正页码
- 每次刷新只重建当前页（行数 ≤ 页容量），不再随客户端总数增长；握手、收发等实时列随页重建自然更新
- 排序维持创建顺序（`network` 中 peer 段的插入顺序，最早的在前，新客户端追加在末尾），分页不改变顺序
- 实测：JS 语法检查通过；安装 r27 后设备自检 0 问题（前端分页与过滤待浏览器验证）

### 1.0.0-r26（自检补强与性能优化）

- 自检新增：UDP 放行规则必须 `src=wan`、`proto=udp`；接口被其他 zone 的 `network` 引用（会与独立 zone 策略冲突）；不同实例的隧道网段重叠（路由与 NAT 会互相覆盖）
- `repair_config` 改为先比对再计数：配置本就一致时 `fixed` 返回空数组，不再把重放动作计入
- 服务端公钥缓存：按私钥指纹写入元数据 `pub_fp` / `pub_key`，状态轮询不再每次 `wg pubkey`
- 自检中的 LAN 网段按进程缓存（`iface_cidrs` memo），多客户端不再重复 `ubus call network.interface.lan status`
- 前端：页面不可见时暂停 15 秒轮询；客户端列表新增过滤框（名称/地址/分流与对端网段）；全部文案简英双语
- 实测：规则改成 `src=lan` / `proto=tcp` 报 `fw_rule_src` / `fw_rule_proto` 并修复；`wg0` 加入 lan zone 报 `iface_in_other_zone`；创建隧道网段重叠的 `wg1` 报 `iface_subnet_overlap`，删除后归零；配置一致时 `repair_config` 返回空 `fixed`

### 1.0.0-r25（安全加固：路由器访问控制与客户端隔离）

- 新增服务器开关「允许访问路由器」（`allow_router`，默认关）：关闭时 `wgmanager_<实例>` zone 的 `input` 写 `REJECT`，VPN 客户端无法访问 LuCI、SSH 等路由器服务；开启后为 `ACCEPT`。客户端 DNS 指向隧道地址而开关关闭时，`check_config` 报 `dns_router_blocked`
- 新增服务器开关「客户端隔离」（`isolate_clients`，默认关，保持既有互通行为）：开启后在 nft 文件生成 `wgmanager_isolate_<实例>` 基础链（`forward` 优先级 `filter - 1`），先放行 `ct state established,related`，再 `drop` 该实例内部的转发，客户端之间及彼此声明的对端网段不可互访
- `90-wgmanager-<实例>.nft` 改为同时承载 NAT 与隔离两个链；关闭时显式 `nft delete chain` 回收（fw4 reload 不会清理已从 include 移除的链）
- ACL：`export_client` / `export_backup` 从读权限移到写权限，只读用户不再能导出客户端与服务端私钥
- 备份/恢复包含 `allow_router` 与 `isolate_clients`；`check_config` 增加 zone `input` 策略、两个 nft 链存在性、DNS 指向被阻断的检查。旧备份缺少这两个字段时按“关闭”处理（恢复后 `input` 为 `REJECT`）
- 实测（同设备）：开启隔离后 `nft list chain inet fw4 wgmanager_isolate_wg0` 出现 `drop` 规则，关闭后链被删除；`allow_router=false` 时 `uci get firewall.wgmanager_zone_wg0.input` 为 `REJECT`；手工改回 `ACCEPT` 后自检报 `fw_zone_input`，一键修复归零

### 1.0.0-r24（文案与实例选择框精简）

- 状态行「服务器当前状态：」改为「当前状态：」
- 实例选择框只显示实例名与隧道地址，不再附带客户端数量

### 1.0.0-r23（列表与公钥展示调整）

- 客户端列表去掉「地址」列，隧道地址（含 IPv6）以小字显示在「名称」下方，表格由 7 列减为 6 列
- 服务端公钥在状态区只显示前 10 个字符 + `...`，`title` 保留完整值以便悬停查看；「复制」按钮复制的仍是完整公钥

### 1.0.0-r22（配置自检与 peer 优先）

- 新增只读 RPC `check_config`：检查接口运行态与监听端口、UDP 放行规则、zone（`forward`/`masq`/`network`）、三个转发段、NAT 规则文件、每个 peer 的地址/路由开关/对端网段路由/网段冲突、元数据与 peer 的地址与名称差异、孤儿元数据、过期未禁用、手工新增的未纳管 peer
- 新增 `repair_config`：幂等重放防火墙与 NAT、按 peer 回写元数据、为声明对端网段的 peer 打开 `route_allowed_ips`、禁用已到期客户端、纳管手工新增 peer（无私有钥），随后 `ifup` + `fw4 reload` 并返回复查结果；孤儿元数据不自动删除（含私钥，需人工确认）
- 数据源改为 peer 优先：`status`、客户端编辑、`export_client`、`export_backup` 的隧道地址与名称一律取自 peer 的 `allowed_ips` / `description`，元数据仅作兜底，避免手工改 peer 后被编辑操作覆盖
- 前端：页面加载、保存后、切换实例后自动自检；不一致时顶部黄色横幅 + 「查看」/「一键修复」，服务器操作区新增「配置自检」按钮；文案简英双语
- 单测新增 `hosts_of_allowed` 7 项，总数 91→98
- 实测：正常状态 0 问题；把 zone `masq` 改回 `1`、去掉 peer 的对端网段（路由缺失）、把元数据地址改成 `10.8.0.9`，自检分别报 `fw_zone_masq` / `route_missing` / `meta_addr_mismatch`，一键修复后归零；手工删除 peer 报 `orphan_meta`；手工新增 peer 报 `peer_unmanaged` 并可纳管；把 peer 地址改成 `10.8.0.9` 后 `status` 与导出 `.conf` 立即显示新地址，元数据由修复同步

### 1.0.0-r21（站点互通保留源地址）

- 修复：`wgmanager_<实例>` zone 不再启用 `masq`（固定写 `0`）。此前 zone masq 会让 fw4 对所有出 wg 接口的流量做 SNAT，导致 LAN→对端子网、以及客户端之间互访的源地址都被改写成服务器隧道地址 `10.8.0.1`
- NAT 仍由 `/etc/nftables.d/90-wgmanager-<实例>.nft` 的自定义链承担：只对隧道网段出非 wg 接口的流量做 masquerade，客户端上网行为不变
- `apply_firewall()` 去掉不再使用的 `nat` 参数；旧实例升级后在页面点一次「保存并应用」（或恢复备份）即完成迁移
- 实测（同设备，NAT 开启）：`masq=1` 时从 `192.168.5.5` 发往 `192.168.10.1` 的包在 conntrack 中回程目的为 `10.8.0.1`（被 SNAT）；改为 `masq=0` 后回程目的恢复为 `192.168.5.5`（源地址保留）。隧道网段 `10.8.0.1` 出 `br-lan` 仍被 SNAT 为 `192.168.5.5`，自定义链 masquerade 规则保留

### 1.0.0-r20（site-to-site：客户端侧子网）

- 客户端编辑新增「客户端侧子网」：为单个客户端声明对端路由器后面的网段（逗号分隔，v4/v6 均可），写入该 peer 的 `allowed_ips`，并把 `route_allowed_ips` 置为 `1`，由 netifd 自动建立到该网段的路由
- 支持多网段与双栈：如 `192.168.10.0/24,fd00:10::/64`，v4/v6 路由分别出现在 `ip route` 与 `ip -6 route`
- 防火墙：保存/恢复时额外创建 `wgmanager_fwd_lan2wg_<实例>`（zone `lan` → zone `wgmanager_<实例>`），本机 LAN 可直接发起访问；删除实例时一并清理
- 冲突校验（不通过则不落盘）：格式、自身条目重叠、与本机隧道网段/LAN 网段重叠、与其他客户端已声明的对端网段重叠；恢复备份时逐条校验，冲突则整份拒绝并提示具体客户端
- `status` 返回每个客户端的 `remote_subnets`；列表「分流」列在客户端 `AllowedIPs` 下方追加「对端网段」
- 备份/恢复包含 `remote_subnets`；修复对端 IPv6 子网被误当成客户端 v6 地址的问题（仅 `/128` 视为客户端地址）
- 新增纯函数 `parse_cidr_list` / `valid_subnet_list` / `cidr4_net` / `cidr_overlap` / `subnets_conflict` / `list_overlap` / `remote_subnets_of`，单测从 62 项增至 91 项
- 实测：声明 `192.168.10.0/24` 后 `ip route` 出现 `192.168.10.0/24 dev wg0 proto static`，`wg show wg0 allowed-ips` 同步；清空后路由回收。声明 `fd00:10::/64` 时 `ip -6 route` 出现对应条目。冲突场景（LAN、隧道 v4/v6、自身重叠、非法格式、其他客户端）均被拒绝且配置未变；`export_backup` → `import_backup` 往返保留对端网段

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

### site-to-site 实测（r20，同设备）

- `diag2` 声明 `192.168.10.0/24` 后：`allowed_ips='10.8.0.2/32' '192.168.10.0/24'`、`route_allowed_ips='1'`，`ip route` 出现 `192.168.10.0/24 dev wg0 proto static scope link`，`wg show wg0 allowed-ips` 同步
- 另一个客户端声明 `fd00:10::/64` 后 `ip -6 route` 出现 `fd00:10::/64 dev wg0 proto static`；清空后 v6 路由与 `allowed_ips` 条目同时回收
- 保存服务器后生成 `firewall.wgmanager_fwd_lan2wg_wg0`（src `lan` → dest `wgmanager_wg0`），`nft list ruleset` 中 `forward_lan` 出现 `jump accept_to_wgmanager_wg0`
- 冲突校验实测：`192.168.5.0/24`（LAN）、`10.8.0.0/24`（隧道）、`fd00:8:0:0::/64`（v6 隧道）、`192.168.10.0/24,192.168.10.128/25`（自身重叠）、`bad`、`192.168.10.0`（缺掩码）、另一客户端重复声明，全部返回 `ok: false` 且 `uci` 内容未变
- 备份往返：`export_backup` 含 `remote_subnets`，恢复后 2 个客户端与两条对端路由均还原；把备份中两个客户端的对端网段改成同一网段后恢复被拒绝，提示「客户端 底层：客户端侧子网与其他客户端声明的网段冲突」

### 源地址保留实测（r21，同设备）

- `masq=1`（r20 行为）：`src=192.168.5.5 dst=192.168.10.1` 的 UDP 包在 `/proc/net/nf_conntrack` 中回程为 `src=192.168.10.1 dst=10.8.0.1`，源地址被改写
- `masq=0`（r21）：同样的包回程为 `src=192.168.10.1 dst=192.168.5.5`，源地址保留
- `nft list chain inet fw4 srcnat_wgmanager_wg0` 由 `meta nfproto ipv4 fullcone` 变为空链；`wgmanager_snat_wg0` 的 `ip saddr 10.8.0.0/24 oifname != "wg0" masquerade` 保留，隧道网段出 `br-lan` 仍被 SNAT 为 `192.168.5.5`
- 迁移：装 r21 后 `uci get firewall.wgmanager_zone_wg0.masq` 为 `1`，调用一次 `save_server` 后变为 `0`

### 配置自检实测（r22，同设备）

- 正常状态：`check_config` 返回 `issues: []`
- 手工 `uci set firewall.wgmanager_zone_wg0.masq=1` + `fw4 reload`：报 `fw_zone_masq`；`repair_config` 后 `masq` 回到 `0`，复查为空
- 手工给 peer 追加 `allowed_ips 192.168.30.0/24`（不 `ifup`）：报 `route_missing`；修复后 `ip route` 出现 `192.168.30.0/24 dev wg0 proto static`
- 手工把元数据地址改成 `10.8.0.9`：报 `meta_addr_mismatch`；修复后元数据回到 peer 的 `10.8.0.3`
- 手工删除 peer：报 `orphan_meta`（提示含私钥，不自动删除）；删除元数据后复查为空
- 手工新增 peer（`wg genkey` 生成公钥）：报 `peer_unmanaged`；修复后生成元数据（无私有钥）并复查为空
- peer 优先验证：把 peer 地址改成 `10.8.0.9/32` 后，`status` 与 `export_client` 的 `Address` 立即变为 `10.8.0.9`，`check_config` 报元数据差异，修复后元数据同步为 `10.8.0.9`
- 单测：`tests/test_lib.uc` 98 项全部通过

### 安全加固实测（r25，同设备）

- 开启客户端隔离：`/etc/nftables.d/90-wgmanager-wg0.nft` 同时含 `wgmanager_snat_wg0` 与 `wgmanager_isolate_wg0`；`nft list chain inet fw4 wgmanager_isolate_wg0` 可见 `drop` 规则
- 关闭隔离：文件只剩 NAT 链，`nft list chain inet fw4 wgmanager_isolate_wg0` 返回 `No such file or directory`（显式回收生效）
- `allow_router=false`：`uci get firewall.wgmanager_zone_wg0.input` 为 `REJECT`；手工改回 `ACCEPT` 后自检报 `fw_zone_input`，一键修复恢复 `REJECT`，自检归零
- ACL 调整后 `ubus call luci.wgmanager check_config` 仍正常（root 身份），导出类方法移入写权限组

### 自检补强实测（r26，同设备）

- 规则漂移：`src=lan` + `proto=tcp` → 自检报 `fw_rule_src` / `fw_rule_proto`；一键修复后 `src=wan`、`proto=udp`，归零
- zone 归属漂移：把 `wg0` 加进 lan zone 的 `network` → 报 `iface_in_other_zone`；移除后归零
- 跨实例重叠：新建禁用状态的 `wg1` 并设成 `10.8.0.1/24` → `wg0` 报 `iface_subnet_overlap`；删除 `wg1` 后归零，无 uci/nft 残留
- 公钥缓存：首次 `status` 后元数据出现 `pub_fp` / `pub_key`，后续轮询直接复用
- 空修复：配置一致时 `repair_config` 返回 `fixed: []`

### 缺陷修复实测（1.1.0，同设备，4 个已有客户端）

- `/16` 保存：`save_server` 返回「IPv4 隧道地址目前仅支持 /24 前缀」
- 改网段：`10.9.0.1/24` 与 `fd00:9::1/64` 均返回「已有客户端时不能修改 IPv4/IPv6 隧道网段」，`uci export network` 与 `wgmanager` 的 md5 前后一致
- `get_config.lan_cidrs` 返回 `["192.168.5.5/24"]`，前端据此生成 `192.168.5.0/24` 预设
- 导入客户端（`Address = 10.8.0.200/32, fd00:8::200/128`）：返回的 `.conf` 仍为同一对地址，未重新分配；重复导入同一私钥被拒（「该客户端已存在」），删除后自检归零
- 过期客户端：`add_client` 带过去时间戳创建为禁用，`toggle_client` 启用被拒（「客户端已到期，请先延长有效期再启用」）
- 备份校验（基于真实备份改坏后恢复，5 种都整份拒绝且配置未变）：地址重复、公钥重复、IPv6 前缀不一致、服务器前缀非 /24、地址越出隧道网段
- 新建实例 `wg9`：一次调用即生成 `wgmanager_rule_wg9`（udp 51821）、`wgmanager_zone_wg9`（input `REJECT`、masq `0`）与三段转发，元数据 `allow_router`/`isolate_clients` 默认 `0`；自检 0 问题；删除后 firewall 中 `wg9` 残留为 0
- 全部测试后 `peers` 仍为 4，`check_config` 0 问题
- 版本显示（1.1.0-r2）：设备上 `/usr/share/wgmanager/version` 为 `1.1.0-r2`，`get_config` 返回 `version: "1.1.0-r2"`，页面脚本已包含版本节点渲染
- 单测：`tests/test_lib.uc` 109 项全部通过

