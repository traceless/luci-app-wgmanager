# luci-app-wgmanager

类似 wg-easy 的 WireGuard 服务端管理插件，原生 LuCI 实现，零额外常驻进程。

- 版本：1.1.0-r4
- 源码目录：`luci-app-wgmanager/`
- 编译产物：`bin/packages/<arch>/wgmanager/luci-app-wgmanager-1.1.0-r4.apk`（约 32KB，走 feed 时在 feed 名子目录；直接放进 `package/` 则在 `base/`）；23.05/24.10 源码树内编译得到 `luci-app-wgmanager_1.1.0-r4_all.ipk`
- 菜单入口：网络 → WireGuard Manager
- 界面语言：简体中文 / English（跟随 LuCI 系统语言，不做繁体）
- 许可证：Apache-2.0

## 零、在固件源码树中引入

作为 feed 引入（推荐，便于跟随更新）：

```sh
echo 'src-git wgmanager https://github.com/traceless/luci-app-wgmanager.git' >> feeds.conf.default
./scripts/feeds update wgmanager
./scripts/feeds install luci-app-wgmanager
```

或直接把 `luci-app-wgmanager/` 复制到固件源码树的 `package/` 下。

> feed 名用 `wgmanager` 而不是仓库名，因为 `scripts/feeds` 只接受 `\w+`，带连字符会报 `Syntax error in feeds.conf`。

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
| 客户端 MTU | 可选，576–1500，写入生成的客户端配置；留空则客户端使用自身默认（1420） |
| 公网地址 | 客户端 Endpoint 使用，可填 IPv4、IPv6 或 DDNS 域名；IPv6 自动加方括号；留空取 WAN 的 IPv4，没有则取 WAN 的 IPv6 |
| MTU | 可选，576–1500；默认 1420，留空即默认 |
| NAT | 默认开启。开启后客户端可经本机访问互联网（对隧道网段做 masquerade，仅作用于出非 wg 接口的流量） |
| 允许访问路由器 | 默认开启。开启时 zone `input` 为 `ACCEPT`，客户端可访问 LuCI/SSH 等路由器服务；关闭后改为 `REJECT` |
| 客户端隔离 | 默认关闭。开启后生成 `wgmanager_isolate_<实例>` 链阻断客户端互访（含彼此声明的对端网段），已建立的连接保留 |
| 服务端公钥 | 状态区只显示前 10 个字符（悬停看完整值），「复制」复制完整公钥 |
| 配置备份 / 恢复 | 按实例导出服务器与全部客户端（含私钥）为一份 JSON，可一键恢复到当前实例 |
| 配置自检 / 一键修复 | 页面加载时检查接口运行态、防火墙段（含 UDP 规则 `src`/`proto`、接口是否被其他 zone 引用）、NAT/隔离链、跨实例网段重叠、路由与客户端元数据；发现问题在顶部提示，托管项可一键修复，共用项只报差异 |

首次保存时自动完成：创建对应接口、生成服务器私钥、放行 UDP 端口、创建 `wgmanager_<实例>` 防火墙区域与 wg→wan、wg→lan、lan→wg 转发；新建实例时 NAT 与「允许访问路由器」默认开启，区域 `input` 为 `ACCEPT` 并生成 masquerade 链。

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
| 到期时间 | 按日期设置，到期后自动禁用（内置定时器每 60 秒检查一次，由 procd 守护） |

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
| `add_client` | `iface`、`name`、`allowed_ips`、`dns`、`expires`、`remote_subnets`、`mtu`（后五项可选） | 新建客户端，返回配置文本 |
| `del_client` | `iface`、`pubkey` | 删除客户端 |
| `toggle_client` | `iface`、`pubkey`、`disabled` | 启用/禁用客户端 |
| `update_client` | `iface`、`pubkey`、`name`、`allowed_ips`、`dns`、`expires`、`remote_subnets`、`mtu` | 编辑客户端名称/分流/DNS/到期时间/MTU/客户端侧子网 |
| `import_client` | `iface`、`config`、`name`、`remote_subnets`（可选） | 从 `.conf` 文本导入客户端 |
| `export_client` | `iface`、`pubkey` | 返回客户端 `.conf` 文本 |
| `export_backup` | `iface` | 导出该实例服务器与全部客户端配置（含私钥） |
| `import_backup` | `iface`、`data` | 从 JSON 备份恢复到该实例，覆盖该实例现有客户端 |
| `enforce_expiry` | `iface`（可省略） | 禁用已到期客户端，省略则遍历全部实例，供内置定时器或手动调用 |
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
# 推荐先 `./scripts/feeds update wgmanager && ./scripts/feeds install luci-app-wgmanager`
# 若直接把 luci-app-wgmanager/ 放进 package/ 则下一条改用 make package/luci-app-wgmanager/compile
make package/feeds/wgmanager/luci-app-wgmanager/compile V=s
# 产物（走 feed 时在 feeds/<feed> 子目录下）：
# bin/packages/<arch>/wgmanager/luci-app-wgmanager_1.1.0-r4_all.ipk

scp bin/packages/<arch>/wgmanager/luci-app-wgmanager_1.1.0-r4_all.ipk root@<设备IP>:/tmp/
ssh root@<设备IP> 'opkg install /tmp/luci-app-wgmanager_1.1.0-r4_all.ipk'
```

依赖 `luci-base`、`luci-lib-uqr`、`wireguard-tools`、`kmod-wireguard`、`ucode`、`ucode-mod-fs`、`ucode-mod-uci` 在 23.05/24.10 均存在；`opkg` 会自动拉取。不支持 21.02 及更早版本（默认 fw3，没有 `/etc/nftables.d` 与 fw4 的 zone 模型）。

使用流程：

1. 打开「网络 → WireGuard 管理」
2. 填写监听端口、隧道地址、DNS、公网地址，保存并应用（NAT 与「允许访问路由器」默认已开启，按需关闭）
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
6. **待开发**：增删改客户端改用 `wg syncconf` 增量下发，消除「新增客户端瞬间断联」
   - 现状：`add_client` / `update_client` / `del_client` / `toggle_client` 写完 UCI 后执行 `ifup <wg>`，netifd 会重建整个 wireguard 设备，已建立的会话被清空、必须重新握手（表现为新增客户端时现有客户端断几秒）
   - 方案：接口已运行时，从 UCI 生成完整 peer 段并 `wg syncconf <wg> <临时文件>`（必要时用 `wg set` 补 `listen-port`/`private-key`），仅在接口未启动或 `syncconf` 失败时回退到 `ifup`；同时需按 `route_allowed_ips` 自行新增/回收对端路由
   - 验收：客户端 A 保持在线，新增客户端 B，A 的 `latest handshake` 不中断、传输计数不中断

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
- 跑测试：`staging_dir/hostpkg/bin/ucode feeds/wgmanager/luci-app-wgmanager/tests/test_lib.uc`（host 侧，测试文件不随包安装）
- 前端改动后需清 LuCI 缓存（删除 `/tmp/luci-indexcache.*`）或强刷浏览器

## 十、变更记录

> 早期（1.0.0-r2 ~ r12）是功能成型阶段的小步迭代，已合并记录；r13 起按版本或阶段汇总主要变更。逐版本的完整实测过程保留在开发记录里，这里只留结论。

### 1.1.0-r4（后端继续拆分 server/client/backup 与传输层）

- 入口 `wgmanager.uc` 1151 → 64 行，只剩 import 与方法分发
- 新增 `wgmanager_rpc.uc`（`respond`/`fail`/`read_args`/`pkg_version`）、`wgmanager_server.uc`、`wgmanager_client.uc`、`wgmanager_backup.uc`
- `peer_allowed` 迁入 `wgmanager_lib.uc`（client 与 backup 共用，且是纯函数），补 3 项单测
- `Makefile` 安装清单新增四个模块；回归时发现 backup 调不到 client 内未导出的 `peer_allowed`（表现为 ubus 无响应），迁到 lib 后修复
- 验证：112 项单测通过；设备 17 个 RPC 全量回归（`wg0` 只读 + 临时实例 `wg8` 全写操作），`wg8` 删除后无残留

### 1.1.0-r3（后端按职责拆分 store/fw/check）

- `wgmanager.uc` 1932 → 1152 行，拆出 `wgmanager_store.uc`（uci 读写、peer/密钥元数据、网段判断，常量集中定义）、`wgmanager_fw.uc`（防火墙与 nftables）、`wgmanager_check.uc`（自检与修复）
- `check_config` / `repair_config` 改为返回结果对象、由入口统一 `respond`，自检模块不再依赖传输层
- 依赖单向、无循环导入；`Makefile` 同步新增三个文件
- 验证：109 项单测通过；设备 17 个 RPC 回归（写操作放在临时实例）

### 1.1.0-r2（页面显示版本号）

- 打包时把版本写入 `/usr/share/wgmanager/version`，`get_config` 返回 `version`
- 页面标题右侧以小号灰字显示（如 `v1.1.0-r2`），版本文件缺失（旧包/手工拷贝）时不显示

### 1.1.0-r1（缺陷排查修复：P1 五项 + P2 六项）

P1（功能错误）：

- 导入客户端沿用配置里的 v4/v6 地址：v4 需在网段内且空闲，v6 需前缀一致且空闲；此前总会重新分配，导致导入后配置与 peer `allowed_ips` 不一致
- 「内网+隧道」预设改用 `get_config.lan_cidrs`，此前硬编码 `192.168.5.0/24`
- 已有客户端时拒绝修改隧道网段（v4 比网络地址、v6 比 /64 前缀），避免已分配地址、对端路由与 NAT 规则失配
- `next_client_ip` 把服务器自身隧道地址计入已用；`next_free_subnet` 避让 LAN 等额外网段

P2（健壮性与防护）：

- 恢复备份校验公钥重复、地址重复、地址越界、与服务器地址冲突、v6 前缀不一致，任一不过整份拒绝
- 服务器 IPv4 前缀限制 `/24`（保存与恢复都校验）；`create_instance` 一次调用即建好防火墙区域、放行规则、三段转发与元数据默认值
- 前端状态轮询失败只通知一次、成功复位；接口名/公钥/CIDR 先校验再拼 shell；已过期客户端禁止手动启用

单测 99 → 109 项。

### 1.0.0-r17 ~ r31（功能与安全加固阶段）

- **r31**：补全 rpcd `list` 签名（`add_client` / `update_client` 新增参数），README 增加 23.05/24.10 的 opkg 构建与安装说明
- **r27 ~ r30**：客户端列表分页（默认 10 行，可选 10/20/50/100）、添加流程改为与编辑一致的弹窗、筛选框 200px 并与按钮同行、「运行中」绿色显示、实例选择框只显示名称与地址
- **r25 ~ r26**：安全加固与自检补强——「允许访问路由器」默认关闭（zone `input=REJECT`）、客户端隔离链（先放行已建立连接再 drop）、关闭后显式 `nft delete chain` 回收；自检覆盖 UDP 规则源/协议、接口被其他 zone 引用、跨实例网段重叠；服务端公钥与 LAN 网段进程级缓存、页面隐藏时暂停轮询、列表过滤
- **r20 ~ r22**：site-to-site——客户端声明的对端网段写入 `allowed_ips` 并由 `route_allowed_ips` 自动建路由，补 LAN→wg 转发与保存前冲突校验；关闭 zone `masq` 保留站点互访真实源地址（NAT 只对隧道网段出非 wg 接口生效）；新增 `check_config` 只读自检与 `repair_config` 幂等修复，地址与名称改为 peer 优先、元数据兜底
- **r17 ~ r19**：IPv6 隧道地址（`/64`）与双栈客户端（`/128`），Endpoint 支持 IPv6 与 DDNS；纯函数抽到 `wgmanager_lib.uc` 并引入 host 侧单测
- **r13 ~ r14**：多 WireGuard 实例（`wg0`/`wg1`…，按实例分配网段、端口、防火墙与 NAT 文件），删除实例一次性清理接口、客户端、防火墙段与 NAT

### 1.0.0-r2 ~ r12（功能成型）

- 客户端编辑与分流（`AllowedIPs` 预设/自定义、单独 DNS）、二维码弹窗下载 `.conf`、`.conf` 导入、服务端公钥展示与复制、整实例备份/恢复、客户端到期自动禁用
- 旁路由 NAT 修复（对隧道网段做 masquerade，`oifname != wg0`），随后列表列合并、时间格式统一
- 修复：`ucode` 无 `string()` 导致保存崩溃；`/etc/config/wgmanager` 缺失时写入静默失败；`rpc.declare` 的 `expect` 截断状态对象；ESC 关闭弹窗误触发下载

### 历史实测摘要（同设备）

- 基线（1.0.0-r2）：`wg0` 建立、UDP 51820 监听、peer 下发与导出正常，实际客户端握手成功
- 多实例 / 删除实例（r13/r14）：`create_instance wg1` 自动分配 `10.9.0.1/24` + 51821，实例互不影响；删除后 `network`/`wgmanager`/`firewall` 与 nft 文件均无残留
- IPv6（r15–r17）：保存 `fd00:8::1/64` 后接口出现 `inet6`，客户端双栈地址与 `Endpoint = [IPv6]:port` 正确；本机 WAN 无 IPv6，自动取 WAN v6 的分支未实测
- site-to-site（r20）：声明 `192.168.10.0/24` 后出现 `dev wg0` 路由；LAN/隧道/自身重叠/其他客户端重复等冲突场景全部拒绝且不落盘；备份往返保留对端网段
- 源地址保留（r21）：`masq=1` 时回程目的被改写成 `10.8.0.1`，改 `masq=0` 后恢复为真实源地址
- 自检与加固（r22/r25/r26）：正常 0 问题；手工改 `masq`、删路由、改元数据、删 peer、新增未纳管 peer 分别报对应 issue 并可一键修复；隔离链开关后 nft 链正确创建与回收
- 缺陷修复（1.1.0）：`/16` 保存与改网段被拒、导入沿用 v4/v6 地址、5 类坏备份整份拒绝、新建实例即带完整防火墙、过期客户端禁止启用；拆分前后 17 个 RPC 回归一致，`wg0` 始终 4 个客户端、自检 0 问题
