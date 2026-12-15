#!/usr/bin/env ucode
// luci-app-wgmanager backend (rpcd call handler)
// Invoked as: ucode wgmanager.uc <method> < args.json
'use strict';

import * as fs from 'fs';
import { cursor } from 'uci';
import { as_list, first_item, ip_only, client_expires, valid_cidr4, valid_cidr6,
	v6_expand, lower_hex, v6_host, v6_prefix4, subnet6_of, v6_client_addr,
	iface_v4, iface_v6, valid_iface_name, sanitize_name, valid_allowed_list,
	ip_in_subnet, conf_field, next_client_ip, next_client_ip6, ip_used,
	next_free_subnet, next_free_port, parse_cidr_list, valid_subnet_list,
	subnets_conflict, list_overlap, remote_subnets_of, hosts_of_allowed,
	v6_same_prefix, v6_host_free } from './wgmanager_lib.uc';

const WG_IFACE = 'wg0';
const NET = 'network';
const META = 'wgmanager';
const FW = 'firewall';
const DEFAULT_ADDR = '10.8.0.1/24';
const DEFAULT_PORT = '51820';

function respond(obj) {
	print(sprintf('%J\n', obj));
	exit(0);
}

function fail(msg) {
	respond({ ok: false, error: msg });
}

// 版本号由打包时写入，前端只在页面标题旁展示
function pkg_version() {
	try {
		let v = fs.readfile('/usr/share/wgmanager/version');
		return type(v) == 'string' ? trim(v) : '';
	} catch (e) {
		return '';
	}
}

function run(cmd) {
	let p = fs.popen(cmd + ' 2>/dev/null', 'r');
	if (p == null)
		return '';
	let out = '', chunk;
	while (true) {
		chunk = p.read(65536);
		if (chunk == null)
			break;
		if (!length(chunk))
			break;
		out += chunk;
	}
	p.close();
	return out;
}

function read_args() {
	let raw = '';
	try {
		if (fs.stdin && !fs.stdin.isatty())
			raw = fs.stdin.read(65536);
	} catch (e) {}
	if (type(raw) != 'string' || !length(trim(raw)))
		return {};
	let obj;
	try {
		obj = json(raw);
	} catch (e) {
		return {};
	}
	return type(obj) == 'object' ? obj : {};
}

function uci_open() {
	let c = cursor();
	c.load(NET);
	c.load(FW);
	if (fs.stat('/etc/config/' + META) == null) {
		try {
			fs.writefile('/etc/config/' + META, '');
		} catch (e) {}
	}
	c.load(META);
	return c;
}

function load_all(c, conf) {
	let all = c.get_all(conf);
	return type(all) == 'object' ? all : {};
}

function now_ts() {
	let t = trim(run('date +%s'));
	return length(t) ? int(t) : 0;
}

function iface_section(c, want) {
	let all = load_all(c, NET);
	let fallback = null;
	for (let name, s in all) {
		if (type(s) != 'object' || s['.type'] != 'interface')
			continue;
		if (!valid_iface_name(name))
			continue;
		if (length(want)) {
			if (name == want && s.proto == 'wireguard')
				return { name: name, sec: s };
			continue;
		}
		if (name == WG_IFACE)
			return { name: name, sec: s };
		if (s.proto == 'wireguard' && fallback == null)
			fallback = { name: name, sec: s };
	}
	return length(want) ? null : fallback;
}

function wireguard_ifaces(c) {
	let all = load_all(c, NET);
	let res = [];
	for (let name, s in all) {
		if (type(s) == 'object' && s['.type'] == 'interface' && s.proto == 'wireguard' && valid_iface_name(name))
			push(res, { name: name, sec: s });
	}
	return res;
}

function peers_of(c, iface) {
	let all = load_all(c, NET);
	let res = [];
	for (let name, s in all) {
		if (type(s) == 'object' && s['.type'] == 'wireguard_' + iface)
			push(res, { name: name, sec: s });
	}
	return res;
}

function peer_of(c, iface, pub) {
	for (let p in peers_of(c, iface)) {
		if (p.sec.public_key == pub)
			return p;
	}
	return null;
}

function meta_server(c, iface) {
	let all = load_all(c, META);
	let sole = null, count = 0;
	for (let name, s in all) {
		if (type(s) != 'object' || s['.type'] != 'server')
			continue;
		count++;
		sole = { name: name, sec: s };
		if (length(iface) && s.interface == iface)
			return { name: name, sec: s };
	}
	if (!length(iface) && count == 1)
		return sole;
	return null;
}

function secret_of(c, iface, pub) {
	let all = load_all(c, META);
	for (let name, s in all) {
		if (type(s) != 'object' || s['.type'] != 'client' || s.public_key != pub)
			continue;
		let owner = s.interface ? s.interface : '';
		if (length(owner) && length(iface) && owner != iface)
			continue;
		return { name: name, sec: s };
	}
	return null;
}

function genkey() {
	return trim(run('wg genkey'));
}

function pubkey(priv) {
	if (type(priv) != 'string' || !match(trim(priv), /^[A-Za-z0-9+\/]{43}=$/))
		return '';
	return trim(run("printf '%s' '" + trim(priv) + "' | wg pubkey"));
}

// 服务端公钥缓存：私钥不变就不必每次 status 都 fork wg pubkey
function server_pubkey(c, iface) {
	let priv = iface.sec.private_key ? iface.sec.private_key : '';
	if (!length(priv))
		return '';
	let fp = substr(priv, 0, 6) + ':' + length(priv) + ':' + substr(priv, length(priv) - 6);
	let m = meta_server(c, iface.name);
	if (m != null && m.sec.pub_fp == fp && m.sec.pub_key && length(m.sec.pub_key))
		return m.sec.pub_key;
	let pub = pubkey(priv);
	if (m != null && length(pub)) {
		try {
			c.set(META, m.name, 'pub_fp', fp);
			c.set(META, m.name, 'pub_key', pub);
			c.commit(META);
		} catch (e) {}
	}
	return pub;
}

function iface_ip(name) {
	let out = run('ubus call network.interface.' + name + ' status');
	if (!length(out))
		return '';
	let j;
	try {
		j = json(out);
	} catch (e) {
		return '';
	}
	let a = j['ipv4-address'];
	if (type(a) == 'array' && length(a) && type(a[0]) == 'object')
		return a[0].address ? a[0].address : '';
	return '';
}

function iface_ip6(name) {
	let out = run('ubus call network.interface.' + name + ' status');
	if (!length(out))
		return '';
	let j;
	try {
		j = json(out);
	} catch (e) {
		return '';
	}
	let a = j['ipv6-address'];
	if (type(a) == 'array') {
		for (let e in a) {
			if (type(e) != 'object' || !e.address)
				continue;
			let ip = e.address;
			if (substr(ip, 0, 4) == 'fe80')
				continue;
			return ip;
		}
	}
	return '';
}

function wan_ip6() {
	let ip = iface_ip6('wan6');
	if (!length(ip))
		ip = iface_ip6('wan');
	return ip;
}

function wan_ip() {
	let ip = iface_ip('wan');
	if (!length(ip))
		ip = iface_ip('lan');
	return ip;
}

// 取接口当前地址（带前缀），用于判断客户端侧子网是否与本机网段冲突
let cidr_cache = {};

function iface_cidrs(name) {
	if (cidr_cache[name] != null)
		return cidr_cache[name];
	let out = [];
	let raw = run('ubus call network.interface.' + name + ' status');
	if (!length(raw)) {
		cidr_cache[name] = out;
		return out;
	}
	let j;
	try {
		j = json(raw);
	} catch (e) {
		cidr_cache[name] = out;
		return out;
	}
	for (let a in j['ipv4-address'] || []) {
		if (type(a) == 'object' && a.address)
			push(out, a.address + '/' + (a.mask != null ? a.mask : '32'));
	}
	for (let a in j['ipv6-address'] || []) {
		if (type(a) != 'object' || !a.address)
			continue;
		if (substr(a.address, 0, 4) == 'fe80')
			continue;
		push(out, a.address + '/' + (a.mask != null ? a.mask : '128'));
	}
	cidr_cache[name] = out;
	return out;
}

// 客户端自身的隧道地址：以 peer allowed_ips 为准，缺失时回退元数据
function client_hosts(p, s) {
	return hosts_of_allowed(p != null ? p.sec.allowed_ips : [],
		s != null && s.sec.address ? s.sec.address : '',
		s != null && s.sec.address6 ? s.sec.address6 : '');
}

// 服务端 peer 的 allowed_ips = 客户端隧道地址 + 客户端侧子网
function peer_allowed(host4, host6, raw) {
	let out = [];
	if (length(host4))
		push(out, host4 + '/32');
	if (length(host6))
		push(out, host6 + '/128');
	for (let s in parse_cidr_list(raw))
		push(out, s);
	return out;
}

// 校验客户端侧子网：格式、内部重叠、本机隧道/LAN 网段、其他客户端已声明的网段
function subnet_error(c, iface, raw, exclude_pub, extra, skip_peers) {
	let list = parse_cidr_list(raw);
	if (!length(list))
		return '';
	if (!valid_subnet_list(raw))
		return '客户端侧子网格式无效，例如 192.168.10.0/24,fd00:10::/64';
	if (list_overlap(list))
		return '客户端侧子网之间存在重叠';
	let local = [];
	for (let a in [ iface_v4(iface), iface_v6(iface) ]) {
		if (length(a))
			push(local, a);
	}
	for (let a in iface_cidrs('lan'))
		push(local, a);
	if (subnets_conflict(list, local))
		return '客户端侧子网与本机隧道网段或 LAN 网段冲突';
	if (!skip_peers) {
		for (let p in peers_of(c, iface.name)) {
			let pub = p.sec.public_key ? p.sec.public_key : '';
			if (length(exclude_pub) && pub == exclude_pub)
				continue;
			let h = client_hosts(p, secret_of(c, iface.name, pub));
			let other = parse_cidr_list(remote_subnets_of(p.sec.allowed_ips, h.host4, h.host6));
			if (subnets_conflict(list, other))
				return '客户端侧子网与其他客户端声明的网段冲突';
		}
	}
	for (let e in as_list(extra)) {
		if (subnets_conflict(list, parse_cidr_list(e)))
			return '客户端侧子网与其他客户端声明的网段冲突';
	}
	return '';
}

function subnet_of(cidr) {
	if (!valid_cidr4(cidr) && !valid_cidr6(cidr))
		return '';
	let out = run('ipcalc.sh ' + cidr);
	let m = match(out, /NETWORK=([0-9.]+)/);
	let p = match(cidr, /\/([0-9]{1,2})$/);
	if (!m || !p)
		return '';
	return m[1] + '/' + p[1];
}

// 按实例生成 nftables 片段：NAT（隧道网段出非 wg 接口）与客户端隔离
function snat_sync(ifname, subnet, subnet6, enable, isolate) {
	if (!valid_iface_name(ifname))
		return;
	const path = '/etc/nftables.d/90-wgmanager-' + ifname + '.nft';
	if (ifname == WG_IFACE) {
		try {
			fs.unlink('/etc/nftables.d/90-wgmanager.nft');
		} catch (e) {}
	}
	let body = '';
	if (enable && (length(subnet) || length(subnet6))) {
		let rules = '';
		if (length(subnet))
			rules += '\tip saddr ' + subnet + ' oifname != "' + ifname + '" masquerade comment "wgmanager: NAT tunnel subnet"\n';
		if (length(subnet6))
			rules += '\tip6 saddr ' + subnet6 + ' oifname != "' + ifname + '" masquerade comment "wgmanager: NAT tunnel subnet v6"\n';
		body += 'chain wgmanager_snat_' + ifname + ' {\n' +
			'\ttype nat hook postrouting priority srcnat; policy accept;\n' +
			rules +
			'}\n';
	}
	if (isolate) {
		body += 'chain wgmanager_isolate_' + ifname + ' {\n' +
			'\ttype filter hook forward priority filter - 1; policy accept;\n' +
			'\tiifname "' + ifname + '" oifname "' + ifname + '" ct state established,related accept\n' +
			'\tiifname "' + ifname + '" oifname "' + ifname + '" drop comment "wgmanager: client isolation"\n' +
			'}\n';
	}
	if (length(body)) {
		run('mkdir -p /etc/nftables.d');
		fs.writefile(path, body);
	}
	else {
		try {
			fs.unlink(path);
		} catch (e) {}
	}
	// fw4 reload 不会回收已从 include 移除的链，这里显式删除
	if (index(body, 'wgmanager_snat_' + ifname) < 0)
		run('nft delete chain inet fw4 wgmanager_snat_' + ifname);
	if (index(body, 'wgmanager_isolate_' + ifname) < 0)
		run('nft delete chain inet fw4 wgmanager_isolate_' + ifname);
}

function build_client_conf(c, iface_name, pub) {
	let iface = iface_section(c, iface_name);
	let s = secret_of(c, iface_name, pub);
	if (iface == null || s == null)
		return '';
	let m = meta_server(c, iface_name);
	let dns = m != null ? (m.sec.dns ? m.sec.dns : '') : '';
	if (s.sec.client_dns && length(s.sec.client_dns))
		dns = s.sec.client_dns;
	let allowed = '0.0.0.0/0';
	if (s.sec.client_allowed_ips && length(s.sec.client_allowed_ips))
		allowed = s.sec.client_allowed_ips;
	let endpoint = m != null ? (m.sec.endpoint ? m.sec.endpoint : '') : '';
	let port = iface.sec.listen_port ? iface.sec.listen_port : DEFAULT_PORT;
	if (!length(endpoint)) {
		endpoint = wan_ip();
		if (!length(endpoint))
			endpoint = wan_ip6();
	}
	if (length(endpoint) && index(endpoint, ':') >= 0 && substr(endpoint, 0, 1) != '[')
		endpoint = '[' + endpoint + ']';
	let server_pub = server_pubkey(c, iface);
	let hosts = client_hosts(peer_of(c, iface_name, pub), s);
	let lines = [];
	push(lines, '[Interface]');
	push(lines, 'PrivateKey = ' + (s.sec.private_key ? s.sec.private_key : ''));
	let addr_line = length(hosts.host4) ? hosts.host4 + '/32' : '';
	if (length(hosts.host6))
		addr_line += (length(addr_line) ? ', ' : '') + hosts.host6 + '/128';
	push(lines, 'Address = ' + addr_line);
	if (length(dns))
		push(lines, 'DNS = ' + dns);
	push(lines, '');
	push(lines, '[Peer]');
	push(lines, 'PublicKey = ' + server_pub);
	if (s.sec.preshared_key && length(s.sec.preshared_key))
		push(lines, 'PresharedKey = ' + s.sec.preshared_key);
	if (length(endpoint))
		push(lines, 'Endpoint = ' + endpoint + ':' + port);
	push(lines, 'AllowedIPs = ' + allowed);
	push(lines, 'PersistentKeepalive = 25');
	return join('\n', lines) + '\n';
}

function want_iface(args) {
	return args != null && type(args.iface) == 'string' ? trim(args.iface) : '';
}

function rpc_status(args) {
	let c = uci_open();
	let iface = iface_section(c, trim(want_iface(args)));
	if (iface == null)
		return { ok: true, exists: false, enabled: false, running: false, peers: [] };

	let runtime = {};
	let dump = trim(run('wg show ' + iface.name + ' dump'));
	if (length(dump)) {
		let lines = split(dump, '\n');
		for (let i = 1; i < length(lines); i++) {
			let f = split(lines[i], '\t');
			if (length(f) < 8)
				continue;
			runtime[f[0]] = {
				endpoint: f[2] == '(none)' ? '' : f[2],
				latest_handshake: int(f[4]),
				rx: int(f[5]),
				tx: int(f[6])
			};
		}
	}

	let peers = [];
	let now = now_ts();
	for (let p in peers_of(c, iface.name)) {
		let pub = p.sec.public_key ? p.sec.public_key : '';
		let rt = runtime[pub];
		let sc = secret_of(c, iface.name, pub);
		let hosts = client_hosts(p, sc);
		let leased = hosts.host4, leased6 = hosts.host6;
		let name = p.sec.description ? p.sec.description : 'peer-' + substr(pub, 0, 8);
		let exp = sc != null ? client_expires(sc.sec) : 0;
		push(peers, {
			pubkey: pub,
			name: name,
			address: leased,
			address6: leased6,
			disabled: p.sec.disabled == '1',
			handshake: rt != null ? rt.latest_handshake : 0,
			rx: rt != null ? rt.rx : 0,
			tx: rt != null ? rt.tx : 0,
			expires: exp,
			expired: exp > 0 && exp <= now,
			client_allowed_ips: sc != null && sc.sec.client_allowed_ips ? sc.sec.client_allowed_ips : '0.0.0.0/0',
			client_dns: sc != null && sc.sec.client_dns ? sc.sec.client_dns : '',
			remote_subnets: remote_subnets_of(p.sec.allowed_ips, leased, leased6)
		});
	}

	return {
		ok: true,
		exists: true,
		iface: iface.name,
		enabled: iface.sec.disabled != '1',
		running: length(dump) > 0,
		listen_port: iface.sec.listen_port ? iface.sec.listen_port : DEFAULT_PORT,
		address: iface_v4(iface),
		address6: iface_v6(iface),
		server_pubkey: server_pubkey(c, iface),
		peers: peers
	};
}

function rpc_get_config(args) {
	let want = trim(want_iface(args));
	let c = uci_open();
	let iface = iface_section(c, want);
	let m = meta_server(c, iface != null ? iface.name : want);
	let ms = m != null ? m.sec : {};
	let addr = iface != null ? iface_v4(iface) : '';
	let addr6 = iface != null ? iface_v6(iface) : '';
	let mtu = '';
	if (iface != null && iface.sec.mtu)
		mtu = iface.sec.mtu;
	return {
		ok: true,
		exists: iface != null,
		interface: iface != null ? iface.name : (length(want) ? want : WG_IFACE),
		listen_port: iface != null && iface.sec.listen_port ? iface.sec.listen_port : DEFAULT_PORT,
		address: length(addr) ? addr : DEFAULT_ADDR,
		address6: addr6,
		subnet: length(addr) ? subnet_of(addr) : '',
		subnet6: subnet6_of(addr6),
		dns: ms.dns ? ms.dns : '1.1.1.1',
		endpoint: ms.endpoint ? ms.endpoint : '',
		nat: ms.nat == '1',
		allow_router: ms.allow_router == '1',
		isolate_clients: ms.isolate_clients == '1',
		mtu: mtu,
		lan_cidrs: iface_cidrs('lan'),
		version: pkg_version(),
		enabled: iface != null && iface.sec.disabled != '1'
	};
}

function apply_firewall(c, name, enabled, port, allow_router) {
	let rule = 'wgmanager_rule_' + name;
	let zone = 'wgmanager_zone_' + name;
	let zname = 'wgmanager_' + name;
	let fwd_wan = 'wgmanager_fwd_wan_' + name;
	let fwd_lan = 'wgmanager_fwd_lan_' + name;
	let fwd_l2wg = 'wgmanager_fwd_lan2wg_' + name;
	if (enabled) {
		c.set(FW, rule, 'rule');
		c.set(FW, rule, 'name', 'Allow-WireGuard-' + name);
		c.set(FW, rule, 'src', 'wan');
		c.set(FW, rule, 'proto', 'udp');
		c.set(FW, rule, 'dest_port', port);
		c.set(FW, rule, 'target', 'ACCEPT');

		c.set(FW, zone, 'zone');
		c.set(FW, zone, 'name', zname);
		c.set(FW, zone, 'input', allow_router ? 'ACCEPT' : 'REJECT');
		c.set(FW, zone, 'output', 'ACCEPT');
		c.set(FW, zone, 'forward', 'ACCEPT');
		// NAT 由 /etc/nftables.d 的自定义链按隧道网段处理；
		// zone masq 会 SNAT 所有出 wg 的流量（含站点互访），这里固定关闭
		c.set(FW, zone, 'masq', '0');
		c.set(FW, zone, 'network', [ name ]);

		c.set(FW, fwd_wan, 'forwarding');
		c.set(FW, fwd_wan, 'src', zname);
		c.set(FW, fwd_wan, 'dest', 'wan');

		c.set(FW, fwd_lan, 'forwarding');
		c.set(FW, fwd_lan, 'src', zname);
		c.set(FW, fwd_lan, 'dest', 'lan');

		// 本机 LAN 主动访问客户端侧子网（site-to-site）
		c.set(FW, fwd_l2wg, 'forwarding');
		c.set(FW, fwd_l2wg, 'src', 'lan');
		c.set(FW, fwd_l2wg, 'dest', zname);
	}
	else {
		let dels = [ rule, zone, fwd_wan, fwd_lan, fwd_l2wg ];
		for (let sname in dels) {
			try {
				c.delete(FW, sname);
			} catch (e) {}
		}
	}
	if (name == WG_IFACE) {
		let legacy = [ 'wgmanager_rule', 'wgmanager_zone', 'wgmanager_fwd_wan', 'wgmanager_fwd_lan',
			'wgmanager_fwd_lan2wg' ];
		for (let sname in legacy) {
			try {
				c.delete(FW, sname);
			} catch (e) {}
		}
	}
}

function rpc_save_server(args) {
	let d = args;
	if (args != null && type(args.data) == 'object')
		d = args.data;
	if (type(d) != 'object')
		fail('参数无效');

	let port = d.listen_port != null ? trim('' + d.listen_port) : DEFAULT_PORT;
	if (!length(port))
		port = DEFAULT_PORT;
	if (!match(port, /^[0-9]+$/) || int(port) < 1 || int(port) > 65535)
		fail('监听端口无效');

	let addr = d.address != null ? trim('' + d.address) : DEFAULT_ADDR;
	if (!valid_cidr4(addr))
		fail('隧道地址需为 CIDR 格式，例如 10.8.0.1/24');
	let p4 = split(addr, '/');
	if (int(p4[1]) != 24)
		fail('IPv4 隧道地址目前仅支持 /24 前缀');

	let addr6 = d.address6 != null ? trim('' + d.address6) : '';
	if (length(addr6)) {
		if (!valid_cidr6(addr6))
			fail('IPv6 隧道地址需为 CIDR 格式，例如 fd00:8::1/64');
		let p6 = split(addr6, '/');
		if (int(p6[1]) != 64)
			fail('IPv6 隧道地址目前仅支持 /64 前缀');
		if (length(v6_expand(p6[0])) != 8)
			fail('IPv6 隧道地址无效');
	}

	let dns = d.dns != null ? trim('' + d.dns) : '';
	let endpoint = d.endpoint != null ? trim('' + d.endpoint) : '';
	let mtu = d.mtu != null ? trim('' + d.mtu) : '';
	if (length(mtu) && (!match(mtu, /^[0-9]+$/) || int(mtu) < 576 || int(mtu) > 1500))
		fail('MTU 需在 576-1500 之间');
	let enabled = d.enabled == true || d.enabled == 1 || d.enabled == '1';
	let nat = d.nat == true || d.nat == 1 || d.nat == '1';
	let allow_router = d.allow_router == true || d.allow_router == 1 || d.allow_router == '1';
	let isolate = d.isolate_clients == true || d.isolate_clients == 1 || d.isolate_clients == '1';

	let want = d.iface != null ? trim('' + d.iface) : '';
	if (length(want) && !valid_iface_name(want))
		fail('实例名只能包含字母、数字和下划线，最长 15 个字符');

	let c = uci_open();
	let iface = iface_section(c, want);
	let name = iface != null ? iface.name : (length(want) ? want : WG_IFACE);
	if (c.get(NET, name) == null) {
		c.set(NET, name, 'interface');
	}
	else {
		let proto = c.get(NET, name, 'proto');
		if (type(proto) == 'string' && length(proto) && proto != 'wireguard')
			fail('接口 ' + name + ' 已存在且不是 WireGuard 接口');
	}
	c.set(NET, name, 'proto', 'wireguard');
	let key = c.get(NET, name, 'private_key');
	if (type(key) != 'string' || !length(key)) {
		let k = genkey();
		if (!length(k))
			fail('生成密钥失败（wireguard-tools 不可用）');
		c.set(NET, name, 'private_key', k);
	}

	// 已有客户端时不允许改隧道网段：已分配的地址、对端路由与 NAT 规则都会失配
	if (iface != null && length(peers_of(c, name))) {
		let old4 = subnet_of(iface_v4(iface));
		let new4 = subnet_of(addr);
		if (length(old4) && old4 != new4)
			fail('已有客户端时不能修改 IPv4 隧道网段，请先删除全部客户端或新建实例');
		let old6 = subnet6_of(iface_v6(iface));
		let new6 = subnet6_of(addr6);
		if (old6 != new6)
			fail('已有客户端时不能修改 IPv6 隧道网段，请先删除全部客户端或新建实例');
	}

	c.set(NET, name, 'listen_port', port);
	c.set(NET, name, 'addresses', length(addr6) ? [ addr, addr6 ] : [ addr ]);
	if (length(mtu))
		c.set(NET, name, 'mtu', mtu);
	else
		c.set(NET, name, 'mtu', '');
	if (enabled)
		c.set(NET, name, 'disabled', '');
	else
		c.set(NET, name, 'disabled', '1');

	snat_sync(name, subnet_of(addr), subnet6_of(addr6), enabled && nat, enabled && isolate);

	let m = meta_server(c, name);
	let msid = m != null ? m.name : (name == WG_IFACE ? 'server' : 'server_' + name);
	c.set(META, msid, 'server');
	c.set(META, msid, 'interface', name);
	c.set(META, msid, 'dns', dns);
	c.set(META, msid, 'endpoint', endpoint);
	c.set(META, msid, 'nat', nat ? '1' : '0');
	c.set(META, msid, 'allow_router', allow_router ? '1' : '0');
	c.set(META, msid, 'isolate_clients', isolate ? '1' : '0');

	apply_firewall(c, name, enabled, port, allow_router);

	c.commit(NET);
	c.commit(META);
	c.commit(FW);

	run('ifup ' + name);
	run('fw4 reload');
	respond({ ok: true, interface: name });
}

function rpc_add_client(args) {
	let c = uci_open();
	let iface = iface_section(c, want_iface(args));
	if (iface == null)
		fail('请先在页面上保存服务器配置');

	let peers = peers_of(c, iface.name);
	let ip = next_client_ip(iface, peers);
	if (!length(ip))
		fail('地址池已满（最多 253 个客户端）');
	let ip6 = '';
	if (length(iface_v6(iface))) {
		ip6 = next_client_ip6(iface, peers);
		if (!length(ip6))
			fail('IPv6 地址池已用尽');
	}

	let priv = genkey();
	let pub = pubkey(priv);
	if (!length(priv) || !length(pub))
		fail('生成客户端密钥失败');

	let psk = trim(run('wg genpsk'));
	let name = sanitize_name(args != null ? args.name : '');
	if (!length(name))
		name = 'client-' + ip;

	let remote = trim(args != null && args.remote_subnets != null ? '' + args.remote_subnets : '');
	let err = subnet_error(c, iface, remote, '', '', false);
	if (length(err))
		fail(err);

	let ips = trim(args != null && args.allowed_ips != null ? '' + args.allowed_ips : '');
	if (!length(ips))
		ips = '0.0.0.0/0';
	if (!valid_allowed_list(ips))
		fail('AllowedIPs 格式无效，例如 0.0.0.0/0 或 192.168.5.0/24,10.8.0.0/24');
	let dns = trim(args != null && args.dns != null ? '' + args.dns : '');
	let exp_raw = args != null && args.expires != null ? trim('' + args.expires) : '';
	if (length(exp_raw) && !match(exp_raw, /^[0-9]+$/))
		fail('到期时间格式无效');
	let expires = length(exp_raw) ? int(exp_raw) : 0;

	let sid = c.add(NET, 'wireguard_' + iface.name);
	if (type(sid) != 'string' || !length(sid))
		fail('写入客户端失败');

	c.set(NET, sid, 'description', name);
	c.set(NET, sid, 'public_key', pub);
	c.set(NET, sid, 'allowed_ips', peer_allowed(ip, ip6, remote));
	c.set(NET, sid, 'route_allowed_ips', '1');
	c.set(NET, sid, 'persistent_keepalive', '25');
	if (length(psk))
		c.set(NET, sid, 'preshared_key', psk);

	let secret = 'c_' + replace(pub, /[^A-Za-z0-9]/g, '');
	c.set(META, secret, 'client');
	c.set(META, secret, 'interface', iface.name);
	c.set(META, secret, 'name', name);
	c.set(META, secret, 'public_key', pub);
	c.set(META, secret, 'private_key', priv);
	c.set(META, secret, 'address', ip);
	if (length(ip6))
		c.set(META, secret, 'address6', ip6);
	if (length(psk))
		c.set(META, secret, 'preshared_key', psk);
	c.set(META, secret, 'client_allowed_ips', ips);
	c.set(META, secret, 'client_dns', dns);
	c.set(META, secret, 'expires', expires > 0 ? '' + expires : '');
	if (expires > 0 && expires <= now_ts())
		c.set(NET, sid, 'disabled', '1');

	c.commit(NET);
	c.commit(META);
	run('ifup ' + iface.name);

	respond({
		ok: true,
		name: name,
		address: ip,
		address6: ip6,
		public_key: pub,
		config: build_client_conf(c, iface.name, pub)
	});
}

function rpc_del_client(args) {
	let pub = args != null && type(args.pubkey) == 'string' ? args.pubkey : '';
	if (!length(pub))
		fail('缺少公钥');
	let c = uci_open();
	let iface = iface_section(c, want_iface(args));
	if (iface == null)
		fail('服务器未配置');
	let p = peer_of(c, iface.name, pub);
	if (p == null)
		fail('客户端不存在');
	c.delete(NET, p.name);
	let s = secret_of(c, iface.name, pub);
	if (s != null) {
		try {
			c.delete(META, s.name);
		} catch (e) {}
	}
	c.commit(NET);
	c.commit(META);
	run('ifup ' + iface.name);
	respond({ ok: true });
}

function rpc_toggle_client(args) {
	let pub = args != null && type(args.pubkey) == 'string' ? args.pubkey : '';
	let disabled = args != null && (args.disabled == true || args.disabled == 1 || args.disabled == '1');
	if (!length(pub))
		fail('缺少公钥');
	let c = uci_open();
	let iface = iface_section(c, want_iface(args));
	if (iface == null)
		fail('服务器未配置');
	let p = peer_of(c, iface.name, pub);
	if (p == null)
		fail('客户端不存在');
	if (!disabled) {
		let s = secret_of(c, iface.name, pub);
		let exp = s != null ? client_expires(s.sec) : 0;
		if (exp > 0 && exp <= now_ts())
			fail('客户端已到期，请先延长有效期再启用');
	}
	c.set(NET, p.name, 'disabled', disabled ? '1' : '');
	c.commit(NET);
	run('ifup ' + iface.name);
	respond({ ok: true });
}

function rpc_export_client(args) {
	let pub = args != null && type(args.pubkey) == 'string' ? args.pubkey : '';
	if (!length(pub))
		fail('缺少公钥');
	let c = uci_open();
	let iface = iface_section(c, want_iface(args));
	if (iface == null)
		fail('服务器未配置');
	let conf = build_client_conf(c, iface.name, pub);
	if (!length(conf))
		fail('该客户端没有保存的私钥，无法导出');
	respond({ ok: true, config: conf });
}

function rpc_update_client(args) {
	let pub = args != null && type(args.pubkey) == 'string' ? args.pubkey : '';
	if (!length(pub))
		fail('缺少公钥');
	let c = uci_open();
	let iface = iface_section(c, want_iface(args));
	if (iface == null)
		fail('服务器未配置');
	let p = peer_of(c, iface.name, pub);
	if (p == null)
		fail('客户端不存在');
	let s = secret_of(c, iface.name, pub);
	if (s == null)
		fail('该客户端缺少私钥记录，无法编辑');

	let name = sanitize_name(args.name);
	let ips = trim(args.allowed_ips != null ? '' + args.allowed_ips : '');
	if (!length(ips))
		ips = '0.0.0.0/0';
	if (!valid_allowed_list(ips))
		fail('AllowedIPs 格式无效，例如 0.0.0.0/0 或 192.168.5.0/24,10.8.0.0/24');
	let dns = trim(args.dns != null ? '' + args.dns : '');
	let exp_raw = args.expires != null ? trim('' + args.expires) : '';
	if (length(exp_raw) && !match(exp_raw, /^[0-9]+$/))
		fail('到期时间格式无效');
	let expires = length(exp_raw) ? int(exp_raw) : 0;

	let remote = trim(args.remote_subnets != null ? '' + args.remote_subnets : '');
	let err = subnet_error(c, iface, remote, pub, '', false);
	if (length(err))
		fail(err);

	if (length(name)) {
		c.set(NET, p.name, 'description', name);
		c.set(META, s.name, 'name', name);
	}
	let hosts = client_hosts(p, s);
	c.set(NET, p.name, 'allowed_ips', peer_allowed(hosts.host4, hosts.host6, remote));
	c.set(NET, p.name, 'route_allowed_ips', '1');
	c.set(META, s.name, 'interface', iface.name);
	c.set(META, s.name, 'client_allowed_ips', ips);
	c.set(META, s.name, 'client_dns', dns);
	c.set(META, s.name, 'expires', expires > 0 ? '' + expires : '');

	let now = now_ts();
	if (expires > 0 && expires <= now)
		c.set(NET, p.name, 'disabled', '1');

	c.commit(NET);
	c.commit(META);

	// allowed_ips 可能变化（客户端侧子网），需要重配接口才能下发路由
	run('ifup ' + iface.name);

	respond({ ok: true, config: build_client_conf(c, iface.name, pub) });
}

function rpc_enforce_expiry(args) {
	let want = want_iface(args);
	let c = uci_open();
	let ifaces = [];
	if (length(want)) {
		let one = iface_section(c, want);
		if (one != null)
			push(ifaces, one);
	}
	else {
		ifaces = wireguard_ifaces(c);
	}
	let now = now_ts();
	let changed = 0;
	let dirty = [];
	for (let iface in ifaces) {
		let hit = 0;
		for (let sname, s in load_all(c, META)) {
			if (type(s) != 'object' || s['.type'] != 'client')
				continue;
			let owner = s.interface ? s.interface : '';
			if (length(owner) && owner != iface.name)
				continue;
			let exp = client_expires(s);
			if (exp <= 0 || exp > now)
				continue;
			let pub = s.public_key ? s.public_key : '';
			let p = peer_of(c, iface.name, pub);
			if (p == null || p.sec.disabled == '1')
				continue;
			c.set(NET, p.name, 'disabled', '1');
			hit++;
		}
		if (hit) {
			changed += hit;
			push(dirty, iface.name);
		}
	}
	if (changed) {
		c.commit(NET);
		for (let n in dirty)
			run('ifup ' + n);
	}
	respond({ ok: true, changed: changed });
}

function rpc_import_client(args) {
	let text = args != null && type(args.config) == 'string' ? args.config : '';
	if (!length(trim(text)))
		fail('配置内容为空');

	let priv = conf_field(text, 'PrivateKey');
	if (!match(priv, /^[A-Za-z0-9+\/]{43}=$/))
		fail('PrivateKey 无效');
	let pub = pubkey(priv);
	if (!length(pub))
		fail('无法从私钥推导公钥');
	let psk = conf_field(text, 'PresharedKey');
	if (length(psk) && !match(psk, /^[A-Za-z0-9+\/]{43}=$/))
		fail('PresharedKey 无效');

	let addr_parts = split(conf_field(text, 'Address'), ',');
	let want = '', want6 = '', want6_full = '';
	for (let a in addr_parts) {
		a = trim(a);
		if (index(a, ':') >= 0) {
			if (!length(want6)) {
				want6 = v6_host(a);
				want6_full = a;
			}
		}
		else if (!length(want)) {
			want = ip_only(a);
		}
	}
	let allowed = conf_field(text, 'AllowedIPs');
	if (!length(allowed))
		allowed = '0.0.0.0/0';
	if (!valid_allowed_list(allowed))
		fail('配置中的 AllowedIPs 无效');
	let dns = conf_field(text, 'DNS');

	let c = uci_open();
	let iface = iface_section(c, want_iface(args));
	if (iface == null)
		fail('请先在页面上保存服务器配置');
	if (peer_of(c, iface.name, pub) != null)
		fail('该客户端已存在');

	let server_addr = iface_v4(iface);
	let peers = peers_of(c, iface.name);
	let ip = '';
	if (length(want) && ip_in_subnet(want, server_addr) && !ip_used(peers, want))
		ip = want;
	else
		ip = next_client_ip(iface, peers);
	if (!length(ip))
		fail('无法分配隧道地址');

	let ip6 = '';
	let saddr6 = iface_v6(iface);
	if (length(saddr6)) {
		// 配置里的 IPv6 地址前缀一致且未被占用时沿用，否则重新分配
		if (length(want6) && length(want6_full) && v6_same_prefix(want6_full, saddr6) &&
			v6_host_free(iface, peers, want6))
			ip6 = v6_client_addr(saddr6, want6);
		else {
			ip6 = next_client_ip6(iface, peers);
			if (!length(ip6))
				fail('IPv6 地址池已用尽');
		}
	}

	let name = sanitize_name(args.name);
	if (!length(name))
		name = 'imported-' + ip;

	let remote = trim(args.remote_subnets != null ? '' + args.remote_subnets : '');
	let err = subnet_error(c, iface, remote, '', '', false);
	if (length(err))
		fail(err);

	let sid = c.add(NET, 'wireguard_' + iface.name);
	if (type(sid) != 'string' || !length(sid))
		fail('写入客户端失败');
	c.set(NET, sid, 'description', name);
	c.set(NET, sid, 'public_key', pub);
	c.set(NET, sid, 'allowed_ips', peer_allowed(ip, ip6, remote));
	c.set(NET, sid, 'route_allowed_ips', '1');
	c.set(NET, sid, 'persistent_keepalive', '25');
	if (length(psk))
		c.set(NET, sid, 'preshared_key', psk);

	let secret = 'c_' + replace(pub, /[^A-Za-z0-9]/g, '');
	c.set(META, secret, 'client');
	c.set(META, secret, 'interface', iface.name);
	c.set(META, secret, 'name', name);
	c.set(META, secret, 'public_key', pub);
	c.set(META, secret, 'private_key', priv);
	c.set(META, secret, 'address', ip);
	if (length(ip6))
		c.set(META, secret, 'address6', ip6);
	c.set(META, secret, 'client_allowed_ips', allowed);
	if (length(dns))
		c.set(META, secret, 'client_dns', dns);
	if (length(psk))
		c.set(META, secret, 'preshared_key', psk);

	c.commit(NET);
	c.commit(META);
	run('ifup ' + iface.name);

	respond({
		ok: true,
		name: name,
		address: ip,
		public_key: pub,
		config: build_client_conf(c, iface.name, pub)
	});
}
function rpc_export_backup(args) {
	let c = uci_open();
	let iface = iface_section(c, want_iface(args));
	if (iface == null)
		fail('服务器未配置，暂无可备份的内容');
	let m = meta_server(c, iface.name);
	let ms = m != null ? m.sec : {};
	let clients = [];
	for (let p in peers_of(c, iface.name)) {
		let pub = p.sec.public_key ? p.sec.public_key : '';
		let s = secret_of(c, iface.name, pub);
		let hosts = client_hosts(p, s);
		let cip = hosts.host4, cip6 = hosts.host6;
		push(clients, {
			name: p.sec.description ? p.sec.description : '',
			public_key: pub,
			private_key: s != null && s.sec.private_key ? s.sec.private_key : '',
			preshared_key: p.sec.preshared_key ? p.sec.preshared_key : '',
			address: cip,
			address6: cip6,
			expires: s != null ? client_expires(s.sec) : 0,
			client_allowed_ips: s != null && s.sec.client_allowed_ips ? s.sec.client_allowed_ips : '0.0.0.0/0',
			client_dns: s != null && s.sec.client_dns ? s.sec.client_dns : '',
			remote_subnets: remote_subnets_of(p.sec.allowed_ips, cip, cip6),
			disabled: p.sec.disabled == '1'
		});
	}
	let addr4x = iface_v4(iface);
	let addr6x = iface_v6(iface);
	respond({
		ok: true,
		backup: {
			version: 1,
			server: {
				interface: iface.name,
				private_key: iface.sec.private_key ? iface.sec.private_key : '',
				listen_port: iface.sec.listen_port ? iface.sec.listen_port : DEFAULT_PORT,
				address: length(addr4x) ? addr4x : DEFAULT_ADDR,
				address6: addr6x,
				mtu: iface.sec.mtu ? iface.sec.mtu : '',
				disabled: iface.sec.disabled == '1',
				dns: ms.dns ? ms.dns : '',
				endpoint: ms.endpoint ? ms.endpoint : '',
				nat: ms.nat == '1',
				allow_router: ms.allow_router == '1',
				isolate_clients: ms.isolate_clients == '1'
			},
			clients: clients
		}
	});
}

function clear_clients(c, iface_name) {
	let pubs = {};
	for (let p in peers_of(c, iface_name)) {
		let pub = p.sec.public_key ? p.sec.public_key : '';
		if (length(pub))
			pubs[pub] = true;
		try {
			c.delete(NET, p.name);
		} catch (e) {}
	}
	let all = load_all(c, META);
	for (let sname, s in all) {
		if (type(s) != 'object' || s['.type'] != 'client')
			continue;
		let pub = s.public_key ? s.public_key : '';
		if (!pubs[pub])
			continue;
		try {
			c.delete(META, sname);
		} catch (e) {}
	}
}

function rpc_import_backup(args) {
	let raw = args != null && type(args.data) == 'string' ? args.data : '';
	if (!length(trim(raw)))
		fail('备份内容为空');
	let bk;
	try {
		bk = json(raw);
	} catch (e) {
		fail('备份内容不是合法的 JSON');
	}
	if (type(bk) != 'object' || type(bk.server) != 'object')
		fail('备份格式不正确：缺少 server 段');

	let sv = bk.server;
	let priv = sv.private_key != null ? trim('' + sv.private_key) : '';
	if (!match(priv, /^[A-Za-z0-9+\/]{43}=$/))
		fail('备份中的服务器私钥无效');
	let port = sv.listen_port != null ? trim('' + sv.listen_port) : DEFAULT_PORT;
	if (!length(port))
		port = DEFAULT_PORT;
	if (!match(port, /^[0-9]+$/) || int(port) < 1 || int(port) > 65535)
		fail('备份中的监听端口无效');
	let addr = sv.address != null ? trim('' + sv.address) : DEFAULT_ADDR;
	if (!valid_cidr4(addr))
		fail('备份中的隧道地址无效');
	let p4b = split(addr, '/');
	if (int(p4b[1]) != 24)
		fail('备份中的 IPv4 隧道地址仅支持 /24 前缀');
	let addr6b = sv.address6 != null ? trim('' + sv.address6) : '';
	if (length(addr6b)) {
		if (!valid_cidr6(addr6b))
			fail('备份中的 IPv6 隧道地址无效');
		let p6b = split(addr6b, '/');
		if (int(p6b[1]) != 64)
			fail('备份中的 IPv6 隧道地址仅支持 /64 前缀');
		if (length(v6_expand(p6b[0])) != 8)
			fail('备份中的 IPv6 隧道地址无效');
	}
	let mtu = sv.mtu != null ? trim('' + sv.mtu) : '';
	if (length(mtu) && (!match(mtu, /^[0-9]+$/) || int(mtu) < 576 || int(mtu) > 1500))
		fail('备份中的 MTU 无效');
	let enabled = !(sv.disabled == true || sv.disabled == '1' || sv.disabled == 1);
	let nat = sv.nat == true || sv.nat == '1' || sv.nat == 1;
	let allow_router = sv.allow_router == true || sv.allow_router == '1' || sv.allow_router == 1;
	let isolate = sv.isolate_clients == true || sv.isolate_clients == '1' || sv.isolate_clients == 1;
	let dns = sv.dns != null ? trim('' + sv.dns) : '';
	let endpoint = sv.endpoint != null ? trim('' + sv.endpoint) : '';

	let want = want_iface(args);
	if (length(want) && !valid_iface_name(want))
		fail('实例名只能包含字母、数字和下划线，最长 15 个字符');

	let c = uci_open();
	let iface = iface_section(c, want);
	let name = iface != null ? iface.name : (length(want) ? want : WG_IFACE);
	if (c.get(NET, name) == null) {
		c.set(NET, name, 'interface');
		c.set(NET, name, 'proto', 'wireguard');
	}
	else {
		let cproto = c.get(NET, name, 'proto');
		if (type(cproto) == 'string' && length(cproto) && cproto != 'wireguard')
			fail('接口 ' + name + ' 已存在且不是 WireGuard 接口');
	}
	clear_clients(c, name);

	c.set(NET, name, 'proto', 'wireguard');
	c.set(NET, name, 'private_key', priv);
	c.set(NET, name, 'listen_port', port);
	c.set(NET, name, 'addresses', length(addr6b) ? [ addr, addr6b ] : [ addr ]);
	c.set(NET, name, 'mtu', length(mtu) ? mtu : '');
	c.set(NET, name, 'disabled', enabled ? '' : '1');

	let m = meta_server(c, name);
	let msid = m != null ? m.name : (name == WG_IFACE ? 'server' : 'server_' + name);
	c.set(META, msid, 'server');
	c.set(META, msid, 'interface', name);
	c.set(META, msid, 'dns', dns);
	c.set(META, msid, 'endpoint', endpoint);
	c.set(META, msid, 'nat', nat ? '1' : '0');
	c.set(META, msid, 'allow_router', allow_router ? '1' : '0');
	c.set(META, msid, 'isolate_clients', isolate ? '1' : '0');

	let clients = type(bk.clients) == 'array' ? bk.clients : [];
	let count = 0;
	let now = now_ts();
	let used = [];
	let seen_pub = {}, seen_addr = {}, seen_addr6 = {};
	let server4 = ip_only(addr);
	let server6 = v6_host(addr6b);
	let iface_ref = { name: name, sec: { addresses: length(addr6b) ? [ addr, addr6b ] : [ addr ] } };
	for (let cl in clients) {
		if (type(cl) != 'object')
			continue;
		let cpriv = cl.private_key != null ? trim('' + cl.private_key) : '';
		let cpk = cl.public_key != null ? trim('' + cl.public_key) : '';
		if (match(cpriv, /^[A-Za-z0-9+\/]{43}=$/))
			cpk = pubkey(cpriv);
		if (!match(cpk, /^[A-Za-z0-9+\/]{43}=$/))
			continue;
		let cip = cl.address != null ? ip_only(trim('' + cl.address)) : '';
		if (!length(cip))
			continue;
		let cip6 = '';
		if (cl.address6 != null) {
			let t6 = trim('' + cl.address6);
			let h6 = v6_host(t6);
			if (length(h6))
				cip6 = v6_client_addr(t6, h6);
		}
		let cpsk = cl.preshared_key != null ? trim('' + cl.preshared_key) : '';
		if (length(cpsk) && !match(cpsk, /^[A-Za-z0-9+\/]{43}=$/))
			cpsk = '';
		let cname = sanitize_name(cl.name);
		if (!length(cname))
			cname = 'restored-' + (count + 1);
		let cips = cl.client_allowed_ips != null ? trim('' + cl.client_allowed_ips) : '';
		if (!valid_allowed_list(cips))
			cips = '0.0.0.0/0';
		let cdns = cl.client_dns != null ? trim('' + cl.client_dns) : '';
		let cexp = 0;
		if (cl.expires != null && match('' + cl.expires, /^[0-9]+$/))
			cexp = int(cl.expires);
		let cdis = cl.disabled == true || cl.disabled == '1' || cl.disabled == 1;
		let cremote = cl.remote_subnets != null ? trim('' + cl.remote_subnets) : '';

		// 备份内容同样要做校验：地址越界/重复、公钥重复都说明备份已损坏
		if (seen_pub[cpk] != null)
			fail('客户端 ' + cname + '：公钥与其他客户端重复');
		seen_pub[cpk] = true;
		if (!ip_in_subnet(cip, addr))
			fail('客户端 ' + cname + '：地址 ' + cip + ' 不在隧道网段 ' + addr + ' 内');
		if (length(server4) && cip == server4)
			fail('客户端 ' + cname + '：地址 ' + cip + ' 与服务器地址冲突');
		if (seen_addr[cip] != null)
			fail('客户端 ' + cname + '：地址 ' + cip + ' 与其他客户端重复');
		seen_addr[cip] = true;
		if (length(cip6)) {
			if (!length(addr6b))
				cip6 = '';
			else if (!v6_same_prefix(cip6, addr6b))
				fail('客户端 ' + cname + '：IPv6 地址前缀与隧道网段 ' + addr6b + ' 不一致');
			else {
				let h6 = v6_host(cip6);
				if (length(server6) && h6 == server6)
					fail('客户端 ' + cname + '：IPv6 地址与服务器地址冲突');
				if (seen_addr6[h6] != null)
					fail('客户端 ' + cname + '：IPv6 地址与其他客户端重复');
				seen_addr6[h6] = true;
				cip6 = v6_client_addr(addr6b, h6);
			}
		}

		let cerr = subnet_error(c, iface_ref, cremote, '', used, true);
		if (length(cerr))
			fail('客户端 ' + cname + '：' + cerr);

		let sid = c.add(NET, 'wireguard_' + name);
		if (type(sid) != 'string' || !length(sid))
			fail('恢复客户端失败');
		c.set(NET, sid, 'description', cname);
		c.set(NET, sid, 'public_key', cpk);
		c.set(NET, sid, 'allowed_ips', peer_allowed(cip, cip6, cremote));
		c.set(NET, sid, 'route_allowed_ips', '1');
		c.set(NET, sid, 'persistent_keepalive', '25');
		if (length(cpsk))
			c.set(NET, sid, 'preshared_key', cpsk);
		if (cdis || (cexp > 0 && cexp <= now))
			c.set(NET, sid, 'disabled', '1');

		let secret = 'c_' + replace(cpk, /[^A-Za-z0-9]/g, '');
		c.set(META, secret, 'client');
		c.set(META, secret, 'interface', name);
		c.set(META, secret, 'name', cname);
		c.set(META, secret, 'public_key', cpk);
		c.set(META, secret, 'private_key', cpriv);
		c.set(META, secret, 'address', cip);
		if (length(cip6))
			c.set(META, secret, 'address6', cip6);
		c.set(META, secret, 'client_allowed_ips', cips);
		if (length(cdns))
			c.set(META, secret, 'client_dns', cdns);
		if (cexp > 0)
			c.set(META, secret, 'expires', '' + cexp);
		if (length(cpsk))
			c.set(META, secret, 'preshared_key', cpsk);
		if (length(cremote))
			push(used, cremote);
		count++;
	}

	apply_firewall(c, name, enabled, port, allow_router);
	snat_sync(name, subnet_of(addr), subnet6_of(addr6b), enabled && nat, enabled && isolate);

	c.commit(NET);
	c.commit(META);
	c.commit(FW);

	run('ifup ' + name);
	run('fw4 reload');

	respond({ ok: true, clients: count });
}

function rpc_list_instances() {
	let c = uci_open();
	let res = [];
	let cur = iface_section(c);
	for (let iface in wireguard_ifaces(c)) {
		let dump = trim(run('wg show ' + iface.name + ' dump'));
		push(res, {
			name: iface.name,
			address: iface_v4(iface),
			address6: iface_v6(iface),
			listen_port: iface.sec.listen_port ? iface.sec.listen_port : DEFAULT_PORT,
			peers: length(peers_of(c, iface.name)),
			enabled: iface.sec.disabled != '1',
			running: length(dump) > 0,
			managed: meta_server(c, iface.name) != null
		});
	}
	return { ok: true, current: cur != null ? cur.name : '', instances: res };
}

function rpc_create_instance(args) {
	let name = args != null && type(args.name) == 'string' ? trim(args.name) : '';
	if (!valid_iface_name(name))
		fail('实例名只能包含字母、数字和下划线，最长 15 个字符');

	let c = uci_open();
	if (c.get(NET, name) != null)
		fail('接口 ' + name + ' 已存在');

	// 分配网段时避让已有实例与 LAN 网段，避免路由/NAT 互相覆盖
	let addr = next_free_subnet(wireguard_ifaces(c), iface_cidrs('lan'));
	if (!length(addr))
		fail('可用隧道网段已用尽');
	let port = next_free_port(wireguard_ifaces(c));
	if (!length(port))
		fail('可用监听端口已用尽');

	let priv = genkey();
	if (!length(priv))
		fail('生成密钥失败（wireguard-tools 不可用）');

	c.set(NET, name, 'interface');
	c.set(NET, name, 'proto', 'wireguard');
	c.set(NET, name, 'private_key', priv);
	c.set(NET, name, 'listen_port', port);
	c.set(NET, name, 'addresses', [ addr ]);

	let msid = name == WG_IFACE ? 'server' : 'server_' + name;
	c.set(META, msid, 'server');
	c.set(META, msid, 'interface', name);
	c.set(META, msid, 'dns', '');
	c.set(META, msid, 'endpoint', '');
	c.set(META, msid, 'nat', '0');
	c.set(META, msid, 'allow_router', '0');
	c.set(META, msid, 'isolate_clients', '0');

	// 新建实例即建好防火墙区域与放行规则，不等用户点保存
	apply_firewall(c, name, true, port, false);

	c.commit(NET);
	c.commit(META);
	c.commit(FW);
	run('ifup ' + name);
	run('fw4 reload');

	respond({ ok: true, interface: name, address: addr, listen_port: port });
}

function rpc_delete_instance(args) {
	let name = want_iface(args);
	if (!length(name))
		fail('缺少实例名');
	if (!valid_iface_name(name))
		fail('实例名无效');

	let c = uci_open();
	if (iface_section(c, name) == null)
		fail('实例 ' + name + ' 不存在');

	let pubs = {};
	for (let p in peers_of(c, name)) {
		let pub = p.sec.public_key ? p.sec.public_key : '';
		if (length(pub))
			pubs[pub] = true;
		try {
			c.delete(NET, p.name);
		} catch (e) {}
	}
	try {
		c.delete(NET, name);
	} catch (e) {}

	let m = meta_server(c, name);
	if (m != null) {
		try {
			c.delete(META, m.name);
		} catch (e) {}
	}
	for (let sname, s in load_all(c, META)) {
		if (type(s) != 'object' || s['.type'] != 'client')
			continue;
		let pub = s.public_key ? s.public_key : '';
		let owner = s.interface ? s.interface : '';
		if (owner != name && !pubs[pub])
			continue;
		try {
			c.delete(META, sname);
		} catch (e) {}
	}

	let ids = [
		'wgmanager_rule_' + name,
		'wgmanager_zone_' + name,
		'wgmanager_fwd_wan_' + name,
		'wgmanager_fwd_lan_' + name,
		'wgmanager_fwd_lan2wg_' + name
	];
	if (name == WG_IFACE)
		push(ids, 'wgmanager_rule', 'wgmanager_zone', 'wgmanager_fwd_wan', 'wgmanager_fwd_lan',
			'wgmanager_fwd_lan2wg');
	for (let sname in ids) {
		try {
			c.delete(FW, sname);
		} catch (e) {}
	}

	c.commit(NET);
	c.commit(META);
	c.commit(FW);

	snat_sync(name, '', '', false, false);

	run('ifdown ' + name);
	run('/etc/init.d/network reload');
	run('fw4 reload');

	respond({ ok: true, interface: name });
}

// ---- 配置自检 ----

function issue(level, code, scope, client, detail, fix) {
	return { level: level, code: code, scope: scope, client: client, detail: detail, fix: fix };
}

function fw_section(c, sid) {
	let all = load_all(c, FW);
	let s = all[sid];
	return type(s) == 'object' ? s : null;
}

function fw_digest(c, name) {
	return sprintf('%J', [
		fw_section(c, 'wgmanager_rule_' + name),
		fw_section(c, 'wgmanager_zone_' + name),
		fw_section(c, 'wgmanager_fwd_wan_' + name),
		fw_section(c, 'wgmanager_fwd_lan_' + name),
		fw_section(c, 'wgmanager_fwd_lan2wg_' + name)
	]);
}

function read_text(path) {
	try {
		let t = fs.readfile(path);
		return type(t) == 'string' ? t : null;
	} catch (e) {
		return null;
	}
}

function route_via(subnet, name) {
	let out = run((index(subnet, ':') >= 0 ? 'ip -6 route show ' : 'ip route show ') + subnet);
	return index(out, 'dev ' + name) >= 0;
}

function peer_exists_anywhere(c, pub) {
	if (!length(pub))
		return false;
	for (let iface in wireguard_ifaces(c)) {
		if (peer_of(c, iface.name, pub) != null)
			return true;
	}
	return false;
}

function check_firewall(c, iface, enabled, port, allow_router, out) {
	let name = iface.name;
	let zone = fw_section(c, 'wgmanager_zone_' + name);
	let rule = fw_section(c, 'wgmanager_rule_' + name);
	let wan = fw_section(c, 'wgmanager_fwd_wan_' + name);
	let lan = fw_section(c, 'wgmanager_fwd_lan_' + name);
	let l2wg = fw_section(c, 'wgmanager_fwd_lan2wg_' + name);
	if (!enabled) {
		if (zone != null || rule != null)
			push(out, issue('warn', 'fw_should_be_removed', 'firewall', '', '服务已停用，但仍存在 ' + name + ' 的防火墙段', 'firewall'));
		return;
	}
	if (rule == null) {
		push(out, issue('error', 'fw_rule_missing', 'firewall', '', '缺少 UDP ' + port + ' 放行规则', 'firewall'));
	}
	else if (('' + (rule.dest_port != null ? rule.dest_port : '')) != port) {
		push(out, issue('warn', 'fw_rule_port', 'firewall', '', '放行规则端口与当前监听端口 ' + port + ' 不一致', 'firewall'));
	}
	if (rule != null) {
		if (('' + (rule.src != null ? rule.src : '')) != 'wan')
			push(out, issue('warn', 'fw_rule_src', 'firewall', '', '放行规则的源区域不是 wan', 'firewall'));
		if (('' + (rule.proto != null ? rule.proto : '')) != 'udp')
			push(out, issue('warn', 'fw_rule_proto', 'firewall', '', '放行规则的协议不是 udp', 'firewall'));
	}
	if (zone == null) {
		push(out, issue('error', 'fw_zone_missing', 'firewall', '', '缺少防火墙区域 wgmanager_' + name, 'firewall'));
	}
	else {
		if (zone.forward != 'ACCEPT')
			push(out, issue('error', 'fw_zone_forward', 'firewall', '', '区域 forward 不是 ACCEPT，客户端互通会被拦截', 'firewall'));
		if (zone.masq == '1')
			push(out, issue('warn', 'fw_zone_masq', 'firewall', '', '区域开启了 masq，站点互访会被 SNAT 成隧道地址', 'firewall'));
		let want_input = allow_router ? 'ACCEPT' : 'REJECT';
		if (zone.input != want_input) {
			let d = (!allow_router && zone.input == 'ACCEPT')
				? '区域 input 为 ACCEPT，VPN 客户端可访问路由器服务'
				: '区域 input 为 ' + (zone.input ? zone.input : '(空)') + '，与「允许访问路由器」设置不一致';
			push(out, issue('warn', 'fw_zone_input', 'firewall', '', d, 'firewall'));
		}
		let hit = false;
		for (let n in as_list(zone.network)) {
			if (n == name)
				hit = true;
		}
		if (!hit)
			push(out, issue('warn', 'fw_zone_network', 'firewall', '', '区域未包含接口 ' + name, 'firewall'));
	}
	if (wan == null || lan == null || l2wg == null) {
		let miss = [];
		if (wan == null)
			push(miss, 'wg→wan');
		if (lan == null)
			push(miss, 'wg→lan');
		if (l2wg == null)
			push(miss, 'lan→wg');
		push(out, issue('warn', 'fw_forward_missing', 'firewall', '', '缺少转发规则：' + join('、', miss), 'firewall'));
	}
}

function check_zone_membership(c, iface, out) {
	let name = iface.name;
	let self_sid = 'wgmanager_zone_' + name;
	for (let sid, s in load_all(c, FW)) {
		if (type(s) != 'object' || s['.type'] != 'zone' || sid == self_sid)
			continue;
		for (let n in as_list(s.network)) {
			if (n == name)
				push(out, issue('error', 'iface_in_other_zone', 'firewall', '', '接口 ' + name + ' 同时属于区域 ' + (s.name ? s.name : sid) + '，策略会互相覆盖', ''));
		}
	}
}

function check_instance_overlap(c, iface, out) {
	let mine = [];
	let mine4 = subnet_of(iface_v4(iface));
	let mine6 = subnet6_of(iface_v6(iface));
	if (length(mine4))
		push(mine, mine4);
	if (length(mine6))
		push(mine, mine6);
	if (!length(mine))
		return;
	for (let o in wireguard_ifaces(c)) {
		if (o.name == iface.name)
			continue;
		let other = [];
		let o4 = subnet_of(iface_v4(o));
		let o6 = subnet6_of(iface_v6(o));
		if (length(o4))
			push(other, o4);
		if (length(o6))
			push(other, o6);
		if (length(other) && subnets_conflict(mine, other))
			push(out, issue('error', 'iface_subnet_overlap', 'server', '', '隧道网段与实例 ' + o.name + ' 重叠，路由与 NAT 会互相覆盖', ''));
	}
}

function check_nft(c, iface, enabled, out) {
	let name = iface.name;
	let m = meta_server(c, name);
	let nat = enabled && m != null && m.sec.nat == '1';
	let isolate = enabled && m != null && m.sec.isolate_clients == '1';
	let want4 = subnet_of(iface_v4(iface));
	let want6 = subnet6_of(iface_v6(iface));
	let want_nat = nat && (length(want4) || length(want6));
	let path = '/etc/nftables.d/90-wgmanager-' + name + '.nft';
	let text = read_text(path);
	let snat_chain = 'wgmanager_snat_' + name;
	let iso_chain = 'wgmanager_isolate_' + name;
	if (!want_nat && !isolate) {
		if (text != null)
			push(out, issue('warn', 'nft_stale', 'server', '', 'NAT 与客户端隔离均已关闭或服务停用，但仍存在 ' + path, 'snat'));
		return;
	}
	if (text == null) {
		push(out, issue('error', 'nft_missing', 'server', '', '缺少 ' + path, 'snat'));
		return;
	}
	if (want_nat) {
		if (index(text, snat_chain) < 0)
			push(out, issue('error', 'snat_missing', 'server', '', 'NAT 已开启但规则文件中缺少 ' + snat_chain, 'snat'));
		else {
			if (length(want4) && index(text, want4) < 0)
				push(out, issue('warn', 'snat_subnet4', 'server', '', 'NAT 规则中的 IPv4 网段与当前隧道地址不一致', 'snat'));
			if (length(want6) && index(text, want6) < 0)
				push(out, issue('warn', 'snat_subnet6', 'server', '', 'NAT 规则中的 IPv6 网段与当前隧道地址不一致', 'snat'));
		}
	}
	else if (index(text, snat_chain) >= 0) {
		push(out, issue('warn', 'snat_stale', 'server', '', 'NAT 已关闭，但规则文件中仍有 ' + snat_chain, 'snat'));
	}
	if (isolate && index(text, iso_chain) < 0)
		push(out, issue('warn', 'isolate_missing', 'server', '', '客户端隔离已开启，但规则文件中缺少 ' + iso_chain, 'snat'));
	if (!isolate && index(text, iso_chain) >= 0)
		push(out, issue('warn', 'isolate_stale', 'server', '', '客户端隔离已关闭，但规则文件中仍有 ' + iso_chain, 'snat'));
}

function check_runtime(c, iface, enabled, port, out) {
	let name = iface.name;
	if (!enabled)
		return;
	let dump = trim(run('wg show ' + name + ' dump'));
	if (!length(dump)) {
		push(out, issue('warn', 'iface_down', 'runtime', '', '接口未运行（未 ifup 或被停用）', 'ifup'));
		return;
	}
	let lp = trim(run('wg show ' + name + ' listen-port'));
	if (length(lp) && lp != port)
		push(out, issue('warn', 'port_mismatch', 'runtime', '', '运行中的监听端口 ' + lp + ' 与配置 ' + port + ' 不一致', 'ifup'));
	let live = {};
	let lines = split(dump, '\n');
	for (let i = 1; i < length(lines); i++) {
		let f = split(lines[i], '\t');
		if (length(f) >= 1 && length(f[0]))
			live[f[0]] = true;
	}
	for (let p in peers_of(c, name)) {
		if (p.sec.disabled == '1')
			continue;
		let pub = p.sec.public_key ? p.sec.public_key : '';
		let nm = p.sec.description ? p.sec.description : ('peer-' + substr(pub, 0, 8));
		if (!live[pub])
			push(out, issue('warn', 'peer_not_loaded', 'runtime', nm, '客户端未加载到运行态', 'ifup'));
	}
}

function check_clients(c, iface, allow_router, out) {
	let name = iface.name;
	let now = now_ts();
	let tunnel4 = iface_v4(iface);
	let tun4_only = ip_only(tunnel4);
	let seen = {};
	for (let p in peers_of(c, name)) {
		let pub = p.sec.public_key ? p.sec.public_key : '';
		let s = secret_of(c, name, pub);
		let pname = p.sec.description ? p.sec.description : ('peer-' + substr(pub, 0, 8));
		let hosts = client_hosts(p, s);
		if (s == null) {
			push(out, issue('warn', 'peer_unmanaged', 'client', pname, '客户端在 network 中存在但缺少元数据（无私有钥，无法导出配置）', 'adopt'));
		}
		else {
			if (length(s.sec.address) && hosts.host4 != s.sec.address)
				push(out, issue('warn', 'meta_addr_mismatch', 'client', pname, '元数据地址 ' + s.sec.address + ' 与 peer 地址 ' + (length(hosts.host4) ? hosts.host4 : '(空)') + ' 不一致', 'meta_from_peer'));
			if (length(s.sec.address6) && hosts.host6 != s.sec.address6)
				push(out, issue('warn', 'meta_addr6_mismatch', 'client', pname, '元数据 IPv6 地址 ' + s.sec.address6 + ' 与 peer 地址 ' + (length(hosts.host6) ? hosts.host6 : '(空)') + ' 不一致', 'meta_from_peer'));
			if (length(s.sec.name) && length(p.sec.description) && s.sec.name != p.sec.description)
				push(out, issue('info', 'name_mismatch', 'client', pname, '元数据名称 ' + s.sec.name + ' 与 peer 描述不一致', 'meta_from_peer'));
			let exp = client_expires(s.sec);
			if (exp > 0 && exp <= now && p.sec.disabled != '1')
				push(out, issue('warn', 'expired_enabled', 'client', pname, '客户端已到期但仍处于启用状态', 'expire'));
			if (!allow_router && length(tun4_only) && ip_only(s.sec.client_dns ? s.sec.client_dns : '') == tun4_only)
				push(out, issue('warn', 'dns_blocked_client', 'client', pname, '客户端 DNS 指向 ' + tun4_only + '，但未允许访问路由器', ''));
		}
		if (!length(hosts.host4)) {
			push(out, issue('error', 'peer_no_addr', 'client', pname, 'peer 没有可识别的 IPv4 隧道地址（/32）', ''));
		}
		else {
			if (length(tunnel4) && !ip_in_subnet(hosts.host4, tunnel4))
				push(out, issue('warn', 'peer_addr_outside', 'client', pname, '地址 ' + hosts.host4 + ' 不在隧道网段 ' + tunnel4 + ' 内', ''));
			if (seen[hosts.host4] != null)
				push(out, issue('error', 'dup_addr', 'client', pname, '地址 ' + hosts.host4 + ' 与其他客户端重复', ''));
			seen[hosts.host4] = true;
		}
		let remote = remote_subnets_of(p.sec.allowed_ips, hosts.host4, hosts.host6);
		if (length(remote)) {
			if (p.sec.route_allowed_ips != '1')
				push(out, issue('warn', 'route_flag_off', 'client', pname, '声明了对端网段但 route_allowed_ips 未开启', 'route_flag'));
			for (let sn in parse_cidr_list(remote)) {
				if (!route_via(sn, name))
					push(out, issue('error', 'route_missing', 'client', pname, '缺少到 ' + sn + ' 的路由（dev ' + name + '）', 'ifup'));
			}
			let err = subnet_error(c, iface, remote, pub, '', false);
			if (length(err))
				push(out, issue('error', 'subnet_conflict', 'client', pname, err, ''));
		}
	}
	for (let sname, s in load_all(c, META)) {
		if (type(s) != 'object' || s['.type'] != 'client')
			continue;
		let owner = s.interface ? s.interface : '';
		if (length(owner) && owner != name)
			continue;
		let pub = s.public_key ? s.public_key : '';
		if (length(pub) && peer_of(c, name, pub) != null)
			continue;
		if (!length(owner) && peer_exists_anywhere(c, pub))
			continue;
		let nm = s.name ? s.name : ('c_' + substr(pub, 0, 8));
		push(out, issue('warn', 'orphan_meta', 'client', nm, 'peer 已不存在，但元数据仍保留（含私钥），请确认后清理', ''));
	}
}

function collect_issues(c, iface) {
	let out = [];
	if (iface == null) {
		push(out, issue('error', 'iface_missing', 'server', '', '服务器未配置（找不到 WireGuard 接口）', ''));
		return out;
	}
	let enabled = iface.sec.disabled != '1';
	let port = iface.sec.listen_port ? iface.sec.listen_port : DEFAULT_PORT;
	let m = meta_server(c, iface.name);
	let allow_router = m != null && m.sec.allow_router == '1';
	check_firewall(c, iface, enabled, port, allow_router, out);
	check_zone_membership(c, iface, out);
	check_instance_overlap(c, iface, out);
	check_nft(c, iface, enabled, out);
	check_runtime(c, iface, enabled, port, out);
	check_clients(c, iface, allow_router, out);
	// DNS 指向路由器隧道地址但未允许访问路由器，客户端会解析失败
	let tun4 = ip_only(iface_v4(iface));
	if (!allow_router && length(tun4) && m != null && ip_only(m.sec.dns ? m.sec.dns : '') == tun4)
		push(out, issue('warn', 'dns_router_blocked', 'server', '', 'DNS 指向 ' + tun4 + '，但未允许客户端访问路由器，域名解析会失败', ''));
	return out;
}

function rpc_check_config(args) {
	let c = uci_open();
	let iface = iface_section(c, want_iface(args));
	let issues = collect_issues(c, iface);
	return { ok: true, interface: iface != null ? iface.name : '', issues: issues };
}

function rpc_repair_config(args) {
	let c = uci_open();
	let iface = iface_section(c, want_iface(args));
	if (iface == null)
		fail('服务器未配置，无法修复');
	let name = iface.name;
	let enabled = iface.sec.disabled != '1';
	let port = iface.sec.listen_port ? iface.sec.listen_port : DEFAULT_PORT;
	let m = meta_server(c, name);
	let nat = m != null && m.sec.nat == '1';
	let allow_router = m != null && m.sec.allow_router == '1';
	let isolate = m != null && m.sec.isolate_clients == '1';
	let fixed = [];

	let fw_before = fw_digest(c, name);
	apply_firewall(c, name, enabled, port, allow_router);
	if (fw_digest(c, name) != fw_before)
		push(fixed, '防火墙区域与转发规则');
	let nft_path = '/etc/nftables.d/90-wgmanager-' + name + '.nft';
	let nft_before = read_text(nft_path);
	snat_sync(name, subnet_of(iface_v4(iface)), subnet6_of(iface_v6(iface)), enabled && nat, enabled && isolate);
	if ((read_text(nft_path) || '') != (nft_before || ''))
		push(fixed, 'NAT 与隔离规则');

	let now = now_ts();
	for (let p in peers_of(c, name)) {
		let pub = p.sec.public_key ? p.sec.public_key : '';
		let pname = p.sec.description ? p.sec.description : ('peer-' + substr(pub, 0, 8));
		let s = secret_of(c, name, pub);
		if (!length(pub))
			continue;
		if (s == null) {
			// 手工新增的 peer：纳管（没有私钥，仅可管理）
			let hosts = client_hosts(p, null);
			let secret = 'c_' + replace(pub, /[^A-Za-z0-9]/g, '');
			c.set(META, secret, 'client');
			c.set(META, secret, 'interface', name);
			c.set(META, secret, 'name', pname);
			c.set(META, secret, 'public_key', pub);
			if (length(hosts.host4))
				c.set(META, secret, 'address', hosts.host4);
			if (length(hosts.host6))
				c.set(META, secret, 'address6', hosts.host6);
			push(fixed, '纳管客户端 ' + pname);
			continue;
		}
		let hosts = client_hosts(p, s);
		let dirty = false;
		if (length(hosts.host4) && hosts.host4 != (s.sec.address ? s.sec.address : '')) {
			c.set(META, s.name, 'address', hosts.host4);
			dirty = true;
		}
		if (length(hosts.host6) && hosts.host6 != (s.sec.address6 ? s.sec.address6 : '')) {
			c.set(META, s.name, 'address6', hosts.host6);
			dirty = true;
		}
		if (p.sec.description && p.sec.description != (s.sec.name ? s.sec.name : '')) {
			c.set(META, s.name, 'name', p.sec.description);
			dirty = true;
		}
		if (dirty)
			push(fixed, '同步客户端元数据 ' + pname);
		if (length(remote_subnets_of(p.sec.allowed_ips, hosts.host4, hosts.host6)) && p.sec.route_allowed_ips != '1') {
			c.set(NET, p.name, 'route_allowed_ips', '1');
			push(fixed, '开启路由开关 ' + pname);
		}
		let exp = client_expires(s.sec);
		if (exp > 0 && exp <= now && p.sec.disabled != '1') {
			c.set(NET, p.name, 'disabled', '1');
			push(fixed, '禁用已到期客户端 ' + pname);
		}
	}

	c.commit(NET);
	c.commit(META);
	c.commit(FW);
	run('ifup ' + name);
	run('fw4 reload');
	// netifd 配置接口是异步的，等一拍再做复查，避免误报 iface_down
	run('sleep 2');

	let after = collect_issues(c, iface_section(c, name));
	respond({ ok: true, fixed: fixed, issues: after });
}

const method = length(ARGV) ? ARGV[0] : '';
const args = read_args();

if (method == 'status')
	respond(rpc_status(args));
else if (method == 'get_config')
	respond(rpc_get_config(args));
else if (method == 'list_instances')
	respond(rpc_list_instances());
else if (method == 'create_instance')
	rpc_create_instance(args);
else if (method == 'delete_instance')
	rpc_delete_instance(args);
else if (method == 'save_server')
	rpc_save_server(args);
else if (method == 'add_client')
	rpc_add_client(args);
else if (method == 'del_client')
	rpc_del_client(args);
else if (method == 'toggle_client')
	rpc_toggle_client(args);
else if (method == 'update_client')
	rpc_update_client(args);
else if (method == 'import_client')
	rpc_import_client(args);
else if (method == 'export_client')
	rpc_export_client(args);
else if (method == 'export_backup')
	respond(rpc_export_backup(args));
else if (method == 'import_backup')
	rpc_import_backup(args);
else if (method == 'enforce_expiry')
	rpc_enforce_expiry(args);
else if (method == 'check_config')
	respond(rpc_check_config(args));
else if (method == 'repair_config')
	rpc_repair_config(args);
else
	fail('未知方法: ' + method);
