#!/usr/bin/env ucode
// luci-app-wgmanager backend (rpcd call handler)
// Invoked as: ucode wgmanager.uc <method> < args.json
'use strict';

import * as fs from 'fs';
import { cursor } from 'uci';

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

function as_list(v) {
	if (v == null)
		return [];
	if (type(v) == 'array')
		return v;
	return [ v ];
}

function first_item(v) {
	let l = as_list(v);
	return length(l) ? l[0] : '';
}

function ip_only(cidr) {
	let m = match(cidr, /^([0-9.]+)/);
	return m ? m[1] : cidr;
}

function now_ts() {
	let t = trim(run('date +%s'));
	return length(t) ? int(t) : 0;
}

function client_expires(sec) {
	let v = sec.expires != null ? trim('' + sec.expires) : '';
	if (!length(v) || !match(v, /^[0-9]+$/))
		return 0;
	return int(v);
}

function valid_cidr4(s) {
	if (type(s) != 'string')
		return false;
	let m = match(s, /^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\/([0-9]{1,2})$/);
	if (!m)
		return false;
	for (let i = 1; i <= 4; i++) {
		let n = int(m[i]);
		if (n < 0 || n > 255)
			return false;
	}
	let p = int(m[5]);
	return p >= 0 && p <= 32;
}

function valid_cidr6(s) {
	if (type(s) != 'string')
		return false;
	let p = split(s, '/');
	if (length(p) != 2)
		return false;
	let addr = p[0], plen = p[1];
	if (!match(plen, /^[0-9]{1,3}$/))
		return false;
	let bits = int(plen);
	if (bits < 0 || bits > 128)
		return false;
	if (!length(addr) || !match(addr, /^[0-9a-fA-F:]+$/))
		return false;
	let dbl = index(addr, '::');
	let left = '', right = '';
	if (dbl >= 0) {
		left = substr(addr, 0, dbl);
		right = substr(addr, dbl + 2);
		if (index(right, '::') >= 0)
			return false;
	}
	else {
		left = addr;
	}
	let gl = 0, gr = 0;
	if (length(left)) {
		for (let seg in split(left, ':')) {
			if (!match(seg, /^[0-9a-fA-F]{1,4}$/))
				return false;
			gl++;
		}
	}
	if (length(right)) {
		for (let seg in split(right, ':')) {
			if (!match(seg, /^[0-9a-fA-F]{1,4}$/))
				return false;
			gr++;
		}
	}
	if (dbl < 0)
		return gl + gr == 8;
	return gl + gr <= 7;
}

function v6_expand(addr) {
	let dbl = index(addr, '::');
	if (dbl < 0) {
		let g = split(addr, ':');
		return length(g) == 8 ? g : [];
	}
	let left = [], right = [];
	if (dbl > 0)
		left = split(substr(addr, 0, dbl), ':');
	let rest = substr(addr, dbl + 2);
	if (length(rest))
		right = split(rest, ':');
	let fill = 8 - length(left) - length(right);
	if (fill < 1)
		return [];
	let res = [];
	for (let i = 0; i < length(left); i++)
		push(res, left[i]);
	for (let i = 0; i < fill; i++)
		push(res, '0');
	for (let i = 0; i < length(right); i++)
		push(res, right[i]);
	return res;
}

function lower_hex(s) {
	let out = '';
	for (let i = 0; i < length(s); i++) {
		let ch = substr(s, i, 1);
		let k = index('ABCDEF', ch);
		out += (k >= 0 ? substr('abcdef', k, 1) : ch);
	}
	return out;
}

function v6_host(addr) {
	let p = split(addr, '/');
	let g = v6_expand(p[0]);
	if (length(g) != 8)
		return '';
	let h = lower_hex(g[7]);
	while (length(h) > 1 && substr(h, 0, 1) == '0')
		h = substr(h, 1);
	return h;
}

function v6_prefix4(addr) {
	let p = split(addr, '/');
	let g = v6_expand(p[0]);
	if (length(g) != 8)
		return '';
	let out = [];
	for (let i = 0; i < 4; i++)
		push(out, lower_hex(g[i]));
	return join(':', out);
}

function subnet6_of(addr6) {
	if (!length(addr6))
		return '';
	let pre = v6_prefix4(addr6);
	return length(pre) ? pre + '::/64' : '';
}

function v6_client_addr(server_addr6, host) {
	let pre = v6_prefix4(server_addr6);
	if (!length(pre) || !length(host))
		return '';
	let g = split(pre, ':');
	while (length(g) > 1 && g[length(g) - 1] == '0')
		pop(g);
	let base = join(':', g);
	if (base == '0')
		return '::' + host;
	return base + '::' + host;
}

function iface_v4(iface) {
	for (let a in as_list(iface.sec.addresses)) {
		if (index(a, ':') < 0)
			return a;
	}
	return '';
}

function iface_v6(iface) {
	for (let a in as_list(iface.sec.addresses)) {
		if (index(a, ':') >= 0)
			return a;
	}
	return '';
}

function valid_iface_name(s) {
	if (type(s) != 'string')
		return false;
	s = trim(s);
	if (!length(s) || length(s) > 15)
		return false;
	return match(s, /^[A-Za-z0-9_]+$/) != null;
}

function iface_section(c, want) {
	let all = load_all(c, NET);
	let fallback = null;
	for (let name, s in all) {
		if (type(s) != 'object' || s['.type'] != 'interface')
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
		if (type(s) == 'object' && s['.type'] == 'interface' && s.proto == 'wireguard')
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

function sanitize_name(s) {
	if (type(s) != 'string')
		return '';
	s = trim(s);
	if (length(s) > 32)
		s = substr(s, 0, 32);
	return s;
}

function genkey() {
	return trim(run('wg genkey'));
}

function pubkey(priv) {
	if (type(priv) != 'string' || !length(priv))
		return '';
	return trim(run("printf '%s' '" + priv + "' | wg pubkey"));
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

function subnet_of(cidr) {
	let out = run('ipcalc.sh ' + cidr);
	let m = match(out, /NETWORK=([0-9.]+)/);
	let p = match(cidr, /\/([0-9]{1,2})$/);
	if (!m || !p)
		return '';
	return m[1] + '/' + p[1];
}

function snat_sync(ifname, subnet, subnet6, enable) {
	const path = '/etc/nftables.d/90-wgmanager-' + ifname + '.nft';
	if (ifname == WG_IFACE) {
		try {
			fs.unlink('/etc/nftables.d/90-wgmanager.nft');
		} catch (e) {}
	}
	if (enable && (length(subnet) || length(subnet6))) {
		let rules = '';
		if (length(subnet))
			rules += '\tip saddr ' + subnet + ' oifname != "' + ifname + '" masquerade comment "wgmanager: NAT tunnel subnet"\n';
		if (length(subnet6))
			rules += '\tip6 saddr ' + subnet6 + ' oifname != "' + ifname + '" masquerade comment "wgmanager: NAT tunnel subnet v6"\n';
		run('mkdir -p /etc/nftables.d');
		fs.writefile(path,
			'chain wgmanager_snat_' + ifname + ' {\n' +
			'\ttype nat hook postrouting priority srcnat; policy accept;\n' +
			rules +
			'}\n');
	}
	else {
		try {
			fs.unlink(path);
		} catch (e) {}
	}
}

function next_client_ip(iface, peers) {
	let saddr = iface_v4(iface);
	let m = match(saddr, /^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.[0-9]{1,3}\//);
	if (!m)
		return '';
	let prefix = m[1] + '.' + m[2] + '.' + m[3];
	let used = {};
	for (let p in peers) {
		let ip = ip_only(first_item(p.sec.allowed_ips));
		if (length(ip))
			used[ip] = true;
	}
	for (let i = 2; i < 255; i++) {
		let ip = prefix + '.' + i;
		if (used[ip] == null)
			return ip;
	}
	return '';
}

function next_client_ip6(iface, peers) {
	let saddr = iface_v6(iface);
	if (!length(saddr))
		return '';
	let pre = v6_prefix4(saddr);
	if (!length(pre))
		return '';
	let used = {};
	let self_host = v6_host(saddr);
	if (length(self_host))
		used[self_host] = true;
	for (let p in peers) {
		for (let a in as_list(p.sec.allowed_ips)) {
			if (index(a, ':') < 0)
				continue;
			let h = v6_host(a);
			if (length(h))
				used[h] = true;
		}
	}
	for (let i = 2; i < 0xffff; i++) {
		let h = sprintf('%x', i);
		if (used[h] == null)
			return v6_client_addr(saddr, h);
	}
	return '';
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
	let server_pub = pubkey(iface.sec.private_key);
	let lines = [];
	push(lines, '[Interface]');
	push(lines, 'PrivateKey = ' + (s.sec.private_key ? s.sec.private_key : ''));
	let addr_line = (s.sec.address ? s.sec.address : '') + '/32';
	if (s.sec.address6 && length(s.sec.address6))
		addr_line += ', ' + s.sec.address6 + '/128';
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
		let ips = as_list(p.sec.allowed_ips);
		let leased = '', leased6 = '';
		for (let a in ips) {
			if (index(a, ':') >= 0) {
				if (!length(leased6))
					leased6 = v6_host(a);
			}
			else if (!length(leased)) {
				leased = ip_only(a);
			}
		}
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
			client_dns: sc != null && sc.sec.client_dns ? sc.sec.client_dns : ''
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
		server_pubkey: pubkey(iface.sec.private_key),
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
		mtu: mtu,
		enabled: iface != null && iface.sec.disabled != '1'
	};
}

function apply_firewall(c, name, enabled, nat, port) {
	let rule = 'wgmanager_rule_' + name;
	let zone = 'wgmanager_zone_' + name;
	let zname = 'wgmanager_' + name;
	let fwd_wan = 'wgmanager_fwd_wan_' + name;
	let fwd_lan = 'wgmanager_fwd_lan_' + name;
	if (enabled) {
		c.set(FW, rule, 'rule');
		c.set(FW, rule, 'name', 'Allow-WireGuard-' + name);
		c.set(FW, rule, 'src', 'wan');
		c.set(FW, rule, 'proto', 'udp');
		c.set(FW, rule, 'dest_port', port);
		c.set(FW, rule, 'target', 'ACCEPT');

		c.set(FW, zone, 'zone');
		c.set(FW, zone, 'name', zname);
		c.set(FW, zone, 'input', 'ACCEPT');
		c.set(FW, zone, 'output', 'ACCEPT');
		c.set(FW, zone, 'forward', 'ACCEPT');
		c.set(FW, zone, 'masq', nat ? '1' : '0');
		c.set(FW, zone, 'network', [ name ]);

		c.set(FW, fwd_wan, 'forwarding');
		c.set(FW, fwd_wan, 'src', zname);
		c.set(FW, fwd_wan, 'dest', 'wan');

		c.set(FW, fwd_lan, 'forwarding');
		c.set(FW, fwd_lan, 'src', zname);
		c.set(FW, fwd_lan, 'dest', 'lan');
	}
	else {
		let dels = [ rule, zone, fwd_wan, fwd_lan ];
		for (let sname in dels) {
			try {
				c.delete(FW, sname);
			} catch (e) {}
		}
	}
	if (name == WG_IFACE) {
		let legacy = [ 'wgmanager_rule', 'wgmanager_zone', 'wgmanager_fwd_wan', 'wgmanager_fwd_lan' ];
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

	snat_sync(name, subnet_of(addr), subnet6_of(addr6), enabled && nat);

	let m = meta_server(c, name);
	let msid = m != null ? m.name : (name == WG_IFACE ? 'server' : 'server_' + name);
	c.set(META, msid, 'server');
	c.set(META, msid, 'interface', name);
	c.set(META, msid, 'dns', dns);
	c.set(META, msid, 'endpoint', endpoint);
	c.set(META, msid, 'nat', nat ? '1' : '0');

	apply_firewall(c, name, enabled, nat, port);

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

	let sid = c.add(NET, 'wireguard_' + iface.name);
	if (type(sid) != 'string' || !length(sid))
		fail('写入客户端失败');

	c.set(NET, sid, 'description', name);
	c.set(NET, sid, 'public_key', pub);
	c.set(NET, sid, 'allowed_ips', length(ip6) ? [ ip + '/32', ip6 + '/128' ] : [ ip + '/32' ]);
	c.set(NET, sid, 'route_allowed_ips', '0');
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

function valid_allowed_list(s) {
	if (type(s) != 'string')
		return false;
	s = trim(s);
	if (!length(s))
		return false;
	for (let part in split(s, ',')) {
		part = trim(part);
		if (index(part, ':') >= 0) {
			if (!valid_cidr6(part))
				return false;
		}
		else if (!valid_cidr4(part)) {
			return false;
		}
	}
	return true;
}

function ip_in_subnet(ip, cidr) {
	let m = match(cidr, /^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.[0-9]{1,3}\/([0-9]{1,2})$/);
	if (!m)
		return false;
	if (int(m[4]) < 24)
		return false;
	let prefix = m[1] + '.' + m[2] + '.' + m[3] + '.';
	return substr(ip, 0, length(prefix)) == prefix;
}

function ip_used(c, iface, ip) {
	for (let p in peers_of(c, iface)) {
		if (ip_only(first_item(p.sec.allowed_ips)) == ip)
			return true;
	}
	return false;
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

	if (length(name)) {
		c.set(NET, p.name, 'description', name);
		c.set(META, s.name, 'name', name);
	}
	c.set(META, s.name, 'interface', iface.name);
	c.set(META, s.name, 'client_allowed_ips', ips);
	c.set(META, s.name, 'client_dns', dns);
	c.set(META, s.name, 'expires', expires > 0 ? '' + expires : '');

	let now = now_ts();
	if (expires > 0 && expires <= now)
		c.set(NET, p.name, 'disabled', '1');

	c.commit(NET);
	c.commit(META);

	if (expires > 0 && expires <= now)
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

function conf_field(text, key) {
	for (let line in split(text, '\n')) {
		let t = trim(line);
		let eq = index(t, '=');
		if (eq < 0)
			continue;
		if (trim(substr(t, 0, eq)) == key)
			return trim(substr(t, eq + 1));
	}
	return '';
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
	let want = '', want6 = '';
	for (let a in addr_parts) {
		a = trim(a);
		if (index(a, ':') >= 0) {
			if (!length(want6))
				want6 = v6_host(a);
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
	let ip = '';
	if (length(want) && ip_in_subnet(want, server_addr) && !ip_used(c, iface.name, want))
		ip = want;
	else
		ip = next_client_ip(iface, peers_of(c, iface.name));
	if (!length(ip))
		fail('无法分配隧道地址');

	let ip6 = '';
	if (length(iface_v6(iface))) {
		ip6 = next_client_ip6(iface, peers_of(c, iface.name));
		if (!length(ip6))
			fail('IPv6 地址池已用尽');
	}

	let name = sanitize_name(args.name);
	if (!length(name))
		name = 'imported-' + ip;

	let sid = c.add(NET, 'wireguard_' + iface.name);
	if (type(sid) != 'string' || !length(sid))
		fail('写入客户端失败');
	c.set(NET, sid, 'description', name);
	c.set(NET, sid, 'public_key', pub);
	c.set(NET, sid, 'allowed_ips', length(ip6) ? [ ip + '/32', ip6 + '/128' ] : [ ip + '/32' ]);
	c.set(NET, sid, 'route_allowed_ips', '0');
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
		let cip = ip_only(first_item(p.sec.allowed_ips));
		let cip6 = s != null && s.sec.address6 ? s.sec.address6 : '';
		if (!length(cip6)) {
			for (let a in as_list(p.sec.allowed_ips)) {
				if (index(a, ':') >= 0) {
					cip6 = v6_host(a);
					break;
				}
			}
		}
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
				nat: ms.nat == '1'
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

	let clients = type(bk.clients) == 'array' ? bk.clients : [];
	let count = 0;
	let now = now_ts();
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

		let sid = c.add(NET, 'wireguard_' + name);
		if (type(sid) != 'string' || !length(sid))
			fail('恢复客户端失败');
		c.set(NET, sid, 'description', cname);
		c.set(NET, sid, 'public_key', cpk);
		c.set(NET, sid, 'allowed_ips', length(cip6) ? [ cip + '/32', cip6 + '/128' ] : [ cip + '/32' ]);
		c.set(NET, sid, 'route_allowed_ips', '0');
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
		count++;
	}

	apply_firewall(c, name, enabled, nat, port);
	snat_sync(name, subnet_of(addr), subnet6_of(addr6b), enabled && nat);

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

function next_free_subnet(c) {
	let used = {};
	for (let iface in wireguard_ifaces(c)) {
		for (let a in as_list(iface.sec.addresses)) {
			let m = match(a, /^10\.([0-9]{1,3})\./);
			if (m)
				used[int(m[1])] = true;
		}
	}
	for (let k = 8; k < 60; k++) {
		if (used[k] == null)
			return '10.' + k + '.0.1/24';
	}
	return '';
}

function next_free_port(c) {
	let max = 0;
	for (let iface in wireguard_ifaces(c)) {
		let p = iface.sec.listen_port ? int(iface.sec.listen_port) : int(DEFAULT_PORT);
		if (p > max)
			max = p;
	}
	if (max <= 0)
		return DEFAULT_PORT;
	if (max + 1 > 65535)
		return '';
	return '' + (max + 1);
}

function rpc_create_instance(args) {
	let name = args != null && type(args.name) == 'string' ? trim(args.name) : '';
	if (!valid_iface_name(name))
		fail('实例名只能包含字母、数字和下划线，最长 15 个字符');

	let c = uci_open();
	if (c.get(NET, name) != null)
		fail('接口 ' + name + ' 已存在');

	let addr = next_free_subnet(c);
	if (!length(addr))
		fail('可用隧道网段已用尽');
	let port = next_free_port(c);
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

	c.commit(NET);
	c.commit(META);
	run('ifup ' + name);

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
		'wgmanager_fwd_lan_' + name
	];
	if (name == WG_IFACE)
		push(ids, 'wgmanager_rule', 'wgmanager_zone', 'wgmanager_fwd_wan', 'wgmanager_fwd_lan');
	for (let sname in ids) {
		try {
			c.delete(FW, sname);
		} catch (e) {}
	}

	c.commit(NET);
	c.commit(META);
	c.commit(FW);

	snat_sync(name, '', '', false);

	run('ifdown ' + name);
	run('/etc/init.d/network reload');
	run('fw4 reload');

	respond({ ok: true, interface: name });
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
else
	fail('未知方法: ' + method);
