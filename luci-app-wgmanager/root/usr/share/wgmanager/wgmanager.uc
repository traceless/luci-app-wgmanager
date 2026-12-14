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

function iface_section(c) {
	let all = load_all(c, NET);
	let fallback = null;
	for (let name, s in all) {
		if (type(s) != 'object' || s['.type'] != 'interface')
			continue;
		if (name == WG_IFACE)
			return { name: name, sec: s };
		if (s.proto == 'wireguard' && fallback == null)
			fallback = { name: name, sec: s };
	}
	return fallback;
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

function meta_server(c) {
	let all = load_all(c, META);
	for (let name, s in all) {
		if (type(s) == 'object' && s['.type'] == 'server')
			return { name: name, sec: s };
	}
	return null;
}

function secret_of(c, pub) {
	let all = load_all(c, META);
	for (let name, s in all) {
		if (type(s) == 'object' && s['.type'] == 'client' && s.public_key == pub)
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

function snat_sync(ifname, subnet, enable) {
	const path = '/etc/nftables.d/90-wgmanager.nft';
	if (enable && length(subnet)) {
		run('mkdir -p /etc/nftables.d');
		fs.writefile(path,
			'chain wgmanager_snat {\n' +
			'\ttype nat hook postrouting priority srcnat; policy accept;\n' +
			'\tip saddr ' + subnet + ' oifname != "' + ifname + '" masquerade comment "wgmanager: NAT tunnel subnet"\n' +
			'}\n');
	}
	else {
		try {
			fs.unlink(path);
		} catch (e) {}
	}
}

function next_client_ip(iface, peers) {
	let saddr = first_item(iface.sec.addresses);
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

function build_client_conf(c, iface_name, pub) {
	let iface = iface_section(c);
	let s = secret_of(c, pub);
	if (iface == null || s == null)
		return '';
	let m = meta_server(c);
	let dns = m != null ? (m.sec.dns ? m.sec.dns : '') : '';
	if (s.sec.client_dns && length(s.sec.client_dns))
		dns = s.sec.client_dns;
	let allowed = '0.0.0.0/0';
	if (s.sec.client_allowed_ips && length(s.sec.client_allowed_ips))
		allowed = s.sec.client_allowed_ips;
	let endpoint = m != null ? (m.sec.endpoint ? m.sec.endpoint : '') : '';
	let port = iface.sec.listen_port ? iface.sec.listen_port : DEFAULT_PORT;
	if (!length(endpoint))
		endpoint = wan_ip();
	let server_pub = pubkey(iface.sec.private_key);
	let lines = [];
	push(lines, '[Interface]');
	push(lines, 'PrivateKey = ' + (s.sec.private_key ? s.sec.private_key : ''));
	push(lines, 'Address = ' + (s.sec.address ? s.sec.address : '') + '/32');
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

function rpc_status() {
	let c = uci_open();
	let iface = iface_section(c);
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
		let sc = secret_of(c, pub);
		let ips = as_list(p.sec.allowed_ips);
		let leased = length(ips) ? ip_only(ips[0]) : '';
		let name = p.sec.description ? p.sec.description : 'peer-' + substr(pub, 0, 8);
		let exp = sc != null ? client_expires(sc.sec) : 0;
		push(peers, {
			pubkey: pub,
			name: name,
			address: leased,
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

	let addrs = as_list(iface.sec.addresses);
	return {
		ok: true,
		exists: true,
		iface: iface.name,
		enabled: iface.sec.disabled != '1',
		running: length(dump) > 0,
		listen_port: iface.sec.listen_port ? iface.sec.listen_port : DEFAULT_PORT,
		address: length(addrs) ? addrs[0] : '',
		server_pubkey: pubkey(iface.sec.private_key),
		peers: peers
	};
}

function rpc_get_config() {
	let c = uci_open();
	let iface = iface_section(c);
	let m = meta_server(c);
	let ms = m != null ? m.sec : {};
	let addrs = iface != null ? as_list(iface.sec.addresses) : [];
	let mtu = '';
	if (iface != null && iface.sec.mtu)
		mtu = iface.sec.mtu;
	return {
		ok: true,
		exists: iface != null,
		interface: iface != null ? iface.name : WG_IFACE,
		listen_port: iface != null && iface.sec.listen_port ? iface.sec.listen_port : DEFAULT_PORT,
		address: length(addrs) ? addrs[0] : DEFAULT_ADDR,
		dns: ms.dns ? ms.dns : '1.1.1.1',
		endpoint: ms.endpoint ? ms.endpoint : '',
		nat: ms.nat == '1',
		mtu: mtu,
		enabled: iface != null && iface.sec.disabled != '1'
	};
}

function apply_firewall(c, name, enabled, nat, port) {
	if (enabled) {
		c.set(FW, 'wgmanager_rule', 'rule');
		c.set(FW, 'wgmanager_rule', 'name', 'Allow-WireGuard');
		c.set(FW, 'wgmanager_rule', 'src', 'wan');
		c.set(FW, 'wgmanager_rule', 'proto', 'udp');
		c.set(FW, 'wgmanager_rule', 'dest_port', port);
		c.set(FW, 'wgmanager_rule', 'target', 'ACCEPT');

		c.set(FW, 'wgmanager_zone', 'zone');
		c.set(FW, 'wgmanager_zone', 'name', 'wgmanager');
		c.set(FW, 'wgmanager_zone', 'input', 'ACCEPT');
		c.set(FW, 'wgmanager_zone', 'output', 'ACCEPT');
		c.set(FW, 'wgmanager_zone', 'forward', 'ACCEPT');
		c.set(FW, 'wgmanager_zone', 'masq', nat ? '1' : '0');
		c.set(FW, 'wgmanager_zone', 'network', [ name ]);

		c.set(FW, 'wgmanager_fwd_wan', 'forwarding');
		c.set(FW, 'wgmanager_fwd_wan', 'src', 'wgmanager');
		c.set(FW, 'wgmanager_fwd_wan', 'dest', 'wan');

		c.set(FW, 'wgmanager_fwd_lan', 'forwarding');
		c.set(FW, 'wgmanager_fwd_lan', 'src', 'wgmanager');
		c.set(FW, 'wgmanager_fwd_lan', 'dest', 'lan');
	}
	else {
		let dels = [ 'wgmanager_rule', 'wgmanager_zone', 'wgmanager_fwd_wan', 'wgmanager_fwd_lan' ];
		for (let sname in dels) {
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

	let dns = d.dns != null ? trim('' + d.dns) : '';
	let endpoint = d.endpoint != null ? trim('' + d.endpoint) : '';
	let mtu = d.mtu != null ? trim('' + d.mtu) : '';
	if (length(mtu) && (!match(mtu, /^[0-9]+$/) || int(mtu) < 576 || int(mtu) > 1500))
		fail('MTU 需在 576-1500 之间');
	let enabled = d.enabled == true || d.enabled == 1 || d.enabled == '1';
	let nat = d.nat == true || d.nat == 1 || d.nat == '1';

	let c = uci_open();
	let iface = iface_section(c);
	if (iface == null) {
		c.set(NET, WG_IFACE, 'interface');
		c.set(NET, WG_IFACE, 'proto', 'wireguard');
		iface = { name: WG_IFACE, sec: {} };
	}
	let name = iface.name;
	let key = c.get(NET, name, 'private_key');
	if (type(key) != 'string' || !length(key)) {
		let k = genkey();
		if (!length(k))
			fail('生成密钥失败（wireguard-tools 不可用）');
		c.set(NET, name, 'private_key', k);
	}

	c.set(NET, name, 'listen_port', port);
	c.set(NET, name, 'addresses', [ addr ]);
	if (length(mtu))
		c.set(NET, name, 'mtu', mtu);
	else
		c.set(NET, name, 'mtu', '');
	if (enabled)
		c.set(NET, name, 'disabled', '');
	else
		c.set(NET, name, 'disabled', '1');

	snat_sync(name, subnet_of(addr), enabled && nat);

	c.set(META, 'server', 'server');
	c.set(META, 'server', 'interface', name);
	c.set(META, 'server', 'dns', dns);
	c.set(META, 'server', 'endpoint', endpoint);
	c.set(META, 'server', 'nat', nat ? '1' : '0');

	apply_firewall(c, name, enabled, nat, port);

	c.commit(NET);
	c.commit(META);
	c.commit(FW);

	run('ifup ' + name);
	run('fw4 reload');
	respond({ ok: true });
}

function rpc_add_client(args) {
	let c = uci_open();
	let iface = iface_section(c);
	if (iface == null)
		fail('请先在页面上保存服务器配置');

	let peers = peers_of(c, iface.name);
	let ip = next_client_ip(iface, peers);
	if (!length(ip))
		fail('地址池已满（最多 253 个客户端）');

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
	c.set(NET, sid, 'allowed_ips', [ ip + '/32' ]);
	c.set(NET, sid, 'route_allowed_ips', '0');
	c.set(NET, sid, 'persistent_keepalive', '25');
	if (length(psk))
		c.set(NET, sid, 'preshared_key', psk);

	let secret = 'c_' + replace(pub, /[^A-Za-z0-9]/g, '');
	c.set(META, secret, 'client');
	c.set(META, secret, 'name', name);
	c.set(META, secret, 'public_key', pub);
	c.set(META, secret, 'private_key', priv);
	c.set(META, secret, 'address', ip);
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

function rpc_del_client(args) {
	let pub = args != null && type(args.pubkey) == 'string' ? args.pubkey : '';
	if (!length(pub))
		fail('缺少公钥');
	let c = uci_open();
	let iface = iface_section(c);
	if (iface == null)
		fail('服务器未配置');
	let p = peer_of(c, iface.name, pub);
	if (p == null)
		fail('客户端不存在');
	c.delete(NET, p.name);
	let s = secret_of(c, pub);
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
	let iface = iface_section(c);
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
	let iface = iface_section(c);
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
		if (!valid_cidr4(trim(part)))
			return false;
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
	let iface = iface_section(c);
	if (iface == null)
		fail('服务器未配置');
	let p = peer_of(c, iface.name, pub);
	if (p == null)
		fail('客户端不存在');
	let s = secret_of(c, pub);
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

function rpc_enforce_expiry() {
	let c = uci_open();
	let iface = iface_section(c);
	if (iface == null)
		respond({ ok: true, changed: 0 });
	let now = now_ts();
	let changed = 0;
	let all = load_all(c, META);
	for (let sname, s in all) {
		if (type(s) != 'object' || s['.type'] != 'client')
			continue;
		let exp = client_expires(s);
		if (exp <= 0 || exp > now)
			continue;
		let pub = s.public_key ? s.public_key : '';
		let p = peer_of(c, iface.name, pub);
		if (p == null || p.sec.disabled == '1')
			continue;
		c.set(NET, p.name, 'disabled', '1');
		changed++;
	}
	if (changed) {
		c.commit(NET);
		run('ifup ' + iface.name);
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

	let addr_field = split(conf_field(text, 'Address'), ',');
	let want = ip_only(trim(addr_field[0]));
	let allowed = conf_field(text, 'AllowedIPs');
	if (!length(allowed))
		allowed = '0.0.0.0/0';
	if (!valid_allowed_list(allowed))
		fail('配置中的 AllowedIPs 无效');
	let dns = conf_field(text, 'DNS');

	let c = uci_open();
	let iface = iface_section(c);
	if (iface == null)
		fail('请先在页面上保存服务器配置');
	if (peer_of(c, iface.name, pub) != null)
		fail('该客户端已存在');

	let server_addr = first_item(iface.sec.addresses);
	let ip = '';
	if (length(want) && ip_in_subnet(want, server_addr) && !ip_used(c, iface.name, want))
		ip = want;
	else
		ip = next_client_ip(iface, peers_of(c, iface.name));
	if (!length(ip))
		fail('无法分配隧道地址');

	let name = sanitize_name(args.name);
	if (!length(name))
		name = 'imported-' + ip;

	let sid = c.add(NET, 'wireguard_' + iface.name);
	if (type(sid) != 'string' || !length(sid))
		fail('写入客户端失败');
	c.set(NET, sid, 'description', name);
	c.set(NET, sid, 'public_key', pub);
	c.set(NET, sid, 'allowed_ips', [ ip + '/32' ]);
	c.set(NET, sid, 'route_allowed_ips', '0');
	c.set(NET, sid, 'persistent_keepalive', '25');
	if (length(psk))
		c.set(NET, sid, 'preshared_key', psk);

	let secret = 'c_' + replace(pub, /[^A-Za-z0-9]/g, '');
	c.set(META, secret, 'client');
	c.set(META, secret, 'name', name);
	c.set(META, secret, 'public_key', pub);
	c.set(META, secret, 'private_key', priv);
	c.set(META, secret, 'address', ip);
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
function rpc_export_backup() {
	let c = uci_open();
	let iface = iface_section(c);
	if (iface == null)
		fail('服务器未配置，暂无可备份的内容');
	let m = meta_server(c);
	let ms = m != null ? m.sec : {};
	let clients = [];
	for (let p in peers_of(c, iface.name)) {
		let pub = p.sec.public_key ? p.sec.public_key : '';
		let s = secret_of(c, pub);
		push(clients, {
			name: p.sec.description ? p.sec.description : '',
			public_key: pub,
			private_key: s != null && s.sec.private_key ? s.sec.private_key : '',
			preshared_key: p.sec.preshared_key ? p.sec.preshared_key : '',
			address: ip_only(first_item(p.sec.allowed_ips)),
			expires: s != null ? client_expires(s.sec) : 0,
			client_allowed_ips: s != null && s.sec.client_allowed_ips ? s.sec.client_allowed_ips : '0.0.0.0/0',
			client_dns: s != null && s.sec.client_dns ? s.sec.client_dns : '',
			disabled: p.sec.disabled == '1'
		});
	}
	let addrs = as_list(iface.sec.addresses);
	respond({
		ok: true,
		backup: {
			version: 1,
			server: {
				private_key: iface.sec.private_key ? iface.sec.private_key : '',
				listen_port: iface.sec.listen_port ? iface.sec.listen_port : DEFAULT_PORT,
				address: length(addrs) ? addrs[0] : DEFAULT_ADDR,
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
	for (let p in peers_of(c, iface_name)) {
		try {
			c.delete(NET, p.name);
		} catch (e) {}
	}
	let all = load_all(c, META);
	for (let sname, s in all) {
		if (type(s) == 'object' && s['.type'] == 'client') {
			try {
				c.delete(META, sname);
			} catch (e) {}
		}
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
	let mtu = sv.mtu != null ? trim('' + sv.mtu) : '';
	if (length(mtu) && (!match(mtu, /^[0-9]+$/) || int(mtu) < 576 || int(mtu) > 1500))
		fail('备份中的 MTU 无效');
	let enabled = !(sv.disabled == true || sv.disabled == '1' || sv.disabled == 1);
	let nat = sv.nat == true || sv.nat == '1' || sv.nat == 1;
	let dns = sv.dns != null ? trim('' + sv.dns) : '';
	let endpoint = sv.endpoint != null ? trim('' + sv.endpoint) : '';

	let c = uci_open();
	let iface = iface_section(c);
	let name = iface != null ? iface.name : WG_IFACE;
	if (iface == null) {
		c.set(NET, name, 'interface');
		c.set(NET, name, 'proto', 'wireguard');
	}
	clear_clients(c, name);

	c.set(NET, name, 'proto', 'wireguard');
	c.set(NET, name, 'private_key', priv);
	c.set(NET, name, 'listen_port', port);
	c.set(NET, name, 'addresses', [ addr ]);
	c.set(NET, name, 'mtu', length(mtu) ? mtu : '');
	c.set(NET, name, 'disabled', enabled ? '' : '1');

	c.set(META, 'server', 'server');
	c.set(META, 'server', 'interface', name);
	c.set(META, 'server', 'dns', dns);
	c.set(META, 'server', 'endpoint', endpoint);
	c.set(META, 'server', 'nat', nat ? '1' : '0');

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
		c.set(NET, sid, 'allowed_ips', [ cip + '/32' ]);
		c.set(NET, sid, 'route_allowed_ips', '0');
		c.set(NET, sid, 'persistent_keepalive', '25');
		if (length(cpsk))
			c.set(NET, sid, 'preshared_key', cpsk);
		if (cdis || (cexp > 0 && cexp <= now))
			c.set(NET, sid, 'disabled', '1');

		let secret = 'c_' + replace(cpk, /[^A-Za-z0-9]/g, '');
		c.set(META, secret, 'client');
		c.set(META, secret, 'name', cname);
		c.set(META, secret, 'public_key', cpk);
		c.set(META, secret, 'private_key', cpriv);
		c.set(META, secret, 'address', cip);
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
	snat_sync(name, subnet_of(addr), enabled && nat);

	c.commit(NET);
	c.commit(META);
	c.commit(FW);

	run('ifup ' + name);
	run('fw4 reload');

	respond({ ok: true, clients: count });
}

const method = length(ARGV) ? ARGV[0] : '';
const args = read_args();

if (method == 'status')
	respond(rpc_status());
else if (method == 'get_config')
	respond(rpc_get_config());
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
	respond(rpc_export_backup());
else if (method == 'import_backup')
	rpc_import_backup(args);
else if (method == 'enforce_expiry')
	rpc_enforce_expiry();
else
	fail('未知方法: ' + method);
