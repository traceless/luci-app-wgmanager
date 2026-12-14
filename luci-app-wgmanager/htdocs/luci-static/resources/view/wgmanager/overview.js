'use strict';
'require view';
'require rpc';
'require ui';
'require poll';
'require uqr';

var callStatus = rpc.declare({ object: 'luci.wgmanager', method: 'status' });
var callConfig = rpc.declare({ object: 'luci.wgmanager', method: 'get_config', expect: {} });
var callSave = rpc.declare({ object: 'luci.wgmanager', method: 'save_server', params: [ 'data' ] });
var callAdd = rpc.declare({ object: 'luci.wgmanager', method: 'add_client', params: [ 'name' ] });
var callDel = rpc.declare({ object: 'luci.wgmanager', method: 'del_client', params: [ 'pubkey' ] });
var callToggle = rpc.declare({ object: 'luci.wgmanager', method: 'toggle_client', params: [ 'pubkey', 'disabled' ] });
var callUpdate = rpc.declare({ object: 'luci.wgmanager', method: 'update_client', params: [ 'pubkey', 'name', 'allowed_ips', 'dns' ] });
var callImport = rpc.declare({ object: 'luci.wgmanager', method: 'import_client', params: [ 'config', 'name' ] });
var callExport = rpc.declare({ object: 'luci.wgmanager', method: 'export_client', params: [ 'pubkey' ] });

function notify(msg, type) {
	ui.addNotification(null, E('p', {}, [ msg ]), type || 'info');
}

function fmtBytes(n) {
	n = +n || 0;
	var units = [ 'B', 'KB', 'MB', 'GB', 'TB' ], i = 0;
	while (n >= 1024 && i < units.length - 1) {
		n /= 1024;
		i++;
	}
	return (i ? n.toFixed(1) : String(n)) + ' ' + units[i];
}

function fmtTime(ts) {
	ts = +ts || 0;
	if (!ts)
		return '从未';
	var d = new Date(ts * 1000);
	return d.toLocaleString();
}

function isOnline(p) {
	return !p.disabled && p.handshake > 0 && (Date.now() / 1000 - p.handshake) < 180;
}

return view.extend({
	load: function() {
		return Promise.all([ callStatus(), callConfig() ]);
	},

	render: function(data) {
		var st = data[0] || {}, cfg = data[1] || {};
		var self = this;

		var inEnabled = E('input', { type: 'checkbox' });
		inEnabled.checked = !!cfg.enabled;

		var inPort = E('input', { 'class': 'cbi-input-text', type: 'text', value: cfg.listen_port || '51820' });
		var inAddr = E('input', { 'class': 'cbi-input-text', type: 'text', value: cfg.address || '10.8.0.1/24' });
		var inDns = E('input', { 'class': 'cbi-input-text', type: 'text', value: cfg.dns || '' });
		var inEndpoint = E('input', { 'class': 'cbi-input-text', type: 'text', value: cfg.endpoint || '', placeholder: '公网 IP 或 DDNS 域名' });
		var inMtu = E('input', { 'class': 'cbi-input-text', type: 'text', value: cfg.mtu || '', placeholder: '留空为默认' });
		var inNat = E('input', { type: 'checkbox' });
		inNat.checked = !!cfg.nat;

		function row(label, node, desc) {
			return E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, [ label ]),
				E('div', { 'class': 'cbi-value-field' }, [
					node,
					desc ? E('div', { 'class': 'cbi-value-description' }, [ desc ]) : ''
				])
			]);
		}

		function save() {
			var payload = {
				enabled: inEnabled.checked,
				listen_port: inPort.value,
				address: inAddr.value,
				dns: inDns.value,
				endpoint: inEndpoint.value,
				mtu: inMtu.value,
				nat: inNat.checked
			};
			return callSave(payload).then(function(res) {
				if (!res || res.ok === false) {
					notify((res && res.error) || '保存失败', 'danger');
					return;
				}
				notify('配置已保存并应用', 'success');
				self.refresh();
			}).catch(function(e) {
				notify('保存失败: ' + e, 'danger');
			});
		}

		function showConfig(title, conf, addr) {
			var qr = E('div', { 'style': 'display:inline-block;background:#fff;padding:8px' });
			qr.innerHTML = uqr.renderSVG(conf, { pixelSize: 4 });
			var pre = E('pre', {
				'style': 'white-space:pre-wrap;word-break:break-all;font-size:12px;max-height:240px;overflow:auto;background:#f5f5f5;padding:8px'
			}, [ conf ]);
			var dl = E('a', {
				'class': 'btn cbi-button',
				'href': 'data:text/plain;charset=utf-8,' + encodeURIComponent(conf),
				'download': (title || 'wg') + '.conf',
				'style': 'margin-right:8px'
			}, [ '下载 .conf' ]);
			ui.showModal('客户端配置 - ' + title + (addr ? ' (' + addr + ')' : ''), [
				E('div', { 'style': 'text-align:center;margin-bottom:12px' }, [ qr ]),
				pre,
				E('div', { 'class': 'right' }, [
					dl,
					E('button', { 'class': 'btn', 'click': function() { ui.hideModal(); } }, [ '关闭' ])
				])
			]);
		}

		function showEdit(p) {
			var nameIn = E('input', { 'class': 'cbi-input-text', 'value': p.name || '' });
			var allowedIn = E('input', {
				'class': 'cbi-input-text',
				'value': p.client_allowed_ips || '0.0.0.0/0'
			});
			var dnsIn = E('input', {
				'class': 'cbi-input-text',
				'value': p.client_dns || '',
				'placeholder': '留空则使用服务器全局 DNS'
			});
			function preset(val) {
				allowedIn.value = val;
			}
			ui.showModal('编辑客户端 - ' + (p.name || ''), [
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, [ '名称' ]),
					E('div', { 'class': 'cbi-value-field' }, [ nameIn ])
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, [ '客户端 AllowedIPs' ]),
					E('div', { 'class': 'cbi-value-field' }, [
						allowedIn,
						E('div', { 'style': 'margin-top:6px' }, [
							E('button', { 'class': 'btn cbi-button', 'style': 'margin-right:6px', 'click': function() { preset('0.0.0.0/0'); } }, [ '全局代理' ]),
							E('button', { 'class': 'btn cbi-button', 'style': 'margin-right:6px', 'click': function() { preset('10.8.0.0/24'); } }, [ '仅隧道网段' ]),
							E('button', { 'class': 'btn cbi-button', 'click': function() { preset('192.168.5.0/24,10.8.0.0/24'); } }, [ '内网+隧道' ])
						]),
						E('div', { 'class': 'cbi-value-description' }, [ '多个网段用逗号分隔；全局代理为 0.0.0.0/0' ])
					])
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, [ '客户端 DNS' ]),
					E('div', { 'class': 'cbi-value-field' }, [ dnsIn ])
				]),
				E('div', { 'class': 'right' }, [
					E('button', { 'class': 'btn', 'style': 'margin-right:8px', 'click': function() { ui.hideModal(); } }, [ '取消' ]),
					E('button', { 'class': 'btn cbi-button cbi-button-apply', 'click': function() {
						callUpdate(p.pubkey, nameIn.value, allowedIn.value, dnsIn.value).then(function(res) {
							if (!res || res.ok === false) {
								notify((res && res.error) || '保存失败', 'danger');
								return;
							}
							ui.hideModal();
							notify('已更新客户端配置', 'success');
							showConfig(nameIn.value || p.name, res.config, p.address);
							self.refresh();
						}).catch(function(e) {
							notify('保存失败: ' + e, 'danger');
						});
					} }, [ '保存' ])
				])
			]);
		}

		function showImport() {
			var ta = E('textarea', {
				'class': 'cbi-input-textarea',
				'rows': 8,
				'style': 'width:100%;font-family:monospace;font-size:12px',
				'placeholder': '粘贴客户端 .conf 内容（PrivateKey、Address、Peer 段）'
			});
			ui.showModal('导入客户端配置', [
				ta,
				E('div', { 'class': 'right' }, [
					E('button', { 'class': 'btn', 'style': 'margin-right:8px', 'click': function() { ui.hideModal(); } }, [ '取消' ]),
					E('button', { 'class': 'btn cbi-button cbi-button-add', 'click': function() {
						callImport(ta.value, '').then(function(res) {
							if (!res || res.ok === false) {
								notify((res && res.error) || '导入失败', 'danger');
								return;
							}
							ui.hideModal();
							notify('已导入客户端 ' + res.name, 'success');
							showConfig(res.name, res.config, res.address);
							self.refresh();
						}).catch(function(e) {
							notify('导入失败: ' + e, 'danger');
						});
					} }, [ '导入' ])
				])
			]);
		}

		var tbody = E('tbody', {});

		function peerRow(p) {
			var online = isOnline(p);
			return E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, [ p.name || '-' ]),
				E('td', { 'class': 'td' }, [ p.address || '-' ]),
				E('td', { 'class': 'td' }, [
					E('span', {
						'style': 'color:' + (p.disabled ? '#999' : (online ? '#2e7d32' : '#b26a00'))
					}, [ p.disabled ? '已禁用' : (online ? '在线' : '离线') ])
				]),
				E('td', { 'class': 'td' }, [ fmtTime(p.handshake) ]),
				E('td', { 'class': 'td' }, [ fmtBytes(p.rx) + ' / ' + fmtBytes(p.tx) ]),
				E('td', { 'class': 'td' }, [
					E('button', {
						'class': 'btn cbi-button', 'style': 'margin-right:4px',
						'click': function() {
							callToggle(p.pubkey, !p.disabled).then(function(res) {
								if (!res || res.ok === false) {
									notify((res && res.error) || '操作失败', 'danger');
									return;
								}
								self.refresh();
							});
						}
					}, [ p.disabled ? '启用' : '禁用' ]),
					E('button', {
						'class': 'btn cbi-button', 'style': 'margin-right:4px',
						'click': function() {
							callExport(p.pubkey).then(function(res) {
								if (!res || res.ok === false) {
									notify((res && res.error) || '导出失败', 'danger');
									return;
								}
								showConfig(p.name, res.config, p.address);
							});
						}
					}, [ '二维码' ]),
					E('button', {
						'class': 'btn cbi-button', 'style': 'margin-right:4px',
						'click': function() { showEdit(p); }
					}, [ '编辑' ]),
					E('button', {
						'class': 'btn cbi-button cbi-button-remove',
						'click': function() {
							if (!confirm('确定删除客户端 ' + (p.name || '') + ' ？'))
								return;
							callDel(p.pubkey).then(function(res) {
								if (!res || res.ok === false) {
									notify((res && res.error) || '删除失败', 'danger');
									return;
								}
								self.refresh();
							});
						}
					}, [ '删除' ])
				])
			]);
		}

		function renderPeers(peers) {
			while (tbody.firstChild)
				tbody.removeChild(tbody.firstChild);
			if (!peers || !peers.length) {
				tbody.appendChild(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td', 'colspan': 6, 'style': 'text-align:center;color:#888' }, [ '暂无客户端，点击上方"添加客户端"创建' ])
				]));
				return;
			}
			for (var i = 0; i < peers.length; i++)
				tbody.appendChild(peerRow(peers[i]));
		}

		var inName = E('input', { 'class': 'cbi-input-text', type: 'text', placeholder: '客户端名称（可选）' });

		function addClient() {
			return callAdd(inName.value).then(function(res) {
				if (!res || res.ok === false) {
					notify((res && res.error) || '添加失败', 'danger');
					return;
				}
				inName.value = '';
				showConfig(res.name, res.config, res.address);
				self.refresh();
			});
		}

		var table = E('table', { 'class': 'table' }, [
			E('thead', {}, [
				E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, [ '名称' ]),
					E('th', { 'class': 'th' }, [ '地址' ]),
					E('th', { 'class': 'th' }, [ '状态' ]),
					E('th', { 'class': 'th' }, [ '最近握手' ]),
					E('th', { 'class': 'th' }, [ '接收 / 发送' ]),
					E('th', { 'class': 'th' }, [ '操作' ])
				])
			]),
			tbody
		]);

		var statusNode = E('span', {});

		function renderStatus(s) {
			var text = '未配置';
			if (s && s.exists)
				text = s.running ? '运行中' : (s.enabled ? '已启用但未运行' : '未启用');
			statusNode.textContent = '服务器当前状态：' + text;
		}

		self.refresh = function() {
			return callStatus().then(function(s) {
				renderStatus(s);
				renderPeers(s && s.peers || []);
			}).catch(function(e) {
				notify('获取状态失败: ' + e, 'danger');
			});
		};

		renderStatus(st);
		renderPeers(st.peers || []);
		poll.add(function() { return self.refresh(); }, 15);

		return E('div', {}, [
			E('h2', {}, [ 'WireGuard 管理' ]),
			E('p', { 'style': 'color:#666' }, [ statusNode ]),

			E('h3', {}, [ '服务器设置' ]),
			E('div', { 'class': 'cbi-map' }, [
				row('启用服务', inEnabled),
				row('监听端口', inPort, 'UDP 端口，默认 51820'),
				row('隧道地址', inAddr, '服务器在隧道内的地址，例如 10.8.0.1/24'),
				row('客户端 DNS', inDns, '下发给客户端的 DNS，留空则不下发'),
				row('公网地址', inEndpoint, '客户端连接使用的 IP 或 DDNS 域名；留空则自动取 WAN IP'),
				row('MTU', inMtu, '可选，留空使用默认值'),
				row('开启 NAT', inNat, '允许客户端通过本机访问互联网（masquerade）'),
				E('div', { 'class': 'cbi-page-actions' }, [
					E('button', { 'class': 'btn cbi-button cbi-button-apply', 'click': save }, [ '保存并应用' ])
				])
			]),

			E('h3', {}, [ '客户端' ]),
			E('div', { 'class': 'cbi-map' }, [
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, [ '添加客户端' ]),
					E('div', { 'class': 'cbi-value-field' }, [
						inName,
						E('button', { 'class': 'btn cbi-button cbi-button-add', 'style': 'margin-left:8px', 'click': addClient }, [ '添加' ]),
						E('button', { 'class': 'btn cbi-button', 'style': 'margin-left:8px', 'click': showImport }, [ '导入配置' ]),
						E('div', { 'class': 'cbi-value-description' }, [
							'自动生成密钥对与预共享密钥，添加后弹出配置二维码'
						])
					])
				]),
				table,
				E('div', { 'class': 'cbi-page-actions' }, [
					E('button', { 'class': 'btn cbi-button', 'click': function() { self.refresh(); } }, [ '刷新状态' ])
				])
			])
		]);
	}
});
