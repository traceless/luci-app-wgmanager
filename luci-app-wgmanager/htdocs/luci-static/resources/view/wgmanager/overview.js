'use strict';
'require view';
'require rpc';
'require ui';
'require poll';
'require uqr';

var callStatus = rpc.declare({ object: 'luci.wgmanager', method: 'status', params: [ 'iface' ] });
var callConfig = rpc.declare({ object: 'luci.wgmanager', method: 'get_config', params: [ 'iface' ] });
var callInstances = rpc.declare({ object: 'luci.wgmanager', method: 'list_instances' });
var callCreate = rpc.declare({ object: 'luci.wgmanager', method: 'create_instance', params: [ 'name' ] });
var callDeleteInstance = rpc.declare({ object: 'luci.wgmanager', method: 'delete_instance', params: [ 'iface' ] });
var callSave = rpc.declare({ object: 'luci.wgmanager', method: 'save_server', params: [ 'data' ] });
var callAdd = rpc.declare({ object: 'luci.wgmanager', method: 'add_client', params: [ 'iface', 'name' ] });
var callDel = rpc.declare({ object: 'luci.wgmanager', method: 'del_client', params: [ 'iface', 'pubkey' ] });
var callToggle = rpc.declare({ object: 'luci.wgmanager', method: 'toggle_client', params: [ 'iface', 'pubkey', 'disabled' ] });
var callUpdate = rpc.declare({ object: 'luci.wgmanager', method: 'update_client', params: [ 'iface', 'pubkey', 'name', 'allowed_ips', 'dns', 'expires' ] });
var callImport = rpc.declare({ object: 'luci.wgmanager', method: 'import_client', params: [ 'iface', 'config', 'name' ] });
var callExport = rpc.declare({ object: 'luci.wgmanager', method: 'export_client', params: [ 'iface', 'pubkey' ] });
var callBackup = rpc.declare({ object: 'luci.wgmanager', method: 'export_backup', params: [ 'iface' ] });
var callRestore = rpc.declare({ object: 'luci.wgmanager', method: 'import_backup', params: [ 'iface', 'data' ] });

var currentIface = '';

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
	return fmtDate(ts);
}

function p2(n) {
	return (n < 10 ? '0' : '') + n;
}

function fmtDate(ts) {
	ts = +ts || 0;
	if (!ts)
		return '';
	var d = new Date(ts * 1000);
	return d.getFullYear() + '-' + p2(d.getMonth() + 1) + '-' + p2(d.getDate());
}

function dateToTs(s) {
	var m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s || '');
	if (!m)
		return '';
	var d = new Date(+m[1], +m[2] - 1, +m[3], 23, 59, 59);
	return String(Math.floor(d.getTime() / 1000));
}

function isOnline(p) {
	return !p.disabled && p.handshake > 0 && (Date.now() / 1000 - p.handshake) < 180;
}

function addrText(p) {
	var t = [];
	if (p.address)
		t.push(p.address);
	if (p.address6)
		t.push(p.address6);
	return t.length ? t.join('\n') : '-';
}

function legacyCopy(text) {
	var ta = E('textarea', { 'style': 'position:fixed;top:-1000px;left:-1000px' }, [ text ]);
	document.body.appendChild(ta);
	ta.select();
	var ok = false;
	try {
		ok = document.execCommand('copy');
	} catch (e) {}
	document.body.removeChild(ta);
	return ok;
}

function copyText(text) {
	if (!text) {
		notify('没有可复制的内容', 'warning');
		return;
	}
	function done(ok) {
		notify(ok ? '已复制到剪贴板' : '复制失败，请手动选择文本', ok ? 'success' : 'warning');
	}
	if (navigator.clipboard && window.isSecureContext)
		navigator.clipboard.writeText(text).then(function() { done(true); }, function() { done(legacyCopy(text)); });
	else
		done(legacyCopy(text));
}

return view.extend({
	load: function() {
		return callInstances().then(function(res) {
			var list = (res && res.instances) || [];
			var saved = '';
			try { saved = localStorage.getItem('wgmanager.iface') || ''; } catch (e) {}
			var pick = '';
			for (var i = 0; i < list.length; i++) {
				if (list[i].name === saved) {
					pick = saved;
					break;
				}
			}
			if (!pick)
				pick = (res && res.current) || (list.length ? list[0].name : '');
			currentIface = pick;
			return Promise.all([ Promise.resolve(list), callStatus(pick), callConfig(pick) ]);
		});
	},

	render: function(data) {
		var instances = data[0] || [], st = data[1] || {}, cfg = data[2] || {};
		var self = this;
		if (!currentIface)
			currentIface = cfg.interface || '';

		var inEnabled = E('input', { type: 'checkbox' });
		inEnabled.checked = !!cfg.enabled;

		var inPort = E('input', { 'class': 'cbi-input-text', type: 'text', value: cfg.listen_port || '51820' });
		var inAddr = E('input', { 'class': 'cbi-input-text', type: 'text', value: cfg.address || '10.8.0.1/24' });
		var inAddr6 = E('input', { 'class': 'cbi-input-text', type: 'text', value: cfg.address6 || '', placeholder: '留空则不启用，例如 fd00:8::1/64' });
		var inDns = E('input', { 'class': 'cbi-input-text', type: 'text', value: cfg.dns || '' });
		var inEndpoint = E('input', { 'class': 'cbi-input-text', type: 'text', value: cfg.endpoint || '', placeholder: '公网 IPv4 / IPv6 或 DDNS 域名' });
		var inMtu = E('input', { 'class': 'cbi-input-text', type: 'text', value: cfg.mtu || '', placeholder: '留空为默认' });
		var inNat = E('input', { type: 'checkbox' });
		inNat.checked = !!cfg.nat;

		function applyConfig(c) {
			c = c || {};
			inEnabled.checked = !!c.enabled;
			inPort.value = c.listen_port || '51820';
			inAddr.value = c.address || '10.8.0.1/24';
			inAddr6.value = c.address6 || '';
			inDns.value = c.dns || '';
			inEndpoint.value = c.endpoint || '';
			inMtu.value = c.mtu || '';
			inNat.checked = !!c.nat;
		}

		var inIface = E('select', { 'class': 'cbi-input-select' });

		function buildOptions(list) {
			while (inIface.firstChild)
				inIface.removeChild(inIface.firstChild);
			(list || []).forEach(function(it) {
				inIface.appendChild(E('option', { 'value': it.name }, [
					it.name + '（' + (it.address || '未设置') + '，' + (it.peers || 0) + ' 个客户端）'
				]));
			});
			if (currentIface)
				inIface.value = currentIface;
		}

		buildOptions(instances);

		self.reloadInstances = function() {
			return callInstances().then(function(res) {
				buildOptions((res && res.instances) || []);
			}).catch(function() {});
		};

		function switchIface(name) {
			currentIface = name;
			try { localStorage.setItem('wgmanager.iface', name); } catch (e) {}
			return callConfig(name).then(function(c) {
				cfg = c || {};
				applyConfig(cfg);
				return self.refresh();
			}).catch(function(e) {
				notify('切换实例失败: ' + e, 'danger');
			});
		}

		inIface.addEventListener('change', function() { switchIface(inIface.value); });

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
				iface: currentIface,
				enabled: inEnabled.checked,
				listen_port: inPort.value,
				address: inAddr.value,
				address6: inAddr6.value,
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
				callConfig(currentIface).then(function(c) {
					cfg = c || {};
					self.reloadInstances();
				}).catch(function() {});
			}).catch(function(e) {
				notify('保存失败: ' + e, 'danger');
			});
		}

		function doBackup() {
			return callBackup(currentIface).then(function(res) {
				if (!res || res.ok === false) {
					notify((res && res.error) || '备份失败', 'danger');
					return;
				}
				var d = new Date();
				var fname = 'wgmanager-backup-' + d.getFullYear() + p2(d.getMonth() + 1) + p2(d.getDate()) + '-' + p2(d.getHours()) + p2(d.getMinutes()) + '.json';
				var a = E('a', {
					'href': 'data:application/json;charset=utf-8,' + encodeURIComponent(JSON.stringify(res.backup, null, 2)),
					'download': fname
				});
				document.body.appendChild(a);
				a.click();
				document.body.removeChild(a);
				notify('已导出备份，文件包含私钥，请妥善保管', 'success');
			}).catch(function(e) {
				notify('备份失败: ' + e, 'danger');
			});
		}

		function showRestore() {
			var ta = E('textarea', {
				'class': 'cbi-input-textarea',
				'rows': 10,
				'style': 'width:100%;font-family:monospace;font-size:12px',
				'placeholder': '粘贴备份 JSON，或使用下方「选择文件」'
			});
			var file = E('input', {
				'type': 'file',
				'accept': '.json,application/json',
				'style': 'margin-bottom:8px'
			});
			file.addEventListener('change', function() {
				var f = file.files && file.files[0];
				if (!f)
					return;
				var fr = new FileReader();
				fr.onload = function() { ta.value = fr.result; };
				fr.readAsText(f);
			});
			ui.showModal('恢复配置', [
				E('p', { 'style': 'color:#b26a00' }, [ '恢复会覆盖当前服务器设置与全部客户端（含私钥），建议先导出备份。' ]),
				file,
				ta,
				E('div', { 'class': 'right' }, [
					E('button', { 'class': 'btn', 'style': 'margin-right:8px', 'click': function() { ui.hideModal(); } }, [ '取消' ]),
					E('button', { 'class': 'btn cbi-button cbi-button-apply', 'click': function() {
						if (!confirm('确定用该备份覆盖当前配置？'))
							return;
						callRestore(currentIface, ta.value).then(function(res) {
							if (!res || res.ok === false) {
								notify((res && res.error) || '恢复失败', 'danger');
								return;
							}
							ui.hideModal();
							notify('已恢复 ' + (res.clients || 0) + ' 个客户端', 'success');
							window.location.reload();
						}).catch(function(e) {
							notify('恢复失败: ' + e, 'danger');
						});
					} }, [ '恢复' ])
				])
			]);
		}

		function showConfig(title, conf, addr) {
			var qr = E('div', { 'style': 'display:inline-block;background:#fff;padding:8px' });
			qr.innerHTML = uqr.renderSVG(conf, { pixelSize: 4 });
			var pre = E('pre', {
				'style': 'white-space:pre-wrap;word-break:break-all;font-size:12px;max-height:240px;overflow:auto;background:#f5f5f5;padding:8px'
			}, [ conf ]);
			var dl = E('button', {
				'class': 'btn cbi-button', 'style': 'margin-right:8px',
				'click': function() {
					var a = E('a', {
						'href': 'data:text/plain;charset=utf-8,' + encodeURIComponent(conf),
						'download': (title || 'wg') + '.conf'
					});
					document.body.appendChild(a);
					a.click();
					document.body.removeChild(a);
				}
			}, [ '下载 .conf' ]);
			ui.showModal('客户端配置 - ' + title + (addr ? ' (' + addr + ')' : ''), [
				E('div', { 'style': 'text-align:center;margin-bottom:12px' }, [ qr ]),
				pre,
				E('div', { 'class': 'right' }, [
					E('button', { 'class': 'btn', 'style': 'margin-right:8px', 'click': function() { ui.hideModal(); } }, [ '关闭' ]),
					E('button', { 'class': 'btn cbi-button', 'style': 'margin-right:8px', 'click': function() { copyText(conf); } }, [ '复制配置' ]),
					dl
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
			var expIn = E('input', {
				'class': 'cbi-input-text',
				'type': 'date',
				'value': p.expires ? fmtDate(p.expires) : ''
			});
			function preset(val) {
				allowedIn.value = val;
			}
			var tunnel4 = cfg.subnet || '10.8.0.0/24';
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
							E('button', { 'class': 'btn cbi-button', 'style': 'margin-right:6px', 'click': function() { preset(tunnel4); } }, [ '仅隧道网段' ]),
							E('button', { 'class': 'btn cbi-button', 'click': function() { preset('192.168.5.0/24,' + tunnel4); } }, [ '内网+隧道' ])
						]),
						E('div', { 'class': 'cbi-value-description' }, [ '多个网段用逗号分隔；全局代理为 0.0.0.0/0（暂只处理 IPv4 分流）' ])
					])
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, [ '客户端 DNS' ]),
					E('div', { 'class': 'cbi-value-field' }, [ dnsIn ])
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, [ '到期时间' ]),
					E('div', { 'class': 'cbi-value-field' }, [
						expIn,
						E('div', { 'class': 'cbi-value-description' }, [ '留空表示永久有效；到期后自动禁用（每 5 分钟检查）' ])
					])
				]),
				E('div', { 'class': 'right' }, [
					E('button', { 'class': 'btn', 'style': 'margin-right:8px', 'click': function() { ui.hideModal(); } }, [ '取消' ]),
					E('button', { 'class': 'btn cbi-button cbi-button-apply', 'click': function() {
						callUpdate(currentIface, p.pubkey, nameIn.value, allowedIn.value, dnsIn.value, dateToTs(expIn.value)).then(function(res) {
							if (!res || res.ok === false) {
								notify((res && res.error) || '保存失败', 'danger');
								return;
							}
							ui.hideModal();
							notify('已更新客户端配置', 'success');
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
						callImport(currentIface, ta.value, '').then(function(res) {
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

		function showCreate() {
			var nameIn = E('input', { 'class': 'cbi-input-text', 'placeholder': '例如 wg1' });
			ui.showModal('新建 WireGuard 实例', [
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, [ '实例名' ]),
					E('div', { 'class': 'cbi-value-field' }, [
						nameIn,
						E('div', { 'class': 'cbi-value-description' }, [
							'只允许字母、数字与下划线，例如 wg1；隧道网段与监听端口会自动分配，创建后可在服务器设置中修改'
						])
					])
				]),
				E('div', { 'class': 'right' }, [
					E('button', { 'class': 'btn', 'style': 'margin-right:8px', 'click': function() { ui.hideModal(); } }, [ '取消' ]),
					E('button', { 'class': 'btn cbi-button cbi-button-add', 'click': function() {
						var nm = (nameIn.value || '').trim();
						if (!nm) {
							notify('请输入实例名', 'warning');
							return;
						}
						callCreate(nm).then(function(res) {
							if (!res || res.ok === false) {
								notify((res && res.error) || '创建失败', 'danger');
								return;
							}
							return callSave({
								iface: nm,
								enabled: true,
								listen_port: res.listen_port,
								address: res.address,
								dns: '',
								endpoint: '',
								mtu: '',
								nat: false
							}).then(function(sv) {
								if (!sv || sv.ok === false)
									notify((sv && sv.error) || '实例已创建，但应用防火墙失败', 'warning');
								ui.hideModal();
								try { localStorage.setItem('wgmanager.iface', nm); } catch (e) {}
								notify('已创建实例 ' + nm + '，请填写公网地址后保存', 'success');
								window.location.reload();
							});
						}).catch(function(e) {
							notify('创建失败: ' + e, 'danger');
						});
					} }, [ '创建' ])
				])
			]);
		}

		function showDelete() {
			if (!currentIface) {
				notify('请先选择一个实例', 'warning');
				return;
			}
			var target = currentIface;
			ui.showModal('删除实例 - ' + target, [
				E('p', { 'style': 'color:#c62828' }, [
					'将删除接口 ' + target + '、其全部客户端（含私钥记录）、对应防火墙规则与 NAT 规则，且不可恢复。'
				]),
				E('p', {}, [ '如需保留客户端配置，请先在「服务器设置」里点「备份配置」。' ]),
				E('div', { 'class': 'right' }, [
					E('button', { 'class': 'btn', 'style': 'margin-right:8px', 'click': function() { ui.hideModal(); } }, [ '取消' ]),
					E('button', { 'class': 'btn cbi-button cbi-button-remove', 'click': function() {
						callDeleteInstance(target).then(function(res) {
							if (!res || res.ok === false) {
								notify((res && res.error) || '删除失败', 'danger');
								return;
							}
							try {
								if (localStorage.getItem('wgmanager.iface') === target)
									localStorage.removeItem('wgmanager.iface');
							} catch (e) {}
							ui.hideModal();
							notify('已删除实例 ' + target, 'success');
							window.location.reload();
						}).catch(function(e) {
							notify('删除失败: ' + e, 'danger');
						});
					} }, [ '删除' ])
				])
			]);
		}

		function peerRow(p) {
			var online = isOnline(p);
			return E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, [ p.name || '-' ]),
				E('td', { 'class': 'td', 'style': 'white-space:pre-line;word-break:break-all' }, [ addrText(p) ]),
				E('td', { 'class': 'td', 'style': 'font-size:12px;word-break:break-all;white-space:pre-line' }, [
					(p.client_allowed_ips || '0.0.0.0/0').split(',').map(function(s) { return s.trim(); }).join('\n')
				]),
				E('td', { 'class': 'td' }, [
					E('span', {
						'style': 'color:' + (p.disabled ? '#999' : (online ? '#2e7d32' : '#b26a00'))
					}, [ p.disabled ? '已禁用' : (online ? '在线' : '离线') ])
				]),
				E('td', { 'class': 'td' }, [
					E('div', {}, [ fmtTime(p.handshake) ]),
					p.expires
						? E('div', { 'style': p.expired ? 'color:#c62828' : '' }, [ '到期：' + fmtDate(p.expires) ])
						: ''
				]),
				E('td', { 'class': 'td' }, [ fmtBytes(p.rx) + ' / ' + fmtBytes(p.tx) ]),
				E('td', { 'class': 'td' }, [
					E('button', {
						'class': 'btn cbi-button', 'style': 'margin-right:4px',
						'click': function() {
							callToggle(currentIface, p.pubkey, !p.disabled).then(function(res) {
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
							callExport(currentIface, p.pubkey).then(function(res) {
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
							callDel(currentIface, p.pubkey).then(function(res) {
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
					E('td', { 'class': 'td', 'colspan': 7, 'style': 'text-align:center;color:#888' }, [ '暂无客户端，点击上方"添加客户端"创建' ])
				]));
				return;
			}
			for (var i = 0; i < peers.length; i++)
				tbody.appendChild(peerRow(peers[i]));
		}

		var inName = E('input', { 'class': 'cbi-input-text', type: 'text', placeholder: '客户端名称（可选）' });

		function addClient() {
			return callAdd(currentIface, inName.value).then(function(res) {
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
					E('th', { 'class': 'th' }, [ '分流' ]),
					E('th', { 'class': 'th' }, [ '状态' ]),
					E('th', { 'class': 'th' }, [ '最近握手' ]),
					E('th', { 'class': 'th' }, [ '接收 / 发送' ]),
					E('th', { 'class': 'th' }, [ '操作' ])
				])
			]),
			tbody
		]);

		var statusNode = E('span', {});
		var pubNode = E('code', { 'style': 'font-size:12px;word-break:break-all' }, [ '-' ]);
		var pubCopy = E('button', {
			'class': 'btn cbi-button', 'style': 'margin-left:8px',
			'click': function() {
				if (pubNode.textContent == '-')
					notify('尚未生成服务端密钥', 'warning');
				else
					copyText(pubNode.textContent);
			}
		}, [ '复制' ]);

		function renderStatus(s) {
			var text = '未配置';
			if (s && s.exists)
				text = s.running ? '运行中' : (s.enabled ? '已启用但未运行' : '未启用');
			statusNode.textContent = '服务器当前状态：' + text;
			pubNode.textContent = s && s.server_pubkey ? s.server_pubkey : '-';
		}

		self.refresh = function() {
			return callStatus(currentIface).then(function(s) {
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
			E('p', { 'style': 'color:#666;margin-bottom:4px' }, [ statusNode ]),
			E('p', { 'style': 'color:#666' }, [ '服务端公钥：', pubNode, pubCopy ]),

			E('h3', {}, [ '管理实例' ]),
			E('div', { 'class': 'cbi-map' }, [
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, [ '实例' ]),
					E('div', { 'class': 'cbi-value-field' }, [
						inIface,
						E('button', { 'class': 'btn cbi-button cbi-button-add', 'style': 'margin-left:8px', 'click': showCreate }, [ '新建实例' ]),
						E('button', { 'class': 'btn cbi-button cbi-button-remove', 'style': 'margin-left:8px', 'click': showDelete }, [ '删除实例' ]),
						E('div', { 'class': 'cbi-value-description' }, [
							'切换实例会刷新下方服务器设置与客户端列表；每个实例独立分配隧道网段、监听端口与防火墙规则'
						])
					])
				])
			]),

			E('h3', {}, [ '服务器设置' ]),
			E('div', { 'class': 'cbi-map' }, [
				row('启用服务', inEnabled),
				row('监听端口', inPort, 'UDP 端口，默认 51820'),
				row('隧道地址', inAddr, '服务器在隧道内的地址，例如 10.8.0.1/24'),
				row('IPv6 隧道地址', inAddr6, '可选，/64 前缀，例如 fd00:8::1/64；填写后客户端同时分配 IPv6 地址'),
				row('客户端 DNS', inDns, '下发给客户端的 DNS，留空则不下发'),
				row('公网地址', inEndpoint, '客户端连接使用的 IPv4/IPv6 或 DDNS 域名；IPv6 会自动加方括号；留空则自动取 WAN 地址'),
				row('MTU', inMtu, '可选，留空使用默认值'),
				row('开启 NAT', inNat, '允许客户端通过本机访问互联网（masquerade）'),
				E('div', { 'class': 'cbi-page-actions' }, [
					E('button', { 'class': 'btn cbi-button cbi-button-apply', 'click': save }, [ '保存并应用' ]),
					E('button', { 'class': 'btn cbi-button', 'style': 'margin-left:8px', 'click': doBackup }, [ '备份配置' ]),
					E('button', { 'class': 'btn cbi-button', 'style': 'margin-left:8px', 'click': showRestore }, [ '恢复配置' ])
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
