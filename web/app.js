const body = document.body;
let currentConfig = {};
const page = body.dataset.page || "dashboard";

const form = document.querySelector("#config-form");
const actionOutput = document.querySelector("#action-output");
const logsOutput = document.querySelector("#logs-output");
const scriptOutput = document.querySelector("#script-output");
const serviceEditor = document.querySelector("#service-editor");
const resourceEditor = document.querySelector("#resource-editor");
const vpnOutput = document.querySelector("#vpn-output");
const autostartOutput = document.querySelector("#autostart-output");
const transparentProxyOutput = document.querySelector("#transparent-proxy-output");
const nfqueueOutput = document.querySelector("#nfqueue-output");

const fields = [
  "diagnostics.enabled",
  "diagnostics.interval",
  "diagnostics.repair_proxy",
  "diagnostics.proxy_failure_threshold",
  "diagnostics.proxy_cooldown_seconds",
  "diagnostics.proxy_until_success",
  "vpn_health.scheduled",
  "automation.enabled",
  "automation.check_interval",
  "vpn_health.enabled",
  "vpn_health.check_interval",
  "vpn_health.failure_threshold",
  "vpn_health.cooldown_seconds",
  "vpn_health.max_locations",
  "vpn_health.until_success",
  "vpn_health.confirmation_checks",
  "monitoring.nfqws_auto",
  "monitoring.auto_return",
  "monitoring.nfqws_audit",
  "monitoring.nfqws_detail",
  "monitoring.nfqws_wait",
  "monitoring.fallback_order",
  "monitoring.repeat_routes",
  "monitoring.manage_routes",
  "monitoring.discovery_enabled",
  "monitoring.auto_add",
  "monitoring.auto_add_threshold",
  "monitoring.excluded_domains",
  "monitoring.failure_threshold",
  "monitoring.recovery_threshold",
  "monitoring.hold_seconds",
  "monitoring.timeout_seconds",
  "monitoring.max_services",
  "monitoring.querylog_path",
  "monitoring.adguard_config",
  "monitoring.adguard_init",
  "monitoring.isp_interface",
  "monitoring.vpn_interface",
  "monitoring.lan_interface",
  "monitoring.nfqws_hostlist",
  "vpn.connect_timeout",
  "vpn.switch_delay",
  "panel.host",
  "panel.port",
  "panel.script_runner",
  "panel.source_script",
  "panel.generated_script",
  "adguardvpn.cli_command",
  "adguardvpn.command_timeout",
  "adguardvpn.locations_limit",
  "autostart.enabled",
  "autostart.service_name",
  "autostart.app_dir",
  "autostart.python_bin",
  "autostart.log_file",
  "autostart.pid_file",
  "autostart.start_script_path",
  "autostart.init_script_path",
  "transparent_proxy.mode",
  "transparent_proxy.proxy_type",
  "transparent_proxy.proxy_host",
  "transparent_proxy.proxy_port",
  "transparent_proxy.listen_ip",
  "transparent_proxy.listen_port",
  "transparent_proxy.redsocks_bin",
  "transparent_proxy.redsocks_pid_file",
  "transparent_proxy.redsocks_config_path",
  "transparent_proxy.udp_enabled",
  "transparent_proxy.udp_listen_port",
  "transparent_proxy.udp_route_table",
  "transparent_proxy.udp_fwmark",
  "transparent_proxy.udp_rule_priority",
  "transparent_proxy.dns_proxy_enabled",
  "transparent_proxy.dns_proxy_listen_port",
  "transparent_proxy.dns_upstream_ip",
  "transparent_proxy.dns_upstream_port",
  "transparent_proxy.iptables_path",
  "transparent_proxy.chain_name",
  "transparent_proxy.target_subnets",
  "transparent_proxy.bypass_subnets",
  "transparent_proxy.destination_subnets",
  "transparent_proxy.destination_domains",
  "transparent_proxy.ipset_path",
  "transparent_proxy.destination_subnet_set",
  "transparent_proxy.destination_domain_set",
  "transparent_proxy.dnsmasq_ipset_config_path",
  "transparent_proxy.dnsmasq_restart_command",
  "transparent_proxy.ip_path",
  "transparent_proxy.tun_interface",
  "transparent_proxy.tun_route_table",
  "transparent_proxy.tun_fwmark",
  "transparent_proxy.tun_rule_priority",
  "transparent_proxy.dns_hijack_enabled",
  "transparent_proxy.dns_hijack_port",
  "transparent_proxy.rules_script_path",
  "transparent_proxy.stop_script_path",
  "nfqueue.binary_path",
  "nfqueue.queue_num",
  "nfqueue.chain_name",
  "nfqueue.tcp_ports",
  "nfqueue.udp_ports",
  "nfqueue.tcp_args",
  "nfqueue.udp_args",
  "nfqueue.extra_args",
  "nfqueue.pid_file",
  "nfqueue.include_ips",
  "nfqueue.exclude_ips",
  "nfqueue.include_domains",
  "nfqueue.exclude_domains",
  "nfqueue.lists_dir",
  "nfqueue.allow_existing_service",
  "paths.lock_file",
  "paths.log_file",
  "paths.good_file",
  "paths.tmp_file",
  "paths.body_file",
  "logging.debug_enabled",
  "logging.debug_log_file",
  "logging.debug_max_bytes",
  "logging.debug_backup_count",
];

function byId(id) {
  return document.getElementById(id);
}

function setConsole(element, payload) {
  if (!element) {
    return;
  }
  element.textContent =
    typeof payload === "string" ? payload : JSON.stringify(payload, null, 2);
}

function setStatusMessage(message) {
  setConsole(actionOutput || byId("net-feedback"), message);
}

function setVpnMessage(message) {
  setConsole(vpnOutput, message);
  setText("vpn-feedback", message.split("\n")[0]);
}

function setAutostartMessage(message) {
  setConsole(autostartOutput, message);
}

function setTransparentProxyMessage(message) {
  setConsole(transparentProxyOutput, message);
}

function setText(id, value) {
  const element = byId(id);
  if (element) {
    element.textContent = value;
  }
}

function setFieldValue(name, value) {
  if (!form) {
    return;
  }
  const input = form.elements.namedItem(name);
  if (input) {
    if (input.type === "checkbox") {
      input.checked = Boolean(value);
    } else {
      input.value = value ?? "";
    }
  }
}

const routingModeFields = {
  "transparent-redsocks": [
    "transparent_proxy.proxy_type", "transparent_proxy.proxy_host", "transparent_proxy.proxy_port",
    "transparent_proxy.listen_ip", "transparent_proxy.listen_port", "transparent_proxy.redsocks_bin",
    "transparent_proxy.redsocks_pid_file", "transparent_proxy.redsocks_config_path", "transparent_proxy.chain_name",
    "transparent_proxy.udp_enabled", "transparent_proxy.udp_listen_port", "transparent_proxy.udp_route_table",
    "transparent_proxy.udp_fwmark", "transparent_proxy.udp_rule_priority", "transparent_proxy.dns_proxy_enabled",
    "transparent_proxy.dns_proxy_listen_port", "transparent_proxy.dns_upstream_ip", "transparent_proxy.dns_upstream_port",
  ],
  "tun-policy": [
    "transparent_proxy.chain_name", "transparent_proxy.destination_subnets", "transparent_proxy.destination_domains",
    "transparent_proxy.ipset_path", "transparent_proxy.destination_subnet_set", "transparent_proxy.destination_domain_set",
    "transparent_proxy.dnsmasq_ipset_config_path", "transparent_proxy.dnsmasq_restart_command", "transparent_proxy.ip_path",
    "transparent_proxy.tun_interface", "transparent_proxy.tun_route_table", "transparent_proxy.tun_fwmark",
    "transparent_proxy.tun_rule_priority", "transparent_proxy.dns_hijack_enabled", "transparent_proxy.dns_hijack_port",
  ],
};

const commonRoutingFields = [
  "transparent_proxy.iptables_path", "transparent_proxy.target_subnets", "transparent_proxy.bypass_subnets",
  "transparent_proxy.rules_script_path", "transparent_proxy.stop_script_path",
];

function updateRoutingModeFields() {
  if (!form) return;
  const selector = form.elements.namedItem("transparent_proxy.mode");
  if (!selector) return;
  const mode = selector.value || "router-only";
  const visible = new Set(mode === "router-only" ? [] : commonRoutingFields);
  for (const name of routingModeFields[mode] || []) visible.add(name);
  const managed = new Set([...commonRoutingFields, ...Object.values(routingModeFields).flat()]);
  for (const name of managed) {
    const input = form.elements.namedItem(name);
    input?.closest("label")?.classList.toggle("mode-hidden", !visible.has(name));
  }
  const nfqueueSection = byId("nfqueue-config-section");
  nfqueueSection?.classList.toggle("mode-hidden", mode !== "nfqueue");
  const hint = byId("routing-mode-hint");
  hint?.classList.toggle("mode-hidden", mode === "router-only" || mode === "nfqueue");
  const titles = {
    "router-only": "Управление AdGuard VPN CLI",
    "transparent-redsocks": "Transparent proxy через redsocks",
    "tun-policy": "TUN policy routing",
    nfqueue: "NFQUEUE — общие сетевые параметры",
  };
  setText("routing-mode-title", titles[mode] || "Режим маршрутизации");
  const checks = {
    "router-only": "Router only · Проверяем VPN через SOCKS5. При отказе сначала переподключаем текущую локацию, затем пробуем другие.",
    "transparent-redsocks": "Redsocks · Проверяем SOCKS5, процесс redsocks и правила перенаправления. При локальном сбое сохраняем локацию VPN.",
    "tun-policy": "TUN · Проверяем интерфейс, таблицу маршрутов, правила и HTTPS через туннель. Если интерфейс не определён однозначно, ничего не переключаем.",
    nfqueue: "NFQUEUE · Проверяем процесс nfqws панели и его правила. Ошибка отдельного сайта не вызывает перезапуск или смену VPN."
  };
  const saved = currentConfig.transparent_proxy?.mode;
  const changed = saved !== mode;
  const hintText = (changed ? "После сохранения: " : "") + checks[mode];
  setText("recovery-mode", hintText);
  setText("routing-check-info", hintText);
  setText("active-mode-result", changed ? "Для проверки нового режима сначала сохраните настройки." : "");
  byId("check-active-mode").disabled = changed;
  const proxyUnsupported = mode === "tun-policy" || mode === "nfqueue";
  for (const input of form.querySelectorAll("#proxy-recovery-options input")) input.disabled = proxyUnsupported;
  byId("proxy-repeat-note").hidden = proxyUnsupported || !form.elements.namedItem("diagnostics.proxy_until_success").checked;
  const repeat = form.elements.namedItem("vpn_health.until_success");
  repeat.closest("label").hidden = mode === "nfqueue";
  byId("vpn-repeat-note").hidden = mode === "nfqueue" || !repeat.checked;
  const limit = form.elements.namedItem("vpn_health.max_locations");
  limit.closest("label").hidden = limit.disabled = mode === "nfqueue" || repeat.checked;
  form.elements.namedItem("vpn_health.confirmation_checks").closest("label").hidden = mode === "nfqueue";
  byId("transparent-proxy-sync")?.classList.toggle("mode-hidden", mode === "router-only");
  byId("transparent-proxy-stop")?.classList.toggle("mode-hidden", mode === "router-only");

  if (mode === "transparent-redsocks") {
    const udpEnabled = Boolean(form.elements.namedItem("transparent_proxy.udp_enabled")?.checked);
    const dnsEnabled = Boolean(form.elements.namedItem("transparent_proxy.dns_proxy_enabled")?.checked);
    for (const name of ["transparent_proxy.udp_listen_port", "transparent_proxy.udp_route_table", "transparent_proxy.udp_fwmark", "transparent_proxy.udp_rule_priority"]) {
      form.elements.namedItem(name)?.closest("label")?.classList.toggle("mode-hidden", !udpEnabled);
    }
    for (const name of ["transparent_proxy.dns_proxy_listen_port", "transparent_proxy.dns_upstream_ip", "transparent_proxy.dns_upstream_port"]) {
      form.elements.namedItem(name)?.closest("label")?.classList.toggle("mode-hidden", !dnsEnabled);
    }
  }
}

function normalizeResource(resource = {}, index = 0) {
  return {
    ...resource,
    name: resource.name ?? "",
    url: resource.url ?? "",
    description: resource.description ?? "",
    group: resource.group ?? "",
    monitor: resource.monitor !== false,
    policy: resource.policy || "monitor",
    domains: resource.domains || (() => { try { return new URL(resource.url).hostname; } catch { return ""; } })(),
    check_urls: resource.check_urls || "",
    expected_text: resource.expected_text || "",
    index,
  };
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function escapeAttribute(value) {
  return escapeHtml(value);
}

function getHostLabel(url) {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
}

function formatExists(item) {
  if (!item) {
    return "-";
  }
  return item.exists ? item.path : `${item.path} (не найден)`;
}

function pad2(value) {
  return String(value).padStart(2, "0");
}

function formatDateTime(value) {
  if (!value) {
    return "-";
  }

  const parsed = new Date(value);
  if (!Number.isNaN(parsed.getTime())) {
    return [
      parsed.getFullYear(),
      pad2(parsed.getMonth() + 1),
      pad2(parsed.getDate()),
    ].join("-") + ` ${pad2(parsed.getHours())}:${pad2(parsed.getMinutes())}:${pad2(parsed.getSeconds())}`;
  }

  return String(value)
    .replace("T", " ")
    .replace(/\.\d+/, "")
    .replace(/[+-]\d\d:\d\d$/, "")
    .replace(/Z$/, "");
}

function renderSummary(record, successText, emptyText) {
  if (!record) {
    return emptyText;
  }

  const stamp = formatDateTime(
    record.checked_at || record.executed_at || record.generated_at || "-"
  );
  const label =
    record.success === undefined ? "OK" : record.success ? successText : "Ошибка";
  const message = record.message || "";
  return `${label} • ${stamp}${message ? ` • ${message}` : ""}`;
}

function highlightActiveNav() {
  for (const link of document.querySelectorAll("[data-nav]")) {
    link.classList.toggle("active", link.dataset.nav === page);
  }
}

function updateResourceCounters(count) {
  setText("aside-resource-count", String(count));
}

function renderSidebarResources(resources) {
  const container = byId("sidebar-resource-links");
  if (!container) {
    return;
  }

  if (!resources.length) {
    container.innerHTML =
      '<div class="sidebar-resource-empty">Ссылки ещё не добавлены.</div>';
    updateResourceCounters(0);
    return;
  }

  container.innerHTML = resources
    .map((item, index) => {
      const resource = normalizeResource(item, index);
      const name = resource.name || `Ресурс ${index + 1}`;
      const group = resource.group || "LAN";
      const description = resource.description || getHostLabel(resource.url);
      return `
        <a class="sidebar-resource-link" href="${escapeAttribute(
          resource.url
        )}" target="_blank" rel="noreferrer">
          <strong>${escapeHtml(name)}</strong>
          <span>${escapeHtml(group)} • ${escapeHtml(description)}</span>
        </a>
      `;
    })
    .join("");

  updateResourceCounters(resources.length);
}

const serviceOptions = new WeakMap();
const servicePolicies = {monitor:"Только наблюдение", auto:"Авто", direct:"Всегда напрямую", nfqws:"Всегда NFQWS", vpn:"Всегда VPN"};

function serviceHost(url, withPort = false) {
  try {
    const parsed = new URL(url);
    return withPort ? parsed.host : parsed.hostname;
  } catch { return ""; }
}

function serviceFromRow(row) {
  const saved = serviceOptions.get(row);
  const url = row.querySelector('[data-field="url"]').value.trim();
  const monitor = row.querySelector('[data-field="monitor"]').checked;
  const host = serviceHost(url);
  const oldHost = serviceHost(saved.url);
  const name = saved.name && serviceHost(saved.url,true) === serviceHost(url,true) ? saved.name : serviceHost(url,true);
  const domains = !saved.domains || saved.domains === oldHost ? host : saved.domains;
  return {...saved, name, url, monitor, domains};
}

function appendEditorRow(editor, item = {}, attach = true) {
  const resource = normalizeResource(item);
  const row = document.createElement("article");
  row.className = "resource-row";
  const field = (label, key, type = "text") =>
    `<label>${label}<input data-field="${key}" type="${type}" value="${escapeAttribute(resource[key])}"></label>`;
  const remove = '<button class="ghost small remove-resource" type="button">Удалить</button>';
  if (editor === serviceEditor) {
    row.classList.add("service-line");
    if (item.auto_added) row.dataset.autoAdded = item.url;
    serviceOptions.set(row, {...item, policy:resource.policy, domains:resource.domains, check_urls:resource.check_urls});
    row.innerHTML = `
      <input data-field="url" type="url" placeholder="https://example.com" aria-label="URL сервиса" value="${escapeAttribute(resource.url)}">
      <label class="checkbox-label"><input data-field="monitor" type="checkbox" ${resource.monitor ? "checked" : ""}> Проверять сервис</label>
      <button class="ghost small service-settings" type="button" aria-haspopup="dialog">Параметры</button>
      ${remove}`;
    row.querySelector(".service-settings").addEventListener("click", () => openService(row));
  } else {
    row.innerHTML = `<div class="resource-row-grid">
      ${field("Название", "name")}${field("URL", "url", "url")}
      ${field("Группа", "group")}${field("Описание", "description")}
    </div><div class="resource-row-actions">${remove}</div>`;
  }
  if (attach) editor.append(row);
  return row;
}

function renderEditor(editor, items) {
  if (!editor) return;
  editor.replaceChildren();
  for (const item of items) appendEditorRow(editor, item);
}

function getResourcesFromEditor(editor = resourceEditor) {
  if (!editor) return [];
  return [...editor.querySelectorAll(".resource-row")].map(row => {
    if (editor === serviceEditor) return serviceFromRow(row);
    const item = {};
    for (const input of row.querySelectorAll("[data-field]")) {
      if (input.type==="number"){
        if(input.value!=="")item[input.dataset.field]=Number(input.value);
      }else item[input.dataset.field] = input.type === "checkbox" ? input.checked : input.value.trim();
    }
    return item;
  }).filter(item => item.name || item.url || item.group || item.description || item.domains ||
    item.check_urls || item.expected_text || (item.policy && item.policy !== "monitor"));
}

function syncSidebarResourcesFromEditor() {
  if (!resourceEditor) {
    return;
  }
  renderSidebarResources(getResourcesFromEditor());
}

function buildConfigFromForm() {
  const config = { ...structuredClone(currentConfig || {}),
    panel: { ...(currentConfig.panel || {}) },
    vpn: { ...(currentConfig.vpn || {}) },
    adguardvpn: { ...(currentConfig.adguardvpn || {}) },
    automation: { ...(currentConfig.automation || {}) },
    vpn_health: { ...(currentConfig.vpn_health || {}) },
    monitoring: { ...(currentConfig?.monitoring || {}) },
    autostart: { ...(currentConfig.autostart || {}) },
    transparent_proxy: { ...(currentConfig.transparent_proxy || {}) },
    nfqueue: { ...(currentConfig.nfqueue || {}) },
    paths: { ...(currentConfig.paths || {}) },
    logging: { ...(currentConfig.logging || {}) },
    resources: { ...(currentConfig.resources || {}), links: [] },
  };

  for (const field of fields) {
    const [section, key] = field.split(".");
    const input = form.elements.namedItem(field);
    if (!input) continue;
    const rawValue = input.type === "checkbox" ? input.checked : input.value.trim();
    config[section][key] =
      input.type === "number" ? Number(rawValue) : rawValue;
  }

  config.diagnostics_update = {};
  for (const key of ["enabled", "interval", "repair_proxy", "proxy_failure_threshold", "proxy_cooldown_seconds", "proxy_until_success"]) {
    if (config.diagnostics[key] !== currentConfig.diagnostics[key]) {
      config.diagnostics_update[key] = config.diagnostics[key];
    }
  }
  config.resources.links = getResourcesFromEditor();
  config.services_base = currentConfig.monitoring?.services ?? [];
  config.monitoring.services = getResourcesFromEditor(serviceEditor);
  return config;
}

async function fetchJson(url, options = {}) {
  const response = await fetch(url, options);
  const data = await response.json();
  if (!response.ok) {
    throw new Error(data.error || "Request failed");
  }
  return data;
}

async function saveCurrentConfig(showMessage = true) {
  if (!form) {
    return null;
  }
  const payload = buildConfigFromForm();
  if (payload.monitoring.nfqws_auto && !currentConfig.monitoring.nfqws_auto &&
      !confirm("Разрешить панели добавлять и удалять собственные записи в user.list NFQWS2 для сервисов «Авто»? Изменения могут затронуть все устройства сети.")) {
    throw new Error("Сохранение отменено.");
  }
  if (payload.diagnostics.repair_proxy && !currentConfig.diagnostics.repair_proxy &&
      !confirm("Разрешить перезапуск Proxy0 при подтверждённом сбое? Это прерывает активные соединения.")) {
    throw new Error("Сохранение отменено.");
  }
  const result = await fetchJson("/api/config", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (showMessage) {
    setStatusMessage(
      `Настройки сохранены.\n\n${JSON.stringify(result, null, 2)}`
    );
  }
  await Promise.all([loadConfig(), loadState()]);
  return result;
}

function fillConfig(config) {
  document.dispatchEvent(new Event("availability-refresh"));
  if (config.trial && !byId("trial-note")) {
    const note = document.createElement("p");
    for (const id of ["automation-save", "net-save-dns",
      "transparent-proxy-sync", "transparent-proxy-stop", "restart-panel", "restart-panel-settings"]) {
      if (byId(id)) byId(id).disabled = true;
    }
    note.id = "trial-note";
    note.className = "monitor-note";
    note.textContent = "Тестовая версия в памяти роутера · Изменения сети и автозапуск отключены";
    document.querySelector(".topbar")?.after(note);
  }
  currentConfig = structuredClone(config);
  document.dispatchEvent(new Event("probe-config-ready"));
  vpnConfigReady = true;
  syncVpnControls();
  scriptConfigReady = true;
  syncScriptButton();
  setText("script-status", config.trial ? "В тестовой версии создание и пересборка отключены." : "");
  for (const field of fields) {
    const [section, key] = field.split(".");
    setFieldValue(field, config[section]?.[key]);
    if (field === "monitoring.fallback_order") form?.elements.namedItem(field)?.dispatchEvent(new Event("route-loaded"));
  }

  const resources = config.resources?.links ?? [];
  renderEditor(resourceEditor, resources);
  renderEditor(serviceEditor, config.monitoring?.services ?? []);
  if (serviceEditor) { initDomainList(config); updateAutoAddNote(); }
  renderSidebarResources(resources);
  updateRoutingModeFields();
  syncAutomationControls();
}

async function loadConfig() {
  const config = await fetchJson("/api/config");
  fillConfig(config);
}

function overviewWarnings(proxy) {
  const warnings = [];
  const expected = proxy.enabled && proxy.mode !== "router-only" &&
    (proxy.mode === "nfqueue" || proxy.vpn_connected === true);
  if (expected && (proxy.available === false || proxy.running === false)) {
    warnings.push(["routing-mode-config", proxy.available === false
      ? "Недоступны компоненты маршрутизации" : "Настроенная маршрутизация не работает"]);
  }
  return warnings;
}

function renderLastOperation(state) {
  const operations = [
    ["Диагностика сети", state.network_report],
    ["Автопроверка", state.last_automation_action],
    ["Проверка сервисов", state.last_resource_checks],
    ["Проверка ресурса", state.last_check],
    ["Ротация VPN", state.last_rotation],
    ["Управление VPN", state.last_cli_action],
    ["Маршрутизация", state.last_transparent_proxy_action],
    ["Генерация скрипта", state.last_script_generation],
    ["Обновление", state.last_update_action],
    ["Автозапуск", state.last_autostart_action]
  ];
  let latest = -Infinity;
  let text = "Операций с отметкой времени пока нет.";
  for (const [name, record] of operations) {
    if (!record) continue;
    const time = Date.parse(record.checked_at || record.executed_at || record.generated_at || record.at);
    if (!Number.isFinite(time) || time <= latest) continue;
    latest = time;
    const result = record.success === false ? "Ошибка" : record.success === true ? "Успех" : "";
    text = [name, formatDateTime(time), result, record.message || record.summary].filter(Boolean).join(" · ");
  }
  setText("last-operation", text);
}

async function loadState() {
  const state = await fetchJson("/api/state");
  const automation = state.automation || {};
  const nextService=byId("net-auto-next");
  if(nextService){
    const next=automation.enabled ? formatAutomationNextCheck(automation) : "";
    nextService.dataset.next=next;
    nextService.textContent=next?"Сервисы · "+next:"";
    nextService.hidden=!next;
  }
  const transparentProxy = state.transparent_proxy || {};
  const alerts = byId("overview-alerts");
  if (alerts) {
    alerts.replaceChildren(...overviewWarnings(transparentProxy).map(([section, text]) => {
      const link = document.createElement("a");
      link.href = "/settings.html#" + section;
      link.textContent = text + " · Открыть параметры →";
      return link;
    }));
  }
  if (byId("last-operation")) renderLastOperation(state);

  setText("source-script", formatExists(state.source_script));
  setText("generated-script", formatExists(state.generated_script));
  setText("log-file", formatExists(state.log_file));
  setText("last-good-location", state.last_good_location || "Нет данных");
  setText(
    "last-rotation-summary",
    renderSummary(state.last_rotation, "Успех", "Нет данных")
  );
  setText(
    "last-generation-summary",
    renderSummary(state.last_script_generation, "Готово", "Нет данных")
  );
  setText(
    "last-update-summary",
    renderSummary(state.last_update_action, "Успех", "Нет данных")
  );
  setText("automation-status-summary", formatAutomationStatus(automation));
  setText("vpn-health-status", state.vpn_recovery_running ? "Восстанавливаем соединение VPN…" : (state.vpn_health?.message || "Проверка VPN ещё не выполнялась."));
  setText("vpn-health-checked-at", state.vpn_health?.checked_at || state.vpn_health?.executed_at || "—");
  setText("automation-next-check", formatAutomationNextCheck(automation));
  setText(
    "automation-last-action",
    renderSummary(state.last_automation_action, "Успех", "Нет данных")
  );
  setText("panel-url", state.panel_url || "-");
  setText("config-path", state.config_path || "-");
  updateResourceCounters(state.resource_count ?? 0);
  setText(
    "vpn-last-action",
    renderSummary(state.last_cli_action, "Успех", "Нет данных")
  );
  setText(
    "autostart-last-action",
    renderSummary(state.last_autostart_action, "Успех", "Нет данных")
  );
  setText(
    "transparent-proxy-summary",
    formatTransparentProxySummary(transparentProxy)
  );
  setText(
    "transparent-proxy-last-action",
    renderSummary(state.last_transparent_proxy_action, "Успех", "Нет данных")
  );
  if (typeof renderMonitoringResults === "function") renderMonitoringResults(state.last_resource_checks, state.resource_checks_running);
}

function formatAutomationStatus(status) {
  if (!status || status.enabled === undefined) {
    return "Нет данных";
  }
  if (!status.enabled) {
    return "Выключен";
  }
  if (status.thread_alive === false) return "Автопроверка остановилась";
  if (status.loop_running) {
    return `Проверка выполняется • ${status.check_interval} сек`;
  }
  if (status.last_error) {
    return `Ошибка • ${status.last_error}`;
  }
  return `Включён • ${status.check_interval} сек`;
}

function formatAutomationNextCheck(status) {
  if (!status || !status.enabled) {
    return "Проверки сервисов выключены";
  }
  if (status.loop_running) {
    return "Выполняется сейчас";
  }
  return status.next_check_at
    ? formatDateTime(status.next_check_at)
    : "Ожидание первого цикла";
}

function formatTransparentProxySummary(status) {
  if (!status || status.enabled === undefined) {
    return "Нет данных";
  }
  if (status.mode === "router-only") {
    return "Router-only";
  }
  if (!status.available) {
    return "Недоступен";
  }
  if (status.mode === "tun-policy" && status.rules_installed) {
    return status.selective_enabled ? "TUN selective" : "TUN active";
  }
  if (status.running && status.rules_installed) {
    return status.selective_enabled
      ? `Selective • ${status.listener}`
      : `Активен • ${status.listener}`;
  }
  if (status.vpn_connected) {
    return "Ожидает синхронизации";
  }
  return "VPN не подключён";
}

const cliViews = {
  connected: ["Подключён", "Отключить VPN", "Доступен"],
  offline: ["Отключён", "Подключить", "Доступен"],
  missing: ["CLI не установлен", "Установить CLI", "Не найден"],
  login: ["Требуется авторизация", "Войти в аккаунт", "Доступен"],
  timeout: ["CLI не отвечает", "Перезапустить CLI", "Таймаут"],
  unavailable: ["Не удалось запустить CLI", "Проверить установку", "Недоступен"],
  error: ["Статус VPN не определён", "Повторить проверку", "Ошибка статуса"]
};
let cliState = "error";

async function cliAction(key, button) {
  if (button.disabled || vpnBusy || !vpnConfigReady || currentConfig.trial) return;
  if (key === "timeout") return showRestartDialog("cli", true);
  if (key === "connected" || key === "offline") return changeVpn(key === "connected" ? null : "", button);
  if (key === "error") return loadVpnStatus();
  document.dispatchEvent(new CustomEvent("open-cli-setup", {detail:key}));
}

function renderVpnStatus(status) {
  cliState = cliViews[status.cli_state] ? status.cli_state : "error";
  const [label,action,availability] = cliViews[cliState];
  const connected = cliState === "connected";
  const known = connected || cliState === "offline";
  setText("vpn-cli-availability", availability);
  setText("vpn-connected-status", label);
  const location = connected ? status.location?.trim() : "";
  setText("vpn-current-location", location || "—");
  const state = byId("vpn-state");
  if (state) {
    state.textContent = label;
    state.dataset.state = connected ? "connected" : known ? "off" : cliState === "missing" ? "missing" : "unknown";
    const button = byId("vpn-context-action");
    button.hidden = false;
    button.textContent = action;
    button.classList.toggle("primary", !connected);
    button.classList.toggle("ghost", connected);
    setText("vpn-city", location || "—");
    setText("vpn-mode", known && status.mode || "—");
    setText("vpn-listener", connected && status.listener || "—");
    setText("vpn-status-error", cliState === "missing" ? "Проверьте путь к CLI перед установкой." :
      ["error","unavailable"].includes(cliState) ? status.stderr || status.message || "" : "");
    markVpnCity();
  }
  setText("sidebar-vpn-location", connected ? location || "Подключено" : known ? "Не подключено" : label);
  syncVpnControls();
}

let vpnBusy = false;
let vpnConfigReady = false;

function syncVpnControls() {
  const blocked = !vpnConfigReady || currentConfig.trial || vpnBusy;
  const restart = byId("restart-cli");
  if (restart) {
    restart.disabled = Boolean(blocked);
    restart.title = currentConfig.trial ? "Перезапуск отключён в тестовой версии" : "Перезапустить AdGuard VPN CLI на текущей локации";
  }
  const auto = byId("vpn-auto");
  if (!auto) return;
  const action = byId("vpn-context-action");
  action.disabled = Boolean(blocked);
  action.title = currentConfig.trial ? "Действия отключены в тестовой версии" : "";
  const unavailable = blocked || !["connected","offline"].includes(cliState);
  auto.disabled = unavailable;
  for (const element of document.querySelectorAll("#vpn-rows button")) {
    element.disabled = Boolean(unavailable || element.closest("tr")?.hasAttribute("aria-current"));
  }
  byId("vpn-auto-connect").disabled = unavailable || !auto.checked;
}

async function changeVpn(location, button) {
  if (!vpnConfigReady || currentConfig.trial || vpnBusy || button.disabled) return;
  const disconnect = location === null;
  if (!disconnect && byId("vpn-auto")) byId("vpn-auto").checked = location === "";
  vpnBusy = true;
  const label = button.textContent;
  button.textContent = "Выполняется…";
  syncVpnControls();
  try {
    if (disconnect) {
      await runVpnAction("/api/adguardvpn/disconnect", {}, "Отключение выполнено.", "Ошибка отключения.");
    } else {
      await runVpnAction("/api/adguardvpn/connect", { location },
        location ? `Подключение к ${location} выполнено.` : "Автоматическое подключение выполнено.",
        location ? `Не удалось подключиться к ${location}.` : "Не удалось подключиться автоматически.");
    }
  } catch (error) {
    setVpnMessage(error.message);
  } finally {
    vpnBusy = false;
    button.textContent = label;
    syncVpnControls();
  }
}

async function loadVpnStatus() {
  if (!vpnOutput && !byId("sidebar-vpn-location")) return;
  try {
    const status = await fetchJson("/api/adguardvpn/status");
    renderVpnStatus(status);
    return status;
  } catch (error) {
    renderVpnStatus({available: false, message: error.message});
  }
}

async function loadVpnLocations() {
  if (!byId("vpn-rows")) {
    return;
  }
  try {
    const locations = await fetchJson("/api/adguardvpn/locations");
    renderVpnTable(locations);
    return locations;
  } catch (error) {
    renderVpnTable({message: error.message});
  }
}

async function loadAutostartStatus() {
  if (!autostartOutput) {
    return;
  }
  const status = await fetchJson("/api/autostart/status");
  setAutostartMessage(JSON.stringify(status, null, 2));
  return status;
}

function formatTransparentProxyStatusText(status) {
  const lines = [];
  lines.push(`Режим: ${status.mode || (status.enabled ? "transparent-redsocks" : "router-only")}`);
  lines.push(`Зависимости: ${status.available ? "доступны" : "не найдены"}`);
  if (status.mode === "transparent-redsocks") {
    const modeStatus = status.mode_status || {};
    lines.push(`redsocks: ${modeStatus.redsocks_running ? `запущен (PID ${modeStatus.redsocks_pid || "-"})` : "остановлен"}`);
    if (modeStatus.udp_enabled) lines.push(`UDP/TPROXY: ${modeStatus.udp_rules_installed ? "правила применены" : "правила не применены"}`);
    if (modeStatus.dns_proxy_enabled) lines.push(`DNS/UDP: ${modeStatus.dns_rules_installed ? "правила применены" : "правила не применены"}`);
  }
  lines.push(`Правила iptables: ${status.rules_installed ? "применены" : "не применены"}`);
  if (status.listener) {
    lines.push(`Локальный listener: ${status.listener}`);
  }
  lines.push(`Chain: ${status.chain_name || "-"}`);
  lines.push(`Selective mode: ${status.selective_enabled ? "включён" : "выключен"}`);
  if (status.mode === "tun-policy") {
    lines.push(`TUN iface: ${status.tun_interface || "auto"}`);
    lines.push(`Route table: ${status.tun_route_table || "-"}`);
    lines.push(`FWMark: ${status.tun_fwmark || "-"}`);
    lines.push(`Rule priority: ${status.tun_rule_priority || "-"}`);
    lines.push(`DNS hijack: ${status.dns_hijack_enabled ? `включён (${status.dns_hijack_port})` : "выключен"}`);
  }
  lines.push(`VPN: ${status.vpn_connected ? "подключён" : "не подключён"}`);
  if (status.vpn_mode) {
    lines.push(`VPN mode: ${status.vpn_mode}`);
  }
  if (status.vpn_listener) {
    lines.push(`VPN listener: ${status.vpn_listener}`);
  }
  if (status.upstream) {
    lines.push(
      `Upstream: ${status.upstream.type}://${status.upstream.host}:${status.upstream.port} (${status.upstream.source})`
    );
  } else if (status.upstream_error) {
    lines.push(`Upstream: ${status.upstream_error}`);
  }
  if (status.target_subnets?.length) {
    lines.push(`Target subnets: ${status.target_subnets.join(", ")}`);
  }
  if (status.bypass_subnets?.length) {
    lines.push(`Bypass subnets: ${status.bypass_subnets.join(", ")}`);
  }
  if (status.destination_subnets?.length) {
    lines.push(`Destination CIDR: ${status.destination_subnets.join(", ")}`);
  }
  if (status.destination_domains?.length) {
    lines.push(`Destination domains: ${status.destination_domains.join(", ")}`);
  }
  if (status.destination_subnet_set) {
    lines.push(`ipset net set: ${status.destination_subnet_set}`);
  }
  if (status.destination_domain_set) {
    lines.push(`ipset domain set: ${status.destination_domain_set}`);
  }
  lines.push(`redsocks.conf: ${status.redsocks_config_exists ? status.redsocks_config_path : `${status.redsocks_config_path} (не найден)`}`);
  lines.push(`dnsmasq ipset conf: ${status.dnsmasq_ipset_config_exists ? status.dnsmasq_ipset_config_path : `${status.dnsmasq_ipset_config_path} (не найден)`}`);
  if (status.dnsmasq_restart_command) {
    lines.push(`dnsmasq restart: ${status.dnsmasq_restart_command}`);
  } else {
    lines.push("dnsmasq restart: не настроен");
  }
  lines.push(`apply script: ${status.apply_script_exists ? status.apply_script_path : `${status.apply_script_path} (не найден)`}`);
  lines.push(`stop script: ${status.stop_script_exists ? status.stop_script_path : `${status.stop_script_path} (не найден)`}`);
  return lines.join("\n");
}

async function loadTransparentProxyStatus() {
  if (!transparentProxyOutput && !byId("transparent-proxy-summary")) {
    return;
  }
  const status = await fetchJson("/api/transparent-proxy/status");
  if (transparentProxyOutput) {
    setTransparentProxyMessage(formatTransparentProxyStatusText(status));
  }
  setText("transparent-proxy-summary", formatTransparentProxySummary(status));
  return status;
}

async function loadNFQueueStatus() {
  if (!nfqueueOutput) return null;
  const status = await fetchJson("/api/nfqueue/status");
  const lines = [
    `nfqws: ${status.installed ? status.binary_path : "не найден"}`,
    `Процесс панели: ${status.running ? `запущен (PID ${status.pid})` : "остановлен"}`,
    `Очередь: ${status.queue_num}`,
    `Сторонний сервис: ${status.existing_service ? "обнаружен" : "не обнаружен"}`,
    `Найдено файлов списков: ${(status.sources || []).length}`,
  ];
  for (const source of status.sources || []) lines.push(`  ${source.kind}: ${source.path} (${source.count})`);
  if ((status.warnings || []).length) {
    lines.push("", "Предупреждения:");
    for (const warning of status.warnings) lines.push(`⚠ ${warning}`);
  } else {
    lines.push("", "Дубли и конфликты не найдены.");
  }
  setConsole(nfqueueOutput, lines.join("\n"));
  return status;
}

async function runVpnAction(url, payload, successPrefix, failurePrefix) {
  setVpnMessage("Выполняется...");
  const result = await fetchJson(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload || {}),
  });
  const status = result.status || result;
  const prefix = result.success === false
    ? (failurePrefix || "Команда завершилась с ошибкой.")
    : successPrefix;
  const summary = [prefix, "", formatVpnStatusText(status)];
  if (result.stdout || result.stderr) {
    summary.push("", "CLI output:");
    if (result.stdout) {
      summary.push(result.stdout.trim());
    }
    if (result.stderr) {
      summary.push(result.stderr.trim());
    }
  }
  setVpnMessage(summary.filter(Boolean).join("\n"));
  await Promise.all([loadState(), loadVpnStatus(), loadVpnLocations(), loadTransparentProxyStatus()]);
}

function formatVpnStatusText(status) {
  const lines = [];
  lines.push(`CLI: ${status.available ? "доступен" : "недоступен"}`);
  lines.push(`Команда: ${status.command?.join(" ") || "-"}`);
  if (status.returncode !== null && status.returncode !== undefined) {
    lines.push(`Код возврата: ${status.returncode}`);
  }
  lines.push(`Статус: ${status.connected ? "подключено" : "не подключено"}`);
  lines.push(`Локация: ${status.location || "не определена"}`);
  if (status.mode) {
    lines.push(`Режим: ${status.mode}`);
  }
  if (status.listener) {
    lines.push(`Слушает: ${status.listener}`);
  }
  if (status.message) {
    lines.push(`Сообщение: ${status.message}`);
  }
  if (status.stderr) {
    lines.push(`stderr: ${status.stderr.trim()}`);
  }
  const statusOutput = (status.clean_raw || status.raw || "").trim();
  if (statusOutput && !status.command_success) {
    lines.push(`stdout: ${statusOutput}`);
  }
  return lines.join("\n");
}

function markVpnCity() {
  const city = byId("vpn-city")?.textContent.trim().toLowerCase();
  for (const row of byId("vpn-rows")?.rows || []) {
    const active = city && city !== "—" && row.cells[1].textContent.trim().toLowerCase() === city;
    row.classList.toggle("vpn-active", Boolean(active));
    const button = row.querySelector("button");
    button.textContent = active ? "Подключено" : "Подключить";
    button.setAttribute("aria-label", button.textContent + " · " + row.cells[1].textContent);
    if (active) row.setAttribute("aria-current", "true");
    else row.removeAttribute("aria-current");
  }
  syncVpnControls();
}

// Measure actual row heights so wrapped city names and the mobile layout fit.
function sizeVpnList() {
  const box = byId("vpn-locations-output");
  const body = byId("vpn-rows");
  const table = body.closest("table");
  const rows = body.querySelectorAll("tr:not([hidden])");
  const head = table.tHead;
  const header = getComputedStyle(head).position === "absolute" ? 0 : head.getBoundingClientRect().height;
  const pinned = header + table.tBodies[0].getBoundingClientRect().height;
  box.style.setProperty("--vpn-header", header + "px");
  box.style.setProperty("--vpn-pinned", pinned + "px");
  box.style.maxHeight = rows.length > 6
    ? Math.ceil(rows[6].getBoundingClientRect().top - box.getBoundingClientRect().top + box.scrollTop) + "px"
    : "";
}

if (byId("vpn-rows")) {
  const observer = new ResizeObserver(sizeVpnList);
  observer.observe(byId("vpn-rows").closest("table"));
}

function filterVpnCities() {
  const query = byId("vpn-search").value.trim().toLowerCase();
  const rows = byId("vpn-rows").rows;
  if (!rows.length) return;
  let visible = 0;
  for (const row of rows) {
    row.hidden = !row.dataset.search.includes(query);
    if (!row.hidden) visible++;
  }
  setText("vpn-count", query ? visible + " из " + rows.length : String(rows.length));
  setText("vpn-list-note", visible ? "" : "По этому запросу локаций нет.");
  byId("vpn-rows").hidden = !visible;
  byId("vpn-locations-output").scrollTop = 0;
  sizeVpnList();
}

function renderVpnTable(payload) {
  const body = byId("vpn-rows");
  if (!body) return;
  const items = payload.items || [];
  body.replaceChildren();
  byId("vpn-search").disabled = !items.length;
  body.closest("table").hidden = false;
  syncVpnControls();
  if (!items.length) {
    setText("vpn-count", "");
    setText("vpn-list-note", payload.stderr || payload.message || "Список локаций пуст.");
    return;
  }
  for (const item of items) {
    const row = body.insertRow();
    row.dataset.search = [item.code, item.country, item.city].join(" ").toLowerCase();
    const code = document.createElement("span");
    code.textContent = item.code;
    row.insertCell().append(code, item.country || "—");
    row.insertCell().textContent = item.city || "—";
    row.insertCell().textContent = String(item.score ?? "").replace(/\s*(ms|мс)$/i, "") || "—";
    const button = document.createElement("button");
    button.type = "button";
    button.className = "ghost small";
    button.addEventListener("click", () => changeVpn(item.city || item.code, button));
    row.insertCell().append(button);
  }
  markVpnCity();
  filterVpnCities();
}

byId("vpn-search")?.addEventListener("input", filterVpnCities);

async function runAutostartAction(url, payload, successPrefix) {
  setAutostartMessage("Выполняется...");
  const result = await fetchJson(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload || {}),
  });
  setAutostartMessage(`${successPrefix}\n\n${JSON.stringify(result, null, 2)}`);
  await Promise.all([loadState(), loadAutostartStatus()]);
}

async function runTransparentProxyAction(url, payload, successPrefix) {
  setTransparentProxyMessage("Выполняется...");
  const result = await fetchJson(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload || {}),
  });
  const status = result.status || result;
  const sections = [successPrefix, "", formatTransparentProxyStatusText(status)];
  if (result.stdout || result.stderr) {
    sections.push("", "Shell output:");
    if (result.stdout) {
      sections.push(result.stdout.trim());
    }
    if (result.stderr) {
      sections.push(result.stderr.trim());
    }
  }
  if (result.dnsmasq) {
    sections.push("", "dnsmasq:");
    sections.push(
      result.dnsmasq.message ||
        (result.dnsmasq.success ? "Перезапуск выполнен." : "Перезапуск не выполнен.")
    );
    if (result.dnsmasq.stdout) {
      sections.push(result.dnsmasq.stdout.trim());
    }
    if (result.dnsmasq.stderr) {
      sections.push(result.dnsmasq.stderr.trim());
    }
  }
  setTransparentProxyMessage(sections.filter(Boolean).join("\n"));
  await Promise.all([loadState(), loadTransparentProxyStatus(), loadLogs()]);
  return result;
}

let technicalLogs, debugPending=false;
const techNames={main:"Основной",debug:"Debug",recovery:"Восстановление VPN"};
function technicalEntry(source,line){
  let x;
  try{x=JSON.parse(line);}catch{}
  const plain=()=>({source,line,at:"",title:"Текст",message:line,status:"info"});
  if(!x||typeof x!=="object"||Array.isArray(x))return plain();
  const data=x.data && typeof x.data==="object"?x.data:x;
  const success=x.success??data.success;
  const at=x.ts||x.executed_at||x.checked_at||x.timestamp||"";
  const names={debug_enabled:"Отладка включена",service_route_changed:"Изменение маршрута",vpn_health:"Проверка VPN",service_checks:"Проверка сервисов",cli_call:"Вызов CLI"};
  const title=names[x.event]||x.event||x.component||techNames[source];
  const parts=[x.service,x.message,data!==x&&data.message,x.action,x.path,data.operation,data.mode,
    data.returncode!=null&&"Код "+data.returncode,data.timeout===true&&"Таймаут",
    data.duration_ms!=null&&data.duration_ms+" мс",data.checked!=null&&"Проверено "+data.checked+" из "+data.total,
    data.failures!=null&&"Сбоев подряд — "+data.failures,data.recovery_attempted&&"Запущено восстановление"];
  return {source,at,line,title,message:parts.filter(Boolean).join(" · ")||(x.event?"":line),
    status:success===false||x.level==="error"?"error":success===true?"ok":"info"};
}
function renderTechnicalLogs(){
  if(!technicalLogs)return;
  const source=byId("technical-source").value;
  const q=byId("technical-search").value.trim().toLowerCase();
  const errors=byId("technical-errors").checked;
  const raw=byId("technical-raw").checked;
  const entries=[];
  const files={main:technicalLogs,debug:technicalLogs.debug,recovery:technicalLogs.recovery};
  for(const [key,file] of Object.entries(files)){
    if(!file || (source && source!==key))continue;
    for(const line of (file.content||"").split(/\r?\n/).reverse()){
      if(!line.trim())continue;
      const row=technicalEntry(key,line);
      if(errors&&row.status!=="error")continue;
      if(q&&![row.line,row.message,row.title,techNames[key]].join(" ").toLowerCase().includes(q))continue;
      entries.push(row);
    }
  }
  entries.sort((a,b)=>(Date.parse(b.at)||0)-(Date.parse(a.at)||0));
  const file=files[source];
  setText("technical-count",(file?file.path+" · ":"")+"Записей — "+entries.length+" · до 200 последних строк каждого журнала");
  logsOutput.replaceChildren();
  if(!entries.length){
    logsOutput.textContent=q||errors?"Нет совпадений.":file&&!file.exists?"Файл журнала ещё не создан.":"Записей пока нет.";
    return;
  }
  if(raw){
    const pre=document.createElement("pre");
    pre.className="console";
    pre.textContent=entries.map(e=>e.line).join("\n");
    logsOutput.append(pre);
    return;
  }
  const labels={error:"Ошибка",ok:"Успех",info:"Инфо"};
  logsOutput.innerHTML='<table class="monitor-table"><thead><tr><th>Время</th><th>Журнал</th><th>Итог</th><th>Событие</th></tr></thead><tbody>'+
    entries.map(e=>'<tr><td>'+escapeHtml(e.at?formatDateTime(e.at):"—")+'</td><td>'+techNames[e.source]+'</td><td class="'+(e.status==="ok"?"monitor-ok":e.status==="error"?"monitor-error":"")+'">'+labels[e.status]+'</td><td><strong>'+escapeHtml(e.title)+'</strong> '+escapeHtml(e.message)+'</td></tr>').join("")+'</tbody></table>';
}
async function loadLogs(){
  if(!logsOutput)return;
  const logs=await fetchJson("/api/logs",{cache:"no-store"});
  technicalLogs=logs;
  const enabled=Boolean(logs.debug?.enabled);
  const toggle=byId("technical-debug");
  toggle.textContent=enabled?"Выключить Debug":"Включить Debug";
  toggle.setAttribute("aria-pressed",String(enabled));
  toggle.disabled=debugPending;
  byId("clear-logs").disabled=Boolean(logs.trial);
  setText("technical-state","Debug "+(enabled?"включён":"выключен")+(logs.trial?" · Временный журнал тестовой панели в /tmp":""));
  setText("technical-error",logs.debug_error||"");
  renderTechnicalLogs();
}
if(logsOutput){
  for(const id of ["technical-source","technical-search","technical-errors","technical-raw"])byId(id).addEventListener("input",renderTechnicalLogs);
  bindClick("technical-debug",async()=>{
    if(!technicalLogs||debugPending)return;
    const button=byId("technical-debug");
    debugPending=button.disabled=true;
    try{
      const enabled=!technicalLogs.debug.enabled;
      await fetchJson("/api/logs/debug",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({enabled})});
      if(enabled){
        byId("technical-source").value="debug";
        byId("technical-errors").checked=false;
        byId("technical-search").value="";
      }
      await loadLogs();
    }catch(error){setText("technical-error",error.message);}
    finally{debugPending=button.disabled=false;}
  });
  setInterval(()=>{
    if(!document.hidden&&!byId("log-technical").hidden&&!debugPending)loadLogs().catch(e=>setText("technical-error",e.message));
  },30000);
}

let scriptExists;
let scriptBusy = false;
let scriptConfigReady = false;

function syncScriptButton() {
  const button = byId("generate-script");
  if (!button) return;
  button.textContent = scriptExists === undefined ? "Проверка скрипта…" :
    scriptExists === null ? "Скрипт недоступен" :
    scriptExists ? "Пересобрать скрипт" : "Создать скрипт";
  button.disabled = !scriptConfigReady || Boolean(currentConfig.trial) || scriptBusy || typeof scriptExists !== "boolean";
}

async function loadScript() {
  if (!scriptOutput) return;
  try {
    const script = await fetchJson("/api/script");
    scriptExists = Boolean(script.content?.trim());
    scriptOutput.hidden = !scriptExists;
    setConsole(scriptOutput, script.content || "");
    syncScriptButton();
    return scriptExists;
  } catch (error) {
    scriptExists = null;
    scriptOutput.hidden = false;
    setConsole(scriptOutput, "Не удалось загрузить скрипт. " + error.message);
    syncScriptButton();
    return null;
  }
}

async function generateRotationScript() {
  if (byId("generate-script").disabled || currentConfig.trial || scriptBusy) return;
  const rebuild = scriptExists;
  scriptBusy = true;
  syncScriptButton();
  setText("script-status", rebuild ? "Пересборка…" : "Создание скрипта…");
  try {
    const result = await fetchJson("/api/actions/generate-script", { method: "POST" });
    const exists = await loadScript();
    const message = result.error || result.transparent_proxy?.error;
    setText("script-status", !result.success ? message || "Не удалось подготовить все файлы." :
      exists === null ? "Не удалось проверить результат." :
      !exists ? "Файл отсутствует или пуст." :
      rebuild ? "Скрипт пересобран." : "Скрипт создан.");
  } catch (error) {
    setText("script-status", error.message);
  } finally {
    scriptBusy = false;
    syncScriptButton();
  }
}

async function runAction(url, successPrefix) {
  setStatusMessage("Выполняется...");
  const result = await fetchJson(url, { method: "POST" });
  if (actionOutput) {
    setConsole(
      actionOutput,
      `${successPrefix}\n\n${JSON.stringify(result, null, 2)}`
    );
  }
  await Promise.all([loadState(), loadLogs(), loadScript(), loadVpnStatus(), loadTransparentProxyStatus()]);
}

async function waitForPanelAndReload(delaySeconds = 4) {
  const initialDelay = Math.max(1000, Number(delaySeconds || 4) * 1000);
  await new Promise((resolve) => window.setTimeout(resolve, initialDelay));

  for (let attempt = 1; attempt <= 12; attempt += 1) {
    try {
      const response = await fetch(`/api/state?_=${Date.now()}`, { cache: "no-store" });
      if (response.ok) {
        window.location.reload();
        return;
      }
    } catch {
      // Панель ещё перезапускается, продолжаем ждать.
    }
    await new Promise((resolve) => window.setTimeout(resolve, 1500));
  }
}

async function runProjectUpdateFlow(setMessage) {
  const updates = document.querySelector(".updates-check-button");
  if (updates) {
    updates.click();
    return;
  }
  setMessage("Запускаю обновление с GitHub...");
  const result = await fetchJson("/api/actions/update-project", { method: "POST" });
  setMessage(JSON.stringify(result, null, 2));

  if (result.restart_scheduled) {
    waitForPanelAndReload((result.restart_delay_seconds || 2) + 2);
    return result;
  }

  await Promise.all([loadState(), loadLogs(), loadScript(), loadVpnStatus(), loadAutostartStatus(), loadTransparentProxyStatus()]);
  return result;
}

function showRestartDialog(component, recoverUnresponsive = false) {
  if (currentConfig.trial || document.querySelector(".restart-dialog")) return;
  const cli = component === "cli";
  const name = cli ? "AdGuard VPN CLI" : "панели";
  const dialog = document.createElement("dialog");
  dialog.className = "updates-dialog restart-dialog";
  dialog.setAttribute("aria-labelledby","restart-title");
  dialog.innerHTML = `<header><h2 id="restart-title">Перезагрузка ${name}</h2></header>
    <div class="updates-content">
      <progress aria-label="Ожидание запуска" hidden></progress>
      <p role="status" aria-live="polite"></p>
      <small></small>
      <div class="restart-buttons">
        <button type="button" class="ghost">Отмена</button>
        <button type="button" class="primary">Перезагрузить</button>
      </div>
    </div>`;
  document.body.append(dialog);
  const status = dialog.querySelector("p"), detail = dialog.querySelector("small");
  const progress = dialog.querySelector("progress");
  const primary = dialog.querySelector(".primary"), cancel = dialog.querySelector(".ghost");
  status.textContent = recoverUnresponsive ? "Если CLI по-прежнему не отвечает, панель попробует остановить службу и подключить VPN автоматически. Локация может измениться." :
    cli ? "VPN временно отключится. После запуска CLI панель проверит подключение к прежней локации." :
    "Во время перезагрузки панель будет недоступна.";
  detail.textContent = "Страница обновится автоматически. Несохранённые изменения будут потеряны.";
  let pending = false, job;
  dialog.oncancel = event => { if (pending) event.preventDefault(); };
  dialog.onclose = () => dialog.remove();
  cancel.onclick = () => dialog.close();
  async function request(url, options = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    try {
      return await fetchJson(url, {...options, cache:"no-store", signal:controller.signal});
    } finally { clearTimeout(timer); }
  }
  primary.onclick = async () => {
    if (pending) return;
    pending = true;
    progress.hidden = false;
    primary.hidden = cancel.hidden = true;
    status.textContent = "Запускаем перезагрузку…";
    const started = Date.now();
    try {
      if (!job) {
        const response = await request(cli ? "/api/adguardvpn/restart" : "/api/actions/restart-panel", {
          method:"POST", headers:{"Content-Type":"application/json"},
          body:JSON.stringify(cli ? {async:true, recover_unresponsive:recoverUnresponsive} : {delay_seconds:2})
        });
        if (!response.instance || (cli ? !response.id : !response.restart_scheduled)) {
          throw new Error(response.message || "Не удалось запланировать перезагрузку.");
        }
        job = response;
      }
      status.textContent = cli ? "Ожидаем подключения VPN…" : "Ожидаем запуска панели…";
      const limit = cli ? 180000 : 90000;
      let checks = 0;
      while (Date.now() - started < limit) {
        await new Promise(resolve => setTimeout(resolve, 2000));
        detail.textContent = "Проверка доступности №" + (++checks) + " · " + Math.floor((Date.now()-started)/1000) + " сек";
        let state;
        try { state = await request("/api/restart/status"); }
        catch { continue; }
        if (!state?.instance) continue;
        if (cli) {
          if (state.instance !== job.instance || state.cli?.id !== job.id) {
            job = null;
            throw new Error("Панель потеряла сведения о перезагрузке CLI. Проверьте состояние VPN.");
          }
          if (state.cli.running !== false) continue;
          if (!state.cli.success) {
            job = null;
            throw new Error(state.cli.message || "Подключение VPN не подтверждено.");
          }
        } else if (state.instance === job.instance) continue;
        dialog.close();
        window.location.reload();
        return;
      }
      throw new Error("Время ожидания истекло. Готовность пока не подтверждена.");
    } catch (error) {
      pending = false;
      progress.hidden = true;
      status.textContent = error.message;
      detail.textContent = job ? "Повторная проверка не запускает перезагрузку заново." : "";
      cancel.textContent = "Закрыть";
      cancel.hidden = false;
      primary.textContent = "Проверить ещё раз";
      primary.hidden = !job;
      if (cli) loadVpnStatus();
    }
  };
  dialog.showModal();
  cancel.focus();
}

function bindClick(id, handler) {
  const element = byId(id);
  if (element) {
    element.addEventListener("click", handler);
  }
}

function bindSettingsForm() {
  if (!form) {
    return;
  }

  form.elements.namedItem("diagnostics.proxy_until_success").addEventListener("change", updateRoutingModeFields);
  form.elements.namedItem("vpn_health.until_success").addEventListener("change", updateRoutingModeFields);
  form.elements.namedItem("transparent_proxy.mode")?.addEventListener("change", updateRoutingModeFields);
  form.elements.namedItem("transparent_proxy.udp_enabled")?.addEventListener("change", updateRoutingModeFields);
  form.elements.namedItem("transparent_proxy.dns_proxy_enabled")?.addEventListener("change", updateRoutingModeFields);

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    setStatusMessage("Сохраняю настройки...");

    try {
      await saveCurrentConfig();
      await Promise.all([loadLogs(), loadScript(), loadVpnStatus(), loadAutostartStatus(), loadTransparentProxyStatus()]);
    } catch (error) {
      setStatusMessage(error.message);
    }
  });
}

function bindResourceEditor() {
  resourceEditor?.addEventListener("input", syncSidebarResourcesFromEditor);
  for (const [editor, id] of [[resourceEditor, "add-resource"], [serviceEditor, "add-service"]]) {
    if (!editor) continue;
    editor.addEventListener("click", event => {
      if (!event.target.closest(".remove-resource")) return;
      const row = event.target.closest(".resource-row");
      if (editor === serviceEditor) {
        removeMonitoredService(row);
        return;
      }
      row.remove();
      syncSidebarResourcesFromEditor();
    });
    bindClick(id, () => appendEditorRow(editor).querySelector("input").focus());
  }
}

function bindActions() {
  bindClick("check-active-mode", async () => {
    const button = byId("check-active-mode");
    button.disabled = true;
    setText("active-mode-result", "Проверяем без изменения настроек…");
    try {
      const report = await fetchJson("/api/network/check", {method:"POST", headers:{"Content-Type":"application/json"}, body:"{}"});
      setText("active-mode-result", [...new Set([report.mode, report.summary, report.mode_message].filter(Boolean))].join(" · "));
    } catch (error) {
      setText("active-mode-result", error.message);
    } finally {
      button.disabled = form.elements.namedItem("transparent_proxy.mode").value !== currentConfig.transparent_proxy?.mode;
    }
  });

  bindClick("run-rotate", async () => {
    try {
      await runAction("/api/actions/rotate", "Переключение завершено.");
    } catch (error) {
      setStatusMessage(error.message);
    }
  });

  bindClick("generate-script", generateRotationScript);

  bindClick("update-project", async () => {
    try {
      await runProjectUpdateFlow(setStatusMessage);
    } catch (error) {
      setStatusMessage(error.message);
    }
  });

  bindClick("restart-panel", () => showRestartDialog("panel"));

  bindClick("reload-config", async () => {
    try {
      await loadConfig();
      setStatusMessage("Конфиг перечитан из файла.");
    } catch (error) {
      setStatusMessage(error.message);
    }
  });

  bindClick("refresh-state", async () => {
    try {
      await Promise.all([loadState(), loadVpnStatus(), loadTransparentProxyStatus()]);
      setStatusMessage("Состояние обновлено.");
    } catch (error) {
      setStatusMessage(error.message);
    }
  });

  bindClick("refresh-logs", async () => {
    try {
      await Promise.all([loadLogs(), loadState()]);
      setStatusMessage("Логи обновлены.");
    } catch (error) {
      setStatusMessage(error.message);
    }
  });

  bindClick("clear-logs", async () => {
    try {
      if(!confirm("Очистить основной и Debug-журналы вместе с архивными копиями?"))return;
      setStatusMessage("Очищаю логи...");
      const result = await fetchJson("/api/actions/clear-logs", { method: "POST" });
      document.dispatchEvent(new Event("logs-cleared"));
      await Promise.all([loadLogs(), loadState()]);
      setStatusMessage(`Логи очищены.\n\n${JSON.stringify(result, null, 2)}`);
    } catch (error) {
      setStatusMessage(error.message);
    }
  });

  bindClick("refresh-script", async () => {
    try {
      await loadScript();
      setStatusMessage("Скрипт обновлён.");
    } catch (error) {
      setStatusMessage(error.message);
    }
  });

  for (const [id, refresh] of [["vpn-refresh-status", loadVpnStatus], ["vpn-refresh-locations", loadVpnLocations]]) {
    bindClick(id, async () => {
      const button = byId(id);
      const label = button.textContent;
      button.disabled = true;
      button.textContent = "Обновление…";
      try {
        await refresh();
      } finally {
        button.disabled = false;
        button.textContent = label;
      }
    });
  }

  byId("vpn-auto")?.addEventListener("change", syncVpnControls);
  bindClick("vpn-auto-connect", event => changeVpn("", event.currentTarget));
  bindClick("vpn-context-action", event => cliAction(cliState, event.currentTarget));

  bindClick("autostart-refresh-status", async () => {
    try {
      await loadAutostartStatus();
    } catch (error) {
      setAutostartMessage(error.message);
    }
  });

  bindClick("transparent-proxy-refresh-status", async () => {
    try {
      await loadTransparentProxyStatus();
    } catch (error) {
      setTransparentProxyMessage(error.message);
    }
  });

  bindClick("nfqueue-refresh-status", async () => {
    try { await loadNFQueueStatus(); } catch (error) { setConsole(nfqueueOutput, error.message); }
  });

  bindClick("transparent-proxy-sync", async () => {
    try {
      await saveCurrentConfig(false);
      await runTransparentProxyAction(
        "/api/transparent-proxy/sync",
        {},
        "Transparent proxy синхронизирован."
      );
    } catch (error) {
      setTransparentProxyMessage(error.message);
    }
  });

  bindClick("transparent-proxy-stop", async () => {
    try {
      await saveCurrentConfig(false);
      await runTransparentProxyAction(
        "/api/transparent-proxy/stop",
        {},
        "Transparent proxy остановлен."
      );
    } catch (error) {
      setTransparentProxyMessage(error.message);
    }
  });

  bindClick("automation-refresh-status", async () => {
    try {
      await loadState();
      document.dispatchEvent(new Event("availability-refresh"));
      setStatusMessage("Статус автоматического режима обновлён.");
    } catch (error) {
      setStatusMessage(error.message);
    }
  });

  bindClick("autostart-apply", async () => {
    try {
      await saveCurrentConfig(false);
      const enabled = form?.elements?.namedItem("autostart.enabled")?.checked;
      await runAutostartAction(
        "/api/autostart/apply",
        { start_now: Boolean(enabled) },
        "Автозапуск применён."
      );
    } catch (error) {
      setAutostartMessage(error.message);
    }
  });

  bindClick("autostart-remove", async () => {
    try {
      await saveCurrentConfig(false);
      await runAutostartAction(
        "/api/autostart/remove",
        { stop_now: true },
        "Автозапуск удалён."
      );
    } catch (error) {
      setAutostartMessage(error.message);
    }
  });

  bindClick("project-update", async () => {
    try {
      await runProjectUpdateFlow(setAutostartMessage);
    } catch (error) {
      setAutostartMessage(error.message);
    }
  });

  bindClick("restart-panel-settings", () => showRestartDialog("panel"));
}

async function boot() {
  highlightActiveNav();
  bindSettingsForm();
  bindResourceEditor();
  bindActions();

  try {
    await Promise.all([
      loadConfig(),
      loadState(),
      loadLogs(),
      loadScript(),
      loadVpnStatus(),
      loadVpnLocations(),
      loadAutostartStatus(),
      loadTransparentProxyStatus(),
      loadNFQueueStatus(),
    ]);
    if (autostartOutput && !autostartOutput.textContent.trim()) {
      setAutostartMessage("Панель управления автозапуском готова.");
    }
    if (transparentProxyOutput && !transparentProxyOutput.textContent.trim()) {
      const status = await loadTransparentProxyStatus();
      setTransparentProxyMessage(formatTransparentProxyStatusText(status));
    }
  } catch (error) {
    setStatusMessage(error.message);
    if (logsOutput && !logsOutput.textContent.trim()) {
      setConsole(logsOutput, error.message);
    }
    if (scriptOutput && !scriptOutput.textContent.trim()) {
      setConsole(scriptOutput, error.message);
    }
    if (autostartOutput && !autostartOutput.textContent.trim()) {
      setAutostartMessage(error.message);
    }
    if (transparentProxyOutput && !transparentProxyOutput.textContent.trim()) {
      setTransparentProxyMessage(error.message);
    }
  }
}

boot();

function refreshVisibleVpnStatus() {
  if (!document.hidden) loadVpnStatus();
}
setInterval(refreshVisibleVpnStatus, 60000);
document.addEventListener("visibilitychange", refreshVisibleVpnStatus);
