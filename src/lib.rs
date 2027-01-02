//! Reverse proxy plugin for ServerBox App & Monitor.
//!
//! Ported from the Monitor-only `serverbox.proxy` desk app: manages nginx,
//! Caddy and Traefik sites and the ModSecurity/OWASP CRS firewall, using the
//! cross-client declarative UI and streaming install jobs.

mod l10n {
    sbm_plugin_sdk::define_l10n!("l10n.toml");
}
mod proxy;
mod script;
mod waf;

use l10n::L10n;
use proxy as px;
use waf as wf;

use px::{ProxyView, Server};
use sbm_plugin_sdk::i18n::Lang;
use sbm_plugin_sdk::{
    UiActionResult, UiActionSpec, UiConfirmSpec, UiDerived, UiDerivedOp, UiFabSpec, UiHeaderAction,
    UiItemMenuAction, UiNode, UiOption, UiSheetSpec, UiSpec, UiTone,
};
use serde_json::{Value, json};
use wf::{Event, Mode, ServerWaf, WafView};

const MAX_TOAST: usize = 400;

// ---------------------------------------------------------------------------
// Pure patch/row builders (host-testable)
// ---------------------------------------------------------------------------

fn status_text(installed: bool, active: bool, version: Option<&str>, t: &L10n) -> String {
    let c = t.common();
    let state = if active {
        c.running()
    } else if installed {
        c.stopped()
    } else {
        t.not_installed()
    };
    match version.filter(|v| !v.is_empty()) {
        Some(v) => format!("{state} · {v}"),
        None => state.to_string(),
    }
}

fn site_rows(view: &ProxyView, t: &L10n) -> (Vec<Value>, Vec<Value>) {
    let c = t.common();
    let mut managed = Vec::new();
    let mut other = Vec::new();
    for sv in &view.servers {
        for (idx, s) in sv.sites.iter().enumerate() {
            let title = if s.domains.is_empty() {
                if s.name.is_empty() { c.other().to_string() } else { s.name.clone() }
            } else {
                s.domains.join(", ")
            };
            let subtitle = if s.upstream.is_empty() {
                String::new()
            } else {
                format!("→ {}", s.upstream)
            };
            let mut badges = Vec::new();
            if s.tls {
                badges.push("HTTPS");
            }
            if s.waf {
                badges.push("WAF");
            }
            let badge = badges.join(" · ");
            if s.managed {
                managed.push(json!({
                    "id": format!("{}:{}", sv.server.id(), s.name),
                    "server": sv.server.id(),
                    "name": s.name,
                    "title": title,
                    "subtitle": subtitle,
                    "badge": badge,
                    "meta": sv.server.id(),
                    "domains": s.domains.join(", "),
                    "upstream": s.upstream,
                    "tls": s.tls,
                    "waf": s.waf,
                    "cert": s.cert.clone().unwrap_or_default(),
                    "key": s.key.clone().unwrap_or_default(),
                    "maxBody": s.max_body_mb.map(|n| n.to_string()).unwrap_or_default(),
                }));
            } else {
                other.push(json!({
                    "id": format!("other:{}:{idx}", sv.server.id()),
                    "title": title,
                    "subtitle": subtitle,
                    "badge": badge,
                    "meta": sv.server.id(),
                }));
            }
        }
    }
    (managed, other)
}

fn mode_str(mode: Mode) -> &'static str {
    match mode {
        Mode::Off => "off",
        Mode::Detect => "detect",
        Mode::Block => "block",
    }
}

fn apply_waf_fields(res: &mut UiActionResult, prefix: &str, w: &ServerWaf) {
    res.patch.insert(format!("{prefix}WafReady"), json!(w.ready));
    res.patch.insert(format!("{prefix}WafInstallable"), json!(w.installable));
    res.patch.insert(format!("{prefix}WafSet"), json!(w.settings.is_some()));
    let s = w.settings.clone().unwrap_or_default();
    res.patch.insert(format!("{prefix}WafMode"), json!(mode_str(s.mode)));
    res.patch.insert(format!("{prefix}WafParanoia"), json!(s.paranoia.to_string()));
    res.patch.insert(
        format!("{prefix}WafExclusions"),
        json!(s.exclusions.iter().map(u32::to_string).collect::<Vec<_>>().join(", ")),
    );
}

fn patch_from(t: &L10n, view: &ProxyView, waf: &WafView) -> UiActionResult {
    let mut res = UiActionResult::new();
    res.patch.insert("loaded".into(), json!(true));
    res.patch.insert("error".into(), json!(""));

    for sv in &view.servers {
        let id = sv.server.id();
        res.patch.insert(format!("{id}Installed"), json!(sv.installed));
        res.patch.insert(
            format!("{id}State"),
            json!(status_text(sv.installed, sv.active, sv.version.as_deref(), t)),
        );
        if sv.server == Server::Traefik {
            res.patch.insert("traefikWritable".into(), json!(sv.writable));
            res.patch.insert("traefikResolver".into(), json!(sv.tls_resolver));
        }
    }
    let (managed, other) = site_rows(view, t);
    res.patch.insert("managedSites".into(), json!(managed));
    res.patch.insert("otherSites".into(), json!(other));
    res.patch
        .insert("wafCrs".into(), json!(waf.crs.clone().unwrap_or_else(|| "OWASP CRS".into())));
    apply_waf_fields(&mut res, "nginx", &waf.nginx);
    apply_waf_fields(&mut res, "traefik", &waf.traefik);
    res
}

fn event_rows(events: &[Event], server: &str, t: &L10n) -> Vec<Value> {
    let mut rows = Vec::new();
    for (i, e) in events.iter().enumerate() {
        let badge = if e.status == Some(403) { t.waf_refused() } else { t.waf_detected() };
        let meta = format!("{} · {}", e.client, e.time);
        if e.rules.is_empty() {
            rows.push(json!({
                "id": format!("{i}:none"),
                "server": server,
                "ruleId": "",
                "title": format!("{} {} {}", e.method, e.host, e.uri),
                "subtitle": "",
                "badge": badge,
                "meta": meta,
            }));
            continue;
        }
        for (j, (id, message)) in e.rules.iter().enumerate() {
            rows.push(json!({
                "id": format!("{i}:{j}:{id}"),
                "server": server,
                "ruleId": id,
                "title": format!("{} {} {}", e.method, e.host, e.uri),
                "subtitle": format!("{id} {message}"),
                "badge": badge,
                "meta": meta,
            }));
        }
    }
    rows
}

fn split_domains(raw: &str) -> Vec<String> {
    raw.split(|c: char| c.is_whitespace() || c == ',')
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

fn split_ids(raw: &str) -> Vec<u32> {
    raw.split(|c: char| c.is_whitespace() || c == ',')
        .filter_map(|s| s.trim().parse::<u32>().ok())
        .filter(|n| *n > 0 && *n < 10_000_000)
        .collect()
}

fn name_from_domain(domain: &str) -> String {
    let lower = domain.to_lowercase();
    let replaced = lower.strip_prefix("*.").map(|r| format!("wildcard-{r}")).unwrap_or(lower);
    let mut out = String::new();
    let mut last_dash = false;
    for c in replaced.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    let out: String = out.trim_matches('-').chars().take(40).collect();
    if out.is_empty() { "site".into() } else { out }
}

// ---------------------------------------------------------------------------
// Declarative UI (host-testable)
// ---------------------------------------------------------------------------

fn server_card(
    t: &L10n,
    name: &str,
    installed_key: &str,
    state_key: &str,
    install_action: UiActionSpec,
    extra: Vec<UiNode>,
) -> UiNode {
    let mut children = vec![
        UiNode::text_bound(state_key).build(),
        UiNode::cond(installed_key)
            .truthy(false)
            .then(vec![UiNode::button(format!("{state_key}_install"), t.common().install())
                .icon("download")
                .primary(true)
                .action(install_action)
                .build()])
            .build(),
    ];
    children.extend(extra);
    UiNode::card(Some(name), children)
}

fn install_confirm(t: &L10n, server: &str) -> UiConfirmSpec {
    UiConfirmSpec::new(t.install_title(server), t.install_body(server))
        .confirm_label(t.common().install())
}

fn waf_panel(t: &L10n, prefix: &str, server: &str, title: &str) -> UiNode {
    let c = t.common();
    let ready = format!("{prefix}WafReady");
    let installable = format!("{prefix}WafInstallable");
    let set = format!("{prefix}WafSet");
    let mode = format!("{prefix}WafMode");
    let paranoia = format!("{prefix}WafParanoia");
    let exclusions = format!("{prefix}WafExclusions");
    let events = format!("{prefix}Events");

    let events_list = UiNode::item_list(format!("{prefix}_events_list"), &events, "id", "title")
        .subtitle_field("subtitle")
        .badge_field("badge")
        .meta_field("meta")
        .menu_action(
            UiItemMenuAction::new(
                t.waf_exclude(),
                UiActionSpec::remote("exclude_rule")
                    .with_from_row("server", "server")
                    .with_from_row("ruleId", "ruleId"),
            )
            .icon("block"),
        )
        .empty_text(t.waf_no_events())
        .empty_icon("shield")
        .build();

    let save_confirm = UiConfirmSpec::new(t.waf_save(), t.waf_save_body()).confirm_label(c.save());
    let settings_nodes = vec![
        UiNode::kv_bound(t.waf_rules(), "wafCrs", true),
        UiNode::chip_group(
            format!("{prefix}_waf_mode"),
            vec![
                UiOption::new("off", t.waf_off()),
                UiOption::new("detect", t.waf_detect()),
                UiOption::new("block", t.waf_block()),
            ],
        )
        .selected(["detect"])
        .bind(&mode)
        .build(),
        UiNode::select(
            format!("{prefix}_waf_paranoia"),
            (1..=4).map(|n| UiOption::new(n.to_string(), n.to_string())).collect(),
        )
        .label(t.waf_paranoia())
        .bind(&paranoia)
        .build(),
        UiNode::input(format!("{prefix}_waf_exclusions"))
            .label(t.waf_exclusions())
            .placeholder(t.waf_exclusions_hint())
            .bind(&exclusions)
            .build(),
        UiNode::button(format!("{prefix}_waf_save"), t.waf_save())
            .icon("save")
            .primary(true)
            .action(
                UiActionSpec::remote("save_waf")
                    .with_arg("server", server)
                    .with_send_keys([mode.clone(), paranoia.clone(), exclusions.clone()])
                    .with_confirm(save_confirm),
            )
            .build(),
        UiNode::cond(&set)
            .truthy(true)
            .then(vec![
                UiNode::text(t.waf_sites_note()).style("caption").build(),
                UiNode::button(format!("{prefix}_waf_read"), t.waf_read())
                    .icon("list")
                    .action(UiActionSpec::remote("read_waf_events").with_arg("server", server))
                    .build(),
                events_list,
            ])
            .otherwise(vec![UiNode::text(t.root_first()).style("caption").build()])
            .build(),
    ];

    let ready_nodes = vec![UiNode::cond(&ready)
        .truthy(true)
        .then(settings_nodes)
        .otherwise(vec![
            UiNode::text(t.not_installed()).build(),
            UiNode::cond(&installable)
                .truthy(true)
                .then(vec![UiNode::button(format!("{prefix}_waf_install"), c.install())
                    .icon("download")
                    .primary(true)
                    .action(
                        UiActionSpec::remote("start_install_waf")
                            .with_arg("server", server)
                            .with_confirm(
                                UiConfirmSpec::new(t.waf_install_title(), if server == "nginx" {
                                    t.waf_install_body()
                                } else {
                                    t.waf_install_traefik_body()
                                })
                                .confirm_label(c.install()),
                            ),
                    )
                    .build()])
                .otherwise(vec![UiNode::text(t.waf_not_installable()).style("caption").build()])
                .build(),
        ])
        .build()];

    UiNode::card(Some(title), ready_nodes)
}

fn site_form_sheet(t: &L10n) -> UiSheetSpec {
    let c = t.common();
    let server_select = UiNode::cond("draftEditing")
        .equals(json!(""))
        .then(vec![UiNode::select(
            "draft_server",
            vec![
                UiOption::new("nginx", "nginx"),
                UiOption::new("caddy", "Caddy"),
                UiOption::new("traefik", "Traefik"),
            ],
        )
        .label(t.server())
        .bind("draftServer")
        .build()])
        .build();

    let nginx_tls = UiNode::cond("draftServer")
        .equals(json!("nginx"))
        .then(vec![
            UiNode::input("draft_cert").label(t.cert()).placeholder("/etc/ssl/certs/app.pem").bind("draftCert").build(),
            UiNode::input("draft_key").label(t.key()).placeholder("/etc/ssl/private/app.key").bind("draftKey").build(),
        ])
        .build();
    let caddy_tls = UiNode::cond("draftServer")
        .equals(json!("caddy"))
        .then(vec![UiNode::text(t.caddy_tls()).style("caption").build()])
        .build();
    let traefik_resolver = UiNode::cond("draftServer")
        .equals(json!("traefik"))
        .then(vec![UiNode::cond("traefikResolver")
            .truthy(false)
            .then(vec![UiNode::text(t.needs_resolver()).tone(UiTone::Danger).build()])
            .build()])
        .build();
    let nginx_body = UiNode::cond("draftServer")
        .equals(json!("nginx"))
        .then(vec![
            UiNode::input("draft_max_body")
                .label(t.max_body())
                .placeholder("1")
                .bind("draftMaxBody")
                .build(),
            UiNode::text(t.max_body_hint()).style("caption").build(),
        ])
        .build();
    let waf_switch = UiNode::cond("draftServer")
        .equals(json!("caddy"))
        .then(vec![])
        .otherwise(vec![UiNode::switch("draft_waf", t.waf_site())
            .value(false)
            .bind("draftWaf")
            .build()])
        .build();

    let body = UiNode::column(
        10.0,
        vec![
            server_select,
            UiNode::input("draft_name")
                .label(c.name())
                .placeholder("app")
                .bind("draftName")
                .build(),
            UiNode::text(t.name_hint()).style("caption").build(),
            UiNode::input("draft_domains")
                .label(t.domains())
                .placeholder("app.example.com")
                .bind("draftDomains")
                .build(),
            UiNode::text(t.domains_hint()).style("caption").build(),
            UiNode::input("draft_upstream")
                .label(t.upstream())
                .placeholder("http://127.0.0.1:8080")
                .bind("draftUpstream")
                .build(),
            UiNode::switch("draft_tls", t.tls()).value(false).bind("draftTls").build(),
            UiNode::cond("draftTls").truthy(true).then(vec![nginx_tls, caddy_tls, traefik_resolver]).build(),
            nginx_body,
            waf_switch,
            UiNode::text_bound("formError").tone(UiTone::Danger).build(),
        ],
    );
    UiSheetSpec::new(t.site_title(), body).submit(
        c.save(),
        UiActionSpec::remote("save_site").with_send_keys([
            "draftServer",
            "draftEditing",
            "draftName",
            "draftDomains",
            "draftUpstream",
            "draftTls",
            "draftWaf",
            "draftCert",
            "draftKey",
            "draftMaxBody",
        ]),
    )
}

fn build_spec(lang: Lang) -> UiSpec {
    let t = L10n(lang);
    let c = t.common();

    let mut add_sheet = UiActionSpec::open_sheet("site_form");
    for (key, value) in [
        ("draftEditing", json!("")),
        ("draftServer", json!("nginx")),
        ("draftName", json!("")),
        ("draftDomains", json!("")),
        ("draftUpstream", json!("http://127.0.0.1:")),
        ("draftTls", json!(false)),
        ("draftWaf", json!(false)),
        ("draftCert", json!("")),
        ("draftKey", json!("")),
        ("draftMaxBody", json!("")),
        ("formError", json!("")),
    ] {
        add_sheet = add_sheet.with_set(key, value);
    }

    let nginx_card = server_card(
        &t,
        "nginx",
        "nginxInstalled",
        "nginxState",
        UiActionSpec::remote("start_install")
            .with_arg("server", "nginx")
            .with_confirm(install_confirm(&t, "nginx")),
        vec![],
    );
    let caddy_card = server_card(
        &t,
        "Caddy",
        "caddyInstalled",
        "caddyState",
        UiActionSpec::remote("start_install")
            .with_arg("server", "caddy")
            .with_confirm(install_confirm(&t, "Caddy")),
        vec![],
    );
    let traefik_card = server_card(
        &t,
        "Traefik",
        "traefikInstalled",
        "traefikState",
        UiActionSpec::open_sheet("traefik_install").with_set("traefikEmail", ""),
        vec![UiNode::cond("traefikInstalled")
            .truthy(true)
            .then(vec![UiNode::cond("traefikWritable")
                .truthy(false)
                .then(vec![UiNode::text(t.not_writable()).tone(UiTone::Warning).build()])
                .build()])
            .build()],
    );

    let server_body = UiNode::column(
        10.0,
        vec![
            UiNode::cond("error")
                .truthy(true)
                .then(vec![UiNode::banner(t.operation_failed())
                    .icon("error")
                    .title(t.load_failed())
                    .trailing_key("error")
                    .tone(UiTone::Danger)
                    .build()])
                .build(),
            UiNode::cond("loaded")
                .truthy(false)
                .then(vec![UiNode::text(t.loading()).style("caption").build()])
                .build(),
            UiNode::tabs(
                "tab",
                vec![
                    UiOption::new("nginx", "nginx"),
                    UiOption::new("caddy", "Caddy"),
                    UiOption::new("traefik", "Traefik"),
                ],
            )
            .selected("nginx")
            .build(),
            UiNode::cond("tab").equals(json!("nginx")).then(vec![nginx_card]).build(),
            UiNode::cond("tab").equals(json!("caddy")).then(vec![caddy_card]).build(),
            UiNode::cond("tab").equals(json!("traefik")).then(vec![traefik_card]).build(),
            UiNode::section_header_bound(t.managed_sites(), "tabSiteCount"),
            UiNode::item_list("managed_sites", "tabSites", "id", "title")
                .subtitle_field("subtitle")
                .subtitle_monospace(true)
                .badge_field("badge")
                .meta_field("meta")
                .row_action(
                    UiActionSpec::open_sheet("site_form")
                        .with_set("formError", "")
                        .with_from_row("draftEditing", "id")
                        .with_from_row("draftServer", "server")
                        .with_from_row("draftName", "name")
                        .with_from_row("draftDomains", "domains")
                        .with_from_row("draftUpstream", "upstream")
                        .with_from_row("draftTls", "tls")
                        .with_from_row("draftWaf", "waf")
                        .with_from_row("draftCert", "cert")
                        .with_from_row("draftKey", "key")
                        .with_from_row("draftMaxBody", "maxBody"),
                )
                .menu_action(
                    UiItemMenuAction::new(
                        c.delete(),
                        UiActionSpec::remote("delete_site")
                            .with_from_row("server", "server")
                            .with_from_row("name", "name")
                            .with_confirm(
                                UiConfirmSpec::new(t.remove_site_title(), t.remove_site_body())
                                    .confirm_label(c.delete())
                                    .destructive(true),
                            ),
                    )
                    .icon("delete")
                    .destructive(true),
                )
                .empty_text(t.no_sites())
                .empty_icon("alt_route")
                .build(),
            UiNode::section_header(t.other_sites()),
            UiNode::item_list("other_sites", "tabOther", "id", "title")
                .subtitle_field("subtitle")
                .subtitle_monospace(true)
                .badge_field("badge")
                .meta_field("meta")
                .empty_text(t.no_other_sites())
                .empty_icon("language")
                .build(),
            UiNode::cond("tab")
                .equals(json!("nginx"))
                .then(vec![UiNode::cond("nginxInstalled")
                    .truthy(true)
                    .then(vec![waf_panel(&t, "nginx", "nginx", &format!("{} · nginx", t.firewall()))])
                    .build()])
                .build(),
            UiNode::cond("tab")
                .equals(json!("traefik"))
                .then(vec![UiNode::cond("traefikInstalled")
                    .truthy(true)
                    .then(vec![waf_panel(&t, "traefik", "traefik", &format!("{} · Traefik", t.firewall()))])
                    .build()])
                .build(),
        ],
    );

    let traefik_sheet = UiSheetSpec::new(
        t.traefik_install_title(),
        UiNode::column(
            10.0,
            vec![
                UiNode::text(t.traefik_install_body()).build(),
                UiNode::input("traefik_email")
                    .label(t.acme_email())
                    .placeholder("ops@example.com")
                    .bind("traefikEmail")
                    .build(),
                UiNode::text(t.acme_hint()).style("caption").build(),
            ],
        ),
    )
    .submit(
        c.install(),
        UiActionSpec::remote("install_traefik").with_send_keys(["traefikEmail"]),
    );

    UiSpec::new(server_body)
        .derived(UiDerived::new("tabSites", "managedSites").op(
            UiDerivedOp::filter_eq("server").with_value_key("tab"),
        ))
        .derived(UiDerived::new("tabOther", "otherSites").op(
            UiDerivedOp::filter_eq("meta").with_value_key("tab"),
        ))
        .derived(UiDerived::new("tabSiteCount", "tabSites").op(UiDerivedOp::count()))
        .state("tab", json!("nginx"))
        .state("loaded", json!(false))
        .state("error", json!(""))
        .state("nginxInstalled", json!(false))
        .state("nginxState", json!(t.not_installed()))
        .state("caddyInstalled", json!(false))
        .state("caddyState", json!(t.not_installed()))
        .state("traefikInstalled", json!(false))
        .state("traefikState", json!(t.not_installed()))
        .state("traefikWritable", json!(false))
        .state("traefikResolver", json!(false))
        .state("managedSites", json!([]))
        .state("otherSites", json!([]))
        .state("wafCrs", json!("OWASP CRS"))
        .state("nginxWafReady", json!(false))
        .state("nginxWafInstallable", json!(false))
        .state("nginxWafSet", json!(false))
        .state("nginxWafMode", json!("detect"))
        .state("nginxWafParanoia", json!("1"))
        .state("nginxWafExclusions", json!(""))
        .state("traefikWafReady", json!(false))
        .state("traefikWafInstallable", json!(false))
        .state("traefikWafSet", json!(false))
        .state("traefikWafMode", json!("detect"))
        .state("traefikWafParanoia", json!("1"))
        .state("traefikWafExclusions", json!(""))
        .state("nginxEvents", json!([]))
        .state("traefikEvents", json!([]))
        .state("draftServer", json!("nginx"))
        .state("draftEditing", json!(""))
        .state("draftName", json!(""))
        .state("draftDomains", json!(""))
        .state("draftUpstream", json!("http://127.0.0.1:"))
        .state("draftTls", json!(false))
        .state("draftWaf", json!(false))
        .state("draftCert", json!(""))
        .state("draftKey", json!(""))
        .state("draftMaxBody", json!(""))
        .state("formError", json!(""))
        .state("traefikEmail", json!(""))
        .sheet("site_form", site_form_sheet(&t))
        .sheet("traefik_install", traefik_sheet)
        .init_action("refresh")
        .refresh_action("refresh")
        .header_action(UiHeaderAction::new(
            "refresh",
            c.refresh(),
            "refresh",
            UiActionSpec::remote("refresh"),
        ))
        .fab(UiFabSpec::new(t.add_site(), "add", add_sheet))
}

// ---------------------------------------------------------------------------
// Host layer
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
use sbm_plugin_sdk::Payload;

fn build_card(t: &L10n, view: Option<&ProxyView>) -> UiNode {
    let Some(view) = view else {
        return UiNode::hidden();
    };
    if view.servers.iter().all(|sv| !sv.installed && sv.sites.is_empty()) {
        return UiNode::hidden();
    }
    let children = view
        .servers
        .iter()
        .map(|sv| {
            let state = status_text(sv.installed, sv.active, sv.version.as_deref(), t);
            UiNode::text(format!("{} · {state} · {}", sv.server.id(), sv.sites.len()))
                .style("caption")
                .build()
        })
        .collect();
    UiNode::card(Some(t.card()), children)
}

#[cfg(target_arch = "wasm32")]
mod wasm {
    use super::*;
    use bindings::exports::sbm::app::ui::Guest as UiGuest;
    use bindings::exports::shy::proxy::jobs::Guest as JobsGuest;
    use bindings::sbm::app::{
        host, job, root, shell,
        types::Error,
    };
    use px::{Site, SiteError};
    use sbm_plugin_sdk::text::truncate_utf8_unicode_ellipsis as truncate;
    use wf::Settings;

    fn site_error(t: &L10n, e: &SiteError) -> String {
        match e.error {
            "invalidName" => t.invalid_name(),
            "invalidDomain" => t.invalid_domain(),
            "invalidUpstream" => t.invalid_upstream(),
            "needsCertificate" => t.needs_certificate(),
            "needsResolver" => t.needs_resolver(),
            "duplicate" => t.duplicate(),
            "invalidBodySize" => t.invalid_body_size(),
            "wafUnsupported" => t.waf_unsupported(),
            other => other,
        }
        .to_string()
    }

    mod bindings {
        wit_bindgen::generate!({
            world: "plugin",
            path: ["wit"],
            generate_all,
        });
    }

    fn error_text(e: &Error) -> String {
        match e {
            Error::InvalidArgument(s)
            | Error::NotFound(s)
            | Error::AlreadyExists(s)
            | Error::PermissionDenied(s)
            | Error::FailedPrecondition(s)
            | Error::ResourceExhausted(s)
            | Error::Unimplemented(s)
            | Error::Unavailable(s)
            | Error::Internal(s) => s.clone(),
            Error::DeadlineExceeded => "deadline exceeded".into(),
            Error::Cancelled => "cancelled".into(),
        }
    }

    fn is_cancel(e: &Error) -> bool {
        matches!(e, Error::Cancelled | Error::PermissionDenied(_))
    }

    fn read_view() -> Result<ProxyView, Error> {
        let out = shell::exec(&px::read_command(), None)?;
        Ok(px::parse(&String::from_utf8_lossy(&out.stdout)))
    }

    fn read_waf() -> Result<WafView, Error> {
        let out = shell::exec(wf::READ_COMMAND, None)?;
        Ok(wf::parse(&String::from_utf8_lossy(&out.stdout)))
    }

    fn load_result(t: &L10n) -> UiActionResult {
        match (read_view(), read_waf()) {
            (Ok(v), Ok(w)) => patch_from(t, &v, &w),
            (Err(e), _) | (_, Err(e)) => {
                UiActionResult::new().set("loaded", json!(true)).set("error", json!(error_text(&e)))
            }
        }
    }

    fn toast(mut res: UiActionResult, tone: UiTone, msg: &str) -> UiActionResult {
        res.effects.push(sbm_plugin_sdk::UiEffect::toast(tone, truncate(msg, MAX_TOAST)));
        res
    }

    enum WriteOutcome {
        Ok,
        Refused(String),
        Failed(String),
    }

    fn root_write(script: &str) -> Result<WriteOutcome, Error> {
        let out = match root::exec(script) {
            Ok(o) => o,
            Err(e) if is_cancel(&e) => return Err(e),
            Err(e) => return Ok(WriteOutcome::Failed(error_text(&e))),
        };
        if out.status == 0 {
            return Ok(WriteOutcome::Ok);
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        let detail: String = stderr
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("")
            .trim()
            .chars()
            .take(300)
            .collect();
        if out.status == px::EXIT_REFUSED {
            Ok(WriteOutcome::Refused(detail))
        } else {
            Ok(WriteOutcome::Failed(format!("exited with {}: {detail}", out.status)))
        }
    }

    fn write_failed(t: &L10n, outcome: WriteOutcome) -> UiActionResult {
        match outcome {
            WriteOutcome::Ok => UiActionResult::new(),
            WriteOutcome::Refused(detail) => {
                let msg = t.refused(&detail);
                toast(UiActionResult::new(), UiTone::Warning, &msg)
            }
            WriteOutcome::Failed(detail) => {
                let msg = format!("{}: {detail}", t.operation_failed());
                toast(UiActionResult::new(), UiTone::Danger, &msg)
            }
        }
    }

    fn arg<'a>(args: &'a Value, key: &str) -> &'a str {
        Payload(args).opt_str(key).unwrap_or("")
    }

    fn bool_arg(args: &Value, key: &str) -> bool {
        Payload(args).bool(key)
    }

    fn parse_server(s: &str) -> Server {
        Server::from_id(s).unwrap_or(Server::Nginx)
    }

    fn save_site(args: &Value, t: &L10n) -> Result<UiActionResult, Error> {
        let server = parse_server(arg(args, "draftServer"));
        let editing = arg(args, "draftEditing");
        let domains = split_domains(arg(args, "draftDomains"));
        let name = if arg(args, "draftName").is_empty() {
            name_from_domain(domains.first().map(String::as_str).unwrap_or(""))
        } else {
            arg(args, "draftName").to_lowercase()
        };
        let upstream = arg(args, "draftUpstream").to_string();
        let tls = bool_arg(args, "draftTls");
        let waf = bool_arg(args, "draftWaf") && server != Server::Caddy;
        let cert = Some(arg(args, "draftCert")).filter(|s| !s.is_empty()).map(String::from);
        let key = Some(arg(args, "draftKey")).filter(|s| !s.is_empty()).map(String::from);
        let max_body_mb = Some(arg(args, "draftMaxBody"))
            .filter(|s| !s.is_empty())
            .map(|s| s.parse::<u32>().unwrap_or(0));
        let site = Site {
            name,
            domains,
            upstream,
            tls,
            cert,
            key,
            max_body_mb,
            waf,
            managed: true,
        };

        let view = match read_view() {
            Ok(v) => v,
            Err(e) if is_cancel(&e) => return Err(e),
            Err(e) => return Ok(toast(UiActionResult::new(), UiTone::Danger, &error_text(&e))),
        };
        let Some(sv) = view.servers.iter().find(|s| s.server == server) else {
            return Ok(toast(UiActionResult::new(), UiTone::Danger, t.not_installed_msg()));
        };
        if !sv.installed {
            return Ok(UiActionResult::new()
                .set("formError", json!(t.not_installed_msg()))
                .toast(UiTone::Warning, t.not_installed_msg()));
        }
        if !sv.writable {
            return Ok(UiActionResult::new()
                .set("formError", json!(t.not_writable_msg()))
                .toast(UiTone::Warning, t.not_writable_msg()));
        }
        if site.waf {
            let w = match read_waf() {
                Ok(w) => w,
                Err(e) if is_cancel(&e) => return Err(e),
                Err(e) => return Ok(toast(UiActionResult::new(), UiTone::Danger, &error_text(&e))),
            };
            let set = if server == Server::Nginx {
                w.nginx.settings.is_some()
            } else {
                w.traefik.settings.is_some()
            };
            if !set {
                return Ok(UiActionResult::new()
                    .set("formError", json!(t.waf_not_set()))
                    .toast(UiTone::Warning, t.waf_not_set()));
            }
        }

        let mut sites: Vec<Site> = sv.sites.iter().filter(|s| s.managed).cloned().collect();
        match sites.iter().position(|s| format!("{}:{}", server.id(), s.name) == editing) {
            Some(i) => sites[i] = site,
            None => sites.push(site),
        }

        let script = match px::write_script(server, &sites, sv.tls_resolver) {
            Ok(s) => s,
            Err(e) => {
                let msg = site_error(t, &e);
                return Ok(UiActionResult::new()
                    .set("formError", json!(msg))
                    .toast(UiTone::Warning, &msg));
            }
        };
        match root_write(&script) {
            Err(e) => Err(e),
            Ok(WriteOutcome::Ok) => {
                Ok(toast(load_result(t).close_sheet(), UiTone::Success, t.saved()))
            }
            Ok(other) => Ok(write_failed(t, other)),
        }
    }

    fn delete_site(args: &Value, t: &L10n) -> Result<UiActionResult, Error> {
        let server = parse_server(arg(args, "server"));
        let name = arg(args, "name");
        let view = match read_view() {
            Ok(v) => v,
            Err(e) if is_cancel(&e) => return Err(e),
            Err(e) => return Ok(toast(UiActionResult::new(), UiTone::Danger, &error_text(&e))),
        };
        let Some(sv) = view.servers.iter().find(|s| s.server == server) else {
            return Ok(toast(UiActionResult::new(), UiTone::Danger, t.not_installed_msg()));
        };
        let sites: Vec<Site> = sv
            .sites
            .iter()
            .filter(|s| s.managed && s.name != name)
            .cloned()
            .collect();
        let script = match px::write_script(server, &sites, sv.tls_resolver) {
            Ok(s) => s,
            Err(e) => {
                let msg = site_error(t, &e);
                return Ok(toast(UiActionResult::new(), UiTone::Warning, &msg));
            }
        };
        match root_write(&script) {
            Err(e) => Err(e),
            Ok(WriteOutcome::Ok) => Ok(toast(load_result(t), UiTone::Success, t.deleted())),
            Ok(other) => Ok(write_failed(t, other)),
        }
    }

    fn waf_settings_for(w: &WafView, server: Server) -> Option<&Settings> {
        match server {
            Server::Nginx => w.nginx.settings.as_ref(),
            Server::Traefik => w.traefik.settings.as_ref(),
            Server::Caddy => None,
        }
    }

    fn save_waf(args: &Value, server: Server, t: &L10n) -> Result<UiActionResult, Error> {
        if server == Server::Caddy {
            return Ok(toast(UiActionResult::new(), UiTone::Warning, t.waf_unsupported()));
        }
        let prefix = server.id();
        let mode = match arg(args, &format!("{prefix}WafMode")) {
            "off" => Mode::Off,
            "block" => Mode::Block,
            _ => Mode::Detect,
        };
        let paranoia = arg(args, &format!("{prefix}WafParanoia")).parse::<u8>().unwrap_or(1);
        let exclusions = split_ids(arg(args, &format!("{prefix}WafExclusions")));
        let settings = Settings { mode, paranoia, exclusions };
        let w = match read_waf() {
            Ok(w) => w,
            Err(e) if is_cancel(&e) => return Err(e),
            Err(e) => return Ok(toast(UiActionResult::new(), UiTone::Danger, &error_text(&e))),
        };
        let ready = if server == Server::Nginx { w.nginx.ready } else { w.traefik.ready };
        if !ready {
            return Ok(toast(UiActionResult::new(), UiTone::Warning, t.waf_not_ready()));
        }
        let script = match wf::write_script(server, &settings) {
            Ok(s) => s,
            Err("invalidParanoia") => {
                return Ok(UiActionResult::new()
                    .set(format!("{prefix}WafParanoia"), json!("1"))
                    .toast(UiTone::Warning, t.invalid_paranoia()))
            }
            Err(other) => {
                return Ok(toast(
                    UiActionResult::new(),
                    UiTone::Warning,
                    &format!("{}: {other}", t.operation_failed()),
                ))
            }
        };
        match root_write(&script) {
            Err(e) => Err(e),
            Ok(WriteOutcome::Ok) => Ok(toast(load_result(t), UiTone::Success, t.waf_saved())),
            Ok(other) => Ok(write_failed(t, other)),
        }
    }

    fn read_waf_events(args: &Value, t: &L10n) -> Result<UiActionResult, Error> {
        let server = parse_server(arg(args, "server"));
        let cmd = match wf::events_command(server) {
            Ok(c) => c,
            Err(_) => return Ok(toast(UiActionResult::new(), UiTone::Warning, t.waf_unsupported())),
        };
        let out = match root::exec(&cmd) {
            Ok(o) => o,
            Err(e) if is_cancel(&e) => return Err(e),
            Err(e) => return Ok(toast(UiActionResult::new(), UiTone::Danger, &error_text(&e))),
        };
        let events = wf::parse_events(&String::from_utf8_lossy(&out.stdout));
        let rows = event_rows(&events, server.id(), t);
        Ok(UiActionResult::new().set(format!("{}Events", server.id()), json!(rows)))
    }

    fn exclude_rule(args: &Value, t: &L10n) -> Result<UiActionResult, Error> {
        let server = parse_server(arg(args, "server"));
        if server == Server::Caddy {
            return Ok(toast(UiActionResult::new(), UiTone::Warning, t.waf_unsupported()));
        }
        let rule_id = match arg(args, "ruleId").parse::<u32>() {
            Ok(n) if n > 0 => n,
            _ => return Ok(UiActionResult::new()),
        };
        let w = match read_waf() {
            Ok(w) => w,
            Err(e) if is_cancel(&e) => return Err(e),
            Err(e) => return Ok(toast(UiActionResult::new(), UiTone::Danger, &error_text(&e))),
        };
        let Some(current) = waf_settings_for(&w, server) else {
            return Ok(toast(UiActionResult::new(), UiTone::Warning, t.waf_not_set()));
        };
        if current.exclusions.contains(&rule_id) {
            return Ok(UiActionResult::new());
        }
        let mut settings = current.clone();
        if settings.exclusions.len() >= 200 {
            return Ok(toast(UiActionResult::new(), UiTone::Warning, t.operation_failed()));
        }
        settings.exclusions.push(rule_id);
        let script = match wf::write_script(server, &settings) {
            Ok(s) => s,
            Err(_) => return Ok(toast(UiActionResult::new(), UiTone::Warning, t.operation_failed())),
        };
        match root_write(&script) {
            Err(e) => Err(e),
            Ok(WriteOutcome::Ok) => Ok(toast(load_result(t), UiTone::Success, t.waf_saved())),
            Ok(other) => Ok(write_failed(t, other)),
        }
    }

    fn handle_action(action: &str, payload: &str, t: &L10n) -> Result<UiActionResult, Error> {
        let args: Value = serde_json::from_str(payload).unwrap_or_else(|_| json!({}));
        match action {
            "refresh" => Ok(load_result(t)),
            "save_site" => save_site(&args, t),
            "delete_site" => delete_site(&args, t),
            "save_waf" => save_waf(&args, parse_server(arg(&args, "server")), t),
            "read_waf_events" => read_waf_events(&args, t),
            "exclude_rule" => exclude_rule(&args, t),
            "start_install" => {
                let server = parse_server(arg(&args, "server"));
                let name = match server {
                    Server::Nginx => "nginx",
                    Server::Caddy => "Caddy",
                    Server::Traefik => "Traefik",
                };
                let title = truncate(&t.install_title(name), 180);
                Ok(UiActionResult::new().run_job(
                    "install",
                    Some(json!({ "server": server.id(), "acmeEmail": null })),
                    Some(title),
                ))
            }
            "install_traefik" => {
                let email = arg(&args, "traefikEmail");
                let email_opt = if email.is_empty() { None } else { Some(email) };
                if let Err(e) = px::install_script(Server::Traefik, email_opt) {
                    let msg = if e == "invalidEmail" { t.invalid_email() } else { e };
                    return Ok(toast(UiActionResult::new(), UiTone::Warning, msg));
                }
                let title = truncate(t.traefik_install_title(), 180);
                Ok(UiActionResult::new()
                    .close_sheet()
                    .run_job(
                        "install",
                        Some(json!({ "server": "traefik", "acmeEmail": email_opt })),
                        Some(title),
                    ))
            }
            "start_install_waf" => {
                let server = parse_server(arg(&args, "server"));
                if server == Server::Caddy {
                    return Ok(toast(UiActionResult::new(), UiTone::Warning, t.waf_unsupported()));
                }
                let title = truncate(t.waf_install_title(), 180);
                Ok(UiActionResult::new().run_job(
                    "installWaf",
                    Some(json!({ "server": server.id() })),
                    Some(title),
                ))
            }
            other => Ok(toast(
                UiActionResult::new(),
                UiTone::Danger,
                &format!("unknown action: {other}"),
            )),
        }
    }

    struct Plugin;

    impl JobsGuest for Plugin {
        fn install(server: String, acme_email: Option<String>) -> Result<(), Error> {
            let server = Server::from_id(&server)
                .ok_or_else(|| Error::InvalidArgument(format!("unknown server: {server}")))?;
            let email = acme_email.as_deref().map(str::trim).filter(|e| !e.is_empty());
            let script = px::install_script(server, email).map_err(|e| Error::InvalidArgument(e.into()))?;
            match job::run_root(&script)? {
                0 => Ok(()),
                n => Err(Error::Internal(format!("exited with {n}"))),
            }
        }

        fn install_waf(server: String) -> Result<(), Error> {
            let server = Server::from_id(&server)
                .ok_or_else(|| Error::InvalidArgument(format!("unknown server: {server}")))?;
            let script = wf::install_script(server).map_err(|e| Error::FailedPrecondition(e.into()))?;
            match job::run_root(&script)? {
                0 => Ok(()),
                n => Err(Error::Internal(format!("exited with {n}"))),
            }
        }
    }

    impl UiGuest for Plugin {
        fn spec() -> Result<String, Error> {
            build_spec(Lang::from_tag(&host::locale()))
                .to_json()
                .map_err(|e| Error::Internal(e.to_string()))
        }

        fn action(action_id: String, payload: String) -> Result<String, Error> {
            let t = L10n(Lang::from_tag(&host::locale()));
            handle_action(&action_id, &payload, &t)?
                .to_json()
                .map_err(|e| Error::Internal(e.to_string()))
        }

        fn card() -> Result<String, Error> {
            let t = L10n(Lang::from_tag(&host::locale()));
            let view = read_view().ok();
            serde_json::to_string(&build_card(&t, view.as_ref()))
                .map_err(|e| Error::Internal(e.to_string()))
        }
    }

    bindings::export!(Plugin with_types_in bindings);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_roundtrips_and_localizes() {
        let spec = build_spec(Lang::En);
        let encoded = spec.to_json().unwrap();
        let decoded: UiSpec = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, spec);
        assert!(build_spec(Lang::En).to_json().unwrap().contains("ServerBox sites"));
        assert!(build_spec(Lang::Zh).to_json().unwrap().contains("ServerBox 站点"));
        assert!(build_spec(Lang::ZhTw).to_json().unwrap().contains("ServerBox 站點"));
        let state = serde_json::to_value(&spec).unwrap();
        assert!(state["initialState"].as_object().unwrap().len() <= 64);
    }

    #[test]
    fn card_hides_without_data() {
        assert_eq!(build_card(&L10n(Lang::En), None), UiNode::hidden());
    }

    #[test]
    fn name_from_domain_matches_the_ui_rule() {
        assert_eq!(name_from_domain("App.Example.com"), "app-example-com");
        assert_eq!(name_from_domain("*.example.com"), "wildcard-example-com");
        assert_eq!(name_from_domain("中文"), "site");
        assert_eq!(name_from_domain("a--b"), "a-b");
    }

    #[test]
    fn splits_domains_and_excluded_rules() {
        assert_eq!(split_domains("A.com, b.com\nc.com"), ["a.com", "b.com", "c.com"]);
        assert_eq!(split_ids("942100, 920350 0 nope 10000000 1"), [942100, 920350, 1]);
    }

    #[test]
    fn event_rows_flatten_each_matched_rule() {
        let events = vec![Event {
            time: "t".into(),
            client: "1.2.3.4".into(),
            host: "app.example.com".into(),
            method: "GET".into(),
            uri: "/x".into(),
            status: Some(403),
            rules: vec![("942100".into(), "SQLi".into())],
        }];
        let rows = event_rows(&events, "nginx", &L10n(Lang::En));
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["ruleId"], "942100");
        assert_eq!(rows[0]["badge"], "Blocked");
    }
}
