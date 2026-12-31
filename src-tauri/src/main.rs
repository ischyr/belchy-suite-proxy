#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod aiuse;
mod authmatrix;
mod apichain;
mod apicrawl;
mod apigrid;
mod apidoc;
mod apiimport;
mod apisend;
mod apiteach;
mod apitry;
mod authtest;
mod paramqueue;
mod autopilot;
mod authz;
mod autovars;
mod browser;
mod bodystore;
mod bypass;
mod ca;
mod checks;
mod facts;
mod fieldcompare;
mod findings;
mod passivepack;
mod client;
mod csrfpoc;
mod coverage;
mod files;
mod graph;
mod commands;
mod engine;
mod estate;
mod explain;
mod payloadhelp;
mod cvedb;
mod cvescan;
mod versions;
mod extensions;
mod fuzz;
mod guard;
mod hackvertor;
mod idorwatch;
mod apispec;
mod assistant;
mod params;
mod importer;
mod upstream;
mod untouched;
mod urlx;
mod ratelimit;
mod cache;
mod jobs;
mod runctl;
mod minimize;
mod snapshot;
mod notify;
mod aiscan;
mod copilot;
mod profiles;
mod practice;
mod floatbar;
mod tray;
mod cdp;
mod impersonate;
mod captcha;
mod certprompt;
mod certs;
mod nuclei;
mod vault;
mod winauth;
mod xmlmini;
mod secaudit;
mod tlsscan;
mod xxe;
mod soap;
mod livenotes;
mod nlplan;
mod aigate;
mod askproject;
mod http;
mod http2;
mod intercept;
mod stoprules;
mod instances;
mod intruder;
mod invisible;
mod liveaudit;
mod jsparse;
mod jsrecon;
mod journal;
mod jwt;
mod jwtrsa;
mod latecert;
mod license;
mod sig2n;
mod smuggle;
mod oob;
mod macros;
mod organizer;
mod proofs;
mod testcases;
mod payloadfile;
mod pdftext;
mod project;
mod protect;
mod proxy;
mod race;
mod render;
mod rewrite;
#[cfg(windows)]
mod schannel_tls;
mod scope;
mod sysnet;
mod scripts;
mod throttle;
mod tokenauth;
mod tokenjar;
mod tools;
mod trash;
mod wordlists;
mod trust;

use tauri::Manager;

fn main() {
    // Use the pure-Rust `ring` crypto provider for every TLS config we build.
    let _ = rustls::crypto::ring::default_provider().install_default();

    // WebKitGTK's DMA-BUF renderer shows a blank/white window in many VMs (VirtualBox,
    // VMware — common for Kali) and with some GPU drivers. Disable it unless the user chose.
    #[cfg(target_os = "linux")]
    if std::env::var_os("WEBKIT_DISABLE_DMABUF_RENDERER").is_none() {
        std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1");
    }

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_notification::init())
        // decoded responses for the Render view (sandboxed iframe, see render.rs)
        .register_uri_scheme_protocol(render::SCHEME, |_ctx, req| render::serve(req.uri().path()))
        .setup(|app| {
            use tauri::Manager as _;
            let dir = app.path().app_data_dir()?;
            std::fs::create_dir_all(&dir)?;
            let engine = engine::Engine::new(app.handle().clone(), dir.clone())?;
            app.manage(engine.clone());

            // the "identify yourself with a certificate" prompt opens windows + emits events
            certprompt::init(app.handle().clone());
            latecert::init(app.handle().clone());
            // smartcard / USB-token PIN dialogs open in front of Belchy's window, not behind the browser
            #[cfg(windows)]
            if let Some(h) = app.get_webview_window("main").and_then(|w| w.hwnd().ok()) {
                tokenauth::set_parent_window(h.0 as isize);
            }

            // Offline license gate. The main window is created hidden (tauri.conf.json); it only
            // appears — and the engine only starts — once a valid, machine-matched activation exists.
            let licmgr = std::sync::Arc::new(license::Manager::new(&dir));
            let status = licmgr.refresh();
            // anti-tamper: owner seal, debugger, and the licence re-checked at random times
            protect::start(app.handle().clone(), licmgr.clone());
            app.manage(licmgr);
            if status.licensed {
                engine.start();
                if let Some(w) = app.get_webview_window("main") {
                    let _ = w.show();
                }
            } else {
                // block the app behind the activation window
                tauri::WebviewWindowBuilder::new(app, "license", tauri::WebviewUrl::App("license.html".into()))
                    .title("Belchy — Activation")
                    // the same size as the main window, so the two steps fit side by side without scrolling
                    .inner_size(1480.0, 920.0)
                    .min_inner_size(1000.0, 620.0)
                    .theme(Some(tauri::Theme::Dark))
                    .decorations(false)
                    .center()
                    .build()?;
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            // closing the main window with an unsaved temporary project: "save before closing?"
            if window.label() == "main" {
                if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                    if let Some(eng) = window.app_handle().try_state::<std::sync::Arc<engine::Engine>>() {
                        if !eng.on_close_requested() {
                            api.prevent_close();
                        }
                    }
                }
            }
            // closing the main window quits the app (including any attack windows),
            // after the project's pending database writes have been stored
            if window.label() == "main" && matches!(event, tauri::WindowEvent::Destroyed) {
                if let Some(eng) = window.app_handle().try_state::<std::sync::Arc<engine::Engine>>() {
                    eng.flush_blocking(std::time::Duration::from_secs(4));
                    // closed on purpose: a temporary project's crash journal isn't needed
                    eng.close_journal();
                    eng.close_trash();
                    crate::instances::unpublish(&eng.data_dir);
                }
                // the history body cache is per run (pending database writes have read it by now)
                bodystore::shutdown();
                window.app_handle().exit(0);
            }
            // the floating intercept bar closed (its ✕, the tray, the Intercept page)
            if window.label() == floatbar::LABEL && matches!(event, tauri::WindowEvent::Destroyed) {
                floatbar::announce(window.app_handle(), false);
            }
            // closing a certificate prompt with ✕ = "Don't send a certificate"
            if window.label().starts_with("certpick-") && matches!(event, tauri::WindowEvent::Destroyed) {
                certprompt::window_closed(window.label());
            }
            // closing the activation window without activating quits the app (the main window is hidden)
            if window.label() == "license" && matches!(event, tauri::WindowEvent::Destroyed) {
                use tauri::Manager as _;
                let licensed = window
                    .app_handle()
                    .try_state::<std::sync::Arc<license::Manager>>()
                    .map(|m| m.is_licensed())
                    .unwrap_or(false);
                if !licensed {
                    window.app_handle().exit(0);
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_state,
            commands::license_change_key,
            commands::journal_recoverable,
            commands::invisible_status,
            commands::window_list,
            commands::window_new,
            commands::window_focus,
            commands::apispec_build,
            commands::apidoc_get,
            commands::apidoc_clear,
            commands::apidoc_files,
            commands::apidoc_use,
            commands::apidoc_open_text,
            commands::apitry_view,
            commands::apitry_detail,
            commands::apitry_send, commands::apitry_dress,
            commands::apitry_login,
            commands::apitry_login_set,
            commands::apidoc_open,
            commands::apidoc_open_path,
            commands::apidoc_open_url,
            commands::apidoc_open_history,
            commands::apidoc_seen,
            commands::apidoc_compare,
            commands::apidoc_check_logins,
            commands::apidoc_request,
            commands::apichain_model,
            commands::apichain_run,
            commands::apichain_fill,
            commands::apiteach_run,
            commands::apicrawl_run,
            commands::apigrid_build,
            commands::apigrid_run,
            commands::apigrid_request,
            commands::params_queue,
            commands::api_login,
            commands::untouched_view,
            commands::untouched_mark,
            commands::untouched_request,
            commands::coverage_map,
            commands::trash_list,
            commands::trash_restore,
            commands::trash_delete,
            commands::trash_empty,
            commands::coverage_set,
            commands::coverage_export,
            commands::invisible_clear_seen,
            commands::project_recover,
            commands::journal_discard,
            commands::journal_discard_many,
            commands::journal_preview,
            commands::license_reactivate,
            commands::authmatrix_config,
            commands::authmatrix_set,
            commands::authmatrix_state,
            commands::authmatrix_start,
            commands::authmatrix_stop,
            commands::authmatrix_clear,
            commands::authmatrix_cell,
            commands::authmatrix_allow,
            commands::authmatrix_csv,
            commands::vault_set_session,
            commands::vault_session_from_history,
            commands::history_list,
            commands::history_memory,
            commands::history_get, commands::history_grep,
            commands::history_clear,
            commands::history_delete,
            commands::history_annotate,
            commands::history_annotate_many,
            commands::save_text,
            commands::intercept_set,
            commands::intercept_list,
            commands::intercept_decide,
            commands::intercept_forward_all,
            commands::intercept_rules,
            commands::intercept_rules_set,
            commands::intercept_rule_try,
            commands::intercept_forward_unmatched,
            floatbar::float_bar_set,
            floatbar::float_bar_is_open,
            floatbar::float_bar_expand,
            floatbar::float_bar_goto,
            commands::repeater_send, commands::message_view,
            commands::race_send,
            commands::intruder_start,
            commands::fuzz_pick_file,
            commands::fuzz_file_info,
            commands::jwt_crack,
            commands::jwt_crack_file,
            commands::authtest_run,
            commands::intruder_stop,
            commands::intruder_get,
            commands::intruder_info,
            commands::intruder_grep,
            commands::open_attack_window,
            commands::transform,
            commands::diff_text,
            commands::compare_fields,
            commands::render_prepare,
            commands::rewrite_preview,
            commands::authz_config,
            commands::authz_set,
            commands::authz_list,
            commands::authz_get,
            commands::authz_clear,
            commands::authz_test,
            commands::bypass_run,
            commands::bypass_stop,
            commands::bypass_get,
            commands::live_audit_queued,
            commands::checks_scan_stop_all,
            commands::wordlist_list,
            commands::wordlist_add,
            commands::wordlist_delete,
            commands::wordlist_preview,
            commands::wordlist_use,
            commands::wordlist_import,
            commands::wordlist_mangle,
            commands::wordlist_extract,
            commands::oob_config,
            commands::oob_status,
            commands::oob_selftest,
            commands::oob_set,
            commands::oob_payload,
            commands::oob_interactions,
            commands::oob_clear,
            commands::checks_list,
            commands::checks_save,
            commands::checks_delete,
            commands::checks_set_enabled,
            commands::checks_enable_all,
            commands::checks_set_many,
            commands::checks_source,
            commands::files_list,
            commands::files_candidates,
            commands::tokenjar_build,
            commands::graph_build,
            commands::graph_enum,
            commands::smuggle_run,
            commands::cache_poison_run,
            commands::cache_decept_run,
            commands::run_cancel,
            commands::jobs_list,
            commands::job_stop,
            commands::job_pause,
            commands::jobs_pause_all,
            commands::jobs_stop_all,
            commands::jobs_dismiss,
            commands::minimize_run,
            commands::snapshot_capture,
            commands::snapshot_list,
            commands::snapshot_counts,
            commands::snapshot_png,
            commands::snapshot_delete,
            commands::snapshot_attach,
            commands::snapshot_save_as,
            commands::snapshot_open_folder,
            notify::notify_sources,
            notify::notify_send,
            notify::notify_test,
            notify::notify_last,
            commands::profiles_list,
            commands::profiles_save,
            commands::profiles_apply,
            commands::profiles_delete,
            commands::profiles_edit,
            commands::profiles_reorder,
            commands::profiles_export,
            commands::profiles_import,
            tray::tray_status,
            tray::tray_simulate,
            commands::checks_validate,
            commands::checks_scan,
            commands::checks_scan_stop,
            commands::checks_open_folder,
            commands::checks_set_extension,
            commands::issues_list,
            commands::issue_get,
            commands::issue_places,
            commands::issues_search,
            commands::issue_places_delete,
            commands::issues_delete,
            commands::issues_clear,
            commands::issue_add,
            commands::finding_list, commands::finding_save, commands::finding_update, commands::finding_delete, commands::finding_undo,
            commands::finding_proof, commands::finding_proof_update, commands::finding_proof_delete, commands::finding_retest,
            commands::finding_report, commands::finding_report_save,
            commands::cases_list, commands::cases_pick, commands::cases_make, commands::cases_more, commands::cases_stop,
            commands::cases_ready, commands::cases_update, commands::cases_delete, commands::cases_undo,
            commands::organizer_add,
            commands::organizer_list,
            commands::organizer_get,
            commands::organizer_set_note,
            commands::organizer_delete,
            commands::organizer_clear,
            commands::latest_login,
            commands::jsrecon_list,
            commands::jsrecon_clear,
            commands::jsrecon_request,
            commands::jsrecon_detail,
            commands::jsrecon_sources,
            commands::jsrecon_rescan,
            commands::jsrecon_fetch,
            commands::jsrecon_probe,
            commands::jsrecon_stop,
            commands::assistant_config,
            commands::assistant_config_set,
            commands::assistant_models,
            commands::assistant_test,
            commands::assistant_run,
            commands::assistant_stop,
            commands::assistant_approve,
            commands::assistant_draft_check,
            commands::params_inventory,
            commands::params_flags,
            commands::raw_send,
            commands::history_import,
            commands::history_import_file,
            commands::client_cert_import,
            commands::client_cert_delete,
            commands::upstream_test,
            commands::winauth_test,
            commands::guard_state,
            commands::guard_forget,
            commands::ai_usage,
            commands::checks_log,
            commands::app_unsaved_work,
            commands::estate_plan,
            commands::estate_start,
            commands::estate_stop,
            commands::estate_runs,
            commands::estate_run,
            commands::estate_service,
            commands::estate_shot,
            commands::estate_delete,
            commands::estate_capabilities,
            commands::urlx_plan,
            commands::urlx_start,
            commands::urlx_stop,
            commands::urlx_runs,
            commands::urlx_run,
            commands::urlx_item,
            commands::urlx_delete,
            commands::urlx_keys,
            commands::urlx_set_keys,
            commands::csrf_poc_serve,
            commands::tls_scan,
            commands::sec_host_responses,
            commands::sec_hosts,
            commands::xxe_send,
            commands::xxe_hits,
            commands::xxe_export,
            commands::csrf_cookie_flags,
            commands::net_diagnose,
            commands::net_refresh,
            commands::app_close_shown,
            commands::app_close_cancel,
            commands::app_close_now,
            commands::checks_log_item,
            commands::checks_log_clear,
            commands::ai_budget_set,
            commands::ai_usage_reset,
            commands::idor_state,
            commands::idor_config_set,
            commands::idor_owned,
            commands::idor_dismiss,
            commands::idor_forget,
            commands::idor_rescan,
            commands::idor_reset,
            commands::copilot_suggest,
            commands::explain_block,
            commands::payload_generate,
            commands::payload_check,
            commands::open_link,
            commands::cve_view,
            commands::cve_matches,
            commands::cve_start,
            commands::cve_review,
            commands::cve_put,
            commands::cve_remove,
            commands::cve_search,
            commands::cve_issue,
            commands::cve_templates,
            commands::cve_list,
            commands::cve_list_update,
            commands::cve_list_import,
            commands::cve_list_export,
            commands::palette_plan,
            commands::ai_privacy_get,
            commands::ai_privacy_set,
            commands::ai_gate_answer,
            commands::ai_gate_pending,
            commands::ai_gate_log,
            commands::ai_gate_forget,
            commands::ask_project,
            commands::copilot_apply,
            commands::aiscan_status,
            commands::aiscan_config_set,
            commands::aiscan_list,
            commands::aiscan_get,
            commands::aiscan_add,
            commands::aiscan_add_entry,
            commands::aiscan_rescan,
            commands::aiscan_stop,
            commands::aiscan_stop_all,
            commands::aiscan_delete,
            commands::aiscan_clear,
            commands::aiscan_raise,
            commands::autopilot_points,
            commands::autopilot_start,
            commands::autopilot_stop,
            commands::autopilot_runs,
            commands::autopilot_run,
            commands::autopilot_delete,
            commands::ratelimit_run,
            commands::ratelimit_stop,
            commands::ratelimit_get,
            commands::soap_load_url,
            commands::soap_load_file,
            commands::soap_load_path,
            commands::soap_load_history,
            commands::soap_send,
            commands::soap_build,
            commands::soap_attack,
            commands::soap_format,
            commands::nuclei_index,
            commands::vault_status,
            commands::impersonate_status,
            commands::impersonate_probe,
            commands::captcha_pending,
            commands::captcha_resolve,
            commands::captcha_harvest,
            commands::vault_unlock,
            commands::vault_lock,
            commands::vault_set_password,
            commands::vault_list,
            commands::vault_get,
            commands::vault_save,
            commands::vault_delete,
            commands::vault_codes,
            commands::vault_hotp_used,
            commands::vault_parse,
            commands::vault_decode_qr,
            commands::vault_detected,
            commands::vault_dismiss,
            commands::nuclei_gen,
            commands::nuclei_template,
            commands::nuclei_validate,
            commands::nuclei_save,
            commands::nuclei_delete,
            commands::nuclei_import,
            commands::nuclei_add_folder,
            commands::nuclei_remove_folder,
            commands::nuclei_download,
            commands::nuclei_run,
            commands::nuclei_stop,
            commands::nuclei_hits,
            commands::nuclei_hit,
            commands::nuclei_requests,
            commands::nuclei_request,
            commands::assistant_live_status,
            commands::assistant_live_set,
            commands::assistant_live_backfill,
            commands::ext_list,
            commands::ext_install,
            commands::ext_source,
            commands::ext_remove,
            commands::ext_set_enabled,
            commands::ext_open_folder,
            commands::macro_run,
            commands::jwt_keys_load,
            commands::jwt_keys_save,
            commands::jwt_sig2n_status,
            commands::jwt_sig2n_setup,
            commands::jwt_sig2n_build,
            commands::jwt_sig2n_run,
            commands::macro_autovars,
            commands::actions_load,
            commands::actions_save,
            commands::script_result,
            commands::macro_stop,
            commands::macro_get,
            commands::settings_set,
            commands::ca_regenerate,
            commands::ca_export,
            commands::ca_status,
            commands::ca_install,
            commands::ca_uninstall,
            commands::open_data_dir,
            commands::launch_browser,
            commands::clipboard_read,
            commands::clipboard_write,
            commands::project_list,
            commands::project_temp,
            commands::project_create,
            commands::project_edit,
            commands::privacy_set,
            commands::practice_start,
            commands::practice_stop,
            commands::project_open,
            commands::project_save_as,
            commands::project_delete,
            commands::project_kv_all,
            commands::project_kv_set,
            commands::license_status,
            commands::license_begin,
            commands::license_activate,
            commands::token_list_windows,
            commands::token_windows_rule,
            commands::token_list_pkcs11,
            commands::token_modules,
            commands::token_slots,
            commands::token_logout,
            commands::client_cert_status,
            commands::client_cert_test,
            commands::token_pkcs11_rule,
            commands::token_pkcs11_unlock,
            commands::clientcert_prompt,
            commands::clientcert_choose,
            commands::clientcert_decline,
            commands::client_cert_unlock,
            commands::client_cert_sessions,
            commands::client_cert_forget_session,
            commands::client_cert_keep_session,
            commands::token_pick_module,
            commands::clientcert_reset_declined,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Belchy");
}
