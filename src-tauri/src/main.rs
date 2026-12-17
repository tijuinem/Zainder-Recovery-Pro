#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod api;
mod contract;
mod db;
mod engine_core;
mod error;
mod forensic_tools;
mod health;
mod imaging;
mod integrity;
mod parsers;
mod progress;
mod read_only;
mod system_drives;
mod test_image;
mod triage;
mod util;
mod zip_builder;

use tauri::{
    webview::{NewWindowResponse, PageLoadEvent},
    AppHandle, Manager, Url, WebviewUrl, WebviewWindowBuilder, WindowEvent,
};

const MAIN_WINDOW_LABEL: &str = "main";
const PAYMENT_WINDOW_LABEL: &str = "paypal-payment";

/// Solo las páginas oficiales de PayPal pueden abrirse en la ventana de pago
/// integrada. Cualquier otro enlace se delega al navegador del sistema.
fn is_paypal_payment_url(url: &Url) -> bool {
    if url.scheme() != "https" {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let host = host.to_ascii_lowercase();
    ["paypal.com", "paypal.es", "paypal.me"]
        .iter()
        .any(|base| host == *base || host.ends_with(&format!(".{base}")))
}

/// Enlaces que se pueden entregar al sistema operativo. Nunca se delegan
/// esquemas como `file:`, `cmd:` o `javascript:`.
fn is_external_url_allowed(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https" | "mailto")
}

/// Abre un enlace en el navegador o cliente de correo predeterminado del
/// sistema, igual que `shell.openExternal` en SuperAging. La URL se valida de
/// nuevo aquí aunque el llamador ya lo haya hecho.
#[cfg(windows)]
fn open_external_url(url: &str) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let Ok(parsed) = url.parse::<Url>() else {
        return false;
    };
    if !is_external_url_allowed(&parsed) {
        return false;
    }

    let wide = |value: &str| -> Vec<u16> {
        std::ffi::OsStr::new(value)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    };
    let operation = wide("open");
    let file = wide(url);

    // SAFETY: ambas cadenas son UTF-16 terminadas en NUL y permanecen vivas
    // durante la llamada; el resto de parámetros son opcionales y nulos.
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            operation.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    result as isize > 32
}

#[cfg(not(windows))]
fn open_external_url(_url: &str) -> bool {
    false
}

/// Abre PayPal en una ventana hija modal (propiedad de la ventana principal),
/// reutilizándola si ya está abierta. Es el equivalente Tauri de
/// `win:open-payment` de SuperAging.
fn open_paypal_window(app: &AppHandle, url: Url) {
    if let Some(existing) = app.get_webview_window(PAYMENT_WINDOW_LABEL) {
        let _ = existing.navigate(url);
        let _ = existing.set_focus();
        return;
    }

    let mut builder =
        WebviewWindowBuilder::new(app, PAYMENT_WINDOW_LABEL, WebviewUrl::External(url))
            .title("PayPal")
            .inner_size(560.0, 800.0)
            .min_inner_size(420.0, 600.0)
            .center()
            .focused(true)
            // Los popups que abra PayPal (banco, 3-D Secure, etc.) van al navegador
            // externo; la ventana de pago solo carga páginas de PayPal.
            .on_new_window(|popup_url, _features| {
                if is_external_url_allowed(&popup_url) {
                    open_external_url(popup_url.as_str());
                }
                NewWindowResponse::Deny
            });

    if let Some(main) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        match builder.parent(&main) {
            Ok(owned) => builder = owned,
            Err(err) => {
                eprintln!("No se pudo asociar la ventana de PayPal a la principal: {err}");
                return;
            }
        }
    }

    match builder.build() {
        Ok(window) => {
            if let Some(main) = app.get_webview_window(MAIN_WINDOW_LABEL) {
                window.on_window_event(move |event| {
                    if matches!(event, WindowEvent::Destroyed) {
                        let _ = main.set_focus();
                    }
                });
            }
        }
        Err(err) => eprintln!("No se pudo abrir la ventana de PayPal: {err}"),
    }
}

fn main() {
    // Backend Rust: API HTTP + estáticos embebidos, en 127.0.0.1:<puerto aleatorio>
    let server = api::start_background_server();
    let port = server.port;
    let token = server.token;

    tauri::Builder::default()
        .setup(move |app| {
            let origin = format!("http://127.0.0.1:{port}");
            let url: tauri::Url = format!("{origin}/").parse().unwrap();
            let bootstrap = api::auth_bootstrap_script(&token, &origin);
            let bootstrap_on_load = bootstrap.clone();
            let api_origin = origin.clone();
            let navigation_origin = origin.clone();
            let app_for_new_window = app.handle().clone();
            WebviewWindowBuilder::new(app, MAIN_WINDOW_LABEL, WebviewUrl::External(url))
                .title("Zainder Recovery Pro")
                .inner_size(1280.0, 820.0)
                .min_inner_size(1024.0, 680.0)
                // Se ejecuta antes que el frontend: inyecta el token efímero y
                // añade la cabecera de autenticación a las llamadas /api/*.
                .initialization_script(bootstrap)
                // La ventana principal solo navega dentro de su propio origen.
                // Cualquier enlace externo se abre fuera de la app.
                .on_navigation(move |target| {
                    if target.origin().ascii_serialization() == navigation_origin {
                        true
                    } else {
                        if is_external_url_allowed(target) {
                            open_external_url(target.as_str());
                        }
                        false
                    }
                })
                // PayPal se abre en una ventana hija integrada; el resto de
                // enlaces externos (web, email) van al navegador o correo del
                // sistema, como en SuperAging.
                .on_new_window(move |target, _features| {
                    if is_paypal_payment_url(&target) {
                        open_paypal_window(&app_for_new_window, target);
                    } else if is_external_url_allowed(&target) {
                        open_external_url(target.as_str());
                    }
                    NewWindowResponse::Deny
                })
                // Segunda red: si una navegación se adelantó a la inyección
                // inicial, se reinstala (idempotente) al terminar de cargar.
                // Solo en el origen propio para no filtrar el token.
                .on_page_load(move |window, payload| {
                    if payload.event() == PageLoadEvent::Finished
                        && payload.url().origin().ascii_serialization() == api_origin
                    {
                        let _ = window.eval(&bootstrap_on_load);
                    }
                })
                .build()?;
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running Zainder Recovery Pro");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(raw: &str) -> Url {
        raw.parse().expect("URL válida")
    }

    #[test]
    fn paypal_payment_urls_only_accept_official_https_hosts() {
        assert!(is_paypal_payment_url(&parse(
            "https://www.paypal.com/cgi-bin/webscr?cmd=_xclick&business=zainder%40zainder.com"
        )));
        assert!(is_paypal_payment_url(&parse("https://paypal.com/checkout")));
        assert!(is_paypal_payment_url(&parse(
            "https://www.paypal.es/checkout"
        )));
        assert!(is_paypal_payment_url(&parse("https://paypal.me/zainder")));

        assert!(!is_paypal_payment_url(&parse(
            "http://www.paypal.com/cgi-bin/webscr"
        )));
        assert!(!is_paypal_payment_url(&parse(
            "https://paypal.com.evil.example/checkout"
        )));
        assert!(!is_paypal_payment_url(&parse(
            "https://evilpaypal.com/checkout"
        )));
        assert!(!is_paypal_payment_url(&parse("mailto:zainder@zainder.com")));
    }

    #[test]
    fn external_urls_allow_only_http_https_and_mailto() {
        assert!(is_external_url_allowed(&parse("https://zainder.com")));
        assert!(is_external_url_allowed(&parse("http://example.test")));
        assert!(is_external_url_allowed(&parse(
            "mailto:zainder@zainder.com"
        )));
        assert!(!is_external_url_allowed(&parse(
            "file:///C:/Windows/win.ini"
        )));
        assert!(!is_external_url_allowed(&parse("cmd:calc")));
        assert!(!is_external_url_allowed(&parse("javascript:alert(1)")));
    }
}
