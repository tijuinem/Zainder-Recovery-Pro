fn main() {
    // En release pedimos privilegios de Administrador: abrir \\.\PhysicalDriveN
    // (y \\.\X:) para lectura cruda solo está permitido a procesos elevados.
    // En debug se omite para poder ejecutar `cargo test`/pruebas locales sin UAC.
    #[cfg(windows)]
    {
        if std::env::var("PROFILE").as_deref() == Ok("release") {
            let windows =
                tauri_build::WindowsAttributes::new().app_manifest(include_str!("app.manifest"));
            let attrs = tauri_build::Attributes::new().windows_attributes(windows);
            tauri_build::try_build(attrs).expect("failed to run tauri build script");
            return;
        }
    }

    tauri_build::build()
}
