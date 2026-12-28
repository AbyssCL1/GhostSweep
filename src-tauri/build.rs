fn main() {
    #[cfg(windows)]
    {
        // Embed the official Windows UAC `requireAdministrator` manifest in release builds
        // so double-clicking GhostSweep.exe always launches elevated (while keeping
        // `cargo test` and debug probes runnable without UAC elevation errors).
        let is_release = std::env::var("PROFILE").as_deref() == Ok("release");
        if is_release {
            let mut windows = tauri_build::WindowsAttributes::new();
            windows = windows.app_manifest(
                r#"
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity
    version="0.1.1.0"
    processorArchitecture="*"
    name="GhostSweep.Desktop"
    type="win32"
  />
  <description>GhostSweep Windows System Maintenance and Uninstaller Utility</description>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity
        type="win32"
        name="Microsoft.Windows.Common-Controls"
        version="6.0.0.0"
        processorArchitecture="*"
        publicKeyToken="6595b64144ccf1df"
        language="*"
      />
    </dependentAssembly>
  </dependency>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}" />
    </application>
  </compatibility>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="requireAdministrator" uiAccess="false" />
      </requestedPrivileges>
    </security>
  </trustInfo>
</assembly>
"#,
            );

            if let Err(err) =
                tauri_build::try_build(tauri_build::Attributes::new().windows_attributes(windows))
            {
                eprintln!("failed to run tauri-build: {err}");
                std::process::exit(1);
            }
            return;
        }
    }

    tauri_build::build();
}
