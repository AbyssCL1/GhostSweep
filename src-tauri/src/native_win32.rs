//! Isolated, audited native Windows Win32 & NVAPI FFI layer.
//!
//! All `unsafe` FFI calls in GhostSweep are strictly confined to this module so the
//! rest of the codebase stays 100% safe Rust (`#[deny(unsafe_code)]`) with zero
//! `powershell.exe`, `cmd.exe`, `Add-Type`, or temporary DLL compilation.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};

use windows_sys::core::GUID;
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    CM_Free_Log_Conf_Handle, CM_Free_Res_Des_Handle, CM_Get_DevNode_PropertyW,
    CM_Get_First_Log_Conf, CM_Get_Next_Res_Des, CM_Get_Res_Des_Data, CM_Get_Res_Des_Data_Size,
    CM_Locate_DevNodeW, ResType_Mem, ResType_MemLarge, ALLOC_LOG_CONF, CM_LOCATE_DEVNODE_NORMAL,
    CR_SUCCESS, MEM_LARGE_RESOURCE, MEM_RESOURCE,
};
use windows_sys::Win32::Devices::Properties::DEVPROPKEY;
use windows_sys::Win32::Foundation::{
    CloseHandle, FreeLibrary, LocalFree, GENERIC_READ, GENERIC_WRITE, HANDLE, HMODULE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Graphics::Gdi::{
    DeleteObject, EnumDisplayDevicesW, EnumDisplaySettingsExW, GetDC, GetDIBits, GetObjectW,
    ReleaseDC, BITMAP, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DEVMODEW, DIB_RGB_COLORS,
    DISPLAY_DEVICEW, DISPLAY_DEVICE_ACTIVE, DISPLAY_DEVICE_PRIMARY_DEVICE, ENUM_CURRENT_SETTINGS,
};
use windows_sys::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders,
    WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest,
    WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_QUERY_CONTENT_LENGTH,
    WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetDiskFreeSpaceExW, GetDriveTypeW, GetFileVersionInfoSizeW, GetFileVersionInfoW,
    GetLogicalDriveStringsW, GetVolumeInformationW, ReadFile, SetFilePointerEx, VerQueryValueW,
    WriteFile, CREATE_ALWAYS, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL, FILE_BEGIN,
    FILE_FLAG_NO_BUFFERING, FILE_FLAG_RANDOM_ACCESS, FILE_FLAG_SEQUENTIAL_SCAN,
    FILE_FLAG_WRITE_THROUGH, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    VS_FIXEDFILEINFO,
};
use windows_sys::Win32::System::EventLog::{
    EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender,
    EvtRenderEventXml, EVT_HANDLE,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicProcessIdList,
    QueryInformationJobObject, JOBOBJECT_BASIC_PROCESS_ID_LIST,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Power::{
    PowerGetActiveScheme, PowerReadACValueIndex, PowerReadFriendlyName,
};
use windows_sys::Win32::System::SystemInformation::GetTickCount64;
use windows_sys::Win32::System::Threading::{
    CreateProcessW, GetExitCodeProcess, OpenProcess, QueryFullProcessImageNameW,
    WaitForSingleObject, INFINITE, PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    STARTUPINFOW,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::UI::Shell::{
    SHEmptyRecycleBinW, SHGetFileInfoW, SHQueryRecycleBinW, ShellExecuteW, SHERB_NOCONFIRMATION,
    SHERB_NOPROGRESSUI, SHERB_NOSOUND, SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON,
    SHGFI_USEFILEATTRIBUTES, SHQUERYRBINFO,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DestroyIcon, GetIconInfo, LoadImageW, PrivateExtractIconsW, SystemParametersInfoW, HICON,
    ICONINFO, IMAGE_ICON, LR_LOADFROMFILE, SPIF_SENDCHANGE, SPIF_UPDATEINIFILE, SPI_GETMOUSE,
    SPI_SETMOUSE, SW_SHOWNORMAL,
};

const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_FIXED: u32 = 3;

// Official Microsoft WDK `pciprop.h` seed GUID `{3AB22E31-8264-4B4E-9AF5-A8D2D8E33E62}`
const PCI_DEVICE_FMTID: GUID = GUID {
    data1: 0x3AB2_2E31,
    data2: 0x8264,
    data3: 0x4B4E,
    data4: [0x9A, 0xF5, 0xA8, 0xD2, 0xD8, 0xE3, 0x3E, 0x62],
};
const DEVPKEY_PCI_CURRENT_LINK_SPEED: DEVPROPKEY = DEVPROPKEY {
    fmtid: PCI_DEVICE_FMTID,
    pid: 9,
};
const DEVPKEY_PCI_CURRENT_LINK_WIDTH: DEVPROPKEY = DEVPROPKEY {
    fmtid: PCI_DEVICE_FMTID,
    pid: 10,
};
const DEVPKEY_PCI_MAX_LINK_SPEED: DEVPROPKEY = DEVPROPKEY {
    fmtid: PCI_DEVICE_FMTID,
    pid: 11,
};
const DEVPKEY_PCI_MAX_LINK_WIDTH: DEVPROPKEY = DEVPROPKEY {
    fmtid: PCI_DEVICE_FMTID,
    pid: 12,
};

#[derive(Debug, Clone, Default)]
pub struct NativeDisplayInfo {
    pub primary: bool,
    pub width: i32,
    pub height: i32,
    pub current_hz: i32,
    pub max_hz: i32,
}

#[derive(Debug, Clone, Default)]
pub struct NativeStorageDrive {
    pub root_path: String,
    pub device_id: String,
    pub label: String,
    pub file_system: String,
    pub is_removable: bool,
    pub total_bytes: u64,
    pub free_bytes: u64,
}

#[derive(Debug, Clone, Default)]
pub struct NativeDriveInfo {
    pub device_id: String,
    pub size_gb: f64,
    pub free_gb: f64,
    pub free_pct: f64,
}

#[derive(Debug, Clone, Default)]
pub struct NativePciLinkInfo {
    pub current_width: Option<u32>,
    pub max_width: Option<u32>,
    pub current_gen: Option<u32>,
    pub max_gen: Option<u32>,
}

#[derive(Debug, Clone, Default)]
pub struct NativeNvidiaDrsInfo {
    pub available: bool,
    pub shader_cache_size: Option<u32>,
    pub power_management_mode: Option<u32>,
}

#[derive(Debug, Clone, Default)]
pub struct NativeRecycleBinInfo {
    pub total_bytes: u64,
    pub item_count: u64,
}

#[derive(Debug, Clone, Default)]
pub struct NativePowerInfo {
    pub active_guid: String,
    pub active_name: String,
    pub cpu_max_pct: Option<u32>,
}

#[derive(Debug, Clone, Default)]
pub struct NativeMouseParams {
    pub threshold1: i32,
    pub threshold2: i32,
    pub accel_enabled: bool,
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Enumerates all active Windows displays and their current vs maximum supported refresh rate.
pub fn enumerate_displays() -> Vec<NativeDisplayInfo> {
    let mut displays = Vec::new();
    let mut idx: u32 = 0;

    loop {
        // SAFETY: `DISPLAY_DEVICEW` is a plain C struct; zero-init + setting `cb` is required by Win32.
        let mut dd: DISPLAY_DEVICEW = unsafe { zeroed() };
        dd.cb = size_of::<DISPLAY_DEVICEW>() as u32;

        // SAFETY: `dd` is properly initialized with `cb` set.
        let ok = unsafe { EnumDisplayDevicesW(null(), idx, &mut dd, 0) };
        if ok == 0 {
            break;
        }
        idx += 1;

        if (dd.StateFlags & DISPLAY_DEVICE_ACTIVE) == 0 {
            continue;
        }

        // SAFETY: `DEVMODEW` is a plain C struct; zero-init + `dmSize` is required by Win32.
        let mut cur: DEVMODEW = unsafe { zeroed() };
        cur.dmSize = size_of::<DEVMODEW>() as u16;

        // SAFETY: `dd.DeviceName` is null-terminated by `EnumDisplayDevicesW`.
        let cur_ok = unsafe {
            EnumDisplaySettingsExW(dd.DeviceName.as_ptr(), ENUM_CURRENT_SETTINGS, &mut cur, 0)
        };
        if cur_ok == 0 {
            continue;
        }

        let cur_w = cur.dmPelsWidth as i32;
        let cur_h = cur.dmPelsHeight as i32;
        let cur_hz = cur.dmDisplayFrequency as i32;
        let mut max_hz = cur_hz;

        let mut mode_idx: u32 = 0;
        loop {
            // SAFETY: `DEVMODEW` is a plain C struct initialized with `dmSize`.
            let mut mode: DEVMODEW = unsafe { zeroed() };
            mode.dmSize = size_of::<DEVMODEW>() as u16;
            // SAFETY: `dd.DeviceName` is null-terminated.
            let m_ok =
                unsafe { EnumDisplaySettingsExW(dd.DeviceName.as_ptr(), mode_idx, &mut mode, 0) };
            if m_ok == 0 {
                break;
            }
            mode_idx += 1;

            if mode.dmPelsWidth == cur.dmPelsWidth
                && mode.dmPelsHeight == cur.dmPelsHeight
                && (mode.dmDisplayFrequency as i32) > max_hz
            {
                max_hz = mode.dmDisplayFrequency as i32;
            }
        }

        displays.push(NativeDisplayInfo {
            primary: (dd.StateFlags & DISPLAY_DEVICE_PRIMARY_DEVICE) != 0,
            width: cur_w,
            height: cur_h,
            current_hz: cur_hz,
            max_hz,
        });
    }

    displays
}

/// Enumerates all mounted local fixed drives (`C:`, `D:`, etc.) with exact total & free GB.
pub fn enumerate_fixed_drives() -> Vec<NativeDriveInfo> {
    let mut buf = vec![0u16; 512];
    // SAFETY: `buf` has valid length `buf.len()`.
    let len = unsafe { GetLogicalDriveStringsW(buf.len() as u32, buf.as_mut_ptr()) } as usize;
    if len == 0 || len > buf.len() {
        return Vec::new();
    }

    let mut drives = Vec::new();
    let mut start = 0usize;
    while start < len {
        let Some(rel_end) = buf[start..len].iter().position(|&c| c == 0) else {
            break;
        };
        if rel_end == 0 {
            break;
        }
        let end = start + rel_end;
        let slice_with_null = &buf[start..=end];
        start = end + 1;

        // SAFETY: `slice_with_null` is null-terminated UTF-16.
        let drive_type = unsafe { GetDriveTypeW(slice_with_null.as_ptr()) };
        if drive_type != DRIVE_FIXED {
            continue;
        }

        let mut free_avail: u64 = 0;
        let mut total_bytes: u64 = 0;
        let mut total_free: u64 = 0;
        // SAFETY: Valid pointers and null-terminated UTF-16 drive root.
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                slice_with_null.as_ptr(),
                &mut free_avail,
                &mut total_bytes,
                &mut total_free,
            )
        };
        if ok == 0 || total_bytes == 0 {
            continue;
        }

        let root_str = String::from_utf16_lossy(&buf[start - rel_end - 1..end]);
        let device_id = root_str.trim_end_matches('\\').to_string();
        let gib = 1024.0 * 1024.0 * 1024.0;
        let size_gb = ((total_bytes as f64 / gib) * 10.0).round() / 10.0;
        let free_gb = ((free_avail as f64 / gib) * 10.0).round() / 10.0;
        let free_pct = (((free_avail as f64 / total_bytes as f64) * 100.0) * 10.0).round() / 10.0;

        drives.push(NativeDriveInfo {
            device_id,
            size_gb,
            free_gb,
            free_pct,
        });
    }

    drives
}

/// Returns `true` if `drive_root` (e.g. `"C:\\"`) is a currently mounted fixed local drive.
pub fn is_fixed_drive_mounted(drive_root: &str) -> bool {
    let wide = to_wide_null(drive_root);
    // SAFETY: `wide` is null-terminated UTF-16.
    let drive_type = unsafe { GetDriveTypeW(wide.as_ptr()) };
    drive_type == DRIVE_FIXED && std::path::Path::new(drive_root).exists()
}

/// Enumerates all mounted local fixed and removable drives with volume labels, filesystem
/// types (`NTFS`, `exFAT`, etc.), and exact byte capacity for the Storage Analyzer.
pub fn enumerate_storage_drives_native() -> Vec<NativeStorageDrive> {
    let mut buf = vec![0u16; 512];
    // SAFETY: `buf` has valid length `buf.len()`.
    let len = unsafe { GetLogicalDriveStringsW(buf.len() as u32, buf.as_mut_ptr()) } as usize;
    if len == 0 || len > buf.len() {
        return Vec::new();
    }

    let mut drives = Vec::new();
    let mut start = 0usize;
    while start < len {
        let Some(rel_end) = buf[start..len].iter().position(|&c| c == 0) else {
            break;
        };
        if rel_end == 0 {
            break;
        }
        let end = start + rel_end;
        let slice_with_null = &buf[start..=end];
        start = end + 1;

        // SAFETY: `slice_with_null` is null-terminated UTF-16.
        let drive_type = unsafe { GetDriveTypeW(slice_with_null.as_ptr()) };
        if drive_type != DRIVE_FIXED && drive_type != DRIVE_REMOVABLE {
            continue;
        }

        let mut free_avail: u64 = 0;
        let mut total_bytes: u64 = 0;
        let mut total_free: u64 = 0;
        // SAFETY: Valid pointers and null-terminated UTF-16 drive root.
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                slice_with_null.as_ptr(),
                &mut free_avail,
                &mut total_bytes,
                &mut total_free,
            )
        };
        if ok == 0 || total_bytes == 0 {
            continue;
        }

        let mut vol_name_buf = [0u16; 261];
        let mut fs_name_buf = [0u16; 64];
        // SAFETY: Null-terminated drive root + valid output buffers.
        let vol_ok = unsafe {
            GetVolumeInformationW(
                slice_with_null.as_ptr(),
                vol_name_buf.as_mut_ptr(),
                vol_name_buf.len() as u32,
                null_mut(),
                null_mut(),
                null_mut(),
                fs_name_buf.as_mut_ptr(),
                fs_name_buf.len() as u32,
            )
        };

        let label = if vol_ok != 0 {
            let n = vol_name_buf
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(vol_name_buf.len());
            String::from_utf16_lossy(&vol_name_buf[..n])
                .trim()
                .to_string()
        } else {
            String::new()
        };

        let file_system = if vol_ok != 0 {
            let n = fs_name_buf
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(fs_name_buf.len());
            String::from_utf16_lossy(&fs_name_buf[..n])
                .trim()
                .to_string()
        } else {
            String::new()
        };

        let root_path = String::from_utf16_lossy(&buf[start - rel_end - 1..end]);
        let device_id = root_path.trim_end_matches('\\').to_string();

        drives.push(NativeStorageDrive {
            root_path,
            device_id,
            label,
            file_system,
            is_removable: drive_type == DRIVE_REMOVABLE,
            total_bytes,
            free_bytes: free_avail,
        });
    }

    drives
}

/// Returns milliseconds elapsed since system boot (`GetTickCount64`).
pub fn system_uptime_ms() -> u64 {
    // SAFETY: `GetTickCount64` takes no parameters and has no preconditions.
    unsafe { GetTickCount64() }
}

/// Queries total bytes and item count in the Windows Recycle Bin across all local drives.
pub fn query_recycle_bin() -> NativeRecycleBinInfo {
    let mut info = SHQUERYRBINFO {
        cbSize: size_of::<SHQUERYRBINFO>() as u32,
        i64Size: 0,
        i64NumItems: 0,
    };
    // SAFETY: `info.cbSize` is initialized to the exact x64/x86 struct size.
    let hr = unsafe { SHQueryRecycleBinW(null(), &mut info) };
    if hr != 0 {
        return NativeRecycleBinInfo::default();
    }
    NativeRecycleBinInfo {
        total_bytes: info.i64Size.max(0) as u64,
        item_count: info.i64NumItems.max(0) as u64,
    }
}

/// Permanently empties the Windows Recycle Bin across all local drives without modal prompts.
pub fn empty_recycle_bin_native() -> Result<NativeRecycleBinInfo, String> {
    let flags = SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND;
    // SAFETY: Null hwnd and root path empties Recycle Bin across all drives with silent flags.
    let hr = unsafe { SHEmptyRecycleBinW(null_mut(), null(), flags) };
    // 0 = S_OK, 0x8000FFFF (-2147418113) = E_UNEXPECTED (Recycle Bin already empty)
    if hr != 0 && hr != -2_147_418_113 {
        return Err(format!(
            "Windows failed to empty Recycle Bin (HRESULT {hr})."
        ));
    }
    Ok(query_recycle_bin())
}

/// Reads the true live Windows "Enhance pointer precision" state directly from the
/// kernel via `SystemParametersInfoW(SPI_GETMOUSE)` (always matches Windows Settings).
pub fn query_mouse_params_native() -> Option<NativeMouseParams> {
    let mut params = [0i32; 3];
    // SAFETY: `SPI_GETMOUSE` fills a 3-element `i32` array (`[thresh1, thresh2, speed]`).
    let ok =
        unsafe { SystemParametersInfoW(SPI_GETMOUSE, 0, params.as_mut_ptr().cast::<c_void>(), 0) };
    if ok == 0 {
        return None;
    }
    Some(NativeMouseParams {
        threshold1: params[0],
        threshold2: params[1],
        accel_enabled: params[2] != 0,
    })
}

/// Applies mouse acceleration parameters immediately to the live Windows desktop session.
pub fn apply_mouse_params_native(t1: i32, t2: i32, speed: i32) -> bool {
    let mut params = [t1, t2, speed];
    // SAFETY: `SPI_SETMOUSE` expects a pointer to a 3-element `i32` array.
    let ok = unsafe {
        SystemParametersInfoW(
            SPI_SETMOUSE,
            0,
            params.as_mut_ptr().cast::<c_void>(),
            SPIF_UPDATEINIFILE | SPIF_SENDCHANGE,
        )
    };
    ok != 0
}

/// Opens an allowlisted Windows Settings URI or executable directly via `ShellExecuteW`
/// without spawning `cmd.exe` or `powershell.exe`.
pub fn open_shell_uri_native(uri: &str) -> Result<(), String> {
    let verb = to_wide_null("open");
    let target = to_wide_null(uri);
    // SAFETY: Null-terminated UTF-16 verb and target passed to `ShellExecuteW`.
    let res = unsafe {
        ShellExecuteW(
            null_mut(),
            verb.as_ptr(),
            target.as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        )
    } as isize;
    if res <= 32 {
        return Err(format!("ShellExecuteW failed with code {res}"));
    }
    Ok(())
}

/// Queries the active Windows Power Plan GUID, localized friendly name, and AC
/// `PROCTHROTTLEMAX` percentage directly via `powrprof.dll` (100% language-independent).
pub fn query_active_power_plan_native() -> NativePowerInfo {
    // SUB_PROCESSOR: {54533251-82be-4824-96c1-47b60b740d00}
    const GUID_SUB_PROCESSOR: GUID = GUID {
        data1: 0x5453_3251,
        data2: 0x82BE,
        data3: 0x4824,
        data4: [0x96, 0xC1, 0x47, 0xB6, 0x0B, 0x74, 0x0D, 0x00],
    };
    // PROCTHROTTLEMAX: {bc5038f7-23e0-4960-96da-33abaf5935ec}
    const GUID_PROCTHROTTLEMAX: GUID = GUID {
        data1: 0xBC50_38F7,
        data2: 0x23E0,
        data3: 0x4960,
        data4: [0x96, 0xDA, 0x33, 0xAB, 0xAF, 0x59, 0x35, 0xEC],
    };

    let mut scheme_ptr: *mut GUID = null_mut();
    // SAFETY: `PowerGetActiveScheme` allocates a `GUID` via `LocalAlloc` on success.
    let rc = unsafe { PowerGetActiveScheme(null_mut(), &mut scheme_ptr) };
    if rc != 0 || scheme_ptr.is_null() {
        return NativePowerInfo::default();
    }

    // SAFETY: `scheme_ptr` is non-null and valid until `LocalFree`.
    let scheme_guid = unsafe { *scheme_ptr };
    let active_guid = format_guid(&scheme_guid);

    let mut name_buf_bytes: u32 = 0;
    let active_name = unsafe {
        let _ = PowerReadFriendlyName(
            null_mut(),
            &scheme_guid,
            null(),
            null(),
            null_mut(),
            &mut name_buf_bytes,
        );
        if (2..=4096).contains(&name_buf_bytes) {
            let mut raw = vec![0u8; name_buf_bytes as usize];
            if PowerReadFriendlyName(
                null_mut(),
                &scheme_guid,
                null(),
                null(),
                raw.as_mut_ptr(),
                &mut name_buf_bytes,
            ) == 0
            {
                let units: Vec<u16> = raw
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|&[lo, hi]| u16::from_le_bytes([lo, hi]))
                    .take_while(|&u| u != 0)
                    .collect();
                String::from_utf16_lossy(&units).trim().to_string()
            } else {
                String::new()
            }
        } else {
            String::new()
        }
    };

    let mut ac_val: u32 = 0;
    // SAFETY: All GUID pointers are valid stack references.
    let ac_rc = unsafe {
        PowerReadACValueIndex(
            null_mut(),
            &scheme_guid,
            &GUID_SUB_PROCESSOR,
            &GUID_PROCTHROTTLEMAX,
            &mut ac_val,
        )
    };
    let cpu_max_pct = if ac_rc == 0 && ac_val <= 100 {
        Some(ac_val)
    } else {
        None
    };

    // SAFETY: `scheme_ptr` was allocated by `PowerGetActiveScheme` (`LocalAlloc`).
    unsafe {
        LocalFree(scheme_ptr.cast::<c_void>());
    }

    NativePowerInfo {
        active_guid,
        active_name: if active_name.is_empty() {
            "Unknown".to_string()
        } else {
            active_name
        },
        cpu_max_pct,
    }
}

fn format_guid(g: &GUID) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        g.data1,
        g.data2,
        g.data3,
        g.data4[0],
        g.data4[1],
        g.data4[2],
        g.data4[3],
        g.data4[4],
        g.data4[5],
        g.data4[6],
        g.data4[7],
    )
}

/// Queries the largest allocated PCIe memory aperture (in MiB) for a GPU via Windows
/// PnP `cfgmgr32` (`ResType_MemLarge` + `ResType_Mem`).
///
/// Works universally on AMD (Smart Access Memory), NVIDIA (Resizable BAR), and Intel Arc:
/// - `<= 256 MiB` => Legacy 256 MB BAR (ReBAR / SAM Disabled)
/// - `> 512 MiB` (e.g. 4096 / 8192 / 12288 / 16384 / 24576 MiB) => ReBAR / SAM Enabled
pub fn query_gpu_max_bar_mib(pnp_device_id: &str) -> Option<u64> {
    let mut wide_id = to_wide_null(pnp_device_id);
    let mut dev_inst: u32 = 0;
    // SAFETY: `wide_id` is a valid mutable null-terminated UTF-16 string.
    let cr = unsafe {
        CM_Locate_DevNodeW(
            &mut dev_inst,
            wide_id.as_mut_ptr(),
            CM_LOCATE_DEVNODE_NORMAL,
        )
    };
    if cr != CR_SUCCESS {
        return None;
    }

    let mut log_conf: usize = 0;
    // SAFETY: Queries the currently allocated PnP resource configuration (`ALLOC_LOG_CONF`).
    let cr = unsafe { CM_Get_First_Log_Conf(&mut log_conf, dev_inst, ALLOC_LOG_CONF) };
    if cr != CR_SUCCESS {
        return None;
    }

    let mut max_bytes: u64 = 0;
    if let Some(large_bytes) = scan_log_conf_mem_bytes(log_conf, ResType_MemLarge, true) {
        max_bytes = max_bytes.max(large_bytes);
    }
    if let Some(std_bytes) = scan_log_conf_mem_bytes(log_conf, ResType_Mem, false) {
        max_bytes = max_bytes.max(std_bytes);
    }

    // SAFETY: Frees handle returned by `CM_Get_First_Log_Conf`.
    unsafe {
        CM_Free_Log_Conf_Handle(log_conf);
    }

    if max_bytes == 0 {
        None
    } else {
        Some(max_bytes / (1024 * 1024))
    }
}

fn scan_log_conf_mem_bytes(log_conf: usize, res_type: u32, is_large: bool) -> Option<u64> {
    let mut max_bytes: u64 = 0;
    let mut current_res: usize = log_conf;
    let mut is_first = true;

    loop {
        let mut next_res: usize = 0;
        let mut out_type: u32 = 0;
        // SAFETY: Walks resource descriptors in `log_conf` filtered by `res_type`.
        let cr =
            unsafe { CM_Get_Next_Res_Des(&mut next_res, current_res, res_type, &mut out_type, 0) };
        if !is_first {
            unsafe {
                CM_Free_Res_Des_Handle(current_res);
            }
        }
        if cr != CR_SUCCESS {
            break;
        }
        is_first = false;
        current_res = next_res;

        let mut data_size: u32 = 0;
        // SAFETY: Queries byte size of the resource descriptor payload.
        if unsafe { CM_Get_Res_Des_Data_Size(&mut data_size, current_res, 0) } != CR_SUCCESS
            || data_size == 0
        {
            continue;
        }

        let mut buf = vec![0u8; data_size as usize];
        // SAFETY: Copies descriptor data into `buf` of exact `data_size`.
        if unsafe {
            CM_Get_Res_Des_Data(current_res, buf.as_mut_ptr().cast::<c_void>(), data_size, 0)
        } != CR_SUCCESS
        {
            continue;
        }

        if is_large && buf.len() >= size_of::<MEM_LARGE_RESOURCE>() {
            // SAFETY: Unaligned read of `MEM_LARGE_RESOURCE` from buffer of sufficient size.
            let res = unsafe { buf.as_ptr().cast::<MEM_LARGE_RESOURCE>().read_unaligned() };
            let base = res.MEM_LARGE_Header.MLD_Alloc_Base;
            let end = res.MEM_LARGE_Header.MLD_Alloc_End;
            if end >= base {
                max_bytes = max_bytes.max(end.saturating_sub(base).saturating_add(1));
            }
        } else if !is_large && buf.len() >= size_of::<MEM_RESOURCE>() {
            // SAFETY: Unaligned read of `MEM_RESOURCE` from buffer of sufficient size.
            let res = unsafe { buf.as_ptr().cast::<MEM_RESOURCE>().read_unaligned() };
            let base = res.MEM_Header.MD_Alloc_Base;
            let end = res.MEM_Header.MD_Alloc_End;
            if end >= base {
                max_bytes = max_bytes.max(end.saturating_sub(base).saturating_add(1));
            }
        }
    }

    if max_bytes > 0 {
        Some(max_bytes)
    } else {
        None
    }
}

/// Queries live PCIe link width and generation for a PCI GPU `PNPDeviceID` via `cfgmgr32`.
pub fn query_pci_link_info(pnp_device_id: &str) -> NativePciLinkInfo {
    let mut wide_id = to_wide_null(pnp_device_id);
    let mut dev_inst: u32 = 0;

    // SAFETY: `wide_id` is a valid mutable null-terminated UTF-16 buffer.
    let cr = unsafe {
        CM_Locate_DevNodeW(
            &mut dev_inst,
            wide_id.as_mut_ptr(),
            CM_LOCATE_DEVNODE_NORMAL,
        )
    };
    if cr != CR_SUCCESS {
        return NativePciLinkInfo::default();
    }

    NativePciLinkInfo {
        current_width: read_devnode_u32(dev_inst, &DEVPKEY_PCI_CURRENT_LINK_WIDTH),
        max_width: read_devnode_u32(dev_inst, &DEVPKEY_PCI_MAX_LINK_WIDTH),
        current_gen: read_devnode_u32(dev_inst, &DEVPKEY_PCI_CURRENT_LINK_SPEED),
        max_gen: read_devnode_u32(dev_inst, &DEVPKEY_PCI_MAX_LINK_SPEED),
    }
}

fn read_devnode_u32(dev_inst: u32, key: &DEVPROPKEY) -> Option<u32> {
    let mut prop_type: u32 = 0;
    let mut val: u32 = 0;
    let mut buf_size: u32 = size_of::<u32>() as u32;
    // SAFETY: `val` is a 4-byte buffer matching `buf_size`.
    let cr = unsafe {
        CM_Get_DevNode_PropertyW(
            dev_inst,
            key,
            &mut prop_type,
            (&mut val as *mut u32).cast::<u8>(),
            &mut buf_size,
            0,
        )
    };
    if cr == CR_SUCCESS && buf_size >= 4 {
        Some(val)
    } else {
        None
    }
}

// =============================================================================
// NATIVE NVAPI DRS (`nvapi64.dll` via `LoadLibraryW` + `nvapi_QueryInterface`)
// =============================================================================

const NVDRS_SETTING_WORDS: usize = 12_320 / 4; // 3080 u32s = 12,320 bytes (NVDRS_SETTING_VER1)
const NVDRS_SETTING_VER1: u32 = 12_320 | (1 << 16);
const NVDRS_OFF_SETTING_ID: usize = 4100 / 4;
const NVDRS_OFF_SETTING_TYPE: usize = 4104 / 4;
const NVDRS_OFF_CURRENT_VAL: usize = 8220 / 4;
const NVAPI_SETTING_NOT_FOUND: i32 = -160;

type NvQueryInterfaceFn = unsafe extern "C" fn(u32) -> *const c_void;
type NvInitFn = unsafe extern "C" fn() -> i32;
type NvDrsCreateSessionFn = unsafe extern "C" fn(*mut *mut c_void) -> i32;
type NvDrsDestroySessionFn = unsafe extern "C" fn(*mut c_void) -> i32;
type NvDrsLoadSettingsFn = unsafe extern "C" fn(*mut c_void) -> i32;
type NvDrsSaveSettingsFn = unsafe extern "C" fn(*mut c_void) -> i32;
type NvDrsGetBaseProfileFn = unsafe extern "C" fn(*mut c_void, *mut *mut c_void) -> i32;
type NvDrsGetSettingFn = unsafe extern "C" fn(*mut c_void, *mut c_void, u32, *mut u32) -> i32;
type NvDrsSetSettingFn = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut u32) -> i32;
type NvDrsRestoreDefaultFn = unsafe extern "C" fn(*mut c_void, *mut c_void, u32) -> i32;

struct NvApiLib {
    module: HMODULE,
    query: NvQueryInterfaceFn,
}

impl Drop for NvApiLib {
    fn drop(&mut self) {
        if !self.module.is_null() {
            // SAFETY: `self.module` was returned by `LoadLibraryW`.
            unsafe {
                FreeLibrary(self.module);
            }
        }
    }
}

struct NvDrsSession {
    handle: *mut c_void,
    destroy: NvDrsDestroySessionFn,
}

impl Drop for NvDrsSession {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: `self.handle` was created by `NvAPI_DRS_CreateSession`.
            unsafe {
                (self.destroy)(self.handle);
            }
        }
    }
}

impl NvApiLib {
    fn load() -> Option<Self> {
        let name = to_wide_null("nvapi64.dll");
        // SAFETY: Loads official system-installed NVIDIA driver DLL if present.
        let module = unsafe { LoadLibraryW(name.as_ptr()) };
        if module.is_null() {
            return None;
        }
        // SAFETY: `nvapi_QueryInterface` is the documented C export of `nvapi64.dll`.
        let proc = unsafe { GetProcAddress(module, c"nvapi_QueryInterface".as_ptr().cast::<u8>()) };
        let Some(proc_fn) = proc else {
            unsafe { FreeLibrary(module) };
            return None;
        };
        // SAFETY: `nvapi_QueryInterface` has signature `extern "C" fn(u32) -> *const c_void`.
        let query: NvQueryInterfaceFn = unsafe { std::mem::transmute(proc_fn) };
        Some(Self { module, query })
    }

    fn resolve<T: Copy>(&self, id: u32) -> Option<T> {
        // SAFETY: Queries official NVAPI interface table by documented function ID.
        let ptr = unsafe { (self.query)(id) };
        if ptr.is_null() {
            return None;
        }
        // SAFETY: Caller passes the exact matching `unsafe extern "C" fn` type for `id`.
        Some(unsafe { std::mem::transmute_copy(&ptr) })
    }
}

/// Probes NVIDIA Global Base Profile DRS settings (`Shader Cache Size` & `Power Mode`)
/// directly via `nvapi64.dll` with zero external processes.
pub fn nvapi_probe_drs(shader_cache_id: u32, power_mode_id: u32) -> NativeNvidiaDrsInfo {
    let Some(nv) = NvApiLib::load() else {
        return NativeNvidiaDrsInfo::default();
    };
    let (
        Some(init),
        Some(create_sess),
        Some(destroy_sess),
        Some(load_settings),
        Some(get_base),
        Some(get_setting),
    ) = (
        nv.resolve::<NvInitFn>(0x0150_E828),
        nv.resolve::<NvDrsCreateSessionFn>(0x0694_D52E),
        nv.resolve::<NvDrsDestroySessionFn>(0xDAD9_CFF8),
        nv.resolve::<NvDrsLoadSettingsFn>(0x375D_BD6B),
        nv.resolve::<NvDrsGetBaseProfileFn>(0xDA84_66A0),
        nv.resolve::<NvDrsGetSettingFn>(0x73BF_8338),
    )
    else {
        return NativeNvidiaDrsInfo::default();
    };

    // SAFETY: Standard NVAPI DRS session lifecycle with RAII Drop guard.
    unsafe {
        if init() != 0 {
            return NativeNvidiaDrsInfo::default();
        }
        let mut h_session: *mut c_void = null_mut();
        if create_sess(&mut h_session) != 0 || h_session.is_null() {
            return NativeNvidiaDrsInfo::default();
        }
        let session = NvDrsSession {
            handle: h_session,
            destroy: destroy_sess,
        };
        if load_settings(session.handle) != 0 {
            return NativeNvidiaDrsInfo::default();
        }
        let mut h_base: *mut c_void = null_mut();
        if get_base(session.handle, &mut h_base) != 0 || h_base.is_null() {
            return NativeNvidiaDrsInfo::default();
        }

        let mut buf = vec![0u32; NVDRS_SETTING_WORDS];

        buf.fill(0);
        buf[0] = NVDRS_SETTING_VER1;
        let shader_cache_size =
            if get_setting(session.handle, h_base, shader_cache_id, buf.as_mut_ptr()) == 0 {
                Some(buf[NVDRS_OFF_CURRENT_VAL])
            } else {
                None
            };

        buf.fill(0);
        buf[0] = NVDRS_SETTING_VER1;
        let power_management_mode =
            if get_setting(session.handle, h_base, power_mode_id, buf.as_mut_ptr()) == 0 {
                Some(buf[NVDRS_OFF_CURRENT_VAL])
            } else {
                None
            };

        NativeNvidiaDrsInfo {
            available: true,
            shader_cache_size,
            power_management_mode,
        }
    }
}

/// Reads a single NVIDIA Global Base Profile DRS DWORD (`None` = Driver Default).
pub fn nvapi_get_dword_native(setting_id: u32) -> Result<Option<u32>, String> {
    let nv = NvApiLib::load().ok_or_else(|| "nvapi64.dll is not available.".to_string())?;
    let init = nv
        .resolve::<NvInitFn>(0x0150_E828)
        .ok_or_else(|| "NVAPI Initialize export missing.".to_string())?;
    let create_sess = nv
        .resolve::<NvDrsCreateSessionFn>(0x0694_D52E)
        .ok_or_else(|| "NVAPI DRS_CreateSession export missing.".to_string())?;
    let destroy_sess = nv
        .resolve::<NvDrsDestroySessionFn>(0xDAD9_CFF8)
        .ok_or_else(|| "NVAPI DRS_DestroySession export missing.".to_string())?;
    let load_settings = nv
        .resolve::<NvDrsLoadSettingsFn>(0x375D_BD6B)
        .ok_or_else(|| "NVAPI DRS_LoadSettings export missing.".to_string())?;
    let get_base = nv
        .resolve::<NvDrsGetBaseProfileFn>(0xDA84_66A0)
        .ok_or_else(|| "NVAPI DRS_GetBaseProfile export missing.".to_string())?;
    let get_setting = nv
        .resolve::<NvDrsGetSettingFn>(0x73BF_8338)
        .ok_or_else(|| "NVAPI DRS_GetSetting export missing.".to_string())?;

    // SAFETY: Validated NVAPI handles and 12,320-byte aligned `NVDRS_SETTING` buffer.
    unsafe {
        let rc = init();
        if rc != 0 {
            return Err(format!("NvAPI_Initialize failed ({rc})."));
        }
        let mut h_session: *mut c_void = null_mut();
        let rc = create_sess(&mut h_session);
        if rc != 0 || h_session.is_null() {
            return Err(format!("NvAPI_DRS_CreateSession failed ({rc})."));
        }
        let session = NvDrsSession {
            handle: h_session,
            destroy: destroy_sess,
        };
        let rc = load_settings(session.handle);
        if rc != 0 {
            return Err(format!("NvAPI_DRS_LoadSettings failed ({rc})."));
        }
        let mut h_base: *mut c_void = null_mut();
        let rc = get_base(session.handle, &mut h_base);
        if rc != 0 || h_base.is_null() {
            return Err(format!("NvAPI_DRS_GetBaseProfile failed ({rc})."));
        }
        let mut buf = vec![0u32; NVDRS_SETTING_WORDS];
        buf[0] = NVDRS_SETTING_VER1;
        let rc = get_setting(session.handle, h_base, setting_id, buf.as_mut_ptr());
        if rc == NVAPI_SETTING_NOT_FOUND {
            return Ok(None);
        }
        if rc != 0 {
            return Err(format!("NvAPI_DRS_GetSetting failed ({rc})."));
        }
        Ok(Some(buf[NVDRS_OFF_CURRENT_VAL]))
    }
}

/// Writes or restores (`None` = Driver Default) a single NVIDIA Global Base Profile DRS DWORD.
pub fn nvapi_set_dword_native(setting_id: u32, value: Option<u32>) -> Result<(), String> {
    let nv = NvApiLib::load().ok_or_else(|| "nvapi64.dll is not available.".to_string())?;
    let init = nv
        .resolve::<NvInitFn>(0x0150_E828)
        .ok_or_else(|| "NVAPI Initialize export missing.".to_string())?;
    let create_sess = nv
        .resolve::<NvDrsCreateSessionFn>(0x0694_D52E)
        .ok_or_else(|| "NVAPI DRS_CreateSession export missing.".to_string())?;
    let destroy_sess = nv
        .resolve::<NvDrsDestroySessionFn>(0xDAD9_CFF8)
        .ok_or_else(|| "NVAPI DRS_DestroySession export missing.".to_string())?;
    let load_settings = nv
        .resolve::<NvDrsLoadSettingsFn>(0x375D_BD6B)
        .ok_or_else(|| "NVAPI DRS_LoadSettings export missing.".to_string())?;
    let save_settings = nv
        .resolve::<NvDrsSaveSettingsFn>(0xFCBC_7E14)
        .ok_or_else(|| "NVAPI DRS_SaveSettings export missing.".to_string())?;
    let get_base = nv
        .resolve::<NvDrsGetBaseProfileFn>(0xDA84_66A0)
        .ok_or_else(|| "NVAPI DRS_GetBaseProfile export missing.".to_string())?;
    let set_setting = nv
        .resolve::<NvDrsSetSettingFn>(0x577D_D202)
        .ok_or_else(|| "NVAPI DRS_SetSetting export missing.".to_string())?;
    let restore_default = nv
        .resolve::<NvDrsRestoreDefaultFn>(0x53F0_381E)
        .ok_or_else(|| "NVAPI DRS_RestoreProfileDefaultSetting export missing.".to_string())?;

    // SAFETY: Validated NVAPI handles and 12,320-byte aligned `NVDRS_SETTING` buffer.
    unsafe {
        let rc = init();
        if rc != 0 {
            return Err(format!("NvAPI_Initialize failed ({rc})."));
        }
        let mut h_session: *mut c_void = null_mut();
        let rc = create_sess(&mut h_session);
        if rc != 0 || h_session.is_null() {
            return Err(format!("NvAPI_DRS_CreateSession failed ({rc})."));
        }
        let session = NvDrsSession {
            handle: h_session,
            destroy: destroy_sess,
        };
        let rc = load_settings(session.handle);
        if rc != 0 {
            return Err(format!("NvAPI_DRS_LoadSettings failed ({rc})."));
        }
        let mut h_base: *mut c_void = null_mut();
        let rc = get_base(session.handle, &mut h_base);
        if rc != 0 || h_base.is_null() {
            return Err(format!("NvAPI_DRS_GetBaseProfile failed ({rc})."));
        }

        match value {
            Some(v) => {
                let mut buf = vec![0u32; NVDRS_SETTING_WORDS];
                buf[0] = NVDRS_SETTING_VER1;
                buf[NVDRS_OFF_SETTING_ID] = setting_id;
                buf[NVDRS_OFF_SETTING_TYPE] = 0; // NVDRS_DWORD_TYPE
                buf[NVDRS_OFF_CURRENT_VAL] = v;
                let rc = set_setting(session.handle, h_base, buf.as_mut_ptr());
                if rc != 0 {
                    return Err(format!("NvAPI_DRS_SetSetting failed ({rc})."));
                }
            }
            None => {
                let rc = restore_default(session.handle, h_base, setting_id);
                if rc != 0 && rc != NVAPI_SETTING_NOT_FOUND {
                    return Err(format!(
                        "NvAPI_DRS_RestoreProfileDefaultSetting failed ({rc})."
                    ));
                }
            }
        }

        let rc = save_settings(session.handle);
        if rc != 0 {
            return Err(format!("NvAPI_DRS_SaveSettings failed ({rc})."));
        }
        Ok(())
    }
}

/// Extracts an embedded icon from a `.exe`, `.dll`, or `.ico` file natively via Win32
/// (`LoadImageW` / `PrivateExtractIconsW` + `GetIconInfo` + `GetDIBits`) and returns
/// `(width, height, rgba8_bytes)`. Guarantees full GDI handle cleanup.
pub fn extract_icon_rgba_from_file(
    file_path: &str,
    icon_index: i32,
    size: u32,
) -> Option<(u32, u32, Vec<u8>)> {
    let trimmed = file_path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let wide = to_wide_null(trimmed);
    let target_size = size.clamp(16, 128) as i32;

    // SAFETY: Standard Win32 icon extraction with immediate RAII-like cleanup of HICON/HBITMAP/HDC.
    unsafe {
        let mut hicon: HICON = null_mut();
        let lower = trimmed.to_ascii_lowercase();
        let has_ico_magic = std::fs::File::open(trimmed)
            .and_then(|mut f| {
                use std::io::Read;
                let mut hdr = [0u8; 4];
                f.read_exact(&mut hdr).map(|()| hdr == [0, 0, 1, 0])
            })
            .unwrap_or(false);

        if lower.ends_with(".ico") || has_ico_magic {
            let loaded = LoadImageW(
                null_mut(),
                wide.as_ptr(),
                IMAGE_ICON,
                target_size,
                target_size,
                LR_LOADFROMFILE,
            );
            if !loaded.is_null() {
                hicon = loaded as HICON;
            }
        }

        if hicon.is_null() {
            let mut icon_id: u32 = 0;
            let count = PrivateExtractIconsW(
                wide.as_ptr(),
                icon_index,
                target_size,
                target_size,
                &mut hicon,
                &mut icon_id,
                1,
                0,
            );
            if count == 0 || count == u32::MAX || hicon.is_null() {
                // Retry index 0 if a non-zero resource index failed
                if icon_index != 0 {
                    let count0 = PrivateExtractIconsW(
                        wide.as_ptr(),
                        0,
                        target_size,
                        target_size,
                        &mut hicon,
                        &mut icon_id,
                        1,
                        0,
                    );
                    if count0 == 0 || count0 == u32::MAX || hicon.is_null() {
                        return None;
                    }
                } else {
                    return None;
                }
            }
        }

        let mut icon_info: ICONINFO = zeroed();
        let got_info = GetIconInfo(hicon, &mut icon_info) != 0;
        let _ = DestroyIcon(hicon);
        if !got_info {
            return None;
        }

        let hbm_color = icon_info.hbmColor;
        let hbm_mask = icon_info.hbmMask;

        let result = if !hbm_color.is_null() {
            extract_bitmap_rgba(hbm_color, hbm_mask)
        } else {
            None
        };

        if !hbm_color.is_null() {
            let _ = DeleteObject(hbm_color);
        }
        if !hbm_mask.is_null() {
            let _ = DeleteObject(hbm_mask);
        }

        result
    }
}

unsafe fn extract_bitmap_rgba(
    hbm_color: *mut c_void,
    hbm_mask: *mut c_void,
) -> Option<(u32, u32, Vec<u8>)> {
    let mut bmp: BITMAP = zeroed();
    if GetObjectW(
        hbm_color,
        size_of::<BITMAP>() as i32,
        (&mut bmp as *mut BITMAP).cast::<c_void>(),
    ) == 0
    {
        return None;
    }

    let w = u32::try_from(bmp.bmWidth).ok()?;
    let h = bmp.bmHeight.unsigned_abs();
    if w == 0 || h == 0 || w > 256 || h > 256 {
        return None;
    }

    let pixel_count = (w as usize).checked_mul(h as usize)?;
    let byte_len = pixel_count.checked_mul(4)?;
    let mut pixels = vec![0u8; byte_len];

    let hdc = GetDC(null_mut());
    if hdc.is_null() {
        return None;
    }

    let mut bmi: BITMAPINFO = zeroed();
    bmi.bmiHeader = BITMAPINFOHEADER {
        biSize: size_of::<BITMAPINFOHEADER>() as u32,
        biWidth: w as i32,
        biHeight: -(h as i32), // top-down DIB
        biPlanes: 1,
        biBitCount: 32,
        biCompression: BI_RGB,
        biSizeImage: 0,
        biXPelsPerMeter: 0,
        biYPelsPerMeter: 0,
        biClrUsed: 0,
        biClrImportant: 0,
    };

    let scanlines = GetDIBits(
        hdc,
        hbm_color,
        0,
        h,
        pixels.as_mut_ptr().cast::<c_void>(),
        &mut bmi,
        DIB_RGB_COLORS,
    );

    if scanlines == 0 {
        let _ = ReleaseDC(null_mut(), hdc);
        return None;
    }

    // Legacy 24-bit/8-bit icons leave all alpha bytes as 0; reconstruct alpha from hbmMask
    let has_alpha = pixels.as_chunks::<4>().0.iter().any(|px| px[3] != 0);
    if !has_alpha {
        if !hbm_mask.is_null() {
            let mut mask = vec![0u8; byte_len];
            let mask_lines = GetDIBits(
                hdc,
                hbm_mask,
                0,
                h,
                mask.as_mut_ptr().cast::<c_void>(),
                &mut bmi,
                DIB_RGB_COLORS,
            );
            if mask_lines > 0 {
                for (px, m) in pixels
                    .as_chunks_mut::<4>()
                    .0
                    .iter_mut()
                    .zip(mask.as_chunks::<4>().0.iter())
                {
                    // In Win32 AND mask, black (0) = opaque, white (255) = transparent
                    px[3] = if m[0] == 0 { 255 } else { 0 };
                }
            } else {
                for px in pixels.as_chunks_mut::<4>().0 {
                    px[3] = 255;
                }
            }
        } else {
            for px in pixels.as_chunks_mut::<4>().0 {
                px[3] = 255;
            }
        }
    }

    let _ = ReleaseDC(null_mut(), hdc);

    // Reject completely transparent/empty icons
    if !pixels.as_chunks::<4>().0.iter().any(|px| px[3] > 0) {
        return None;
    }

    // Convert BGRA -> RGBA in place
    for px in pixels.as_chunks_mut::<4>().0 {
        px.swap(0, 2);
    }

    Some((w, h, pixels))
}

/// Launches a Win32/MSI uninstaller inside a Win32 Job Object and waits until the ENTIRE
/// spawned process tree (e.g. Visual Studio Installer's `setup.exe` -> `vs_installer.exe`,
/// Inno Setup's `%TEMP%\_iu14D2N.tmp`, or NSIS child processes) finishes, while ignoring
/// any feedback web browser tabs opened at the end of uninstallation.
pub fn run_uninstaller_and_wait_tree_native<F>(
    exe: &str,
    raw_args: &str,
    is_still_registered: F,
) -> Result<i32, String>
where
    F: Fn() -> bool,
{
    let cmd_line = build_win32_command_line(exe, raw_args);
    let mut cmd_wide = to_wide_null(&cmd_line);

    // SAFETY: Standard Win32 CreateJobObjectW + CreateProcessW (normal flags, zero
    // CREATE_SUSPENDED/ResumeThread anti-heuristic) + AssignProcessToJobObject +
    // WaitForSingleObject lifecycle with full handle cleanup.
    unsafe {
        let job: HANDLE = CreateJobObjectW(null(), null());

        let mut si: STARTUPINFOW = zeroed();
        si.cb = size_of::<STARTUPINFOW>() as u32;
        let mut pi: PROCESS_INFORMATION = zeroed();

        let ok = CreateProcessW(
            null(),
            cmd_wide.as_mut_ptr(),
            null(),
            null(),
            0,
            0,
            null(),
            null(),
            &si,
            &mut pi,
        );

        if ok == 0 {
            if !job.is_null() {
                let _ = CloseHandle(job);
            }
            return Err(format!(
                "Failed to launch uninstaller '{exe}' (Win32 error)."
            ));
        }

        let job_assigned = !job.is_null() && AssignProcessToJobObject(job, pi.hProcess) != 0;
        let _ = CloseHandle(pi.hThread);

        // 1. Wait for the primary uninstaller process to exit
        let _ = WaitForSingleObject(pi.hProcess, INFINITE);
        let mut exit_code: u32 = 0;
        let _ = GetExitCodeProcess(pi.hProcess, &mut exit_code);
        let _ = CloseHandle(pi.hProcess);

        // 2. Wait for all non-browser child/grandchild processes inside the Job Object
        //    (e.g. `vs_installer.exe`, Inno Setup / NSIS temp helpers, MSI workers).
        if job_assigned {
            let max_wait = std::time::Duration::from_secs(20 * 60);
            let poll_started = std::time::Instant::now();
            let mut unregistered_since: Option<std::time::Instant> = None;

            loop {
                let active_pids = query_job_active_pids(job);
                let non_browser_alive = active_pids
                    .iter()
                    .any(|&pid| !is_ignored_survey_or_shell_process(pid));

                if !non_browser_alive {
                    break;
                }

                // Once the program has vanished from Windows Registry, give any lingering
                // helper children a brief 700ms settle window to flush disk deletes, then proceed.
                if !is_still_registered() {
                    let since = unregistered_since.get_or_insert_with(std::time::Instant::now);
                    if since.elapsed() >= std::time::Duration::from_millis(700) {
                        break;
                    }
                }

                if poll_started.elapsed() >= max_wait {
                    break;
                }

                std::thread::sleep(std::time::Duration::from_millis(120));
            }
        }

        if !job.is_null() {
            // Do NOT terminate job processes on close so any opened browser tabs stay alive
            let _ = CloseHandle(job);
        }

        Ok(exit_code as i32)
    }
}

fn build_win32_command_line(exe: &str, raw_args: &str) -> String {
    let trimmed_exe = exe.trim().trim_matches('"');
    let quoted_exe = if trimmed_exe.contains(' ') {
        format!("\"{trimmed_exe}\"")
    } else {
        trimmed_exe.to_string()
    };
    let args = raw_args.trim();
    if args.is_empty() {
        quoted_exe
    } else {
        format!("{quoted_exe} {args}")
    }
}

unsafe fn query_job_active_pids(job: HANDLE) -> Vec<u32> {
    // Buffer holds header + up to 64 PIDs
    let buf_size = size_of::<JOBOBJECT_BASIC_PROCESS_ID_LIST>() + 64 * size_of::<usize>();
    let mut raw_buf = vec![0u8; buf_size];
    let mut returned: u32 = 0;

    let ok = QueryInformationJobObject(
        job,
        JobObjectBasicProcessIdList,
        raw_buf.as_mut_ptr().cast::<c_void>(),
        buf_size as u32,
        &mut returned,
    );
    if ok == 0 {
        return Vec::new();
    }

    let list_ptr = raw_buf.as_ptr().cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>();
    let count = (*list_ptr).NumberOfProcessIdsInList as usize;
    if count == 0 {
        return Vec::new();
    }

    let first_pid_ptr = std::ptr::addr_of!((*list_ptr).ProcessIdList) as *const usize;
    let safe_count = count.min(64);
    let mut pids = Vec::with_capacity(safe_count);
    for i in 0..safe_count {
        let pid = *first_pid_ptr.add(i);
        if pid != 0 {
            pids.push(pid as u32);
        }
    }
    pids
}

unsafe fn is_ignored_survey_or_shell_process(pid: u32) -> bool {
    const IGNORED_EXES: &[&str] = &[
        "chrome.exe",
        "msedge.exe",
        "firefox.exe",
        "zen.exe",
        "brave.exe",
        "opera.exe",
        "vivaldi.exe",
        "arc.exe",
        "iexplore.exe",
        "explorer.exe",
        "conhost.exe",
    ];

    let hproc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
    if hproc.is_null() {
        return false;
    }

    let mut buf = vec![0u16; 512];
    let mut len: u32 = buf.len() as u32;
    let ok = QueryFullProcessImageNameW(hproc, 0, buf.as_mut_ptr(), &mut len);
    let _ = CloseHandle(hproc);

    if ok == 0 || len == 0 {
        return false;
    }
    let full = String::from_utf16_lossy(&buf[..len as usize]).to_ascii_lowercase();
    let exe_name = full.rsplit('\\').next().unwrap_or(&full);
    IGNORED_EXES.contains(&exe_name)
}

/// Resolves a Windows MRT indirect resource string (e.g.
/// `@{Microsoft.Windows.Photos_... ? ms-resource://.../AppStoreName}`) via `shlwapi.dll!SHLoadIndirectString`.
pub fn resolve_indirect_string_native(spec: &str) -> Option<String> {
    if spec.is_empty() {
        return None;
    }

    type ShLoadIndirectStringFn = unsafe extern "system" fn(
        psz_source: *const u16,
        psz_out_buf: *mut u16,
        cch_out_buf: u32,
        ppv_reserved: *mut *mut c_void,
    ) -> i32;

    let dll_w = to_wide_null("shlwapi.dll");
    let spec_w = to_wide_null(spec);

    unsafe {
        let hmod: HMODULE = LoadLibraryW(dll_w.as_ptr());
        if hmod.is_null() {
            return None;
        }
        let proc = GetProcAddress(hmod, c"SHLoadIndirectString".as_ptr().cast::<u8>());
        let resolved = if let Some(raw_fn) = proc {
            let func: ShLoadIndirectStringFn = std::mem::transmute(raw_fn);
            let mut out_buf = vec![0u16; 512];
            let hr = func(
                spec_w.as_ptr(),
                out_buf.as_mut_ptr(),
                out_buf.len() as u32,
                null_mut(),
            );
            if hr >= 0 {
                let end = out_buf
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(out_buf.len());
                let text = String::from_utf16_lossy(&out_buf[..end]).trim().to_string();
                if text.is_empty() || text.starts_with("@{") || text.starts_with("ms-resource:") {
                    None
                } else {
                    Some(text)
                }
            } else {
                None
            }
        } else {
            None
        };
        let _ = FreeLibrary(hmod);
        resolved
    }
}

/// Official NTFS volume geometry returned by `FSCTL_GET_NTFS_VOLUME_DATA`.
#[derive(Debug, Clone, Copy)]
pub struct NativeNtfsVolumeData {
    pub bytes_per_sector: u32,
    pub bytes_per_cluster: u32,
    pub bytes_per_file_record: u32,
    pub mft_valid_data_length: u64,
    pub mft_start_lcn: u64,
}

#[repr(C)]
struct NtfsVolumeDataBuffer {
    volume_serial_number: i64,
    number_sectors: i64,
    total_clusters: i64,
    free_clusters: i64,
    total_reserved: i64,
    bytes_per_sector: u32,
    bytes_per_cluster: u32,
    bytes_per_file_record_segment: u32,
    clusters_per_file_record_segment: u32,
    mft_valid_data_length: i64,
    mft_start_lcn: i64,
    mft2_start_lcn: i64,
    mft_zone_start: i64,
    mft_zone_end: i64,
}

/// Read-only raw volume reader (`\\.\X:`) used exclusively to read the NTFS `$MFT` sequentially
/// for WizTree-class (< 2s) storage analysis. Closes the handle cleanly on `Drop`.
pub struct NativeNtfsVolumeReader {
    handle: HANDLE,
    pub volume_data: NativeNtfsVolumeData,
}

impl NativeNtfsVolumeReader {
    /// Opens an NTFS drive letter (e.g. `'C'`) strictly read-only and queries its `$MFT` geometry.
    pub fn open(drive_letter: char) -> Result<Self, String> {
        const FSCTL_GET_NTFS_VOLUME_DATA: u32 = 0x0009_0064;

        let letter = drive_letter.to_ascii_uppercase();
        if !letter.is_ascii_alphabetic() {
            return Err("Invalid drive letter".to_string());
        }
        let device_path = format!(r"\\.\{letter}:");
        let wide = to_wide_null(&device_path);

        // SAFETY: Null-terminated device path, strictly read-only shared access.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_SEQUENTIAL_SCAN,
                null_mut(),
            )
        };

        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(format!(
                "Could not open raw volume {device_path} (requires Administrator / NTFS)"
            ));
        }

        let mut buf: NtfsVolumeDataBuffer = unsafe { zeroed() };
        let mut bytes_returned: u32 = 0;

        // SAFETY: Valid volume handle and properly sized `NtfsVolumeDataBuffer` (96 bytes).
        let ok = unsafe {
            DeviceIoControl(
                handle,
                FSCTL_GET_NTFS_VOLUME_DATA,
                null(),
                0,
                (&mut buf as *mut NtfsVolumeDataBuffer).cast::<c_void>(),
                size_of::<NtfsVolumeDataBuffer>() as u32,
                &mut bytes_returned,
                null_mut(),
            )
        };

        if ok == 0
            || buf.bytes_per_sector == 0
            || buf.bytes_per_cluster == 0
            || buf.bytes_per_file_record_segment < 512
            || buf.mft_start_lcn <= 0
            || buf.mft_valid_data_length <= 0
        {
            unsafe {
                let _ = CloseHandle(handle);
            }
            return Err("FSCTL_GET_NTFS_VOLUME_DATA failed (not an NTFS volume)".to_string());
        }

        Ok(Self {
            handle,
            volume_data: NativeNtfsVolumeData {
                bytes_per_sector: buf.bytes_per_sector,
                bytes_per_cluster: buf.bytes_per_cluster,
                bytes_per_file_record: buf.bytes_per_file_record_segment,
                mft_valid_data_length: buf.mft_valid_data_length as u64,
                mft_start_lcn: buf.mft_start_lcn as u64,
            },
        })
    }

    /// Reads sector-aligned bytes at `byte_offset` into `dst`, returning the number of bytes read.
    pub fn read_at(&self, byte_offset: u64, dst: &mut [u8]) -> Result<usize, String> {
        if dst.is_empty() {
            return Ok(0);
        }
        let Ok(offset_i64) = i64::try_from(byte_offset) else {
            return Err("Volume byte offset overflow".to_string());
        };
        let mut new_pos: i64 = 0;
        // SAFETY: Valid handle from `Self::open`.
        let seek_ok =
            unsafe { SetFilePointerEx(self.handle, offset_i64, &mut new_pos, FILE_BEGIN) };
        if seek_ok == 0 {
            return Err("SetFilePointerEx failed on NTFS volume".to_string());
        }

        let mut total_read = 0usize;
        while total_read < dst.len() {
            let chunk_len = (dst.len() - total_read).min(u32::MAX as usize) as u32;
            let mut got: u32 = 0;
            // SAFETY: Valid slice buffer within `dst` bounds.
            let ok = unsafe {
                ReadFile(
                    self.handle,
                    dst[total_read..].as_mut_ptr(),
                    chunk_len,
                    &mut got,
                    null_mut(),
                )
            };
            if ok == 0 {
                return Err("ReadFile failed on NTFS volume".to_string());
            }
            if got == 0 {
                break;
            }
            total_read += got as usize;
        }

        Ok(total_read)
    }
}

impl Drop for NativeNtfsVolumeReader {
    fn drop(&mut self) {
        if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
            // SAFETY: Owned handle opened in `Self::open`.
            unsafe {
                let _ = CloseHandle(self.handle);
            }
        }
    }
}

/// Extracts the authentic Windows Explorer shell icon for a file extension (e.g. `"file.zip"`,
/// `"file.mp4"`, `"file.pdf"`, `"file.jar"`) or a concrete file path (`.exe`, `.ico`, `.lnk`)
/// via `SHGetFileInfoW` (`SHGFI_ICON | SHGFI_LARGEICON`) and returns 32-bit RGBA pixels.
pub fn extract_shell_file_icon_rgba(
    spec: &str,
    use_file_attributes: bool,
) -> Option<(u32, u32, Vec<u8>)> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return None;
    }

    if !use_file_attributes {
        if let Some(rgba) = extract_icon_rgba_from_file(trimmed, 0, 32) {
            return Some(rgba);
        }
    }

    let wide = to_wide_null(trimmed);
    let mut flags = SHGFI_ICON | SHGFI_LARGEICON;
    let file_attrs = if use_file_attributes {
        flags |= SHGFI_USEFILEATTRIBUTES;
        FILE_ATTRIBUTE_NORMAL
    } else {
        0
    };

    // SAFETY: Standard Win32 STA COM + `SHGetFileInfoW` + `GetIconInfo` + `DestroyIcon` + `DeleteObject` lifecycle.
    unsafe {
        use windows::Win32::System::Com::{
            CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED,
        };
        struct StaGuard(bool);
        impl Drop for StaGuard {
            fn drop(&mut self) {
                if self.0 {
                    unsafe { CoUninitialize() };
                }
            }
        }
        let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let _sta = StaGuard(hr.is_ok());

        let mut shfi: SHFILEINFOW = zeroed();
        let res = SHGetFileInfoW(
            wide.as_ptr(),
            file_attrs,
            &mut shfi,
            size_of::<SHFILEINFOW>() as u32,
            flags,
        );
        if res == 0 || shfi.hIcon.is_null() {
            return None;
        }

        let mut icon_info: ICONINFO = zeroed();
        let got_info = GetIconInfo(shfi.hIcon, &mut icon_info) != 0;
        let _ = DestroyIcon(shfi.hIcon);
        if !got_info {
            return None;
        }

        let hbm_color = icon_info.hbmColor;
        let hbm_mask = icon_info.hbmMask;

        let result = if !hbm_color.is_null() {
            extract_bitmap_rgba(hbm_color, hbm_mask)
        } else {
            None
        };

        if !hbm_color.is_null() {
            let _ = DeleteObject(hbm_color);
        }
        if !hbm_mask.is_null() {
            let _ = DeleteObject(hbm_mask);
        }

        result
    }
}

/// Raw third-party scheduled task snapshot returned by official Windows COM Task Scheduler 2.0.
#[derive(Debug, Clone)]
pub struct NativeScheduledTask {
    pub task_path: String,
    pub task_name: String,
    pub enabled: bool,
    pub author: Option<String>,
    pub description: Option<String>,
    pub command: String,
    pub arguments: Option<String>,
    pub triggers: Vec<String>,
}

fn should_skip_os_task_folder(folder_path: &str) -> bool {
    let lower = folder_path.trim().to_ascii_lowercase();
    lower == r"\microsoft\windows"
        || lower.starts_with(r"\microsoft\windows\")
        || lower == r"\microsoft\xblgamesave"
        || lower.starts_with(r"\microsoft\xblgamesave\")
        || lower == r"\microsoft\windows defender"
        || lower.starts_with(r"\microsoft\windows defender\")
        || lower == r"\softlanding"
        || lower.starts_with(r"\softlanding\")
        || lower == r"\wpd"
        || lower.starts_with(r"\wpd\")
}

fn should_skip_os_root_task(task_path: &str) -> bool {
    let lower = task_path.trim().to_ascii_lowercase();
    lower == r"\createexplorershellunelevatedtask"
        || lower.starts_with(r"\microsoft\windows\")
        || lower.starts_with(r"\softlanding\")
}

/// Enumerates all non-OS third-party Scheduled Tasks natively via Windows COM Task Scheduler 2.0
/// (`ITaskService` / `ITaskFolder` / `IRegisteredTask`) — zero `schtasks.exe`, zero PowerShell.
pub fn enumerate_scheduled_tasks_native() -> Vec<NativeScheduledTask> {
    use windows::core::{Interface, BSTR};
    use windows::Win32::Foundation::VARIANT_TRUE;
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
        COINIT_APARTMENTTHREADED,
    };
    use windows::Win32::System::TaskScheduler::{
        IExecAction, ITaskFolder, ITaskService, TaskScheduler, TASK_ACTION_EXEC, TASK_ACTION_TYPE,
        TASK_ENUM_HIDDEN, TASK_TRIGGER_BOOT, TASK_TRIGGER_DAILY, TASK_TRIGGER_EVENT,
        TASK_TRIGGER_IDLE, TASK_TRIGGER_LOGON, TASK_TRIGGER_MONTHLY, TASK_TRIGGER_MONTHLYDOW,
        TASK_TRIGGER_REGISTRATION, TASK_TRIGGER_SESSION_STATE_CHANGE, TASK_TRIGGER_TIME,
        TASK_TRIGGER_TYPE2, TASK_TRIGGER_WEEKLY,
    };
    use windows::Win32::System::Variant::VARIANT;

    struct ComGuard(bool);
    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.0 {
                unsafe { CoUninitialize() };
            }
        }
    }

    fn walk_folder(folder: &ITaskFolder, out: &mut Vec<NativeScheduledTask>) {
        let Ok(folder_path_bstr) = (unsafe { folder.Path() }) else {
            return;
        };
        let folder_path = folder_path_bstr.to_string();
        if should_skip_os_task_folder(&folder_path) {
            return;
        }

        if let Ok(tasks) = unsafe { folder.GetTasks(TASK_ENUM_HIDDEN.0) } {
            let count = unsafe { tasks.Count() }.unwrap_or(0);
            for i in 1..=count {
                let idx = VARIANT::from(i);
                let Ok(task) = (unsafe { tasks.get_Item(&idx) }) else {
                    continue;
                };
                let Ok(path_bstr) = (unsafe { task.Path() }) else {
                    continue;
                };
                let task_path = path_bstr.to_string();
                if should_skip_os_root_task(&task_path) {
                    continue;
                }
                let task_name = unsafe { task.Name() }
                    .map(|b| b.to_string())
                    .unwrap_or_else(|_| task_path.clone());
                let enabled = unsafe { task.Enabled() }
                    .map(|v| v == VARIANT_TRUE)
                    .unwrap_or(false);

                let mut author = None;
                let mut description = None;
                let mut command = String::new();
                let mut arguments = None;
                let mut triggers = Vec::new();

                if let Ok(def) = unsafe { task.Definition() } {
                    if let Ok(reg) = unsafe { def.RegistrationInfo() } {
                        let mut a = BSTR::new();
                        if unsafe { reg.Author(&mut a) }.is_ok() {
                            let s = a.to_string();
                            let trimmed = s.trim();
                            if !trimmed.is_empty() && !trimmed.starts_with("$(") {
                                author = Some(trimmed.to_string());
                            }
                        }
                        let mut d = BSTR::new();
                        if unsafe { reg.Description(&mut d) }.is_ok() {
                            let s = d.to_string();
                            let trimmed = s.trim();
                            if !trimmed.is_empty() && !trimmed.starts_with("$(") {
                                description = Some(trimmed.to_string());
                            }
                        }
                    }

                    if let Ok(actions) = unsafe { def.Actions() } {
                        let mut acount: i32 = 0;
                        let _ = unsafe { actions.Count(&mut acount) };
                        for ai in 1..=acount {
                            if let Ok(action) = unsafe { actions.get_Item(ai) } {
                                let mut atype = TASK_ACTION_TYPE(0);
                                if unsafe { action.Type(&mut atype) }.is_ok()
                                    && atype == TASK_ACTION_EXEC
                                {
                                    if let Ok(exec) = action.cast::<IExecAction>() {
                                        let mut p = BSTR::new();
                                        if unsafe { exec.Path(&mut p) }.is_ok() {
                                            command = p.to_string().trim().to_string();
                                        }
                                        let mut args = BSTR::new();
                                        if unsafe { exec.Arguments(&mut args) }.is_ok() {
                                            let a = args.to_string();
                                            let trimmed = a.trim();
                                            if !trimmed.is_empty() {
                                                arguments = Some(trimmed.to_string());
                                            }
                                        }
                                        if !command.is_empty() {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if let Ok(trig_col) = unsafe { def.Triggers() } {
                        let mut tcount: i32 = 0;
                        let _ = unsafe { trig_col.Count(&mut tcount) };
                        for ti in 1..=tcount {
                            if let Ok(trig) = unsafe { trig_col.get_Item(ti) } {
                                let mut ttype = TASK_TRIGGER_TYPE2(0);
                                if unsafe { trig.Type(&mut ttype) }.is_ok() {
                                    let label = match ttype {
                                        TASK_TRIGGER_BOOT => "At startup",
                                        TASK_TRIGGER_LOGON => "At logon",
                                        TASK_TRIGGER_DAILY => "Daily",
                                        TASK_TRIGGER_WEEKLY => "Weekly",
                                        TASK_TRIGGER_MONTHLY | TASK_TRIGGER_MONTHLYDOW => "Monthly",
                                        TASK_TRIGGER_TIME => "Scheduled",
                                        TASK_TRIGGER_IDLE => "When idle",
                                        TASK_TRIGGER_EVENT => "On event",
                                        TASK_TRIGGER_SESSION_STATE_CHANGE => "On session change",
                                        TASK_TRIGGER_REGISTRATION => "On registration",
                                        _ => "Scheduled",
                                    };
                                    if !triggers.iter().any(|existing| existing == label) {
                                        triggers.push(label.to_string());
                                    }
                                }
                            }
                        }
                    }
                }

                if command.is_empty() {
                    continue;
                }

                out.push(NativeScheduledTask {
                    task_path,
                    task_name,
                    enabled,
                    author,
                    description,
                    command,
                    arguments,
                    triggers,
                });
            }
        }

        if let Ok(subfolders) = unsafe { folder.GetFolders(0) } {
            let scount = unsafe { subfolders.Count() }.unwrap_or(0);
            for si in 1..=scount {
                let idx = VARIANT::from(si);
                if let Ok(sub) = unsafe { subfolders.get_Item(&idx) } {
                    walk_folder(&sub, out);
                }
            }
        }
    }

    // SAFETY: Standard Win32 COM Task Scheduler 2.0 read-only enumeration with scoped `CoUninitialize`.
    unsafe {
        let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let _guard = ComGuard(hr.is_ok());

        let Ok(service): Result<ITaskService, _> =
            CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)
        else {
            return Vec::new();
        };
        let empty = VARIANT::default();
        if service.Connect(&empty, &empty, &empty, &empty).is_err() {
            return Vec::new();
        }
        let Ok(root) = service.GetFolder(&BSTR::from("\\")) else {
            return Vec::new();
        };

        let mut results = Vec::new();
        walk_folder(&root, &mut results);
        results
    }
}

/// Enables or disables a Windows Scheduled Task natively via COM `IRegisteredTask::SetEnabled`.
/// 100% reversible and requires Administrator privileges (already active in GhostSweep).
pub fn set_scheduled_task_enabled_native(task_path: &str, enabled: bool) -> Result<(), String> {
    use windows::core::BSTR;
    use windows::Win32::Foundation::{VARIANT_FALSE, VARIANT_TRUE};
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
        COINIT_APARTMENTTHREADED,
    };
    use windows::Win32::System::TaskScheduler::{ITaskService, TaskScheduler};
    use windows::Win32::System::Variant::VARIANT;

    let normalized = task_path.trim();
    if !normalized.starts_with('\\') || normalized.len() < 2 {
        return Err("Invalid scheduled task path".to_string());
    }
    if should_skip_os_root_task(normalized) || should_skip_os_task_folder(normalized) {
        return Err("Refusing to modify protected Windows system task".to_string());
    }

    let (folder_part, name_part) = match normalized.rfind('\\') {
        Some(0) => ("\\", &normalized[1..]),
        Some(idx) => (&normalized[..idx], &normalized[idx + 1..]),
        None => return Err("Malformed scheduled task path".to_string()),
    };
    if name_part.is_empty() {
        return Err("Empty scheduled task name".to_string());
    }

    struct ComGuard(bool);
    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.0 {
                unsafe { CoUninitialize() };
            }
        }
    }

    // SAFETY: Official COM `ITaskService::GetFolder` + `GetTask` + `SetEnabled` lifecycle.
    unsafe {
        let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let _guard = ComGuard(hr.is_ok());

        let service: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)
            .map_err(|e| format!("Could not connect to Task Scheduler COM service: {e}"))?;
        let empty = VARIANT::default();
        service
            .Connect(&empty, &empty, &empty, &empty)
            .map_err(|e| format!("Task Scheduler Connect failed: {e}"))?;
        let folder = service
            .GetFolder(&BSTR::from(folder_part))
            .map_err(|e| format!("Task folder '{folder_part}' not found: {e}"))?;
        let task = folder
            .GetTask(&BSTR::from(name_part))
            .map_err(|e| format!("Scheduled task '{name_part}' not found: {e}"))?;
        task.SetEnabled(if enabled { VARIANT_TRUE } else { VARIANT_FALSE })
            .map_err(|e| format!("Could not update scheduled task state: {e}"))?;
        Ok(())
    }
}

/// Queries a Windows Event Log channel (`"System"`, `"Application"`, etc.) in reverse
/// chronological order (newest first) using an XPath filter via native `wevtapi.dll`
/// (`EvtQuery` / `EvtNext` / `EvtRender`), returning raw event XML strings.
///
/// 100% read-only native Win32 API — zero `powershell.exe`, zero `wevtutil.exe`.
pub fn query_event_log_xml_native(channel: &str, xpath: &str, max_events: usize) -> Vec<String> {
    if channel.trim().is_empty() || xpath.trim().is_empty() || max_events == 0 {
        return Vec::new();
    }

    let channel_w = to_wide_null(channel);
    let xpath_w = to_wide_null(xpath);
    let flags = EvtQueryChannelPath | EvtQueryReverseDirection;

    // SAFETY: Standard Win32 `EvtQuery` + `EvtNext` + `EvtRender` + `EvtClose` lifecycle.
    unsafe {
        let query: EVT_HANDLE = EvtQuery(0, channel_w.as_ptr(), xpath_w.as_ptr(), flags);
        if query == 0 {
            return Vec::new();
        }

        let mut results = Vec::with_capacity(max_events.min(128));
        let mut batch: [EVT_HANDLE; 32] = [0; 32];
        let mut xml_buf: Vec<u16> = vec![0u16; 8192];

        while results.len() < max_events {
            let want = (max_events - results.len()).min(batch.len()) as u32;
            let mut returned: u32 = 0;
            let ok = EvtNext(query, want, batch.as_mut_ptr(), 2000, 0, &mut returned);
            if ok == 0 || returned == 0 {
                break;
            }

            for &evt in &batch[..returned as usize] {
                if evt == 0 {
                    continue;
                }
                let mut used_bytes: u32 = 0;
                let mut prop_count: u32 = 0;
                let mut rendered = EvtRender(
                    0,
                    evt,
                    EvtRenderEventXml,
                    (xml_buf.len() * 2) as u32,
                    xml_buf.as_mut_ptr().cast::<c_void>(),
                    &mut used_bytes,
                    &mut prop_count,
                );

                // Grow buffer if a single event (e.g., WHEA CPER RawData) exceeded initial size
                if rendered == 0 && used_bytes > 0 && used_bytes <= 256 * 1024 {
                    let needed_u16 = (used_bytes as usize).div_ceil(2) + 1;
                    xml_buf.resize(needed_u16, 0);
                    rendered = EvtRender(
                        0,
                        evt,
                        EvtRenderEventXml,
                        (xml_buf.len() * 2) as u32,
                        xml_buf.as_mut_ptr().cast::<c_void>(),
                        &mut used_bytes,
                        &mut prop_count,
                    );
                }

                if rendered != 0 && used_bytes >= 2 {
                    let u16_len = ((used_bytes as usize) / 2).min(xml_buf.len());
                    let actual_len = xml_buf[..u16_len]
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(u16_len);
                    results.push(String::from_utf16_lossy(&xml_buf[..actual_len]));
                }

                let _ = EvtClose(evt);
            }
        }

        let _ = EvtClose(query);
        results
    }
}

/// Reads the exact Windows PE `VS_FIXEDFILEINFO` binary file version (`major.minor.build.rev`
/// and packed 64-bit `version_number`) from any `.dll` or `.exe` via native `version.dll`.
pub fn read_pe_file_version_native(path: &std::path::Path) -> Option<(String, u64)> {
    let wide = to_wide_null(&path.to_string_lossy());
    let mut handle: u32 = 0;

    // SAFETY: Standard Win32 `GetFileVersionInfoSizeW` + `GetFileVersionInfoW` + `VerQueryValueW`.
    unsafe {
        let size = GetFileVersionInfoSizeW(wide.as_ptr(), &mut handle);
        if size == 0 || size > 4 * 1024 * 1024 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let ok = GetFileVersionInfoW(wide.as_ptr(), 0, size, buf.as_mut_ptr().cast::<c_void>());
        if ok == 0 {
            return None;
        }

        let subblock = to_wide_null("\\");
        let mut ffi_ptr: *mut c_void = null_mut();
        let mut ffi_len: u32 = 0;
        let q_ok = VerQueryValueW(
            buf.as_ptr().cast::<c_void>(),
            subblock.as_ptr(),
            &mut ffi_ptr,
            &mut ffi_len,
        );
        if q_ok == 0 || ffi_ptr.is_null() || (ffi_len as usize) < size_of::<VS_FIXEDFILEINFO>() {
            return None;
        }

        let info = &*(ffi_ptr.cast::<VS_FIXEDFILEINFO>());
        let ms = info.dwFileVersionMS;
        let ls = info.dwFileVersionLS;
        let major = (ms >> 16) & 0xFFFF;
        let minor = ms & 0xFFFF;
        let build = (ls >> 16) & 0xFFFF;
        let rev = ls & 0xFFFF;
        let packed = (u64::from(ms) << 32) | u64::from(ls);
        Some((format!("{major}.{minor}.{build}.{rev}"), packed))
    }
}

/// Downloads bytes over HTTPS using Windows' built-in `winhttp.dll` (TLS 1.3 + system certs
/// + system proxy), strictly restricted to verified manifest, GitHub Releases, and CDN hosts.
pub fn winhttp_download_https_native(url: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    winhttp_download_https_with_progress_native(url, max_bytes, |_, _| {})
}

/// Streaming HTTPS downloader via `winhttp.dll` with live byte progress callback and strict
/// host allowlist (supports GitHub API + GitHub Releases CDN redirects + DLSS Swapper manifest).
pub fn winhttp_download_https_with_progress_native<F>(
    url: &str,
    max_bytes: usize,
    mut on_progress: F,
) -> Result<Vec<u8>, String>
where
    F: FnMut(u64, Option<u64>),
{
    let rest = url
        .trim()
        .strip_prefix("https://")
        .ok_or_else(|| "Only HTTPS URLs are permitted.".to_string())?;
    let (host, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };

    let host_lower = host.to_ascii_lowercase();
    let allowed = host_lower == "raw.githubusercontent.com"
        || host_lower == "dlss-swapper-downloads.beeradmoore.com"
        || host_lower == "api.github.com"
        || host_lower == "github.com"
        || host_lower == "objects.githubusercontent.com"
        || host_lower == "release-assets.githubusercontent.com";
    if !allowed {
        return Err(format!("Blocked download host: {host}"));
    }

    let agent_w = to_wide_null(concat!("GhostSweep/", env!("CARGO_PKG_VERSION")));
    let host_w = to_wide_null(host);
    let method_w = to_wide_null("GET");
    let path_w = to_wide_null(path);

    // SAFETY: Official WinHTTP session -> connect -> request -> read -> close lifecycle.
    unsafe {
        let session = WinHttpOpen(
            agent_w.as_ptr(),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            null(),
            null(),
            0,
        );
        if session.is_null() {
            return Err("WinHttpOpen failed".to_string());
        }

        let connect = WinHttpConnect(session, host_w.as_ptr(), 443, 0);
        if connect.is_null() {
            let _ = WinHttpCloseHandle(session);
            return Err(format!("Could not connect to {host}"));
        }

        let request = WinHttpOpenRequest(
            connect,
            method_w.as_ptr(),
            path_w.as_ptr(),
            null(),
            null(),
            null(),
            WINHTTP_FLAG_SECURE,
        );
        if request.is_null() {
            let _ = WinHttpCloseHandle(connect);
            let _ = WinHttpCloseHandle(session);
            return Err("WinHttpOpenRequest failed".to_string());
        }

        let sent = WinHttpSendRequest(request, null(), 0, null(), 0, 0, 0);
        if sent == 0 {
            let _ = WinHttpCloseHandle(request);
            let _ = WinHttpCloseHandle(connect);
            let _ = WinHttpCloseHandle(session);
            return Err("HTTPS request failed (check your internet connection)".to_string());
        }

        if WinHttpReceiveResponse(request, null_mut()) == 0 {
            let _ = WinHttpCloseHandle(request);
            let _ = WinHttpCloseHandle(connect);
            let _ = WinHttpCloseHandle(session);
            return Err("No HTTPS response received from server".to_string());
        }

        let mut status_code: u32 = 0;
        let mut status_len: u32 = size_of::<u32>() as u32;
        let _ = WinHttpQueryHeaders(
            request,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            (&mut status_code as *mut u32).cast::<c_void>(),
            &mut status_len,
            null_mut(),
        );
        if status_code != 200 {
            let _ = WinHttpCloseHandle(request);
            let _ = WinHttpCloseHandle(connect);
            let _ = WinHttpCloseHandle(session);
            return Err(format!("Server returned HTTP {status_code}"));
        }

        let mut content_len: u32 = 0;
        let mut cl_size: u32 = size_of::<u32>() as u32;
        let has_cl = WinHttpQueryHeaders(
            request,
            WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            (&mut content_len as *mut u32).cast::<c_void>(),
            &mut cl_size,
            null_mut(),
        ) != 0;
        let total_bytes = (has_cl && content_len > 0).then_some(u64::from(content_len));

        let mut out = Vec::with_capacity(
            total_bytes
                .and_then(|t| usize::try_from(t).ok())
                .map(|t| t.min(max_bytes))
                .unwrap_or(64 * 1024),
        );
        let mut chunk = vec![0u8; 64 * 1024];
        loop {
            let mut got: u32 = 0;
            let ok = WinHttpReadData(
                request,
                chunk.as_mut_ptr().cast::<c_void>(),
                chunk.len() as u32,
                &mut got,
            );
            if ok == 0 {
                let _ = WinHttpCloseHandle(request);
                let _ = WinHttpCloseHandle(connect);
                let _ = WinHttpCloseHandle(session);
                return Err("Interrupted while downloading file".to_string());
            }
            if got == 0 {
                break;
            }
            if out.len().saturating_add(got as usize) > max_bytes {
                let _ = WinHttpCloseHandle(request);
                let _ = WinHttpCloseHandle(connect);
                let _ = WinHttpCloseHandle(session);
                return Err("Downloaded payload exceeded safety size limit".to_string());
            }
            out.extend_from_slice(&chunk[..got as usize]);
            on_progress(out.len() as u64, total_bytes);
        }

        let _ = WinHttpCloseHandle(request);
        let _ = WinHttpCloseHandle(connect);
        let _ = WinHttpCloseHandle(session);
        Ok(out)
    }
}

/// Launches a newly updated executable cleanly as an independent detached process (zero
/// `cmd.exe`, zero `.bat`, zero `CREATE_SUSPENDED`).
pub fn spawn_detached_exe_native(exe_path: &std::path::Path) -> Result<(), String> {
    let quoted = format!("\"{}\"", exe_path.to_string_lossy());
    let mut cmd_wide = to_wide_null(&quoted);
    let working_dir = exe_path
        .parent()
        .map(|p| to_wide_null(&p.to_string_lossy()));

    // SAFETY: Standard Win32 CreateProcessW launching our verified updated executable.
    unsafe {
        let mut si: STARTUPINFOW = zeroed();
        si.cb = size_of::<STARTUPINFOW>() as u32;
        let mut pi: PROCESS_INFORMATION = zeroed();

        let ok = CreateProcessW(
            null(),
            cmd_wide.as_mut_ptr(),
            null(),
            null(),
            0,
            0,
            null(),
            working_dir.as_ref().map_or(null(), |w| w.as_ptr()),
            &si,
            &mut pi,
        );
        if ok == 0 {
            return Err("Failed to relaunch updated GhostSweep.exe".to_string());
        }
        let _ = CloseHandle(pi.hThread);
        let _ = CloseHandle(pi.hProcess);
        Ok(())
    }
}

/// Raw 512-byte NVMe SMART / Health Information Log (Log Page `0x02`) read via
/// `IOCTL_STORAGE_QUERY_PROPERTY` (`StorageDeviceProtocolSpecificProperty`).
#[derive(Debug, Clone)]
pub struct NativeNvmeSmartLog {
    pub critical_warning: u8,
    pub temperature_c: i32,
    pub available_spare_pct: u8,
    pub available_spare_threshold: u8,
    pub percentage_used: u8,
    pub data_units_read: u128,
    pub data_units_written: u128,
    pub power_cycles: u128,
    pub power_on_hours: u128,
    pub unsafe_shutdowns: u128,
    pub media_errors: u128,
}

/// Raw ATA S.M.A.R.T. attribute table entry (12 bytes from `SMART_RCV_DRIVE_DATA`).
#[derive(Debug, Clone, Copy)]
pub struct NativeAtaSmartEntry {
    pub id: u8,
    pub current: u8,
    pub worst: u8,
    pub threshold: Option<u8>,
    pub raw_value: u64,
}

/// Queries NVMe SMART / Health Information Log Page (`0x02`) from `\\.\PhysicalDrive{disk_number}`
/// via official `IOCTL_STORAGE_QUERY_PROPERTY` (`0x002D_1400`). Read-only.
pub fn read_nvme_smart_log_native(disk_number: u32) -> Option<NativeNvmeSmartLog> {
    const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
    const STORAGE_DEVICE_PROTOCOL_SPECIFIC_PROPERTY: u32 = 49;
    const PROPERTY_STANDARD_QUERY: u32 = 0;
    const PROTOCOL_TYPE_NVME: u32 = 3;
    const NVME_DATA_TYPE_LOG_PAGE: u32 = 2;
    const NVME_LOG_PAGE_HEALTH_INFO: u32 = 0x02;

    #[repr(C)]
    struct StorageProtocolSpecificData {
        protocol_type: u32,
        data_type: u32,
        protocol_data_request_value: u32,
        protocol_data_request_sub_value: u32,
        protocol_data_offset: u32,
        protocol_data_length: u32,
        fixed_protocol_return_data: u32,
        protocol_data_request_sub_value2: u32,
        protocol_data_request_sub_value3: u32,
        protocol_data_request_sub_value4: u32,
    }

    #[repr(C)]
    struct NvmeSmartQueryBuffer {
        property_id: u32,
        query_type: u32,
        protocol_data: StorageProtocolSpecificData,
        log_page: [u8; 512],
    }

    let dev_path = format!(r"\\.\PhysicalDrive{disk_number}");
    let wide = to_wide_null(&dev_path);

    // SAFETY: Read-only `CreateFileW` + `DeviceIoControl(IOCTL_STORAGE_QUERY_PROPERTY)` + `CloseHandle`.
    unsafe {
        let handle = CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        );
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return None;
        }

        let mut buf = NvmeSmartQueryBuffer {
            property_id: STORAGE_DEVICE_PROTOCOL_SPECIFIC_PROPERTY,
            query_type: PROPERTY_STANDARD_QUERY,
            protocol_data: StorageProtocolSpecificData {
                protocol_type: PROTOCOL_TYPE_NVME,
                data_type: NVME_DATA_TYPE_LOG_PAGE,
                protocol_data_request_value: NVME_LOG_PAGE_HEALTH_INFO,
                protocol_data_request_sub_value: 0,
                protocol_data_offset: size_of::<StorageProtocolSpecificData>() as u32,
                protocol_data_length: 512,
                fixed_protocol_return_data: 0,
                protocol_data_request_sub_value2: 0,
                protocol_data_request_sub_value3: 0,
                protocol_data_request_sub_value4: 0,
            },
            log_page: [0u8; 512],
        };

        let mut returned: u32 = 0;
        let ok = DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&buf as *const NvmeSmartQueryBuffer).cast::<c_void>(),
            size_of::<NvmeSmartQueryBuffer>() as u32,
            (&mut buf as *mut NvmeSmartQueryBuffer).cast::<c_void>(),
            size_of::<NvmeSmartQueryBuffer>() as u32,
            &mut returned,
            null_mut(),
        );
        let _ = CloseHandle(handle);

        if ok == 0 || (returned as usize) < 48 + 176 {
            return None;
        }

        let log = &buf.log_page;
        let read_u128_le = |off: usize| -> u128 {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(&log[off..off + 16]);
            u128::from_le_bytes(arr)
        };

        let temp_k = u16::from_le_bytes([log[1], log[2]]);
        if !(200..=450).contains(&temp_k) {
            return None;
        }

        Some(NativeNvmeSmartLog {
            critical_warning: log[0],
            temperature_c: i32::from(temp_k) - 273,
            available_spare_pct: log[3],
            available_spare_threshold: log[4],
            percentage_used: log[5],
            data_units_read: read_u128_le(32),
            data_units_written: read_u128_le(48),
            power_cycles: read_u128_le(112),
            power_on_hours: read_u128_le(128),
            unsafe_shutdowns: read_u128_le(144),
            media_errors: read_u128_le(160),
        })
    }
}

/// Queries ATA S.M.A.R.T. attributes + thresholds from a SATA SSD/HDD (`\\.\PhysicalDrive{disk_number}`)
/// via official Win32 `SMART_RCV_DRIVE_DATA` (`0x0007_C088`). Read-only.
pub fn read_ata_smart_attributes_native(disk_number: u32) -> Option<Vec<NativeAtaSmartEntry>> {
    const SMART_RCV_DRIVE_DATA: u32 = 0x0007_C088;
    const READ_ATTRIBUTES: u8 = 0xD0;
    const READ_THRESHOLDS: u8 = 0xD1;
    const SMART_CYL_LOW: u8 = 0x4F;
    const SMART_CYL_HI: u8 = 0xC2;
    const SMART_CMD: u8 = 0xB0;

    #[repr(C, packed)]
    struct IdeRegs {
        features_reg: u8,
        sector_count_reg: u8,
        sector_number_reg: u8,
        cyl_low_reg: u8,
        cyl_high_reg: u8,
        drive_head_reg: u8,
        command_reg: u8,
        reserved: u8,
    }

    #[repr(C, packed)]
    struct SendCmdInParams {
        buffer_size: u32,
        drive_regs: IdeRegs,
        drive_number: u8,
        reserved: [u8; 3],
        dw_reserved: [u32; 4],
        buffer: [u8; 1],
    }

    #[repr(C, packed)]
    struct DriverStatus {
        driver_error: u8,
        ide_error: u8,
        reserved: [u8; 2],
        dw_reserved: [u32; 2],
    }

    #[repr(C, packed)]
    struct SendCmdOutParams {
        buffer_size: u32,
        driver_status: DriverStatus,
        buffer: [u8; 512],
    }

    let dev_path = format!(r"\\.\PhysicalDrive{disk_number}");
    let wide = to_wide_null(&dev_path);

    // SAFETY: Official Win32 `SMART_RCV_DRIVE_DATA` query on `\\.\PhysicalDriveN`.
    unsafe {
        let handle = CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        );
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return None;
        }

        let query_page = |feature: u8| -> Option<[u8; 512]> {
            let input = SendCmdInParams {
                buffer_size: 512,
                drive_regs: IdeRegs {
                    features_reg: feature,
                    sector_count_reg: 1,
                    sector_number_reg: 1,
                    cyl_low_reg: SMART_CYL_LOW,
                    cyl_high_reg: SMART_CYL_HI,
                    drive_head_reg: 0xA0,
                    command_reg: SMART_CMD,
                    reserved: 0,
                },
                drive_number: disk_number as u8,
                reserved: [0; 3],
                dw_reserved: [0; 4],
                buffer: [0; 1],
            };
            let mut output: SendCmdOutParams = zeroed();
            let mut returned: u32 = 0;
            let ok = DeviceIoControl(
                handle,
                SMART_RCV_DRIVE_DATA,
                (&input as *const SendCmdInParams).cast::<c_void>(),
                (size_of::<SendCmdInParams>() - 1) as u32,
                (&mut output as *mut SendCmdOutParams).cast::<c_void>(),
                size_of::<SendCmdOutParams>() as u32,
                &mut returned,
                null_mut(),
            );
            if ok == 0 || output.driver_status.driver_error != 0 {
                return None;
            }
            Some(output.buffer)
        };

        let attr_buf = query_page(READ_ATTRIBUTES);
        let thresh_buf = query_page(READ_THRESHOLDS);
        let _ = CloseHandle(handle);

        let data = attr_buf?;
        let mut thresh_map = [None::<u8>; 256];
        if let Some(tbuf) = thresh_buf {
            for i in 0..30 {
                let off = 2 + i * 12;
                let id = tbuf[off];
                if id != 0 {
                    thresh_map[usize::from(id)] = Some(tbuf[off + 1]);
                }
            }
        }

        let mut entries = Vec::with_capacity(30);
        for i in 0..30 {
            let off = 2 + i * 12;
            let id = data[off];
            if id == 0 {
                continue;
            }
            let current = data[off + 3];
            let worst = data[off + 4];
            let raw_bytes = [
                data[off + 5],
                data[off + 6],
                data[off + 7],
                data[off + 8],
                data[off + 9],
                data[off + 10],
                0,
                0,
            ];
            let raw_value = u64::from_le_bytes(raw_bytes);
            entries.push(NativeAtaSmartEntry {
                id,
                current,
                worst,
                threshold: thresh_map[usize::from(id)],
                raw_value,
            });
        }

        if entries.is_empty() {
            None
        } else {
            Some(entries)
        }
    }
}

/// Unbuffered Win32 direct-I/O file handle (`FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH`)
/// used by the CrystalDiskMark-class Disk Benchmark to bypass Windows RAM page cache completely.
pub struct NativeDirectBenchFile {
    handle: HANDLE,
}

// SAFETY: Each handle is owned exclusively by one benchmark worker thread at a time.
unsafe impl Send for NativeDirectBenchFile {}

impl NativeDirectBenchFile {
    pub fn open(
        path: &std::path::Path,
        create_new: bool,
        random_access: bool,
    ) -> Result<Self, String> {
        let wide = to_wide_null(&path.to_string_lossy());
        let disposition = if create_new {
            CREATE_ALWAYS
        } else {
            OPEN_EXISTING
        };
        let hint = if random_access {
            FILE_FLAG_RANDOM_ACCESS
        } else {
            FILE_FLAG_SEQUENTIAL_SCAN
        };
        let flags = FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH | hint | FILE_ATTRIBUTE_HIDDEN;

        // SAFETY: Standard Win32 `CreateFileW` with handle closed in `Drop`.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null(),
                disposition,
                flags,
                null_mut(),
            )
        };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(format!(
                "Could not open unbuffered benchmark file at {}",
                path.display()
            ));
        }
        Ok(Self { handle })
    }

    pub fn seek_to(&self, offset: u64) -> Result<(), String> {
        let Ok(off_i64) = i64::try_from(offset) else {
            return Err("Benchmark file offset overflow".to_string());
        };
        let mut new_pos: i64 = 0;
        // SAFETY: Valid owned handle.
        let ok = unsafe { SetFilePointerEx(self.handle, off_i64, &mut new_pos, FILE_BEGIN) };
        if ok == 0 {
            return Err("SetFilePointerEx failed during disk benchmark".to_string());
        }
        Ok(())
    }

    pub fn write_aligned(&self, buf: &[u8]) -> Result<usize, String> {
        let mut written: u32 = 0;
        // SAFETY: Caller provides 4 KiB-aligned buffer and sector-multiple length.
        let ok = unsafe {
            WriteFile(
                self.handle,
                buf.as_ptr(),
                buf.len() as u32,
                &mut written,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err("Direct unbuffered WriteFile failed".to_string());
        }
        Ok(written as usize)
    }

    pub fn read_aligned(&self, buf: &mut [u8]) -> Result<usize, String> {
        let mut got: u32 = 0;
        // SAFETY: Caller provides 4 KiB-aligned buffer and sector-multiple length.
        let ok = unsafe {
            ReadFile(
                self.handle,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut got,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err("Direct unbuffered ReadFile failed".to_string());
        }
        Ok(got as usize)
    }
}

impl Drop for NativeDirectBenchFile {
    fn drop(&mut self) {
        if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
            // SAFETY: Valid owned handle from `Self::open`.
            unsafe {
                let _ = CloseHandle(self.handle);
            }
        }
    }
}

// =============================================================================
// NATIVE HARDWARE INSPECTOR (Plugged-class): PCIe Links, USB Topology & Displays
// =============================================================================

#[derive(Debug, Clone)]
pub struct NativePcieDevice {
    pub pnp_id: String,
    pub name: String,
    pub manufacturer: Option<String>,
    pub device_class: String,
    pub location: Option<String>,
    pub current_gen: Option<u32>,
    pub max_gen: Option<u32>,
    pub current_width: Option<u32>,
    pub max_width: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct NativeUsbDevice {
    pub hub_name: String,
    pub hub_path: String,
    pub port_number: u32,
    pub name: String,
    pub manufacturer: Option<String>,
    pub device_class: Option<String>,
    pub pnp_id: Option<String>,
    pub vendor_id: u16,
    pub product_id: u16,
    pub bcd_usb: u16,
    pub speed_code: u8,
    pub is_hub: bool,
    pub port_supports_usb3: bool,
    pub operating_superspeed: bool,
    pub capable_superspeed: bool,
    pub operating_superspeed_plus: bool,
    pub capable_superspeed_plus: bool,
}

#[derive(Debug, Clone)]
pub struct NativeDetailedDisplay {
    pub friendly_name: String,
    pub gdi_name: String,
    pub adapter_path: String,
    pub connector: String,
    pub primary: bool,
    pub width: i32,
    pub height: i32,
    pub current_hz: i32,
    pub max_hz: i32,
    pub bits_per_channel: Option<u32>,
    pub hdr_supported: bool,
    pub hdr_enabled: bool,
}

fn setupdi_read_reg_string(
    dev_info_set: isize,
    dev_info: *mut windows_sys::Win32::Devices::DeviceAndDriverInstallation::SP_DEVINFO_DATA,
    property: u32,
) -> Option<String> {
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::SetupDiGetDeviceRegistryPropertyW;

    let mut required: u32 = 0;
    let mut reg_type: u32 = 0;
    // SAFETY: Queries required buffer size in bytes for a UTF-16 device registry property.
    unsafe {
        let _ = SetupDiGetDeviceRegistryPropertyW(
            dev_info_set,
            dev_info,
            property,
            &mut reg_type,
            null_mut(),
            0,
            &mut required,
        );
    }
    if !(2..=32_768).contains(&required) {
        return None;
    }

    let mut buf = vec![0u8; required as usize];
    // SAFETY: `buf` has exact size `required` bytes.
    let ok = unsafe {
        SetupDiGetDeviceRegistryPropertyW(
            dev_info_set,
            dev_info,
            property,
            &mut reg_type,
            buf.as_mut_ptr(),
            required,
            &mut required,
        )
    };
    if ok == 0 {
        return None;
    }

    let u16s: Vec<u16> = buf
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    let end = u16s.iter().position(|&c| c == 0).unwrap_or(u16s.len());
    let s = String::from_utf16_lossy(&u16s[..end]).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn cm_get_device_id(dev_inst: u32) -> Option<String> {
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::CM_Get_Device_IDW;
    let mut buf = [0u16; 260];
    // SAFETY: `buf` has fixed capacity of 260 UTF-16 code units.
    let cr = unsafe { CM_Get_Device_IDW(dev_inst, buf.as_mut_ptr(), buf.len() as u32, 0) };
    if cr != CR_SUCCESS {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let s = String::from_utf16_lossy(&buf[..end]).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// Enumerates all present PCIe devices that expose live/max PCIe link properties natively via
/// `SetupAPI` + `CfgMgr32` (`DEVPKEY_PciDevice_*`).
pub fn enumerate_pcie_devices_native() -> Vec<NativePcieDevice> {
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
        SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo, SetupDiGetClassDevsW,
        DIGCF_ALLCLASSES, DIGCF_PRESENT, SPDRP_CLASS, SPDRP_DEVICEDESC, SPDRP_FRIENDLYNAME,
        SPDRP_LOCATION_INFORMATION, SPDRP_MFG, SP_DEVINFO_DATA,
    };

    let enumerator = to_wide_null("PCI");
    // SAFETY: Enumerates present PCI devices via SetupAPI.
    let dev_set = unsafe {
        SetupDiGetClassDevsW(
            null(),
            enumerator.as_ptr(),
            null_mut(),
            DIGCF_PRESENT | DIGCF_ALLCLASSES,
        )
    };
    if dev_set == 0 || dev_set == -1 {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut idx: u32 = 0;

    loop {
        // SAFETY: `SP_DEVINFO_DATA` is a plain C struct; `cbSize` must be initialized.
        let mut dev_info: SP_DEVINFO_DATA = unsafe { zeroed() };
        dev_info.cbSize = size_of::<SP_DEVINFO_DATA>() as u32;

        // SAFETY: Valid `dev_set` and initialized `dev_info`.
        let ok = unsafe { SetupDiEnumDeviceInfo(dev_set, idx, &mut dev_info) };
        if ok == 0 {
            break;
        }
        idx += 1;

        let current_gen = read_devnode_u32(dev_info.DevInst, &DEVPKEY_PCI_CURRENT_LINK_SPEED);
        let max_gen = read_devnode_u32(dev_info.DevInst, &DEVPKEY_PCI_MAX_LINK_SPEED);
        let current_width = read_devnode_u32(dev_info.DevInst, &DEVPKEY_PCI_CURRENT_LINK_WIDTH);
        let max_width = read_devnode_u32(dev_info.DevInst, &DEVPKEY_PCI_MAX_LINK_WIDTH);

        if max_width.unwrap_or(0) == 0 && current_width.unwrap_or(0) == 0 {
            continue;
        }

        let Some(pnp_id) = cm_get_device_id(dev_info.DevInst) else {
            continue;
        };
        let friendly = setupdi_read_reg_string(dev_set, &mut dev_info, SPDRP_FRIENDLYNAME);
        let desc = setupdi_read_reg_string(dev_set, &mut dev_info, SPDRP_DEVICEDESC);
        let name = friendly.or(desc).unwrap_or_else(|| pnp_id.clone());
        let manufacturer = setupdi_read_reg_string(dev_set, &mut dev_info, SPDRP_MFG);
        let device_class = setupdi_read_reg_string(dev_set, &mut dev_info, SPDRP_CLASS)
            .unwrap_or_else(|| "System".to_string());
        let location = setupdi_read_reg_string(dev_set, &mut dev_info, SPDRP_LOCATION_INFORMATION);

        out.push(NativePcieDevice {
            pnp_id,
            name,
            manufacturer,
            device_class,
            location,
            current_gen,
            max_gen,
            current_width,
            max_width,
        });
    }

    // SAFETY: Releases `dev_set` acquired from `SetupDiGetClassDevsW`.
    unsafe {
        let _ = SetupDiDestroyDeviceInfoList(dev_set);
    }

    out
}

/// Enumerates connected USB devices across every active root & external USB hub natively via
/// official Windows USB hub IOCTLs (`IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX` & `_V2`),
/// matching Microsoft USBView and Plugged without spawning any external process.
pub fn enumerate_usb_devices_native() -> Vec<NativeUsbDevice> {
    use std::collections::HashMap;
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
        SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo, SetupDiEnumDeviceInterfaces,
        SetupDiGetClassDevsW, SetupDiGetDeviceInterfaceDetailW, DIGCF_ALLCLASSES,
        DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, SPDRP_CLASS, SPDRP_DEVICEDESC, SPDRP_DRIVER,
        SPDRP_FRIENDLYNAME, SPDRP_MFG, SP_DEVICE_INTERFACE_DATA, SP_DEVICE_INTERFACE_DETAIL_DATA_W,
        SP_DEVINFO_DATA,
    };

    const GUID_DEVINTERFACE_USB_HUB: GUID = GUID {
        data1: 0xF18A_0E88,
        data2: 0xC30C,
        data3: 0x11D0,
        data4: [0x88, 0x15, 0x00, 0xA0, 0xC9, 0x06, 0xBE, 0xD8],
    };

    const IOCTL_USB_GET_NODE_INFORMATION: u32 = 0x0022_0408;
    const IOCTL_USB_GET_NODE_CONNECTION_DRIVERKEY_NAME: u32 = 0x0022_0420;
    const IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX: u32 = 0x0022_0448;
    const IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX_V2: u32 = 0x0022_045C;
    const IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION: u32 = 0x0022_0410;

    #[derive(Clone)]
    struct UsbPnpMeta {
        name: String,
        manufacturer: Option<String>,
        device_class: Option<String>,
        pnp_id: String,
    }

    // 1. Build driver-key -> Windows device metadata map for all present USB devices
    let mut meta_by_driver: HashMap<String, UsbPnpMeta> = HashMap::new();
    let usb_enum = to_wide_null("USB");
    // SAFETY: Standard SetupAPI enumeration for present USB devices.
    let usb_set = unsafe {
        SetupDiGetClassDevsW(
            null(),
            usb_enum.as_ptr(),
            null_mut(),
            DIGCF_PRESENT | DIGCF_ALLCLASSES,
        )
    };
    if usb_set != 0 && usb_set != -1 {
        let mut idx: u32 = 0;
        loop {
            let mut dev_info: SP_DEVINFO_DATA = unsafe { zeroed() };
            dev_info.cbSize = size_of::<SP_DEVINFO_DATA>() as u32;
            let ok = unsafe { SetupDiEnumDeviceInfo(usb_set, idx, &mut dev_info) };
            if ok == 0 {
                break;
            }
            idx += 1;

            let Some(driver_key) = setupdi_read_reg_string(usb_set, &mut dev_info, SPDRP_DRIVER)
            else {
                continue;
            };
            let pnp_id = cm_get_device_id(dev_info.DevInst).unwrap_or_default();
            let friendly = setupdi_read_reg_string(usb_set, &mut dev_info, SPDRP_FRIENDLYNAME);
            let desc = setupdi_read_reg_string(usb_set, &mut dev_info, SPDRP_DEVICEDESC);
            let name = friendly.or(desc).unwrap_or_else(|| pnp_id.clone());
            let manufacturer = setupdi_read_reg_string(usb_set, &mut dev_info, SPDRP_MFG);
            let device_class = setupdi_read_reg_string(usb_set, &mut dev_info, SPDRP_CLASS);

            meta_by_driver.insert(
                driver_key.to_ascii_lowercase(),
                UsbPnpMeta {
                    name,
                    manufacturer,
                    device_class,
                    pnp_id,
                },
            );
        }
        unsafe {
            let _ = SetupDiDestroyDeviceInfoList(usb_set);
        }
    }

    // Helper: read a USB string descriptor (e.g. iProduct / iManufacturer) directly from a hub port
    let read_usb_string_desc = |hub_handle: HANDLE, port: u32, string_idx: u8| -> Option<String> {
        if string_idx == 0 {
            return None;
        }
        // USB_DESCRIPTOR_REQUEST (12 bytes header) + USB_STRING_DESCRIPTOR (256 bytes payload)
        let mut req = [0u8; 268];
        req[0..4].copy_from_slice(&port.to_le_bytes()); // ConnectionIndex
        req[4] = 0x80; // bmRequest (device-to-host, standard, device)
        req[5] = 0x06; // bRequest (GET_DESCRIPTOR)
        let w_value: u16 = (0x03u16 << 8) | u16::from(string_idx); // USB_STRING_DESCRIPTOR_TYPE = 3
        req[6..8].copy_from_slice(&w_value.to_le_bytes());
        req[8..10].copy_from_slice(&0x0409u16.to_le_bytes()); // English (US)
        req[10..12].copy_from_slice(&254u16.to_le_bytes()); // wLength

        let mut returned: u32 = 0;
        let ok = unsafe {
            DeviceIoControl(
                hub_handle,
                IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION,
                req.as_mut_ptr().cast::<c_void>(),
                req.len() as u32,
                req.as_mut_ptr().cast::<c_void>(),
                req.len() as u32,
                &mut returned,
                null_mut(),
            )
        };
        if ok == 0 || returned < 14 {
            return None;
        }
        let b_len = usize::from(req[12]);
        let b_type = req[13];
        if b_type != 0x03 || b_len < 4 || 12 + b_len > req.len() {
            return None;
        }
        let payload = &req[14..12 + b_len];
        let u16s: Vec<u16> = payload
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect();
        let s = String::from_utf16_lossy(&u16s)
            .trim_matches('\0')
            .trim()
            .to_string();
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    };

    // 2. Enumerate every active USB hub interface and inspect every occupied port
    let hub_set = unsafe {
        SetupDiGetClassDevsW(
            &GUID_DEVINTERFACE_USB_HUB,
            null(),
            null_mut(),
            DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
        )
    };
    if hub_set == 0 || hub_set == -1 {
        return Vec::new();
    }

    let mut devices = Vec::new();
    let mut iface_idx: u32 = 0;

    loop {
        let mut iface_data: SP_DEVICE_INTERFACE_DATA = unsafe { zeroed() };
        iface_data.cbSize = size_of::<SP_DEVICE_INTERFACE_DATA>() as u32;

        let ok = unsafe {
            SetupDiEnumDeviceInterfaces(
                hub_set,
                null(),
                &GUID_DEVINTERFACE_USB_HUB,
                iface_idx,
                &mut iface_data,
            )
        };
        if ok == 0 {
            break;
        }
        iface_idx += 1;

        let mut required: u32 = 0;
        let mut dev_info: SP_DEVINFO_DATA = unsafe { zeroed() };
        dev_info.cbSize = size_of::<SP_DEVINFO_DATA>() as u32;

        unsafe {
            let _ = SetupDiGetDeviceInterfaceDetailW(
                hub_set,
                &iface_data,
                null_mut(),
                0,
                &mut required,
                &mut dev_info,
            );
        }
        if !(8..=16_384).contains(&required) {
            continue;
        }

        let mut detail_buf = vec![0u8; required as usize];
        let detail_ptr = detail_buf
            .as_mut_ptr()
            .cast::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>();
        // SAFETY: `detail_buf` is >= 8 bytes and `cbSize` is required by SetupAPI.
        unsafe {
            (*detail_ptr).cbSize = size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32;
        }

        let ok_detail = unsafe {
            SetupDiGetDeviceInterfaceDetailW(
                hub_set,
                &iface_data,
                detail_ptr,
                required,
                null_mut(),
                &mut dev_info,
            )
        };
        if ok_detail == 0 {
            continue;
        }

        // DevicePath begins at byte offset 4 inside SP_DEVICE_INTERFACE_DETAIL_DATA_W
        let path_u16: Vec<u16> = detail_buf[4..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect();
        let path_end = path_u16
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(path_u16.len());
        let hub_path = String::from_utf16_lossy(&path_u16[..path_end]);
        if hub_path.is_empty() {
            continue;
        }

        let hub_name = setupdi_read_reg_string(hub_set, &mut dev_info, SPDRP_FRIENDLYNAME)
            .or_else(|| setupdi_read_reg_string(hub_set, &mut dev_info, SPDRP_DEVICEDESC))
            .unwrap_or_else(|| "USB Hub".to_string());

        let wide_hub_path = to_wide_null(&hub_path);
        let mut handle = unsafe {
            CreateFileW(
                wide_hub_path.as_ptr(),
                GENERIC_WRITE,
                FILE_SHARE_WRITE | FILE_SHARE_READ,
                null(),
                OPEN_EXISTING,
                0,
                null_mut(),
            )
        };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            handle = unsafe {
                CreateFileW(
                    wide_hub_path.as_ptr(),
                    GENERIC_READ,
                    FILE_SHARE_WRITE | FILE_SHARE_READ,
                    null(),
                    OPEN_EXISTING,
                    0,
                    null_mut(),
                )
            };
        }
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            continue;
        }

        // Query number of ports on this hub via IOCTL_USB_GET_NODE_INFORMATION
        let mut node_info = [0u8; 128];
        let mut bytes_ret: u32 = 0;
        let node_ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_USB_GET_NODE_INFORMATION,
                node_info.as_mut_ptr().cast::<c_void>(),
                node_info.len() as u32,
                node_info.as_mut_ptr().cast::<c_void>(),
                node_info.len() as u32,
                &mut bytes_ret,
                null_mut(),
            )
        };
        let num_ports = if node_ok != 0 && bytes_ret >= 7 {
            u32::from(node_info[6])
        } else {
            0
        };

        for port in 1..=num_ports.min(64) {
            // Query connection info EX (packed(1): offset 0..4=ConnectionIndex, 4..22=DeviceDesc, 23=Speed, 24=DeviceIsHub, 31..35=ConnectionStatus)
            let mut conn_buf = [0u8; 1024];
            conn_buf[0..4].copy_from_slice(&port.to_le_bytes());
            let mut conn_ret: u32 = 0;
            let conn_ok = unsafe {
                DeviceIoControl(
                    handle,
                    IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX,
                    conn_buf.as_mut_ptr().cast::<c_void>(),
                    conn_buf.len() as u32,
                    conn_buf.as_mut_ptr().cast::<c_void>(),
                    conn_buf.len() as u32,
                    &mut conn_ret,
                    null_mut(),
                )
            };
            if conn_ok == 0 || conn_ret < 35 {
                continue;
            }

            let conn_status =
                u32::from_le_bytes([conn_buf[31], conn_buf[32], conn_buf[33], conn_buf[34]]);
            if conn_status != 1 {
                // 1 == DeviceConnected
                continue;
            }

            let bcd_usb = u16::from_le_bytes([conn_buf[6], conn_buf[7]]);
            let vendor_id = u16::from_le_bytes([conn_buf[12], conn_buf[13]]);
            let product_id = u16::from_le_bytes([conn_buf[14], conn_buf[15]]);
            let i_manufacturer = conn_buf[18];
            let i_product = conn_buf[19];
            let speed_code = conn_buf[23];
            let is_hub = conn_buf[24] != 0;

            // Query V2 for exact port USB 3.x support + SuperSpeed / SuperSpeedPlus capability flags
            let mut v2 = [0u8; 16];
            v2[0..4].copy_from_slice(&port.to_le_bytes());
            v2[4..8].copy_from_slice(&16u32.to_le_bytes());
            v2[8..12].copy_from_slice(&0x07u32.to_le_bytes()); // Usb110 | Usb200 | Usb300
            let mut v2_ret: u32 = 0;
            let v2_ok = unsafe {
                DeviceIoControl(
                    handle,
                    IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX_V2,
                    v2.as_mut_ptr().cast::<c_void>(),
                    16,
                    v2.as_mut_ptr().cast::<c_void>(),
                    16,
                    &mut v2_ret,
                    null_mut(),
                )
            };
            let (
                port_supports_usb3,
                operating_superspeed,
                capable_superspeed,
                operating_superspeed_plus,
                capable_superspeed_plus,
            ) = if v2_ok != 0 && v2_ret >= 16 {
                let protocols = u32::from_le_bytes([v2[8], v2[9], v2[10], v2[11]]);
                let flags = u32::from_le_bytes([v2[12], v2[13], v2[14], v2[15]]);
                (
                    (protocols & 0x04) != 0,
                    (flags & 0x01) != 0,
                    (flags & 0x02) != 0,
                    (flags & 0x04) != 0,
                    (flags & 0x08) != 0,
                )
            } else {
                (
                    speed_code >= 3,
                    speed_code >= 3,
                    bcd_usb >= 0x0300,
                    false,
                    false,
                )
            };

            // Resolve Windows friendly name via driver key name -> SetupAPI lookup, plus USB string descriptor
            let mut drv_buf = [0u8; 520];
            drv_buf[0..4].copy_from_slice(&port.to_le_bytes());
            let mut drv_ret: u32 = 0;
            let drv_ok = unsafe {
                DeviceIoControl(
                    handle,
                    IOCTL_USB_GET_NODE_CONNECTION_DRIVERKEY_NAME,
                    drv_buf.as_mut_ptr().cast::<c_void>(),
                    drv_buf.len() as u32,
                    drv_buf.as_mut_ptr().cast::<c_void>(),
                    drv_buf.len() as u32,
                    &mut drv_ret,
                    null_mut(),
                )
            };
            let mut pnp_meta: Option<&UsbPnpMeta> = None;
            if drv_ok != 0 && drv_ret >= 10 {
                let name_u16: Vec<u16> = drv_buf[8..drv_ret as usize]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|&c| u16::from_le_bytes(c))
                    .collect();
                let nul = name_u16
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(name_u16.len());
                let driver_key = String::from_utf16_lossy(&name_u16[..nul])
                    .trim()
                    .to_ascii_lowercase();
                if !driver_key.is_empty() {
                    pnp_meta = meta_by_driver.get(&driver_key);
                }
            }

            let usb_product_str = read_usb_string_desc(handle, port, i_product);
            let usb_mfg_str = read_usb_string_desc(handle, port, i_manufacturer);

            // Prefer descriptive USB product string over generic "USB Composite Device" / "USB Input Device"
            let pnp_name = pnp_meta.map(|m| m.name.as_str());
            let pnp_is_generic = pnp_name.is_some_and(|n| {
                let l = n.to_ascii_lowercase();
                l == "usb composite device"
                    || l == "usb input device"
                    || l == "usb mass storage device"
                    || l.starts_with("generic ")
                    || l == "dispositivo compuesto usb"
                    || l == "dispositivo de entrada usb"
            });

            let name = match (usb_product_str, pnp_name) {
                (Some(prod), Some(_)) if pnp_is_generic => prod,
                (Some(prod), None) => prod,
                (_, Some(pnp)) => pnp.to_string(),
                (None, None) => format!("USB Device ({vendor_id:04X}:{product_id:04X})"),
            };

            let manufacturer = usb_mfg_str.or_else(|| {
                pnp_meta.and_then(|m| {
                    m.manufacturer.clone().filter(|mfg| {
                        let l = mfg.to_ascii_lowercase();
                        !l.starts_with("(standard")
                            && !l.starts_with("(dispositivos")
                            && !l.starts_with("generic")
                    })
                })
            });

            devices.push(NativeUsbDevice {
                hub_name: hub_name.clone(),
                hub_path: hub_path.clone(),
                port_number: port,
                name,
                manufacturer,
                device_class: pnp_meta.and_then(|m| m.device_class.clone()),
                pnp_id: pnp_meta.map(|m| m.pnp_id.clone()),
                vendor_id,
                product_id,
                bcd_usb,
                speed_code,
                is_hub,
                port_supports_usb3,
                operating_superspeed,
                capable_superspeed,
                operating_superspeed_plus,
                capable_superspeed_plus,
            });
        }

        unsafe {
            let _ = CloseHandle(handle);
        }
    }

    unsafe {
        let _ = SetupDiDestroyDeviceInfoList(hub_set);
    }

    devices
}

/// Enumerates active displays natively via Windows CCD (`QueryDisplayConfig` +
/// `DisplayConfigGetDeviceInfo`) combined with `EnumDisplaySettingsExW` for exact connector
/// (`DisplayPort`/`HDMI`), monitor model, GPU routing, refresh rate, bit depth, and HDR state.
pub fn enumerate_detailed_displays_native() -> Vec<NativeDetailedDisplay> {
    use std::collections::HashMap;
    use windows_sys::Win32::Devices::Display::{
        DisplayConfigGetDeviceInfo, GetDisplayConfigBufferSizes, QueryDisplayConfig,
        DISPLAYCONFIG_ADAPTER_NAME, DISPLAYCONFIG_DEVICE_INFO_GET_ADAPTER_NAME,
        DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME, DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME,
        DISPLAYCONFIG_DEVICE_INFO_HEADER, DISPLAYCONFIG_MODE_INFO,
        DISPLAYCONFIG_OUTPUT_TECHNOLOGY_DISPLAYPORT_EMBEDDED,
        DISPLAYCONFIG_OUTPUT_TECHNOLOGY_DISPLAYPORT_EXTERNAL, DISPLAYCONFIG_OUTPUT_TECHNOLOGY_DVI,
        DISPLAYCONFIG_OUTPUT_TECHNOLOGY_HD15, DISPLAYCONFIG_OUTPUT_TECHNOLOGY_HDMI,
        DISPLAYCONFIG_OUTPUT_TECHNOLOGY_INTERNAL, DISPLAYCONFIG_OUTPUT_TECHNOLOGY_LVDS,
        DISPLAYCONFIG_OUTPUT_TECHNOLOGY_MIRACAST, DISPLAYCONFIG_OUTPUT_TECHNOLOGY_UDI_EXTERNAL,
        DISPLAYCONFIG_PATH_INFO, DISPLAYCONFIG_SOURCE_DEVICE_NAME,
        DISPLAYCONFIG_TARGET_DEVICE_NAME, QDC_ONLY_ACTIVE_PATHS,
    };

    #[repr(C)]
    struct AdvancedColorInfo {
        header: DISPLAYCONFIG_DEVICE_INFO_HEADER,
        value: u32,
        color_encoding: u32,
        bits_per_color_channel: u32,
    }
    const DISPLAYCONFIG_DEVICE_INFO_GET_ADVANCED_COLOR_INFO: i32 = 9;

    // 1. Collect GDI display modes (resolution, current Hz, max Hz at current res, primary) keyed by `\\.\DISPLAYx`
    struct GdiMode {
        primary: bool,
        width: i32,
        height: i32,
        current_hz: i32,
        max_hz: i32,
    }
    let mut gdi_map: HashMap<String, GdiMode> = HashMap::new();
    let mut gdi_idx: u32 = 0;
    loop {
        let mut dd: DISPLAY_DEVICEW = unsafe { zeroed() };
        dd.cb = size_of::<DISPLAY_DEVICEW>() as u32;
        if unsafe { EnumDisplayDevicesW(null(), gdi_idx, &mut dd, 0) } == 0 {
            break;
        }
        gdi_idx += 1;
        if (dd.StateFlags & DISPLAY_DEVICE_ACTIVE) == 0 {
            continue;
        }

        let mut cur: DEVMODEW = unsafe { zeroed() };
        cur.dmSize = size_of::<DEVMODEW>() as u16;
        if unsafe {
            EnumDisplaySettingsExW(dd.DeviceName.as_ptr(), ENUM_CURRENT_SETTINGS, &mut cur, 0)
        } == 0
        {
            continue;
        }

        let cur_hz = cur.dmDisplayFrequency as i32;
        let mut max_hz = cur_hz;
        let mut m_idx: u32 = 0;
        loop {
            let mut mode: DEVMODEW = unsafe { zeroed() };
            mode.dmSize = size_of::<DEVMODEW>() as u16;
            if unsafe { EnumDisplaySettingsExW(dd.DeviceName.as_ptr(), m_idx, &mut mode, 0) } == 0 {
                break;
            }
            m_idx += 1;
            if mode.dmPelsWidth == cur.dmPelsWidth
                && mode.dmPelsHeight == cur.dmPelsHeight
                && (mode.dmDisplayFrequency as i32) > max_hz
            {
                max_hz = mode.dmDisplayFrequency as i32;
            }
        }

        let end = dd
            .DeviceName
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(dd.DeviceName.len());
        let gdi_name = String::from_utf16_lossy(&dd.DeviceName[..end]);
        gdi_map.insert(
            gdi_name.to_ascii_uppercase(),
            GdiMode {
                primary: (dd.StateFlags & DISPLAY_DEVICE_PRIMARY_DEVICE) != 0,
                width: cur.dmPelsWidth as i32,
                height: cur.dmPelsHeight as i32,
                current_hz: cur_hz,
                max_hz,
            },
        );
    }

    // 2. Query active CCD paths via QueryDisplayConfig
    let mut num_paths: u32 = 0;
    let mut num_modes: u32 = 0;
    if unsafe { GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &mut num_paths, &mut num_modes) }
        != 0
        || num_paths == 0
    {
        return Vec::new();
    }

    let mut paths: Vec<DISPLAYCONFIG_PATH_INFO> = vec![unsafe { zeroed() }; num_paths as usize];
    let mut modes: Vec<DISPLAYCONFIG_MODE_INFO> = vec![unsafe { zeroed() }; num_modes as usize];
    if unsafe {
        QueryDisplayConfig(
            QDC_ONLY_ACTIVE_PATHS,
            &mut num_paths,
            paths.as_mut_ptr(),
            &mut num_modes,
            modes.as_mut_ptr(),
            null_mut(),
        )
    } != 0
    {
        return Vec::new();
    }

    let mut out = Vec::new();
    for path in paths.iter().take(num_paths as usize) {
        // Target friendly monitor name + output connector
        let mut target_name: DISPLAYCONFIG_TARGET_DEVICE_NAME = unsafe { zeroed() };
        target_name.header.r#type = DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME;
        target_name.header.size = size_of::<DISPLAYCONFIG_TARGET_DEVICE_NAME>() as u32;
        target_name.header.adapterId = path.targetInfo.adapterId;
        target_name.header.id = path.targetInfo.id;

        let friendly_name = if unsafe { DisplayConfigGetDeviceInfo(&mut target_name.header) } == 0 {
            let end = target_name
                .monitorFriendlyDeviceName
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(target_name.monitorFriendlyDeviceName.len());
            String::from_utf16_lossy(&target_name.monitorFriendlyDeviceName[..end])
                .trim()
                .to_string()
        } else {
            String::new()
        };

        // GDI source name (`\\.\DISPLAY1`)
        let mut source_name: DISPLAYCONFIG_SOURCE_DEVICE_NAME = unsafe { zeroed() };
        source_name.header.r#type = DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME;
        source_name.header.size = size_of::<DISPLAYCONFIG_SOURCE_DEVICE_NAME>() as u32;
        source_name.header.adapterId = path.sourceInfo.adapterId;
        source_name.header.id = path.sourceInfo.id;

        let gdi_name = if unsafe { DisplayConfigGetDeviceInfo(&mut source_name.header) } == 0 {
            let end = source_name
                .viewGdiDeviceName
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(source_name.viewGdiDeviceName.len());
            String::from_utf16_lossy(&source_name.viewGdiDeviceName[..end])
                .trim()
                .to_string()
        } else {
            String::new()
        };

        // Adapter device path (contains `PCI#VEN_XXXX&DEV_YYYY`)
        let mut adapter_name: DISPLAYCONFIG_ADAPTER_NAME = unsafe { zeroed() };
        adapter_name.header.r#type = DISPLAYCONFIG_DEVICE_INFO_GET_ADAPTER_NAME;
        adapter_name.header.size = size_of::<DISPLAYCONFIG_ADAPTER_NAME>() as u32;
        adapter_name.header.adapterId = path.sourceInfo.adapterId;

        let adapter_path = if unsafe { DisplayConfigGetDeviceInfo(&mut adapter_name.header) } == 0 {
            let end = adapter_name
                .adapterDevicePath
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(adapter_name.adapterDevicePath.len());
            String::from_utf16_lossy(&adapter_name.adapterDevicePath[..end])
                .trim()
                .to_string()
        } else {
            String::new()
        };

        // Advanced Color (bit depth + HDR)
        let mut color_info: AdvancedColorInfo = unsafe { zeroed() };
        color_info.header.r#type = DISPLAYCONFIG_DEVICE_INFO_GET_ADVANCED_COLOR_INFO;
        color_info.header.size = size_of::<AdvancedColorInfo>() as u32;
        color_info.header.adapterId = path.targetInfo.adapterId;
        color_info.header.id = path.targetInfo.id;
        let (bits_per_channel, hdr_supported, hdr_enabled) =
            if unsafe { DisplayConfigGetDeviceInfo(&mut color_info.header) } == 0 {
                let bits = (color_info.bits_per_color_channel > 0)
                    .then_some(color_info.bits_per_color_channel);
                let supported = (color_info.value & 0x01) != 0;
                let enabled = (color_info.value & 0x02) != 0;
                (bits, supported, enabled)
            } else {
                (None, false, false)
            };

        let connector = match path.targetInfo.outputTechnology {
            DISPLAYCONFIG_OUTPUT_TECHNOLOGY_DISPLAYPORT_EXTERNAL => "DisplayPort",
            DISPLAYCONFIG_OUTPUT_TECHNOLOGY_DISPLAYPORT_EMBEDDED => "eDP (Internal)",
            DISPLAYCONFIG_OUTPUT_TECHNOLOGY_HDMI => "HDMI",
            DISPLAYCONFIG_OUTPUT_TECHNOLOGY_DVI => "DVI",
            DISPLAYCONFIG_OUTPUT_TECHNOLOGY_HD15 => "VGA",
            DISPLAYCONFIG_OUTPUT_TECHNOLOGY_LVDS | DISPLAYCONFIG_OUTPUT_TECHNOLOGY_INTERNAL => {
                "Internal Panel"
            }
            DISPLAYCONFIG_OUTPUT_TECHNOLOGY_UDI_EXTERNAL => "UDI / Digital",
            DISPLAYCONFIG_OUTPUT_TECHNOLOGY_MIRACAST => "Wireless (Miracast)",
            _ => "Digital",
        }
        .to_string();

        let gdi_key = gdi_name.to_ascii_uppercase();
        let (primary, width, height, current_hz, max_hz) = if let Some(m) = gdi_map.get(&gdi_key) {
            (m.primary, m.width, m.height, m.current_hz, m.max_hz)
        } else {
            (false, 0, 0, 0, 0)
        };

        if width == 0 || height == 0 {
            continue;
        }

        out.push(NativeDetailedDisplay {
            friendly_name: if friendly_name.is_empty() {
                format!("Display {}", out.len() + 1)
            } else {
                friendly_name
            },
            gdi_name,
            adapter_path,
            connector,
            primary,
            width,
            height,
            current_hz,
            max_hz,
            bits_per_channel,
            hdr_supported,
            hdr_enabled,
        });
    }

    out
}
