//! Windows 原生延迟渲染虚拟文件剪贴板（`CFSTR_FILEDESCRIPTORW` + `CFSTR_FILECONTENTS` + `IStream`）。
//!
//! 原理与 RDP 文件复制粘贴一致：收到对端 `ClipboardOffer` 后（`> 2 MiB` 文件/文件夹），
//! 立即在常驻 STA 线程上注册虚拟 `IDataObject`（~10ms 完成，零预传），用户按下 `Ctrl+V` /
//! 右键粘贴时由 Windows Explorer 主动调用 `GetData(CFSTR_FILECONTENTS)` 并弹出原生进度条
//! （进度、速度、剩余时间、取消按钮），经 `IStream::Read` 按需流式读取 `BLK2` 二进制通道。

use std::ffi::c_void;
use std::mem::ManuallyDrop;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use tokio::sync::mpsc as tokio_mpsc;
use windows::core::{implement, Result as WinResult, HRESULT, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    GlobalFree, DV_E_FORMATETC, DV_E_LINDEX, DV_E_TYMED, E_ABORT, E_FAIL, E_INVALIDARG, E_NOTIMPL,
    E_POINTER, HGLOBAL, HWND, LPARAM, LRESULT, S_FALSE, S_OK, WPARAM,
};
use windows::Win32::System::Com::{
    CoTaskMemAlloc, IAdviseSink, IDataObject, IDataObject_Impl, IEnumFORMATETC, IEnumSTATDATA,
    ISequentialStream_Impl, IStream, IStream_Impl, DATADIR_GET, DVASPECT_CONTENT, FORMATETC,
    LOCKTYPE, STATFLAG, STATFLAG_NONAME, STATSTG, STGC, STGM, STGMEDIUM, STGMEDIUM_0, STGM_READ,
    STGTY_STREAM, STREAM_SEEK, STREAM_SEEK_CUR, STREAM_SEEK_END, STREAM_SEEK_SET, TYMED_HGLOBAL,
    TYMED_ISTREAM,
};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::System::Memory::{
    GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE, GMEM_ZEROINIT,
};

const FILE_ATTRIBUTE_DIRECTORY_VAL: u32 = 0x0000_0010;
const FILE_ATTRIBUTE_NORMAL_VAL: u32 = 0x0000_0080;
use windows::Win32::System::Ole::{
    OleInitialize, OleIsCurrentClipboard, OleSetClipboard, OleUninitialize,
};
use windows::Win32::UI::Shell::{
    SHCreateStdEnumFmtEtc, FD_ATTRIBUTES, FD_FILESIZE, FD_PROGRESSUI, FILEDESCRIPTORW,
    FILEGROUPDESCRIPTORW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW, PostMessageW,
    PostThreadMessageW, RegisterClassW, TranslateMessage, HWND_MESSAGE, MSG, WM_APP, WM_QUIT,
    WNDCLASSW,
};

use crate::clipboard_offer::{parse_sha256_hex, ClipboardFileEntry, ClipboardOffer};

const WM_VC_PUBLISH: u32 = WM_APP + 0x41;
const WM_VC_CLEAR: u32 = WM_APP + 0x42;
const DROPEFFECT_COPY: u32 = 1;
const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const STREAM_POLL_INTERVAL: Duration = Duration::from_millis(50);
const MAX_WIN_VIRTUAL_PATH_UTF16: usize = 259;

/// 由 `IStream::Read` 消费的二进制分块消息。
#[derive(Debug)]
pub enum VirtualChunk {
    Data {
        offset: u64,
        bytes: Vec<u8>,
        eof: bool,
        sha256: Option<String>,
    },
    Error(String),
}

/// 当 Explorer 调用 `GetData(CFSTR_FILECONTENTS, lindex)` 时发往会话泵的拉取请求。
pub struct VirtualPullRequest {
    pub offer_id: String,
    pub entry_id: String,
    pub chunk_tx: SyncSender<VirtualChunk>,
    pub cancel: Arc<AtomicBool>,
}

/// 当 Explorer 在 EOF 前释放 `IStream`（点取消）时发往会话泵的取消请求。
pub struct VirtualCancelRequest {
    pub offer_id: String,
    pub entry_id: String,
}

struct PublishJob {
    offer: ClipboardOffer,
    pull_tx: tokio_mpsc::UnboundedSender<VirtualPullRequest>,
    cancel_tx: Option<tokio_mpsc::UnboundedSender<VirtualCancelRequest>>,
    batch_cancel: Arc<AtomicBool>,
    reply: mpsc::SyncSender<Result<(), String>>,
}

struct ClearJob {
    reply: mpsc::SyncSender<()>,
}

#[derive(Clone, Copy)]
struct ClipboardFormats {
    descriptor: u16,
    contents: u16,
    drop_effect: u16,
}

impl ClipboardFormats {
    fn register() -> Result<Self, String> {
        let cf_desc = register_clipboard_format("FileGroupDescriptorW")?;
        let cf_cont = register_clipboard_format("FileContents")?;
        let cf_eff = register_clipboard_format("Preferred DropEffect")?;
        Ok(Self {
            descriptor: cf_desc,
            contents: cf_cont,
            drop_effect: cf_eff,
        })
    }
}

fn register_clipboard_format(name: &str) -> Result<u16, String> {
    type RegisterFn = unsafe extern "system" fn(*const u16) -> u32;
    let wide_dll: Vec<u16> = "user32.dll\0".encode_utf16().collect();
    let wide_name: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: 加载系统内置 user32.dll 并按 NUL 结尾名称解析 RegisterClipboardFormatW。
    let fmt = unsafe {
        let h = LoadLibraryW(PCWSTR(wide_dll.as_ptr()))
            .map_err(|e| format!("LoadLibraryW(user32.dll): {e}"))?;
        let sym = GetProcAddress(h, windows::core::s!("RegisterClipboardFormatW"))
            .ok_or_else(|| "RegisterClipboardFormatW not found".to_string())?;
        let f: RegisterFn = std::mem::transmute(sym);
        f(wide_name.as_ptr())
    };
    if fmt == 0 || fmt > u16::MAX as u32 {
        return Err(format!("RegisterClipboardFormatW({name}) failed"));
    }
    Ok(fmt as u16)
}

/// 检查整份清单的所有文件路径是否可放入 Windows `FILEDESCRIPTORW.cFileName`（≤259 UTF-16 码元）。
pub fn can_publish_virtual_offer(offer: &ClipboardOffer) -> bool {
    if offer.files.is_empty() {
        return false;
    }
    offer.files.iter().all(|e| {
        let win_rel = e.rel_path.replace('/', "\\");
        !win_rel.is_empty() && win_rel.encode_utf16().count() <= MAX_WIN_VIRTUAL_PATH_UTF16
    })
}

/// 常驻 STA 虚拟剪贴板宿主（可安全跨线程调用 `publish` / `clear` / `Drop`）。
pub struct VirtualClipboardHost {
    hwnd_raw: isize,
    thread_id: u32,
    active_cancel: Mutex<Option<Arc<AtomicBool>>>,
    thread: Option<JoinHandle<()>>,
}

impl VirtualClipboardHost {
    /// 启动常驻 STA 线程并创建隐藏 `HWND_MESSAGE` 消息窗口。
    pub fn start() -> Result<Self, String> {
        let (init_tx, init_rx) = mpsc::sync_channel::<Result<(isize, u32), String>>(1);
        let thread = std::thread::Builder::new()
            .name("mrd-vclip-sta".into())
            .spawn(move || sta_thread_main(init_tx))
            .map_err(|e| format!("spawn virtual clipboard STA thread: {e}"))?;
        let (hwnd_raw, thread_id) = init_rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| "virtual clipboard STA init timeout".to_string())??;
        Ok(Self {
            hwnd_raw,
            thread_id,
            active_cancel: Mutex::new(None),
            thread: Some(thread),
        })
    }

    /// 立即在 Windows 系统剪贴板发布延迟渲染虚拟文件清单（~10ms 返回，零文件内容预传）。
    pub fn publish(
        &self,
        offer: ClipboardOffer,
        pull_tx: tokio_mpsc::UnboundedSender<VirtualPullRequest>,
        cancel_tx: Option<tokio_mpsc::UnboundedSender<VirtualCancelRequest>>,
    ) -> Result<(), String> {
        if !can_publish_virtual_offer(&offer) {
            return Err("offer contains empty or overlong (>259 UTF-16) path".into());
        }
        let batch_cancel = Arc::new(AtomicBool::new(false));
        if let Some(prev) = self
            .active_cancel
            .lock()
            .unwrap()
            .replace(batch_cancel.clone())
        {
            prev.store(true, Ordering::Release);
        }
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let job = Box::new(PublishJob {
            offer,
            pull_tx,
            cancel_tx,
            batch_cancel,
            reply: reply_tx,
        });
        let raw = Box::into_raw(job);
        // SAFETY: 向 STA 线程消息窗投递 PublishJob 指针，STA 线程接收后立刻 Box::from_raw 回收。
        let ok = unsafe {
            PostMessageW(
                Some(HWND(self.hwnd_raw as *mut c_void)),
                WM_VC_PUBLISH,
                WPARAM(0),
                LPARAM(raw as isize),
            )
        };
        if ok.is_err() {
            unsafe {
                drop(Box::from_raw(raw));
            }
            return Err("post virtual clipboard publish message failed".into());
        }
        reply_rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| "virtual clipboard publish timeout".to_string())?
    }

    /// 取消当前在途 `IStream::Read`；若系统剪贴板仍归本对象所有则安全清空。
    pub fn clear(&self) {
        if let Some(prev) = self.active_cancel.lock().unwrap().take() {
            prev.store(true, Ordering::Release);
        }
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let job = Box::new(ClearJob { reply: reply_tx });
        let raw = Box::into_raw(job);
        // SAFETY: 同 publish；STA 线程消费后释放。
        let ok = unsafe {
            PostMessageW(
                Some(HWND(self.hwnd_raw as *mut c_void)),
                WM_VC_CLEAR,
                WPARAM(0),
                LPARAM(raw as isize),
            )
        };
        if ok.is_err() {
            unsafe {
                drop(Box::from_raw(raw));
            }
            return;
        }
        let _ = reply_rx.recv_timeout(Duration::from_secs(2));
    }
}

impl Drop for VirtualClipboardHost {
    fn drop(&mut self) {
        self.clear();
        // SAFETY: 通知 STA 线程退出消息循环。
        unsafe {
            let _ = PostThreadMessageW(self.thread_id, WM_QUIT, WPARAM(0), LPARAM(0));
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

struct StaState {
    formats: ClipboardFormats,
    current_obj: Option<IDataObject>,
    current_cancel: Option<Arc<AtomicBool>>,
}

unsafe extern "system" fn sta_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_VC_PUBLISH => {
            let job = unsafe { Box::from_raw(lparam.0 as *mut PublishJob) };
            let ptr = unsafe {
                windows::Win32::UI::WindowsAndMessaging::GetWindowLongPtrW(
                    hwnd,
                    windows::Win32::UI::WindowsAndMessaging::GWLP_USERDATA,
                ) as *mut StaState
            };
            let res = if ptr.is_null() {
                Err("virtual clipboard STA state missing".into())
            } else {
                let st = unsafe { &mut *ptr };
                if let Some(prev) = st.current_cancel.replace(job.batch_cancel.clone()) {
                    prev.store(true, Ordering::Release);
                }
                let obj: IDataObject = VirtualFileDataObject {
                    offer_id: job.offer.offer_id,
                    files: job.offer.files,
                    formats: st.formats,
                    pull_tx: job.pull_tx,
                    cancel_tx: job.cancel_tx,
                    batch_cancel: job.batch_cancel,
                }
                .into();
                match unsafe { OleSetClipboard(&obj) } {
                    Ok(()) => {
                        st.current_obj = Some(obj);
                        Ok(())
                    }
                    Err(e) => Err(format!("OleSetClipboard failed: {e}")),
                }
            };
            let _ = job.reply.send(res);
            LRESULT(0)
        }
        WM_VC_CLEAR => {
            let job = unsafe { Box::from_raw(lparam.0 as *mut ClearJob) };
            let ptr = unsafe {
                windows::Win32::UI::WindowsAndMessaging::GetWindowLongPtrW(
                    hwnd,
                    windows::Win32::UI::WindowsAndMessaging::GWLP_USERDATA,
                ) as *mut StaState
            };
            if !ptr.is_null() {
                let st = unsafe { &mut *ptr };
                if let Some(prev) = st.current_cancel.take() {
                    prev.store(true, Ordering::Release);
                }
                if let Some(obj) = st.current_obj.take() {
                    // 仅当本虚拟对象仍在系统剪贴板上时才清空，绝不误删用户新复制的内容。
                    if unsafe { OleIsCurrentClipboard(&obj) }.is_ok() {
                        let _ = unsafe { OleSetClipboard(None) };
                    }
                }
            }
            let _ = job.reply.send(());
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

fn sta_thread_main(init_tx: mpsc::SyncSender<Result<(isize, u32), String>>) {
    let ole_ok = unsafe { OleInitialize(None) }.is_ok();
    if !ole_ok {
        let _ = init_tx.send(Err("OleInitialize failed".into()));
        return;
    }
    let formats = match ClipboardFormats::register() {
        Ok(f) => f,
        Err(e) => {
            let _ = init_tx.send(Err(e));
            unsafe { OleUninitialize() };
            return;
        }
    };
    let class_name: Vec<u16> = "MobiHopVirtualClipboardWnd\0".encode_utf16().collect();
    let wc = WNDCLASSW {
        lpfnWndProc: Some(sta_wnd_proc),
        lpszClassName: PCWSTR(class_name.as_ptr()),
        ..Default::default()
    };
    unsafe {
        let _ = RegisterClassW(&wc);
    }
    let hwnd = match unsafe {
        CreateWindowExW(
            Default::default(),
            PCWSTR(class_name.as_ptr()),
            PCWSTR(class_name.as_ptr()),
            Default::default(),
            0,
            0,
            0,
            0,
            Some(HWND_MESSAGE),
            None,
            None,
            None,
        )
    } {
        Ok(h) => h,
        Err(e) => {
            let _ = init_tx.send(Err(format!("CreateWindowExW failed: {e}")));
            unsafe { OleUninitialize() };
            return;
        }
    };
    let state = Box::new(StaState {
        formats,
        current_obj: None,
        current_cancel: None,
    });
    let state_ptr = Box::into_raw(state);
    unsafe {
        windows::Win32::UI::WindowsAndMessaging::SetWindowLongPtrW(
            hwnd,
            windows::Win32::UI::WindowsAndMessaging::GWLP_USERDATA,
            state_ptr as isize,
        );
    }
    let tid = unsafe { windows::Win32::System::Threading::GetCurrentThreadId() };
    let _ = init_tx.send(Ok((hwnd.0 as isize, tid)));

    let mut msg = MSG::default();
    unsafe {
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        let st = Box::from_raw(state_ptr);
        if let Some(prev) = st.current_cancel {
            prev.store(true, Ordering::Release);
        }
        if let Some(obj) = st.current_obj {
            if OleIsCurrentClipboard(&obj).is_ok() {
                let _ = OleSetClipboard(None);
            }
        }
        let _ = DestroyWindow(hwnd);
        OleUninitialize();
    }
}

#[implement(IDataObject)]
struct VirtualFileDataObject {
    offer_id: String,
    files: Vec<ClipboardFileEntry>,
    formats: ClipboardFormats,
    pull_tx: tokio_mpsc::UnboundedSender<VirtualPullRequest>,
    cancel_tx: Option<tokio_mpsc::UnboundedSender<VirtualCancelRequest>>,
    batch_cancel: Arc<AtomicBool>,
}

impl VirtualFileDataObject {
    fn format_list(&self) -> [FORMATETC; 3] {
        [
            FORMATETC {
                cfFormat: self.formats.descriptor,
                ptd: std::ptr::null_mut(),
                dwAspect: DVASPECT_CONTENT.0,
                lindex: -1,
                tymed: TYMED_HGLOBAL.0 as u32,
            },
            FORMATETC {
                cfFormat: self.formats.contents,
                ptd: std::ptr::null_mut(),
                dwAspect: DVASPECT_CONTENT.0,
                lindex: -1,
                tymed: TYMED_ISTREAM.0 as u32,
            },
            FORMATETC {
                cfFormat: self.formats.drop_effect,
                ptd: std::ptr::null_mut(),
                dwAspect: DVASPECT_CONTENT.0,
                lindex: -1,
                tymed: TYMED_HGLOBAL.0 as u32,
            },
        ]
    }

    fn build_descriptor_hglobal(&self) -> WinResult<HGLOBAL> {
        let count = self.files.len();
        let header_size = std::mem::size_of::<FILEGROUPDESCRIPTORW>();
        let item_size = std::mem::size_of::<FILEDESCRIPTORW>();
        let total_size = header_size + count.saturating_sub(1) * item_size;
        let hmem = unsafe { GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, total_size) }?;
        let ptr = unsafe { GlobalLock(hmem) } as *mut FILEGROUPDESCRIPTORW;
        if ptr.is_null() {
            unsafe {
                let _ = GlobalFree(Some(hmem));
            }
            return Err(E_FAIL.into());
        }
        unsafe {
            (*ptr).cItems = count as u32;
            let items_ptr = (*ptr).fgd.as_mut_ptr();
            for (i, entry) in self.files.iter().enumerate() {
                let fd = &mut *items_ptr.add(i);
                fd.dwFlags = (FD_ATTRIBUTES.0 | FD_FILESIZE.0 | FD_PROGRESSUI.0) as u32;
                if entry.is_dir {
                    fd.dwFileAttributes = FILE_ATTRIBUTE_DIRECTORY_VAL;
                    fd.nFileSizeHigh = 0;
                    fd.nFileSizeLow = 0;
                } else {
                    fd.dwFileAttributes = FILE_ATTRIBUTE_NORMAL_VAL;
                    fd.nFileSizeHigh = (entry.size >> 32) as u32;
                    fd.nFileSizeLow = (entry.size & 0xFFFF_FFFF) as u32;
                }
                let win_rel = entry.rel_path.replace('/', "\\");
                let utf16: Vec<u16> = win_rel.encode_utf16().collect();
                let mut name_buf = [0u16; 260];
                let copy_len = utf16.len().min(name_buf.len() - 1);
                name_buf[..copy_len].copy_from_slice(&utf16[..copy_len]);
                std::ptr::addr_of_mut!(fd.cFileName).write_unaligned(name_buf);
            }
            let _ = GlobalUnlock(hmem);
        }
        Ok(hmem)
    }

    fn build_drop_effect_hglobal(&self) -> WinResult<HGLOBAL> {
        let hmem =
            unsafe { GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, std::mem::size_of::<u32>()) }?;
        let ptr = unsafe { GlobalLock(hmem) } as *mut u32;
        if ptr.is_null() {
            unsafe {
                let _ = GlobalFree(Some(hmem));
            }
            return Err(E_FAIL.into());
        }
        unsafe {
            *ptr = DROPEFFECT_COPY;
            let _ = GlobalUnlock(hmem);
        }
        Ok(hmem)
    }
}

impl IDataObject_Impl for VirtualFileDataObject_Impl {
    fn GetData(&self, pformatetcin: *const FORMATETC) -> WinResult<STGMEDIUM> {
        if pformatetcin.is_null() {
            return Err(E_INVALIDARG.into());
        }
        let fmt = unsafe { &*pformatetcin };
        if fmt.dwAspect != DVASPECT_CONTENT.0 {
            return Err(DV_E_FORMATETC.into());
        }
        if fmt.cfFormat == self.formats.descriptor {
            if (fmt.tymed & (TYMED_HGLOBAL.0 as u32)) == 0 {
                return Err(DV_E_TYMED.into());
            }
            let hmem = self.build_descriptor_hglobal()?;
            return Ok(STGMEDIUM {
                tymed: TYMED_HGLOBAL.0 as u32,
                u: STGMEDIUM_0 { hGlobal: hmem },
                pUnkForRelease: ManuallyDrop::new(None),
            });
        }
        if fmt.cfFormat == self.formats.drop_effect {
            if (fmt.tymed & (TYMED_HGLOBAL.0 as u32)) == 0 {
                return Err(DV_E_TYMED.into());
            }
            let hmem = self.build_drop_effect_hglobal()?;
            return Ok(STGMEDIUM {
                tymed: TYMED_HGLOBAL.0 as u32,
                u: STGMEDIUM_0 { hGlobal: hmem },
                pUnkForRelease: ManuallyDrop::new(None),
            });
        }
        if fmt.cfFormat == self.formats.contents {
            if (fmt.tymed & (TYMED_ISTREAM.0 as u32)) == 0 {
                return Err(DV_E_TYMED.into());
            }
            if fmt.lindex < 0 {
                return Err(DV_E_LINDEX.into());
            }
            let idx = fmt.lindex as usize;
            let Some(entry) = self.files.get(idx) else {
                return Err(DV_E_LINDEX.into());
            };
            if entry.is_dir {
                return Err(DV_E_LINDEX.into());
            }
            let (chunk_tx, chunk_rx) = mpsc::sync_channel::<VirtualChunk>(32);
            let entry_cancel = Arc::new(AtomicBool::new(false));
            if self
                .pull_tx
                .send(VirtualPullRequest {
                    offer_id: self.offer_id.clone(),
                    entry_id: entry.entry_id.clone(),
                    chunk_tx,
                    cancel: entry_cancel.clone(),
                })
                .is_err()
            {
                return Err(E_FAIL.into());
            }
            let stream: IStream = RemoteFileStream {
                offer_id: self.offer_id.clone(),
                entry_id: entry.entry_id.clone(),
                file_name: entry
                    .rel_path
                    .rsplit('/')
                    .next()
                    .unwrap_or(&entry.rel_path)
                    .to_string(),
                total_size: entry.size,
                chunk_rx: Mutex::new(chunk_rx),
                state: Mutex::new(StreamState {
                    pending: Vec::new(),
                    pending_pos: 0,
                    bytes_read: 0,
                    received_bytes: 0,
                    eof_seen: entry.size == 0,
                    done: entry.size == 0,
                    expected_sha: None,
                    hasher: Sha256::new(),
                    last_activity: Instant::now(),
                }),
                batch_cancel: self.batch_cancel.clone(),
                entry_cancel,
                cancel_tx: self.cancel_tx.clone(),
                finished: AtomicBool::new(entry.size == 0),
                bytes_read_atomic: AtomicU64::new(0),
            }
            .into();
            return Ok(STGMEDIUM {
                tymed: TYMED_ISTREAM.0 as u32,
                u: STGMEDIUM_0 {
                    pstm: ManuallyDrop::new(Some(stream)),
                },
                pUnkForRelease: ManuallyDrop::new(None),
            });
        }
        Err(DV_E_FORMATETC.into())
    }

    fn GetDataHere(
        &self,
        _pformatetc: *const FORMATETC,
        _pmedium: *mut STGMEDIUM,
    ) -> WinResult<()> {
        Err(E_NOTIMPL.into())
    }

    fn QueryGetData(&self, pformatetc: *const FORMATETC) -> HRESULT {
        if pformatetc.is_null() {
            return E_INVALIDARG;
        }
        let fmt = unsafe { &*pformatetc };
        if fmt.dwAspect != DVASPECT_CONTENT.0 {
            return DV_E_FORMATETC;
        }
        if fmt.cfFormat == self.formats.descriptor || fmt.cfFormat == self.formats.drop_effect {
            if (fmt.tymed & (TYMED_HGLOBAL.0 as u32)) == 0 {
                return DV_E_TYMED;
            }
            if fmt.lindex != -1 {
                return DV_E_LINDEX;
            }
            return S_OK;
        }
        if fmt.cfFormat == self.formats.contents {
            if (fmt.tymed & (TYMED_ISTREAM.0 as u32)) == 0 {
                return DV_E_TYMED;
            }
            if fmt.lindex == -1 || (fmt.lindex >= 0 && (fmt.lindex as usize) < self.files.len()) {
                return S_OK;
            }
            return DV_E_LINDEX;
        }
        DV_E_FORMATETC
    }

    fn GetCanonicalFormatEtc(
        &self,
        _pformatectin: *const FORMATETC,
        pformatetcout: *mut FORMATETC,
    ) -> HRESULT {
        if !pformatetcout.is_null() {
            unsafe {
                (*pformatetcout).ptd = std::ptr::null_mut();
            }
        }
        windows::Win32::Foundation::DATA_S_SAMEFORMATETC
    }

    fn SetData(
        &self,
        _pformatetc: *const FORMATETC,
        _pmedium: *const STGMEDIUM,
        _frelease: windows::core::BOOL,
    ) -> WinResult<()> {
        Err(E_NOTIMPL.into())
    }

    fn EnumFormatEtc(&self, dwdirection: u32) -> WinResult<IEnumFORMATETC> {
        if dwdirection != DATADIR_GET.0 as u32 {
            return Err(E_NOTIMPL.into());
        }
        let list = self.format_list();
        unsafe { SHCreateStdEnumFmtEtc(&list) }
    }

    fn DAdvise(
        &self,
        _pformatetc: *const FORMATETC,
        _advf: u32,
        _padvsink: windows::core::Ref<IAdviseSink>,
    ) -> WinResult<u32> {
        Err(windows::Win32::Foundation::OLE_E_ADVISENOTSUPPORTED.into())
    }

    fn DUnadvise(&self, _dwconnection: u32) -> WinResult<()> {
        Err(windows::Win32::Foundation::OLE_E_ADVISENOTSUPPORTED.into())
    }

    fn EnumDAdvise(&self) -> WinResult<IEnumSTATDATA> {
        Err(windows::Win32::Foundation::OLE_E_ADVISENOTSUPPORTED.into())
    }
}

struct StreamState {
    pending: Vec<u8>,
    pending_pos: usize,
    bytes_read: u64,
    received_bytes: u64,
    eof_seen: bool,
    done: bool,
    expected_sha: Option<String>,
    hasher: Sha256,
    last_activity: Instant,
}

#[implement(IStream)]
struct RemoteFileStream {
    offer_id: String,
    entry_id: String,
    file_name: String,
    total_size: u64,
    chunk_rx: Mutex<mpsc::Receiver<VirtualChunk>>,
    state: Mutex<StreamState>,
    batch_cancel: Arc<AtomicBool>,
    entry_cancel: Arc<AtomicBool>,
    cancel_tx: Option<tokio_mpsc::UnboundedSender<VirtualCancelRequest>>,
    finished: AtomicBool,
    bytes_read_atomic: AtomicU64,
}

impl Drop for RemoteFileStream {
    fn drop(&mut self) {
        if !self.finished.load(Ordering::Acquire) {
            self.entry_cancel.store(true, Ordering::Release);
            if let Some(tx) = &self.cancel_tx {
                let _ = tx.send(VirtualCancelRequest {
                    offer_id: self.offer_id.clone(),
                    entry_id: self.entry_id.clone(),
                });
            }
        }
    }
}

impl ISequentialStream_Impl for RemoteFileStream_Impl {
    fn Read(&self, pv: *mut c_void, cb: u32, pcbread: *mut u32) -> HRESULT {
        if pv.is_null() && cb > 0 {
            return E_POINTER;
        }
        if !pcbread.is_null() {
            unsafe {
                *pcbread = 0;
            }
        }
        if cb == 0 {
            return S_OK;
        }
        let dst = unsafe { std::slice::from_raw_parts_mut(pv as *mut u8, cb as usize) };
        let mut filled = 0usize;
        let rx = self.chunk_rx.lock().unwrap();
        let mut st = self.state.lock().unwrap();
        if st.done {
            return S_FALSE;
        }
        while filled < dst.len() {
            if self.batch_cancel.load(Ordering::Acquire)
                || self.entry_cancel.load(Ordering::Acquire)
            {
                st.done = true;
                return E_ABORT;
            }
            if st.pending_pos < st.pending.len() {
                let take = (st.pending.len() - st.pending_pos).min(dst.len() - filled);
                dst[filled..filled + take]
                    .copy_from_slice(&st.pending[st.pending_pos..st.pending_pos + take]);
                st.pending_pos += take;
                filled += take;
                st.bytes_read += take as u64;
                self.bytes_read_atomic
                    .store(st.bytes_read, Ordering::Release);
                if st.pending_pos == st.pending.len() {
                    st.pending.clear();
                    st.pending_pos = 0;
                }
                continue;
            }
            if st.eof_seen {
                if st.received_bytes != self.total_size {
                    st.done = true;
                    return E_FAIL;
                }
                if let Some(expected) = st.expected_sha.take() {
                    let expected = match parse_sha256_hex(&expected) {
                        Ok(s) => s,
                        Err(_) => {
                            st.done = true;
                            return E_FAIL;
                        }
                    };
                    let got: String = st
                        .hasher
                        .clone()
                        .finalize()
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect();
                    if got != expected {
                        st.done = true;
                        return E_FAIL;
                    }
                }
                st.done = true;
                self.finished.store(true, Ordering::Release);
                break;
            }
            // 一旦已读到部分字节且没有立刻到来的下一块，先返回已读字节给 Explorer 刷新进度条。
            match if filled > 0 {
                rx.try_recv().map_err(|e| match e {
                    mpsc::TryRecvError::Empty => mpsc::RecvTimeoutError::Timeout,
                    mpsc::TryRecvError::Disconnected => mpsc::RecvTimeoutError::Disconnected,
                })
            } else {
                rx.recv_timeout(STREAM_POLL_INTERVAL)
            } {
                Ok(VirtualChunk::Data {
                    offset,
                    bytes,
                    eof,
                    sha256,
                }) => {
                    st.last_activity = Instant::now();
                    if offset != st.received_bytes
                        || st.received_bytes.saturating_add(bytes.len() as u64) > self.total_size
                    {
                        st.done = true;
                        return E_FAIL;
                    }
                    st.hasher.update(&bytes);
                    st.received_bytes += bytes.len() as u64;
                    st.pending = bytes;
                    st.pending_pos = 0;
                    if eof {
                        st.eof_seen = true;
                        st.expected_sha = sha256;
                    }
                }
                Ok(VirtualChunk::Error(_)) => {
                    st.done = true;
                    return E_FAIL;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if filled > 0 {
                        break;
                    }
                    if st.last_activity.elapsed() >= STREAM_IDLE_TIMEOUT {
                        st.done = true;
                        return E_ABORT;
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    st.done = true;
                    if filled > 0 {
                        break;
                    }
                    return E_ABORT;
                }
            }
        }
        if !pcbread.is_null() {
            unsafe {
                *pcbread = filled as u32;
            }
        }
        if filled > 0 {
            S_OK
        } else {
            S_FALSE
        }
    }

    fn Write(&self, _pv: *const c_void, _cb: u32, _pcbwritten: *mut u32) -> HRESULT {
        E_NOTIMPL
    }
}

impl IStream_Impl for RemoteFileStream_Impl {
    fn Seek(
        &self,
        dlibmove: i64,
        dworigin: STREAM_SEEK,
        plibnewposition: *mut u64,
    ) -> WinResult<()> {
        let cur = self.bytes_read_atomic.load(Ordering::Acquire);
        let target = if dworigin == STREAM_SEEK_CUR {
            if dlibmove == 0 {
                cur
            } else {
                return Err(E_NOTIMPL.into());
            }
        } else if dworigin == STREAM_SEEK_SET {
            if dlibmove >= 0 && (dlibmove as u64) == cur {
                cur
            } else {
                return Err(E_NOTIMPL.into());
            }
        } else if dworigin == STREAM_SEEK_END {
            if dlibmove == 0 && cur == 0 {
                self.total_size
            } else {
                return Err(E_NOTIMPL.into());
            }
        } else {
            return Err(E_INVALIDARG.into());
        };
        if !plibnewposition.is_null() {
            unsafe {
                *plibnewposition = target;
            }
        }
        Ok(())
    }

    fn SetSize(&self, _libnewsize: u64) -> WinResult<()> {
        Err(E_NOTIMPL.into())
    }

    fn CopyTo(
        &self,
        _pstm: windows::core::Ref<IStream>,
        _cb: u64,
        _pcbread: *mut u64,
        _pcbwritten: *mut u64,
    ) -> WinResult<()> {
        Err(E_NOTIMPL.into())
    }

    fn Commit(&self, _grfcommitflags: &STGC) -> WinResult<()> {
        Ok(())
    }

    fn Revert(&self) -> WinResult<()> {
        Err(E_NOTIMPL.into())
    }

    fn LockRegion(&self, _liboffset: u64, _cb: u64, _dwlocktype: &LOCKTYPE) -> WinResult<()> {
        Err(E_NOTIMPL.into())
    }

    fn UnlockRegion(&self, _liboffset: u64, _cb: u64, _dwlocktype: u32) -> WinResult<()> {
        Err(E_NOTIMPL.into())
    }

    fn Stat(&self, pstatstg: *mut STATSTG, grfstatflag: &STATFLAG) -> WinResult<()> {
        if pstatstg.is_null() {
            return Err(E_POINTER.into());
        }
        unsafe {
            let s = &mut *pstatstg;
            *s = STATSTG::default();
            s.r#type = STGTY_STREAM.0 as u32;
            s.cbSize = self.total_size;
            s.grfMode = STGM(STGM_READ.0);
            if *grfstatflag != STATFLAG_NONAME {
                let wide: Vec<u16> = self
                    .file_name
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .collect();
                let bytes = wide.len() * 2;
                let buf = CoTaskMemAlloc(bytes) as *mut u16;
                if !buf.is_null() {
                    std::ptr::copy_nonoverlapping(wide.as_ptr(), buf, wide.len());
                    s.pwcsName = PWSTR(buf);
                }
            }
        }
        Ok(())
    }

    fn Clone(&self) -> WinResult<IStream> {
        Err(E_NOTIMPL.into())
    }
}

/// 辅助函数：把一个 `ClipboardOffer` 的单文件通过 `RemoteFileStream` 测试或直读时复用。
#[cfg(test)]
pub(crate) fn test_read_virtual_clipboard_entry(
    expected_offer_id: &str,
    entry_index: i32,
) -> Result<(Vec<u8>, u64), String> {
    use windows::Win32::System::Ole::OleGetClipboard;
    let _ = expected_offer_id;
    let _ = unsafe { OleInitialize(None) };
    let cf_desc = register_clipboard_format("FileGroupDescriptorW")?;
    let cf_cont = register_clipboard_format("FileContents")?;
    unsafe {
        let obj = OleGetClipboard().map_err(|e| format!("OleGetClipboard: {e}"))?;
        let fmt_desc = FORMATETC {
            cfFormat: cf_desc,
            ptd: std::ptr::null_mut(),
            dwAspect: DVASPECT_CONTENT.0,
            lindex: -1,
            tymed: TYMED_HGLOBAL.0 as u32,
        };
        let mut med_desc = obj
            .GetData(&fmt_desc)
            .map_err(|e| format!("GetData(FGDW): {e}"))?;
        let p_desc = GlobalLock(med_desc.u.hGlobal) as *const FILEGROUPDESCRIPTORW;
        assert!(!p_desc.is_null());
        let item_count = (*p_desc).cItems;
        assert!(item_count >= 1);
        let _ = GlobalUnlock(med_desc.u.hGlobal);
        windows::Win32::System::Ole::ReleaseStgMedium(&mut med_desc);

        let fmt_cont = FORMATETC {
            cfFormat: cf_cont,
            ptd: std::ptr::null_mut(),
            dwAspect: DVASPECT_CONTENT.0,
            lindex: entry_index,
            tymed: TYMED_ISTREAM.0 as u32,
        };
        let mut med_cont = obj
            .GetData(&fmt_cont)
            .map_err(|e| format!("GetData(FileContents): {e}"))?;
        let stm = med_cont
            .u
            .pstm
            .as_ref()
            .cloned()
            .ok_or_else(|| "missing IStream".to_string())?;
        let mut stat = STATSTG::default();
        stm.Stat(&mut stat, STATFLAG_NONAME)
            .map_err(|e| format!("IStream::Stat: {e}"))?;
        let declared = stat.cbSize;
        let mut out = Vec::with_capacity(declared as usize);
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let mut got = 0u32;
            let hr = stm.Read(
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                Some(&mut got),
            );
            if hr == S_OK {
                if got == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..got as usize]);
            } else if hr == S_FALSE {
                if got > 0 {
                    out.extend_from_slice(&buf[..got as usize]);
                }
                break;
            } else {
                windows::Win32::System::Ole::ReleaseStgMedium(&mut med_cont);
                return Err(format!("IStream::Read failed: 0x{:08X}", hr.0 as u32));
            }
        }
        windows::Win32::System::Ole::ReleaseStgMedium(&mut med_cont);
        Ok((out, declared))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clipboard_offer::{build_local_offer, sha256_hex};

    #[test]
    #[ignore = "requires an interactive Windows desktop session for OleSetClipboard"]
    fn virtual_clipboard_roundtrips_4mb_verifies_sha256_and_detects_tamper() {
        let dir = std::env::temp_dir().join(format!(
            "mrd-vclip-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let data = vec![0x3Cu8; 4 * 1024 * 1024];
        let expected_sha = sha256_hex(&data);
        let src = dir.join("sub").join("payload.bin");
        std::fs::write(&src, &data).unwrap();
        let local =
            build_local_offer("vclip-test".into(), std::slice::from_ref(&dir), None).unwrap();
        let file_idx = local.offer.files.iter().position(|e| !e.is_dir).unwrap() as i32;

        let host = VirtualClipboardHost::start().unwrap();
        let (pull_tx, mut pull_rx) = tokio_mpsc::unbounded_channel();
        host.publish(local.offer.clone(), pull_tx, None).unwrap();

        let data_clone = data.clone();
        let sha_clone = expected_sha.clone();
        let producer = std::thread::spawn(move || {
            let req = pull_rx
                .blocking_recv()
                .expect("expected VirtualPullRequest");
            let mut off = 0usize;
            while off < data_clone.len() {
                let end = (off + 64 * 1024).min(data_clone.len());
                let eof = end == data_clone.len();
                req.chunk_tx
                    .send(VirtualChunk::Data {
                        offset: off as u64,
                        bytes: data_clone[off..end].to_vec(),
                        eof,
                        sha256: eof.then(|| sha_clone.clone()),
                    })
                    .unwrap();
                off = end;
            }
        });

        let (got, declared) = test_read_virtual_clipboard_entry("vclip-test", file_idx).unwrap();
        producer.join().unwrap();
        assert_eq!(declared, data.len() as u64);
        assert_eq!(sha256_hex(&got), expected_sha);

        // Tampered SHA-256 must fail with E_FAIL
        let (pull_tx2, mut pull_rx2) = tokio_mpsc::unbounded_channel();
        host.publish(local.offer.clone(), pull_tx2, None).unwrap();
        let producer2 = std::thread::spawn(move || {
            let req = pull_rx2.blocking_recv().unwrap();
            req.chunk_tx
                .send(VirtualChunk::Data {
                    offset: 0,
                    bytes: vec![0xAA; data.len()],
                    eof: true,
                    sha256: Some("0".repeat(64)),
                })
                .unwrap();
        });
        let err = test_read_virtual_clipboard_entry("vclip-test", file_idx).unwrap_err();
        producer2.join().unwrap();
        assert!(err.contains("0x80004005"), "expected E_FAIL, got {err}");

        host.clear();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
