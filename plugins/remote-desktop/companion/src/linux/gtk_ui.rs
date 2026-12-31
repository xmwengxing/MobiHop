//! Linux GTK3 + Cairo 动态加载原生查看器 UI（零编译期 C 头文件依赖）。
//!
//! 全部通过 `libc::dlopen` 按需加载：
//! - `libgtk-3.so.0` / `libgdk-3.so.0` / `libgdk_pixbuf-2.0.so.0`
//! - `libcairo.so.2` / `libgobject-2.0.so.0` / `libglib-2.0.so.0`
//!
//! 若宿主机缺失任意运行库或无可用 `DISPLAY`/`WAYLAND_DISPLAY`，返回明确错误，
//! 由上层回退到浏览器查看器。

use std::collections::{HashMap, VecDeque};
use std::ffi::{c_char, c_double, c_int, c_uint, c_void, CStr, CString};
use std::path::PathBuf;
use std::ptr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::native_viewer_shared::{plan_viewport, ViewportMode};

const GTK_WINDOW_TOPLEVEL: c_int = 0;
const GTK_ORIENTATION_VERTICAL: c_int = 1;
const GTK_ORIENTATION_HORIZONTAL: c_int = 0;
const GTK_STYLE_PROVIDER_PRIORITY_USER: c_uint = 800;
const GTK_RESPONSE_ACCEPT: c_int = -3;
const GTK_RESPONSE_OK: c_int = -5;
const GTK_FILE_CHOOSER_ACTION_OPEN: c_int = 0;
const GTK_MESSAGE_WARNING: c_int = 1;
const GTK_BUTTONS_OK_CANCEL: c_int = 5;
const GTK_DEST_DEFAULT_ALL: c_int = 7;
const GDK_ACTION_COPY: c_int = 2;

const GDK_POINTER_MOTION_MASK: c_int = 1 << 2;
const GDK_BUTTON_PRESS_MASK: c_int = 1 << 8;
const GDK_BUTTON_RELEASE_MASK: c_int = 1 << 9;
const GDK_KEY_PRESS_MASK: c_int = 1 << 10;
const GDK_KEY_RELEASE_MASK: c_int = 1 << 11;
const GDK_FOCUS_CHANGE_MASK: c_int = 1 << 14;
const GDK_SCROLL_MASK: c_int = 1 << 21;
const GDK_SMOOTH_SCROLL_MASK: c_int = 1 << 23;

const GDK_SHIFT_MASK: c_uint = 1 << 0;
const GDK_CONTROL_MASK: c_uint = 1 << 2;
const GDK_MOD1_MASK: c_uint = 1 << 3;
const GDK_WINDOW_STATE_FULLSCREEN: c_uint = 1 << 4;
const GDK_BLANK_CURSOR: c_int = -2;
const GDK_COLORSPACE_RGB: c_int = 0;

const CAIRO_FORMAT_RGB24: c_int = 1;

const TOOLBAR_HEIGHT: f64 = 40.0;

#[repr(C)]
struct GdkEventMotion {
    event_type: c_int,
    window: *mut c_void,
    send_event: i8,
    time: u32,
    x: c_double,
    y: c_double,
    axes: *mut c_double,
    state: c_uint,
    is_hint: i16,
    device: *mut c_void,
    x_root: c_double,
    y_root: c_double,
}

#[repr(C)]
struct GdkEventButton {
    event_type: c_int,
    window: *mut c_void,
    send_event: i8,
    time: u32,
    x: c_double,
    y: c_double,
    axes: *mut c_double,
    state: c_uint,
    button: c_uint,
    device: *mut c_void,
    x_root: c_double,
    y_root: c_double,
}

#[repr(C)]
struct GdkEventScroll {
    event_type: c_int,
    window: *mut c_void,
    send_event: i8,
    time: u32,
    x: c_double,
    y: c_double,
    state: c_uint,
    direction: c_int,
    device: *mut c_void,
    x_root: c_double,
    y_root: c_double,
    delta_x: c_double,
    delta_y: c_double,
    is_stop: c_uint,
}

#[repr(C)]
struct GdkEventKey {
    event_type: c_int,
    window: *mut c_void,
    send_event: i8,
    time: u32,
    state: c_uint,
    keyval: c_uint,
    length: c_int,
    string: *mut c_char,
    hardware_keycode: u16,
    group: u8,
    is_modifier: c_uint,
}

#[repr(C)]
struct GdkEventWindowState {
    event_type: c_int,
    window: *mut c_void,
    send_event: i8,
    changed_mask: c_uint,
    new_window_state: c_uint,
}

#[repr(C)]
struct GtkTargetEntry {
    target: *mut c_char,
    flags: c_uint,
    info: c_uint,
}

#[repr(C)]
struct CairoTextExtents {
    x_bearing: c_double,
    y_bearing: c_double,
    width: c_double,
    height: c_double,
    x_advance: c_double,
    y_advance: c_double,
}

type GCallback = unsafe extern "C" fn();
type GClosureNotify = unsafe extern "C" fn(*mut c_void, *mut c_void);
type GSourceFunc = unsafe extern "C" fn(*mut c_void) -> c_int;

#[allow(dead_code)]
struct GtkApi {
    // GTK
    init_check: unsafe extern "C" fn(*mut c_int, *mut *mut *mut c_char) -> c_int,
    main: unsafe extern "C" fn(),
    main_quit: unsafe extern "C" fn(),
    window_new: unsafe extern "C" fn(c_int) -> *mut c_void,
    window_set_title: unsafe extern "C" fn(*mut c_void, *const c_char),
    window_set_default_size: unsafe extern "C" fn(*mut c_void, c_int, c_int),
    window_fullscreen: unsafe extern "C" fn(*mut c_void),
    window_unfullscreen: unsafe extern "C" fn(*mut c_void),
    window_get_window: Option<unsafe extern "C" fn(*mut c_void) -> *mut c_void>,
    box_new: unsafe extern "C" fn(c_int, c_int) -> *mut c_void,
    box_pack_start: unsafe extern "C" fn(*mut c_void, *mut c_void, c_int, c_int, c_uint),
    box_pack_end: unsafe extern "C" fn(*mut c_void, *mut c_void, c_int, c_int, c_uint),
    overlay_new: unsafe extern "C" fn() -> *mut c_void,
    overlay_add_overlay: unsafe extern "C" fn(*mut c_void, *mut c_void),
    container_add: unsafe extern "C" fn(*mut c_void, *mut c_void),
    drawing_area_new: unsafe extern "C" fn() -> *mut c_void,
    label_new: unsafe extern "C" fn(*const c_char) -> *mut c_void,
    label_set_text: unsafe extern "C" fn(*mut c_void, *const c_char),
    label_set_ellipsize: unsafe extern "C" fn(*mut c_void, c_int),
    button_new_with_label: unsafe extern "C" fn(*const c_char) -> *mut c_void,
    button_set_label: unsafe extern "C" fn(*mut c_void, *const c_char),
    widget_show_all: unsafe extern "C" fn(*mut c_void),
    widget_show: unsafe extern "C" fn(*mut c_void),
    widget_hide: unsafe extern "C" fn(*mut c_void),
    widget_set_size_request: unsafe extern "C" fn(*mut c_void, c_int, c_int),
    widget_set_halign: unsafe extern "C" fn(*mut c_void, c_int),
    widget_set_valign: unsafe extern "C" fn(*mut c_void, c_int),
    widget_set_can_focus: unsafe extern "C" fn(*mut c_void, c_int),
    widget_grab_focus: unsafe extern "C" fn(*mut c_void),
    widget_add_events: unsafe extern "C" fn(*mut c_void, c_int),
    widget_get_allocated_width: unsafe extern "C" fn(*mut c_void) -> c_int,
    widget_get_allocated_height: unsafe extern "C" fn(*mut c_void) -> c_int,
    widget_queue_draw: unsafe extern "C" fn(*mut c_void),
    widget_get_window: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    widget_get_screen: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    widget_get_style_context: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    widget_get_display: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    widget_set_name: unsafe extern "C" fn(*mut c_void, *const c_char),
    widget_destroy: unsafe extern "C" fn(*mut c_void),
    css_provider_new: unsafe extern "C" fn() -> *mut c_void,
    css_provider_load_from_data:
        unsafe extern "C" fn(*mut c_void, *const c_char, isize, *mut *mut c_void) -> c_int,
    style_context_add_provider_for_screen: unsafe extern "C" fn(*mut c_void, *mut c_void, c_uint),
    menu_new: unsafe extern "C" fn() -> *mut c_void,
    menu_shell_append: unsafe extern "C" fn(*mut c_void, *mut c_void),
    menu_item_new_with_label: unsafe extern "C" fn(*const c_char) -> *mut c_void,
    check_menu_item_new_with_label: unsafe extern "C" fn(*const c_char) -> *mut c_void,
    check_menu_item_set_active: unsafe extern "C" fn(*mut c_void, c_int),
    separator_menu_item_new: unsafe extern "C" fn() -> *mut c_void,
    menu_item_set_submenu: unsafe extern "C" fn(*mut c_void, *mut c_void),
    widget_set_sensitive: unsafe extern "C" fn(*mut c_void, c_int),
    menu_popup_at_widget:
        unsafe extern "C" fn(*mut c_void, *mut c_void, c_int, c_int, *const c_void),
    drag_dest_set: unsafe extern "C" fn(*mut c_void, c_int, *const GtkTargetEntry, c_int, c_int),
    selection_data_get_uris: unsafe extern "C" fn(*mut c_void) -> *mut *mut c_char,
    file_chooser_dialog_new: unsafe extern "C" fn(
        *const c_char,
        *mut c_void,
        c_int,
        *const c_char,
        c_int,
        *const c_char,
        c_int,
        *const c_void,
    ) -> *mut c_void,
    file_chooser_set_select_multiple: unsafe extern "C" fn(*mut c_void, c_int),
    file_chooser_get_filenames: unsafe extern "C" fn(*mut c_void) -> *mut GSList,
    message_dialog_new:
        unsafe extern "C" fn(*mut c_void, c_int, c_int, c_int, *const c_char, ...) -> *mut c_void,
    dialog_run: unsafe extern "C" fn(*mut c_void) -> c_int,

    // GDK
    window_set_cursor: unsafe extern "C" fn(*mut c_void, *mut c_void),
    window_get_origin: unsafe extern "C" fn(*mut c_void, *mut c_int, *mut c_int) -> c_int,
    cursor_new_for_display: unsafe extern "C" fn(*mut c_void, c_int) -> *mut c_void,
    cursor_new_from_pixbuf:
        unsafe extern "C" fn(*mut c_void, *mut c_void, c_int, c_int) -> *mut c_void,
    display_get_default_seat: Option<unsafe extern "C" fn(*mut c_void) -> *mut c_void>,
    seat_get_pointer: Option<unsafe extern "C" fn(*mut c_void) -> *mut c_void>,
    device_warp: Option<unsafe extern "C" fn(*mut c_void, *mut c_void, c_int, c_int)>,
    pixbuf_new_from_data: unsafe extern "C" fn(
        *const u8,
        c_int,
        c_int,
        c_int,
        c_int,
        c_int,
        c_int,
        *const c_void,
        *mut c_void,
    ) -> *mut c_void,

    // Cairo
    cairo_image_surface_create_for_data:
        unsafe extern "C" fn(*mut u8, c_int, c_int, c_int, c_int) -> *mut c_void,
    cairo_surface_destroy: unsafe extern "C" fn(*mut c_void),
    cairo_set_source_rgb: unsafe extern "C" fn(*mut c_void, c_double, c_double, c_double),
    cairo_set_source_rgba:
        unsafe extern "C" fn(*mut c_void, c_double, c_double, c_double, c_double),
    cairo_paint: unsafe extern "C" fn(*mut c_void),
    cairo_save: unsafe extern "C" fn(*mut c_void),
    cairo_restore: unsafe extern "C" fn(*mut c_void),
    cairo_translate: unsafe extern "C" fn(*mut c_void, c_double, c_double),
    cairo_scale: unsafe extern "C" fn(*mut c_void, c_double, c_double),
    cairo_set_source_surface: unsafe extern "C" fn(*mut c_void, *mut c_void, c_double, c_double),
    cairo_rectangle: unsafe extern "C" fn(*mut c_void, c_double, c_double, c_double, c_double),
    cairo_clip: unsafe extern "C" fn(*mut c_void),
    cairo_new_path: unsafe extern "C" fn(*mut c_void),
    cairo_new_sub_path: unsafe extern "C" fn(*mut c_void),
    cairo_arc: unsafe extern "C" fn(*mut c_void, c_double, c_double, c_double, c_double, c_double),
    cairo_close_path: unsafe extern "C" fn(*mut c_void),
    cairo_fill_preserve: unsafe extern "C" fn(*mut c_void),
    cairo_fill: unsafe extern "C" fn(*mut c_void),
    cairo_stroke: unsafe extern "C" fn(*mut c_void),
    cairo_set_line_width: unsafe extern "C" fn(*mut c_void, c_double),
    cairo_select_font_face: unsafe extern "C" fn(*mut c_void, *const c_char, c_int, c_int),
    cairo_set_font_size: unsafe extern "C" fn(*mut c_void, c_double),
    cairo_text_extents: unsafe extern "C" fn(*mut c_void, *const c_char, *mut CairoTextExtents),
    cairo_move_to: unsafe extern "C" fn(*mut c_void, c_double, c_double),
    cairo_show_text: unsafe extern "C" fn(*mut c_void, *const c_char),

    // GLib / GObject
    signal_connect_data: unsafe extern "C" fn(
        *mut c_void,
        *const c_char,
        GCallback,
        *mut c_void,
        Option<GClosureNotify>,
        c_int,
    ) -> usize,
    object_unref: unsafe extern "C" fn(*mut c_void),
    idle_add: unsafe extern "C" fn(GSourceFunc, *mut c_void) -> c_uint,
    timeout_add: unsafe extern "C" fn(c_uint, GSourceFunc, *mut c_void) -> c_uint,
    strfreev: unsafe extern "C" fn(*mut *mut c_char),
    g_free: unsafe extern "C" fn(*mut c_void),
    g_slist_free: unsafe extern "C" fn(*mut GSList),
}

#[repr(C)]
struct GSList {
    data: *mut c_void,
    next: *mut GSList,
}

unsafe fn dl_sym<T: Copy>(handle: *mut c_void, name: &[u8]) -> Option<T> {
    let p = libc::dlsym(handle, name.as_ptr() as *const c_char);
    if p.is_null() {
        None
    } else {
        Some(std::mem::transmute_copy::<*mut c_void, T>(&p))
    }
}

fn gtk_api() -> Result<&'static GtkApi, String> {
    static API: OnceLock<Result<GtkApi, String>> = OnceLock::new();
    API.get_or_init(|| unsafe {
        let gtk = libc::dlopen(
            c"libgtk-3.so.0".as_ptr(),
            libc::RTLD_NOW | libc::RTLD_GLOBAL,
        );
        let gdk = libc::dlopen(
            c"libgdk-3.so.0".as_ptr(),
            libc::RTLD_NOW | libc::RTLD_GLOBAL,
        );
        let pb = libc::dlopen(c"libgdk_pixbuf-2.0.so.0".as_ptr(), libc::RTLD_NOW);
        let cairo = libc::dlopen(c"libcairo.so.2".as_ptr(), libc::RTLD_NOW);
        let gobj = libc::dlopen(c"libgobject-2.0.so.0".as_ptr(), libc::RTLD_NOW);
        let glib = libc::dlopen(c"libglib-2.0.so.0".as_ptr(), libc::RTLD_NOW);
        if gtk.is_null()
            || gdk.is_null()
            || pb.is_null()
            || cairo.is_null()
            || gobj.is_null()
            || glib.is_null()
        {
            return Err("GTK3/GDK3/Cairo/GLib shared libraries unavailable".into());
        }
        let init_check: unsafe extern "C" fn(*mut c_int, *mut *mut *mut c_char) -> c_int =
            dl_sym(gtk, b"gtk_init_check\0").ok_or("missing gtk_init_check")?;
        if init_check(ptr::null_mut(), ptr::null_mut()) == 0 {
            return Err("gtk_init_check failed (no DISPLAY or graphical session)".into());
        }
        Ok(GtkApi {
            init_check,
            main: dl_sym(gtk, b"gtk_main\0").ok_or("missing gtk_main")?,
            main_quit: dl_sym(gtk, b"gtk_main_quit\0").ok_or("missing gtk_main_quit")?,
            window_new: dl_sym(gtk, b"gtk_window_new\0").ok_or("missing gtk_window_new")?,
            window_set_title: dl_sym(gtk, b"gtk_window_set_title\0")
                .ok_or("missing gtk_window_set_title")?,
            window_set_default_size: dl_sym(gtk, b"gtk_window_set_default_size\0")
                .ok_or("missing gtk_window_set_default_size")?,
            window_fullscreen: dl_sym(gtk, b"gtk_window_fullscreen\0")
                .ok_or("missing gtk_window_fullscreen")?,
            window_unfullscreen: dl_sym(gtk, b"gtk_window_unfullscreen\0")
                .ok_or("missing gtk_window_unfullscreen")?,
            window_get_window: dl_sym(gtk, b"gtk_widget_get_window\0"),
            box_new: dl_sym(gtk, b"gtk_box_new\0").ok_or("missing gtk_box_new")?,
            box_pack_start: dl_sym(gtk, b"gtk_box_pack_start\0")
                .ok_or("missing gtk_box_pack_start")?,
            box_pack_end: dl_sym(gtk, b"gtk_box_pack_end\0").ok_or("missing gtk_box_pack_end")?,
            overlay_new: dl_sym(gtk, b"gtk_overlay_new\0").ok_or("missing gtk_overlay_new")?,
            overlay_add_overlay: dl_sym(gtk, b"gtk_overlay_add_overlay\0")
                .ok_or("missing gtk_overlay_add_overlay")?,
            container_add: dl_sym(gtk, b"gtk_container_add\0")
                .ok_or("missing gtk_container_add")?,
            drawing_area_new: dl_sym(gtk, b"gtk_drawing_area_new\0")
                .ok_or("missing gtk_drawing_area_new")?,
            label_new: dl_sym(gtk, b"gtk_label_new\0").ok_or("missing gtk_label_new")?,
            label_set_text: dl_sym(gtk, b"gtk_label_set_text\0")
                .ok_or("missing gtk_label_set_text")?,
            label_set_ellipsize: dl_sym(gtk, b"gtk_label_set_ellipsize\0")
                .ok_or("missing gtk_label_set_ellipsize")?,
            button_new_with_label: dl_sym(gtk, b"gtk_button_new_with_label\0")
                .ok_or("missing gtk_button_new_with_label")?,
            button_set_label: dl_sym(gtk, b"gtk_button_set_label\0")
                .ok_or("missing gtk_button_set_label")?,
            widget_show_all: dl_sym(gtk, b"gtk_widget_show_all\0")
                .ok_or("missing gtk_widget_show_all")?,
            widget_show: dl_sym(gtk, b"gtk_widget_show\0").ok_or("missing gtk_widget_show")?,
            widget_hide: dl_sym(gtk, b"gtk_widget_hide\0").ok_or("missing gtk_widget_hide")?,
            widget_set_size_request: dl_sym(gtk, b"gtk_widget_set_size_request\0")
                .ok_or("missing gtk_widget_set_size_request")?,
            widget_set_halign: dl_sym(gtk, b"gtk_widget_set_halign\0")
                .ok_or("missing gtk_widget_set_halign")?,
            widget_set_valign: dl_sym(gtk, b"gtk_widget_set_valign\0")
                .ok_or("missing gtk_widget_set_valign")?,
            widget_set_can_focus: dl_sym(gtk, b"gtk_widget_set_can_focus\0")
                .ok_or("missing gtk_widget_set_can_focus")?,
            widget_grab_focus: dl_sym(gtk, b"gtk_widget_grab_focus\0")
                .ok_or("missing gtk_widget_grab_focus")?,
            widget_add_events: dl_sym(gtk, b"gtk_widget_add_events\0")
                .ok_or("missing gtk_widget_add_events")?,
            widget_get_allocated_width: dl_sym(gtk, b"gtk_widget_get_allocated_width\0")
                .ok_or("missing gtk_widget_get_allocated_width")?,
            widget_get_allocated_height: dl_sym(gtk, b"gtk_widget_get_allocated_height\0")
                .ok_or("missing gtk_widget_get_allocated_height")?,
            widget_queue_draw: dl_sym(gtk, b"gtk_widget_queue_draw\0")
                .ok_or("missing gtk_widget_queue_draw")?,
            widget_get_window: dl_sym(gtk, b"gtk_widget_get_window\0")
                .ok_or("missing gtk_widget_get_window")?,
            widget_get_screen: dl_sym(gtk, b"gtk_widget_get_screen\0")
                .ok_or("missing gtk_widget_get_screen")?,
            widget_get_style_context: dl_sym(gtk, b"gtk_widget_get_style_context\0")
                .ok_or("missing gtk_widget_get_style_context")?,
            widget_get_display: dl_sym(gtk, b"gtk_widget_get_display\0")
                .ok_or("missing gtk_widget_get_display")?,
            widget_set_name: dl_sym(gtk, b"gtk_widget_set_name\0")
                .ok_or("missing gtk_widget_set_name")?,
            widget_destroy: dl_sym(gtk, b"gtk_widget_destroy\0")
                .ok_or("missing gtk_widget_destroy")?,
            css_provider_new: dl_sym(gtk, b"gtk_css_provider_new\0")
                .ok_or("missing gtk_css_provider_new")?,
            css_provider_load_from_data: dl_sym(gtk, b"gtk_css_provider_load_from_data\0")
                .ok_or("missing gtk_css_provider_load_from_data")?,
            style_context_add_provider_for_screen: dl_sym(
                gtk,
                b"gtk_style_context_add_provider_for_screen\0",
            )
            .ok_or("missing gtk_style_context_add_provider_for_screen")?,
            menu_new: dl_sym(gtk, b"gtk_menu_new\0").ok_or("missing gtk_menu_new")?,
            menu_shell_append: dl_sym(gtk, b"gtk_menu_shell_append\0")
                .ok_or("missing gtk_menu_shell_append")?,
            menu_item_new_with_label: dl_sym(gtk, b"gtk_menu_item_new_with_label\0")
                .ok_or("missing gtk_menu_item_new_with_label")?,
            check_menu_item_new_with_label: dl_sym(gtk, b"gtk_check_menu_item_new_with_label\0")
                .ok_or("missing gtk_check_menu_item_new_with_label")?,
            check_menu_item_set_active: dl_sym(gtk, b"gtk_check_menu_item_set_active\0")
                .ok_or("missing gtk_check_menu_item_set_active")?,
            separator_menu_item_new: dl_sym(gtk, b"gtk_separator_menu_item_new\0")
                .ok_or("missing gtk_separator_menu_item_new")?,
            menu_item_set_submenu: dl_sym(gtk, b"gtk_menu_item_set_submenu\0")
                .ok_or("missing gtk_menu_item_set_submenu")?,
            widget_set_sensitive: dl_sym(gtk, b"gtk_widget_set_sensitive\0")
                .ok_or("missing gtk_widget_set_sensitive")?,
            menu_popup_at_widget: dl_sym(gtk, b"gtk_menu_popup_at_widget\0")
                .ok_or("missing gtk_menu_popup_at_widget")?,
            drag_dest_set: dl_sym(gtk, b"gtk_drag_dest_set\0")
                .ok_or("missing gtk_drag_dest_set")?,
            selection_data_get_uris: dl_sym(gtk, b"gtk_selection_data_get_uris\0")
                .ok_or("missing gtk_selection_data_get_uris")?,
            file_chooser_dialog_new: dl_sym(gtk, b"gtk_file_chooser_dialog_new\0")
                .ok_or("missing gtk_file_chooser_dialog_new")?,
            file_chooser_set_select_multiple: dl_sym(
                gtk,
                b"gtk_file_chooser_set_select_multiple\0",
            )
            .ok_or("missing gtk_file_chooser_set_select_multiple")?,
            file_chooser_get_filenames: dl_sym(gtk, b"gtk_file_chooser_get_filenames\0")
                .ok_or("missing gtk_file_chooser_get_filenames")?,
            message_dialog_new: dl_sym(gtk, b"gtk_message_dialog_new\0")
                .ok_or("missing gtk_message_dialog_new")?,
            dialog_run: dl_sym(gtk, b"gtk_dialog_run\0").ok_or("missing gtk_dialog_run")?,

            window_set_cursor: dl_sym(gdk, b"gdk_window_set_cursor\0")
                .ok_or("missing gdk_window_set_cursor")?,
            window_get_origin: dl_sym(gdk, b"gdk_window_get_origin\0")
                .ok_or("missing gdk_window_get_origin")?,
            cursor_new_for_display: dl_sym(gdk, b"gdk_cursor_new_for_display\0")
                .ok_or("missing gdk_cursor_new_for_display")?,
            cursor_new_from_pixbuf: dl_sym(gdk, b"gdk_cursor_new_from_pixbuf\0")
                .ok_or("missing gdk_cursor_new_from_pixbuf")?,
            display_get_default_seat: dl_sym(gdk, b"gdk_display_get_default_seat\0"),
            seat_get_pointer: dl_sym(gdk, b"gdk_seat_get_pointer\0"),
            device_warp: dl_sym(gdk, b"gdk_device_warp\0"),
            pixbuf_new_from_data: dl_sym(pb, b"gdk_pixbuf_new_from_data\0")
                .ok_or("missing gdk_pixbuf_new_from_data")?,

            cairo_image_surface_create_for_data: dl_sym(
                cairo,
                b"cairo_image_surface_create_for_data\0",
            )
            .ok_or("missing cairo_image_surface_create_for_data")?,
            cairo_surface_destroy: dl_sym(cairo, b"cairo_surface_destroy\0")
                .ok_or("missing cairo_surface_destroy")?,
            cairo_set_source_rgb: dl_sym(cairo, b"cairo_set_source_rgb\0")
                .ok_or("missing cairo_set_source_rgb")?,
            cairo_set_source_rgba: dl_sym(cairo, b"cairo_set_source_rgba\0")
                .ok_or("missing cairo_set_source_rgba")?,
            cairo_paint: dl_sym(cairo, b"cairo_paint\0").ok_or("missing cairo_paint")?,
            cairo_save: dl_sym(cairo, b"cairo_save\0").ok_or("missing cairo_save")?,
            cairo_restore: dl_sym(cairo, b"cairo_restore\0").ok_or("missing cairo_restore")?,
            cairo_translate: dl_sym(cairo, b"cairo_translate\0")
                .ok_or("missing cairo_translate")?,
            cairo_scale: dl_sym(cairo, b"cairo_scale\0").ok_or("missing cairo_scale")?,
            cairo_set_source_surface: dl_sym(cairo, b"cairo_set_source_surface\0")
                .ok_or("missing cairo_set_source_surface")?,
            cairo_rectangle: dl_sym(cairo, b"cairo_rectangle\0")
                .ok_or("missing cairo_rectangle")?,
            cairo_clip: dl_sym(cairo, b"cairo_clip\0").ok_or("missing cairo_clip")?,
            cairo_new_path: dl_sym(cairo, b"cairo_new_path\0").ok_or("missing cairo_new_path")?,
            cairo_new_sub_path: dl_sym(cairo, b"cairo_new_sub_path\0")
                .ok_or("missing cairo_new_sub_path")?,
            cairo_arc: dl_sym(cairo, b"cairo_arc\0").ok_or("missing cairo_arc")?,
            cairo_close_path: dl_sym(cairo, b"cairo_close_path\0")
                .ok_or("missing cairo_close_path")?,
            cairo_fill_preserve: dl_sym(cairo, b"cairo_fill_preserve\0")
                .ok_or("missing cairo_fill_preserve")?,
            cairo_fill: dl_sym(cairo, b"cairo_fill\0").ok_or("missing cairo_fill")?,
            cairo_stroke: dl_sym(cairo, b"cairo_stroke\0").ok_or("missing cairo_stroke")?,
            cairo_set_line_width: dl_sym(cairo, b"cairo_set_line_width\0")
                .ok_or("missing cairo_set_line_width")?,
            cairo_select_font_face: dl_sym(cairo, b"cairo_select_font_face\0")
                .ok_or("missing cairo_select_font_face")?,
            cairo_set_font_size: dl_sym(cairo, b"cairo_set_font_size\0")
                .ok_or("missing cairo_set_font_size")?,
            cairo_text_extents: dl_sym(cairo, b"cairo_text_extents\0")
                .ok_or("missing cairo_text_extents")?,
            cairo_move_to: dl_sym(cairo, b"cairo_move_to\0").ok_or("missing cairo_move_to")?,
            cairo_show_text: dl_sym(cairo, b"cairo_show_text\0")
                .ok_or("missing cairo_show_text")?,

            signal_connect_data: dl_sym(gobj, b"g_signal_connect_data\0")
                .ok_or("missing g_signal_connect_data")?,
            object_unref: dl_sym(gobj, b"g_object_unref\0").ok_or("missing g_object_unref")?,
            idle_add: dl_sym(glib, b"g_idle_add\0").ok_or("missing g_idle_add")?,
            timeout_add: dl_sym(glib, b"g_timeout_add\0").ok_or("missing g_timeout_add")?,
            strfreev: dl_sym(glib, b"g_strfreev\0").ok_or("missing g_strfreev")?,
            g_free: dl_sym(glib, b"g_free\0").ok_or("missing g_free")?,
            g_slist_free: dl_sym(glib, b"g_slist_free\0").ok_or("missing g_slist_free")?,
        })
    })
    .as_ref()
    .map_err(Clone::clone)
}

/// 持久化到本地 `~/.config/MobiHop/remote-desktop/native-viewer.json` 的 HUD 设置。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LinuxViewerPrefs {
    pub hud_mode: u8,    // 0=compact, 1=detail, 2=hidden
    pub hud_corner: u8,  // 0=TL, 1=TR, 2=BL, 3=BR
    pub hud_opacity: u8, // 20..=100
}

impl Default for LinuxViewerPrefs {
    fn default() -> Self {
        Self {
            hud_mode: 0,
            hud_corner: 1,
            hud_opacity: 85,
        }
    }
}

pub fn prefs_path() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(std::env::temp_dir);
    base.join("MobiHop")
        .join("remote-desktop")
        .join("native-viewer.json")
}

pub fn load_prefs() -> LinuxViewerPrefs {
    let p = prefs_path();
    let Ok(text) = std::fs::read_to_string(&p) else {
        return LinuxViewerPrefs::default();
    };
    let mut prefs: LinuxViewerPrefs = serde_json::from_str(&text).unwrap_or_default();
    prefs.hud_mode = prefs.hud_mode.min(2);
    prefs.hud_corner = prefs.hud_corner.min(3);
    prefs.hud_opacity = prefs.hud_opacity.clamp(20, 100);
    prefs
}

pub fn save_prefs(prefs: &LinuxViewerPrefs) {
    let p = prefs_path();
    if let Some(parent) = p.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(body) = serde_json::to_string_pretty(prefs) {
        let _ = std::fs::write(&p, body);
    }
}

/// 回调集合：由 `linux/viewer.rs` 注入。
pub struct UiCallbacks {
    pub on_ready: Box<dyn Fn() + Send + Sync>,
    pub on_mouse_move: Box<dyn Fn(f64, f64) + Send + Sync>,
    pub on_mouse_move_rel: Box<dyn Fn(f64, f64) + Send + Sync>,
    pub on_mouse_button: Box<dyn Fn(i32, bool) + Send + Sync>,
    pub on_mouse_wheel: Box<dyn Fn(f64, f64, bool) + Send + Sync>,
    pub on_key: Box<dyn Fn(u16, bool, u32) + Send + Sync>,
    pub on_action: Box<dyn Fn(Value) + Send + Sync>,
    pub on_window_closed: Box<dyn Fn() + Send + Sync>,
}

struct SharedFrame {
    width: u32,
    height: u32,
    bgrx: Vec<u8>,
}

struct CursorEntry {
    cursor_ptr: usize,
}

type PendingCursor = (bool, u64, u32, u32, i32, i32, Vec<u8>);

struct UiShared {
    frame: Option<SharedFrame>,
    summary: String,
    detail: String,
    hint: String,
    hint_until: Option<Instant>,
    state: Value,
    pending_state_title: Option<String>,
    pending_cursor: Option<PendingCursor>,
    should_quit: bool,
}

struct UiContext {
    api: &'static GtkApi,
    cbs: UiCallbacks,
    shared: Arc<Mutex<UiShared>>,
    window: *mut c_void,
    toolbar: *mut c_void,
    title_label: *mut c_void,
    fs_btn: *mut c_void,
    drawing_area: *mut c_void,
    prefs: LinuxViewerPrefs,
    viewport_mode: ViewportMode,
    zoom_pct: u32,
    pan_x: f64,
    pan_y: f64,
    relative_mouse: bool,
    fullscreen: bool,
    fs_bar_visible: bool,
    fs_hide_armed: bool,
    abr_enabled: bool,
    audio_enabled: bool,
    audio_muted: bool,
    audio_volume: i32,
    host_muted: bool,
    mic_enabled: bool,
    cursor_cache: HashMap<u64, CursorEntry>,
    cursor_order: VecDeque<u64>,
    blank_cursor: *mut c_void,
    closed_sent: bool,
}

static GLOBAL_UI: OnceLock<Arc<Mutex<UiShared>>> = OnceLock::new();

fn global_shared() -> Option<Arc<Mutex<UiShared>>> {
    GLOBAL_UI.get().cloned()
}

pub fn update_frame(width: u32, height: u32, bgrx: Vec<u8>) {
    if let Some(sh) = global_shared() {
        let mut g = sh.lock().unwrap();
        g.frame = Some(SharedFrame {
            width,
            height,
            bgrx,
        });
    }
    if let Ok(api) = gtk_api() {
        unsafe { (api.idle_add)(cb_idle_redraw, ptr::null_mut()) };
    }
}

pub fn update_hud(summary: Option<&str>, detail: Option<&str>, hint: Option<&str>) {
    if let Some(sh) = global_shared() {
        let mut g = sh.lock().unwrap();
        if let Some(s) = summary {
            g.summary = s.to_string();
        }
        if let Some(d) = detail {
            g.detail = d.to_string();
        }
        if let Some(h) = hint.filter(|s| !s.is_empty()) {
            g.hint = h.to_string();
            g.hint_until = Some(Instant::now() + Duration::from_millis(3500));
        }
    }
    if let Ok(api) = gtk_api() {
        unsafe { (api.idle_add)(cb_idle_redraw, ptr::null_mut()) };
    }
}

pub fn update_state_json(json_str: &str) {
    let Ok(val) = serde_json::from_str::<Value>(json_str) else {
        return;
    };
    if let Some(sh) = global_shared() {
        let mut g = sh.lock().unwrap();
        if let Some(t) = val.get("title").and_then(Value::as_str) {
            g.pending_state_title = Some(t.to_string());
        }
        if let Some(h) = val.get("action_hint").and_then(Value::as_str) {
            if !h.is_empty() && h != g.hint {
                g.hint = h.to_string();
                g.hint_until = Some(Instant::now() + Duration::from_millis(3500));
            }
        }
        g.state = val;
    }
    if let Ok(api) = gtk_api() {
        unsafe { (api.idle_add)(cb_idle_apply_state, ptr::null_mut()) };
    }
}

#[allow(clippy::too_many_arguments)]
pub fn update_cursor(
    visible: bool,
    hash: u64,
    w: u32,
    h: u32,
    hot_x: i32,
    hot_y: i32,
    rgba: &[u8],
) {
    if let Some(sh) = global_shared() {
        let mut g = sh.lock().unwrap();
        g.pending_cursor = Some((visible, hash, w, h, hot_x, hot_y, rgba.to_vec()));
    }
    if let Ok(api) = gtk_api() {
        unsafe { (api.idle_add)(cb_idle_apply_cursor, ptr::null_mut()) };
    }
}

pub fn request_stop() {
    if let Some(sh) = global_shared() {
        let mut g = sh.lock().unwrap();
        g.should_quit = true;
    }
    if let Ok(api) = gtk_api() {
        unsafe { (api.idle_add)(cb_idle_quit, ptr::null_mut()) };
    }
}

pub fn save_latest_screenshot(dest_path: &std::path::Path) -> Result<(), String> {
    let sh = global_shared().ok_or_else(|| "viewer not initialized".to_string())?;
    let (w, h, bgrx) = {
        let g = sh.lock().unwrap();
        let f = g
            .frame
            .as_ref()
            .ok_or_else(|| "no decoded frame yet".to_string())?;
        (f.width, f.height, f.bgrx.clone())
    };
    let mut rgba = vec![0u8; bgrx.len()];
    for (dst, src) in rgba
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(bgrx.as_chunks::<4>().0.iter())
    {
        dst[0] = src[2];
        dst[1] = src[1];
        dst[2] = src[0];
        dst[3] = 255;
    }
    let png = crate::clipboard::rgba_to_png(w, h, &rgba)?;
    std::fs::write(dest_path, png).map_err(|e| format!("write screenshot failed: {e}"))
}

// Keep raw pointer to the single main-thread UI context (only accessed on GTK main thread).
static mut CTX_PTR: *mut UiContext = ptr::null_mut();

unsafe extern "C" fn cb_idle_redraw(_ud: *mut c_void) -> c_int {
    if !CTX_PTR.is_null() {
        let ctx = &mut *CTX_PTR;
        (ctx.api.widget_queue_draw)(ctx.drawing_area);
    }
    0 // G_SOURCE_REMOVE
}

unsafe extern "C" fn cb_idle_quit(_ud: *mut c_void) -> c_int {
    if !CTX_PTR.is_null() {
        let ctx = &mut *CTX_PTR;
        if !ctx.closed_sent {
            ctx.closed_sent = true;
            (ctx.cbs.on_window_closed)();
        }
        (ctx.api.main_quit)();
    }
    0
}

unsafe extern "C" fn cb_idle_apply_state(_ud: *mut c_void) -> c_int {
    if !CTX_PTR.is_null() {
        let ctx = &mut *CTX_PTR;
        let title = {
            let mut g = ctx.shared.lock().unwrap();
            if let Some(m) = g.state.get("audio_muted").and_then(Value::as_bool) {
                ctx.audio_muted = m;
            }
            if let Some(v) = g.state.get("audio_volume").and_then(Value::as_i64) {
                ctx.audio_volume = v as i32;
            }
            g.pending_state_title.take()
        };
        if let Some(t) = title {
            if let Ok(ct) = CString::new(t) {
                (ctx.api.window_set_title)(ctx.window, ct.as_ptr());
                (ctx.api.label_set_text)(ctx.title_label, ct.as_ptr());
            }
        }
        (ctx.api.widget_queue_draw)(ctx.drawing_area);
    }
    0
}

unsafe extern "C" fn cb_idle_apply_cursor(_ud: *mut c_void) -> c_int {
    if !CTX_PTR.is_null() {
        let ctx = &mut *CTX_PTR;
        let pending = {
            let mut g = ctx.shared.lock().unwrap();
            g.pending_cursor.take()
        };
        if let Some((visible, hash, w, h, hx, hy, rgba)) = pending {
            if ctx.relative_mouse {
                return 0;
            }
            let gdk_win = (ctx.api.widget_get_window)(ctx.drawing_area);
            if gdk_win.is_null() {
                return 0;
            }
            if !visible {
                (ctx.api.window_set_cursor)(gdk_win, ctx.blank_cursor);
                return 0;
            }
            if !rgba.is_empty()
                && w > 0
                && h > 0
                && w <= 256
                && h <= 256
                && rgba.len() == (w as usize) * (h as usize) * 4
                && !ctx.cursor_cache.contains_key(&hash)
            {
                let display = (ctx.api.widget_get_display)(ctx.drawing_area);
                let pixbuf = (ctx.api.pixbuf_new_from_data)(
                    rgba.as_ptr(),
                    GDK_COLORSPACE_RGB,
                    1,
                    8,
                    w as c_int,
                    h as c_int,
                    (w * 4) as c_int,
                    ptr::null(),
                    ptr::null_mut(),
                );
                if !pixbuf.is_null() && !display.is_null() {
                    let cur = (ctx.api.cursor_new_from_pixbuf)(
                        display,
                        pixbuf,
                        hx.clamp(0, w.saturating_sub(1) as i32),
                        hy.clamp(0, h.saturating_sub(1) as i32),
                    );
                    (ctx.api.object_unref)(pixbuf);
                    if !cur.is_null() {
                        if ctx.cursor_cache.len() >= 32 {
                            if let Some(old_k) = ctx.cursor_order.pop_front() {
                                if let Some(old) = ctx.cursor_cache.remove(&old_k) {
                                    (ctx.api.object_unref)(old.cursor_ptr as *mut c_void);
                                }
                            }
                        }
                        ctx.cursor_cache.insert(
                            hash,
                            CursorEntry {
                                cursor_ptr: cur as usize,
                            },
                        );
                        ctx.cursor_order.push_back(hash);
                    }
                }
            }
            if let Some(entry) = ctx.cursor_cache.get(&hash) {
                (ctx.api.window_set_cursor)(gdk_win, entry.cursor_ptr as *mut c_void);
            }
        }
    }
    0
}

unsafe fn draw_round_rect(cr: *mut c_void, api: &GtkApi, x: f64, y: f64, w: f64, h: f64, r: f64) {
    let pi = std::f64::consts::PI;
    (api.cairo_new_path)(cr);
    (api.cairo_new_sub_path)(cr);
    (api.cairo_arc)(cr, x + w - r, y + r, r, -pi * 0.5, 0.0);
    (api.cairo_arc)(cr, x + w - r, y + h - r, r, 0.0, pi * 0.5);
    (api.cairo_arc)(cr, x + r, y + h - r, r, pi * 0.5, pi);
    (api.cairo_arc)(cr, x + r, y + r, r, pi, pi * 1.5);
    (api.cairo_close_path)(cr);
}

unsafe extern "C" fn cb_draw(widget: *mut c_void, cr: *mut c_void, _ud: *mut c_void) -> c_int {
    if CTX_PTR.is_null() {
        return 0;
    }
    let ctx = &mut *CTX_PTR;
    let api = ctx.api;
    let aw = (api.widget_get_allocated_width)(widget).max(1) as f64;
    let ah = (api.widget_get_allocated_height)(widget).max(1) as f64;

    (api.cairo_set_source_rgb)(cr, 0.039, 0.063, 0.118); // #0a101e
    (api.cairo_paint)(cr);

    let (summary, detail, hint_opt, hud_mode, hud_corner, hud_opacity) = {
        let mut g = ctx.shared.lock().unwrap();
        if let Some(f) = g.frame.as_mut() {
            if f.width > 0 && f.height > 0 && f.bgrx.len() >= (f.width * f.height * 4) as usize {
                let (dst, src) = plan_viewport(
                    aw,
                    ah,
                    f.width as f64,
                    f.height as f64,
                    ctx.viewport_mode,
                    ctx.zoom_pct,
                    ctx.pan_x,
                    ctx.pan_y,
                );
                let surf = (api.cairo_image_surface_create_for_data)(
                    f.bgrx.as_mut_ptr(),
                    CAIRO_FORMAT_RGB24,
                    f.width as c_int,
                    f.height as c_int,
                    (f.width * 4) as c_int,
                );
                if !surf.is_null() {
                    (api.cairo_save)(cr);
                    (api.cairo_rectangle)(cr, dst.left, dst.top, dst.width, dst.height);
                    (api.cairo_clip)(cr);
                    (api.cairo_translate)(cr, dst.left, dst.top);
                    let sx = dst.width / src.width.max(1.0);
                    let sy = dst.height / src.height.max(1.0);
                    (api.cairo_scale)(cr, sx, sy);
                    (api.cairo_set_source_surface)(cr, surf, -src.left, -src.top);
                    (api.cairo_paint)(cr);
                    (api.cairo_restore)(cr);
                    (api.cairo_surface_destroy)(surf);
                }
            }
        }
        let hint = match g.hint_until {
            Some(until) if Instant::now() < until && !g.hint.is_empty() => Some(g.hint.clone()),
            _ => {
                g.hint_until = None;
                None
            }
        };
        (
            g.summary.clone(),
            g.detail.clone(),
            hint,
            ctx.prefs.hud_mode,
            ctx.prefs.hud_corner,
            ctx.prefs.hud_opacity,
        )
    };

    // Draw click-through HUD pill & transient hint toast directly via Cairo.
    let margin = 12.0;
    let is_left = hud_corner == 0 || hud_corner == 2;
    let is_bottom = hud_corner == 2 || hud_corner == 3;
    let alpha = (hud_opacity as f64).clamp(20.0, 100.0) / 100.0;
    let mut hud_rect: Option<(f64, f64, f64, f64)> = None;

    if hud_mode != 2 {
        let text = if hud_mode == 1 && !detail.is_empty() {
            detail
        } else if !summary.is_empty() {
            summary
        } else {
            "连接中…".to_string()
        };
        let lines: Vec<&str> = text.lines().collect();
        (api.cairo_select_font_face)(cr, c"monospace".as_ptr(), 0, 0);
        (api.cairo_set_font_size)(cr, 11.5);
        let mut max_w = 0.0f64;
        for line in &lines {
            if let Ok(cl) = CString::new(*line) {
                let mut ext = CairoTextExtents {
                    x_bearing: 0.0,
                    y_bearing: 0.0,
                    width: 0.0,
                    height: 0.0,
                    x_advance: 0.0,
                    y_advance: 0.0,
                };
                (api.cairo_text_extents)(cr, cl.as_ptr(), &mut ext);
                max_w = max_w.max(ext.x_advance);
            }
        }
        let line_h = 16.0;
        let pw = (max_w + 20.0).min((aw - 24.0).max(120.0));
        let ph = lines.len() as f64 * line_h + 12.0;
        let px = if is_left {
            margin
        } else {
            (aw - pw - margin).max(margin)
        };
        let py = if is_bottom {
            (ah - ph - margin).max(margin)
        } else {
            margin
        };
        draw_round_rect(cr, api, px, py, pw, ph, 8.0);
        (api.cairo_set_source_rgba)(cr, 0.035, 0.051, 0.086, 0.88 * alpha);
        (api.cairo_fill_preserve)(cr);
        (api.cairo_set_source_rgba)(cr, 0.22, 0.74, 0.97, 0.30 * alpha);
        (api.cairo_set_line_width)(cr, 1.0);
        (api.cairo_stroke)(cr);
        (api.cairo_set_source_rgba)(cr, 0.89, 0.91, 0.94, alpha);
        for (idx, line) in lines.iter().enumerate() {
            if let Ok(cl) = CString::new(*line) {
                (api.cairo_move_to)(cr, px + 10.0, py + 18.0 + idx as f64 * line_h);
                (api.cairo_show_text)(cr, cl.as_ptr());
            }
        }
        hud_rect = Some((px, py, pw, ph));
    }

    if let Some(hint) = hint_opt {
        (api.cairo_select_font_face)(cr, c"sans-serif".as_ptr(), 0, 0);
        (api.cairo_set_font_size)(cr, 12.0);
        if let Ok(cl) = CString::new(hint) {
            let mut ext = CairoTextExtents {
                x_bearing: 0.0,
                y_bearing: 0.0,
                width: 0.0,
                height: 0.0,
                x_advance: 0.0,
                y_advance: 0.0,
            };
            (api.cairo_text_extents)(cr, cl.as_ptr(), &mut ext);
            let hw = (ext.x_advance + 22.0).min((aw - 24.0).max(120.0));
            let hh = 28.0;
            let hx = if is_left {
                margin
            } else {
                (aw - hw - margin).max(margin)
            };
            let hy = if is_bottom {
                let base_b = hud_rect
                    .map(|(_, py, _, _)| py - 8.0)
                    .unwrap_or(ah - margin);
                (base_b - hh).max(margin)
            } else {
                hud_rect
                    .map(|(_, py, _, ph)| py + ph + 8.0)
                    .unwrap_or(margin)
            };
            draw_round_rect(cr, api, hx, hy, hw, hh, 7.0);
            (api.cairo_set_source_rgba)(cr, 0.059, 0.090, 0.165, 0.92);
            (api.cairo_fill_preserve)(cr);
            (api.cairo_set_source_rgba)(cr, 0.58, 0.64, 0.72, 0.35);
            (api.cairo_set_line_width)(cr, 1.0);
            (api.cairo_stroke)(cr);
            (api.cairo_set_source_rgba)(cr, 0.89, 0.91, 0.94, 1.0);
            (api.cairo_move_to)(cr, hx + 11.0, hy + 18.0);
            (api.cairo_show_text)(cr, cl.as_ptr());
        }
    }
    0
}

unsafe extern "C" fn cb_destroy(_widget: *mut c_void, _ud: *mut c_void) {
    if !CTX_PTR.is_null() {
        let ctx = &mut *CTX_PTR;
        if !ctx.closed_sent {
            ctx.closed_sent = true;
            (ctx.cbs.on_window_closed)();
        }
        (ctx.api.main_quit)();
    }
}

unsafe extern "C" fn cb_window_state(
    _widget: *mut c_void,
    ev: *mut GdkEventWindowState,
    _ud: *mut c_void,
) -> c_int {
    if CTX_PTR.is_null() || ev.is_null() {
        return 0;
    }
    let ctx = &mut *CTX_PTR;
    let is_fs = ((*ev).new_window_state & GDK_WINDOW_STATE_FULLSCREEN) != 0;
    if is_fs != ctx.fullscreen {
        ctx.fullscreen = is_fs;
        if is_fs {
            ctx.fs_bar_visible = false;
            (ctx.api.widget_hide)(ctx.toolbar);
            (ctx.api.button_set_label)(ctx.fs_btn, c"退出".as_ptr());
        } else {
            ctx.fs_bar_visible = true;
            (ctx.api.widget_show)(ctx.toolbar);
            (ctx.api.button_set_label)(ctx.fs_btn, c"全屏".as_ptr());
        }
    }
    0
}

unsafe extern "C" fn cb_focus_in(_w: *mut c_void, _ev: *mut c_void, _ud: *mut c_void) -> c_int {
    if !CTX_PTR.is_null() {
        let ctx = &mut *CTX_PTR;
        (ctx.cbs.on_action)(json!({ "type": "clipboard_rescan" }));
    }
    0
}

unsafe extern "C" fn cb_focus_out(_w: *mut c_void, _ev: *mut c_void, _ud: *mut c_void) -> c_int {
    if !CTX_PTR.is_null() {
        let ctx = &mut *CTX_PTR;
        if ctx.relative_mouse {
            ctx.relative_mouse = false;
            let gdk_win = (ctx.api.widget_get_window)(ctx.drawing_area);
            if !gdk_win.is_null() {
                (ctx.api.window_set_cursor)(gdk_win, ptr::null_mut());
            }
        }
        (ctx.cbs.on_action)(json!({ "type": "release_all" }));
    }
    0
}

unsafe extern "C" fn cb_fs_hide_timeout(_ud: *mut c_void) -> c_int {
    if !CTX_PTR.is_null() {
        let ctx = &mut *CTX_PTR;
        ctx.fs_hide_armed = false;
        if ctx.fullscreen {
            ctx.fs_bar_visible = false;
            (ctx.api.widget_hide)(ctx.toolbar);
        }
    }
    0
}

unsafe extern "C" fn cb_motion(
    widget: *mut c_void,
    ev: *mut GdkEventMotion,
    _ud: *mut c_void,
) -> c_int {
    if CTX_PTR.is_null() || ev.is_null() {
        return 0;
    }
    let ctx = &mut *CTX_PTR;
    let aw = (ctx.api.widget_get_allocated_width)(widget).max(1) as f64;
    let ah = (ctx.api.widget_get_allocated_height)(widget).max(1) as f64;

    if ctx.fullscreen {
        if (*ev).y <= 6.0 && !ctx.fs_bar_visible {
            ctx.fs_bar_visible = true;
            (ctx.api.widget_show)(ctx.toolbar);
        } else if (*ev).y > TOOLBAR_HEIGHT + 8.0 && ctx.fs_bar_visible && !ctx.fs_hide_armed {
            ctx.fs_hide_armed = true;
            (ctx.api.timeout_add)(450, cb_fs_hide_timeout, ptr::null_mut());
        }
    }

    if ctx.relative_mouse {
        let cx = aw * 0.5;
        let cy = ah * 0.5;
        let dx = (*ev).x - cx;
        let dy = (*ev).y - cy;
        if dx.abs() > 0.5 || dy.abs() > 0.5 {
            (ctx.cbs.on_mouse_move_rel)(dx, dy);
            if let (Some(get_seat), Some(get_ptr), Some(warp)) = (
                ctx.api.display_get_default_seat,
                ctx.api.seat_get_pointer,
                ctx.api.device_warp,
            ) {
                let gdk_win = (ctx.api.widget_get_window)(widget);
                let disp = (ctx.api.widget_get_display)(widget);
                let scr = (ctx.api.widget_get_screen)(widget);
                if !gdk_win.is_null() && !disp.is_null() && !scr.is_null() {
                    let mut ox = 0;
                    let mut oy = 0;
                    (ctx.api.window_get_origin)(gdk_win, &mut ox, &mut oy);
                    let seat = get_seat(disp);
                    if !seat.is_null() {
                        let ptr_dev = get_ptr(seat);
                        if !ptr_dev.is_null() {
                            warp(ptr_dev, scr, ox + cx as c_int, oy + cy as c_int);
                        }
                    }
                }
            }
        }
        return 1;
    }

    let (vw, vh) = {
        let g = ctx.shared.lock().unwrap();
        g.frame
            .as_ref()
            .map(|f| (f.width as f64, f.height as f64))
            .unwrap_or((1920.0, 1080.0))
    };
    let (dst, src) = plan_viewport(
        aw,
        ah,
        vw,
        vh,
        ctx.viewport_mode,
        ctx.zoom_pct,
        ctx.pan_x,
        ctx.pan_y,
    );
    if let Some((nx, ny)) =
        crate::native_viewer_shared::client_to_norm((*ev).x, (*ev).y, aw, ah, dst, src, vw, vh)
    {
        (ctx.cbs.on_mouse_move)(nx, ny);
    }
    1
}

unsafe extern "C" fn cb_button(
    widget: *mut c_void,
    ev: *mut GdkEventButton,
    _ud: *mut c_void,
) -> c_int {
    if CTX_PTR.is_null() || ev.is_null() {
        return 0;
    }
    let ctx = &mut *CTX_PTR;
    let down = (*ev).event_type != 7; // GDK_BUTTON_RELEASE = 7
    if down {
        (ctx.api.widget_grab_focus)(widget);
    }
    let btn = match (*ev).button {
        1 => 0, // left
        2 => 2, // middle
        3 => 1, // right
        8 => 3, // back
        9 => 4, // forward
        _ => return 0,
    };
    (ctx.cbs.on_mouse_button)(btn, down);
    1
}

unsafe extern "C" fn cb_scroll(
    _widget: *mut c_void,
    ev: *mut GdkEventScroll,
    _ud: *mut c_void,
) -> c_int {
    if CTX_PTR.is_null() || ev.is_null() {
        return 0;
    }
    let ctx = &mut *CTX_PTR;
    match (*ev).direction {
        0 => (ctx.cbs.on_mouse_wheel)(0.0, 120.0, false), // UP
        1 => (ctx.cbs.on_mouse_wheel)(0.0, -120.0, false), // DOWN
        2 => (ctx.cbs.on_mouse_wheel)(-120.0, 0.0, false), // LEFT
        3 => (ctx.cbs.on_mouse_wheel)(120.0, 0.0, false), // RIGHT
        4 => {
            // SMOOTH: GDK delta_y > 0 is down, matching CSS px convention (scale 1 notch ~ 100px).
            let dx = (*ev).delta_x * 100.0;
            let dy = (*ev).delta_y * 100.0;
            if dx != 0.0 || dy != 0.0 {
                (ctx.cbs.on_mouse_wheel)(dx, dy, true);
            }
        }
        _ => {}
    }
    1
}

unsafe extern "C" fn cb_key(_widget: *mut c_void, ev: *mut GdkEventKey, _ud: *mut c_void) -> c_int {
    if CTX_PTR.is_null() || ev.is_null() {
        return 0;
    }
    let ctx = &mut *CTX_PTR;
    let down = (*ev).event_type == 8; // GDK_KEY_PRESS = 8
    let state = (*ev).state;
    let kc = (*ev).hardware_keycode;
    if ctx.relative_mouse && down && (state & GDK_CONTROL_MASK) != 0 && (state & GDK_MOD1_MASK) != 0
    {
        ctx.relative_mouse = false;
        let gdk_win = (ctx.api.widget_get_window)(ctx.drawing_area);
        if !gdk_win.is_null() {
            (ctx.api.window_set_cursor)(gdk_win, ptr::null_mut());
        }
        update_hud(None, None, Some("已切回绝对鼠标"));
        return 1;
    }
    (ctx.cbs.on_key)(kc, down, state);
    1
}

unsafe extern "C" fn cb_drag_data(
    _w: *mut c_void,
    _ctx: *mut c_void,
    _x: c_int,
    _y: c_int,
    sel: *mut c_void,
    _info: c_uint,
    _time: c_uint,
    _ud: *mut c_void,
) {
    if CTX_PTR.is_null() || sel.is_null() {
        return;
    }
    let ctx = &mut *CTX_PTR;
    let uris = (ctx.api.selection_data_get_uris)(sel);
    if uris.is_null() {
        return;
    }
    let mut paths = Vec::new();
    let mut idx = 0usize;
    loop {
        let p = *uris.add(idx);
        if p.is_null() {
            break;
        }
        if let Ok(s) = CStr::from_ptr(p).to_str() {
            for path in crate::clipboard::decode_uri_list(s) {
                paths.push(path.to_string_lossy().into_owned());
            }
        }
        idx += 1;
    }
    (ctx.api.strfreev)(uris);
    if !paths.is_empty() {
        (ctx.cbs.on_action)(json!({ "type": "upload_files", "paths": paths }));
    }
}

unsafe extern "C" fn cb_toggle_fs(_btn: *mut c_void, _ud: *mut c_void) {
    if CTX_PTR.is_null() {
        return;
    }
    let ctx = &mut *CTX_PTR;
    if ctx.fullscreen {
        (ctx.api.window_unfullscreen)(ctx.window);
    } else {
        (ctx.api.window_fullscreen)(ctx.window);
    }
}

unsafe extern "C" fn cb_disconnect(_btn: *mut c_void, _ud: *mut c_void) {
    if CTX_PTR.is_null() {
        return;
    }
    let ctx = &mut *CTX_PTR;
    if !ctx.closed_sent {
        ctx.closed_sent = true;
        (ctx.cbs.on_window_closed)();
    }
    (ctx.api.main_quit)();
}

unsafe extern "C" fn free_action_box(data: *mut c_void, _closure: *mut c_void) {
    if !data.is_null() {
        drop(Box::from_raw(data as *mut Value));
    }
}

unsafe extern "C" fn cb_menu_action(_item: *mut c_void, data: *mut c_void) {
    if CTX_PTR.is_null() || data.is_null() {
        return;
    }
    let ctx = &mut *CTX_PTR;
    let val = &*(data as *const Value);
    let t = val.get("type").and_then(Value::as_str).unwrap_or("");
    match t {
        "viewport_mode" => {
            ctx.viewport_mode =
                ViewportMode::from_u32(val.get("mode").and_then(Value::as_u64).unwrap_or(0) as u32);
            (ctx.api.widget_queue_draw)(ctx.drawing_area);
            return;
        }
        "zoom_pct" => {
            ctx.zoom_pct = val.get("zoom").and_then(Value::as_u64).unwrap_or(100) as u32;
            (ctx.api.widget_queue_draw)(ctx.drawing_area);
            return;
        }
        "hud_mode" => {
            ctx.prefs.hud_mode =
                (val.get("mode").and_then(Value::as_u64).unwrap_or(0) as u8).min(2);
            save_prefs(&ctx.prefs);
            (ctx.api.widget_queue_draw)(ctx.drawing_area);
            return;
        }
        "hud_corner" => {
            ctx.prefs.hud_corner =
                (val.get("corner").and_then(Value::as_u64).unwrap_or(1) as u8).min(3);
            save_prefs(&ctx.prefs);
            (ctx.api.widget_queue_draw)(ctx.drawing_area);
            return;
        }
        "hud_opacity" => {
            ctx.prefs.hud_opacity =
                (val.get("opacity").and_then(Value::as_u64).unwrap_or(85) as u8).clamp(20, 100);
            save_prefs(&ctx.prefs);
            (ctx.api.widget_queue_draw)(ctx.drawing_area);
            return;
        }
        "mouse_mode" => {
            let rel = val
                .get("relative")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            ctx.relative_mouse = rel;
            let gdk_win = (ctx.api.widget_get_window)(ctx.drawing_area);
            if !gdk_win.is_null() {
                (ctx.api.window_set_cursor)(
                    gdk_win,
                    if rel {
                        ctx.blank_cursor
                    } else {
                        ptr::null_mut()
                    },
                );
            }
            update_hud(
                None,
                None,
                Some(if rel {
                    "已进入相对鼠标（Ctrl+Alt 退出）"
                } else {
                    "已切回绝对鼠标"
                }),
            );
            return;
        }
        "abr" => {
            ctx.abr_enabled = val.get("enabled").and_then(Value::as_bool).unwrap_or(true);
        }
        "audio_enable" => {
            ctx.audio_enabled = val.get("enabled").and_then(Value::as_bool).unwrap_or(true);
        }
        "audio_mute" => {
            ctx.audio_muted = val.get("muted").and_then(Value::as_bool).unwrap_or(false);
        }
        "audio_volume" => {
            ctx.audio_volume = val.get("volume").and_then(Value::as_i64).unwrap_or(100) as i32;
        }
        "host_mute" => {
            ctx.host_muted = val.get("muted").and_then(Value::as_bool).unwrap_or(false);
        }
        "mic_toggle" => {
            ctx.mic_enabled = val.get("enabled").and_then(Value::as_bool).unwrap_or(false);
        }
        "upload_pick" => {
            let dlg = (ctx.api.file_chooser_dialog_new)(
                c"选择要上传到远端的文件".as_ptr(),
                ctx.window,
                GTK_FILE_CHOOSER_ACTION_OPEN,
                c"取消".as_ptr(),
                -6,
                c"上传".as_ptr(),
                GTK_RESPONSE_ACCEPT,
                ptr::null(),
            );
            if !dlg.is_null() {
                (ctx.api.file_chooser_set_select_multiple)(dlg, 1);
                let resp = (ctx.api.dialog_run)(dlg);
                if resp == GTK_RESPONSE_ACCEPT {
                    let list = (ctx.api.file_chooser_get_filenames)(dlg);
                    let mut paths = Vec::new();
                    let mut cur = list;
                    while !cur.is_null() {
                        let s = (*cur).data as *mut c_char;
                        if !s.is_null() {
                            if let Ok(p) = CStr::from_ptr(s).to_str() {
                                paths.push(p.to_string());
                            }
                            (ctx.api.g_free)(s as *mut c_void);
                        }
                        cur = (*cur).next;
                    }
                    if !list.is_null() {
                        (ctx.api.g_slist_free)(list);
                    }
                    if !paths.is_empty() {
                        (ctx.cbs.on_action)(json!({ "type": "upload_files", "paths": paths }));
                    }
                }
                (ctx.api.widget_destroy)(dlg);
            }
            return;
        }
        "system_power" => {
            let act = val.get("action").and_then(Value::as_str).unwrap_or("");
            let msg = if act == "shutdown" {
                "确认关闭远端设备？可能导致当前会话断开。"
            } else {
                "确认重启远端设备？可能导致当前会话断开。"
            };
            let cmsg = CString::new(msg).unwrap();
            let dlg = (ctx.api.message_dialog_new)(
                ctx.window,
                1,
                GTK_MESSAGE_WARNING,
                GTK_BUTTONS_OK_CANCEL,
                c"%s".as_ptr(),
                cmsg.as_ptr(),
            );
            if !dlg.is_null() {
                let resp = (ctx.api.dialog_run)(dlg);
                (ctx.api.widget_destroy)(dlg);
                if resp != GTK_RESPONSE_OK {
                    return;
                }
            }
        }
        _ => {}
    }
    (ctx.cbs.on_action)(val.clone());
}

unsafe fn add_menu_item(
    api: &GtkApi,
    menu: *mut c_void,
    label: &str,
    checked: Option<bool>,
    enabled: bool,
    action: Value,
) {
    let Ok(cl) = CString::new(label) else {
        return;
    };
    let item = match checked {
        Some(on) => {
            let it = (api.check_menu_item_new_with_label)(cl.as_ptr());
            (api.check_menu_item_set_active)(it, i32::from(on));
            it
        }
        None => (api.menu_item_new_with_label)(cl.as_ptr()),
    };
    (api.widget_set_sensitive)(item, i32::from(enabled));
    let boxed = Box::into_raw(Box::new(action)) as *mut c_void;
    (api.signal_connect_data)(
        item,
        c"activate".as_ptr(),
        std::mem::transmute::<unsafe extern "C" fn(*mut c_void, *mut c_void), GCallback>(
            cb_menu_action,
        ),
        boxed,
        Some(free_action_box),
        0,
    );
    (api.menu_shell_append)(menu, item);
}

unsafe fn add_sep(api: &GtkApi, menu: *mut c_void) {
    let sep = (api.separator_menu_item_new)();
    (api.menu_shell_append)(menu, sep);
}

unsafe extern "C" fn cb_open_menu(btn: *mut c_void, ud: *mut c_void) {
    if CTX_PTR.is_null() {
        return;
    }
    let ctx = &mut *CTX_PTR;
    let api = ctx.api;
    let tag = ud as usize;
    let state = ctx.shared.lock().unwrap().state.clone();
    let allow_ctrl = state
        .get("allow_control")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let menu = (api.menu_new)();

    match tag {
        0 => {
            // 显示
            if let Some(displays) = state.get("displays").and_then(Value::as_array) {
                let active = state.get("active_display").and_then(Value::as_u64);
                for d in displays {
                    let idx = d.get("index").and_then(Value::as_u64).unwrap_or(0);
                    let w = d.get("width").and_then(Value::as_u64).unwrap_or(0);
                    let h = d.get("height").and_then(Value::as_u64).unwrap_or(0);
                    add_menu_item(
                        api,
                        menu,
                        &format!("显示器 {} ({w}×{h})", idx + 1),
                        Some(active == Some(idx)),
                        true,
                        json!({ "type": "switch_display", "index": idx }),
                    );
                }
                if !displays.is_empty() {
                    add_sep(api, menu);
                }
            }
            let res_mode = state
                .get("resolution_mode")
                .and_then(Value::as_str)
                .unwrap_or("");
            add_menu_item(
                api,
                menu,
                "跟随本机分辨率",
                Some(res_mode == "local"),
                allow_ctrl,
                json!({ "type": "follow_resolution", "mode": "local" }),
            );
            add_menu_item(
                api,
                menu,
                "跟随被控端分辨率",
                Some(res_mode == "remote"),
                allow_ctrl,
                json!({ "type": "follow_resolution", "mode": "remote" }),
            );
            add_sep(api, menu);
            for (m, lbl) in [
                (0u32, "自适应窗口 (Fit)"),
                (1, "铺满窗口 (Fill)"),
                (2, "原始像素 (1:1)"),
            ] {
                add_menu_item(
                    api,
                    menu,
                    lbl,
                    Some(ctx.viewport_mode.as_u32() == m),
                    true,
                    json!({ "type": "viewport_mode", "mode": m }),
                );
            }
            add_sep(api, menu);
            for z in [100u32, 125, 150, 175, 200] {
                add_menu_item(
                    api,
                    menu,
                    &format!("缩放 {z}%"),
                    Some(ctx.zoom_pct == z),
                    true,
                    json!({ "type": "zoom_pct", "zoom": z }),
                );
            }
        }
        1 => {
            // 画质
            let preset = state.get("preset").and_then(Value::as_str).unwrap_or("");
            let cur_fps = state.get("target_fps").and_then(Value::as_u64);
            let cur_br = state.get("bitrate_bps").and_then(Value::as_i64);
            for (key, lbl, w, h) in [
                ("720p", "720p (1280×720)", 1280, 720),
                ("1080p", "1080p (1920×1080)", 1920, 1080),
                ("2k", "2K (2560×1440)", 2560, 1440),
                ("4k", "4K (3840×2160)", 3840, 2160),
            ] {
                add_menu_item(
                    api,
                    menu,
                    lbl,
                    Some(preset.starts_with(key)),
                    allow_ctrl,
                    json!({ "type": "resolution", "max_width": w, "max_height": h }),
                );
            }
            add_sep(api, menu);
            for fps in [15u64, 30, 60, 90, 120, 144] {
                add_menu_item(
                    api,
                    menu,
                    &format!("帧率上限 {fps} fps"),
                    Some(cur_fps == Some(fps)),
                    allow_ctrl,
                    json!({ "type": "fps", "fps": fps }),
                );
            }
            add_sep(api, menu);
            for kbps in [6000i64, 15000, 30000, 50000, 80000] {
                let checked = cur_br.is_some_and(|b| (b - kbps * 1000).abs() < 500_000);
                add_menu_item(
                    api,
                    menu,
                    &format!("码率 {} Mbps", kbps / 1000),
                    Some(checked),
                    allow_ctrl,
                    json!({ "type": "bitrate", "bitrate_bps": kbps * 1000 }),
                );
            }
            add_sep(api, menu);
            add_menu_item(
                api,
                menu,
                "自适应码率 (ABR)",
                Some(ctx.abr_enabled),
                allow_ctrl,
                json!({ "type": "abr", "enabled": !ctx.abr_enabled }),
            );
            add_menu_item(
                api,
                menu,
                "刷新关键帧",
                None,
                true,
                json!({ "type": "keyframe" }),
            );
        }
        2 => {
            // 输入
            add_menu_item(
                api,
                menu,
                "绝对鼠标",
                Some(!ctx.relative_mouse),
                true,
                json!({ "type": "mouse_mode", "relative": false }),
            );
            add_menu_item(
                api,
                menu,
                "相对鼠标（Ctrl+Alt 退出）",
                Some(ctx.relative_mouse),
                true,
                json!({ "type": "mouse_mode", "relative": true }),
            );
            add_sep(api, menu);
            add_menu_item(
                api,
                menu,
                "释放所有按键",
                None,
                allow_ctrl,
                json!({ "type": "release_all" }),
            );
            add_sep(api, menu);
            for (lbl, codes) in [
                ("Win + D", vec!["MetaLeft", "KeyD"]),
                ("Alt + Tab", vec!["AltLeft", "Tab"]),
                ("任务管理器", vec!["ControlLeft", "ShiftLeft", "Escape"]),
                ("资源管理器", vec!["MetaLeft", "KeyE"]),
                ("运行 Win+R", vec!["MetaLeft", "KeyR"]),
                ("Alt + F4", vec!["AltLeft", "F4"]),
                ("Ctrl + Alt + Del", vec!["ControlLeft", "AltLeft", "Delete"]),
            ] {
                add_menu_item(
                    api,
                    menu,
                    lbl,
                    None,
                    allow_ctrl,
                    json!({ "type": "combo", "codes": codes }),
                );
            }
        }
        3 => {
            // 音频
            add_menu_item(
                api,
                menu,
                "开启远程声音",
                Some(ctx.audio_enabled),
                true,
                json!({ "type": "audio_enable", "enabled": !ctx.audio_enabled }),
            );
            add_menu_item(
                api,
                menu,
                "本机静音",
                Some(ctx.audio_muted),
                true,
                json!({ "type": "audio_mute", "muted": !ctx.audio_muted }),
            );
            add_sep(api, menu);
            for v in [25, 50, 75, 100] {
                add_menu_item(
                    api,
                    menu,
                    &format!("音量 {v}%"),
                    Some(ctx.audio_volume == v),
                    true,
                    json!({ "type": "audio_volume", "volume": v }),
                );
            }
            add_sep(api, menu);
            add_menu_item(
                api,
                menu,
                "被控端静音",
                Some(ctx.host_muted),
                allow_ctrl,
                json!({ "type": "host_mute", "muted": !ctx.host_muted }),
            );
            add_menu_item(
                api,
                menu,
                "远程麦克风",
                Some(ctx.mic_enabled),
                allow_ctrl,
                json!({ "type": "mic_toggle", "enabled": !ctx.mic_enabled }),
            );
        }
        4 => {
            // 工具
            add_menu_item(
                api,
                menu,
                "截取当前画面 (PNG)",
                None,
                true,
                json!({ "type": "screenshot" }),
            );
            add_sep(api, menu);
            add_menu_item(
                api,
                menu,
                "拉取远端剪贴板",
                None,
                true,
                json!({ "type": "clipboard_pull" }),
            );
            add_menu_item(
                api,
                menu,
                "推送本机剪贴板",
                None,
                allow_ctrl,
                json!({ "type": "clipboard_push" }),
            );
            add_sep(api, menu);
            add_menu_item(
                api,
                menu,
                "上传文件到远端…",
                None,
                allow_ctrl,
                json!({ "type": "upload_pick" }),
            );
            add_menu_item(
                api,
                menu,
                "刷新远端收件箱",
                None,
                true,
                json!({ "type": "file_list" }),
            );
            if let Some(files) = state.get("file_list").and_then(Value::as_array) {
                if !files.is_empty() {
                    let sub_item = (api.menu_item_new_with_label)(c"下载收件箱文件".as_ptr());
                    let sub = (api.menu_new)();
                    for f in files.iter().take(16) {
                        if let Some(name) = f.get("name").and_then(Value::as_str) {
                            add_menu_item(
                                api,
                                sub,
                                name,
                                None,
                                true,
                                json!({ "type": "file_download", "name": name }),
                            );
                        }
                    }
                    (api.menu_item_set_submenu)(sub_item, sub);
                    (api.menu_shell_append)(menu, sub_item);
                }
            }
            add_menu_item(
                api,
                menu,
                "刷新受控共享目录",
                None,
                true,
                json!({ "type": "shared_refresh" }),
            );
            if let Some(dirs) = state.get("shared_dirs").and_then(Value::as_array) {
                let mut added = 0usize;
                let sub = (api.menu_new)();
                for d in dirs {
                    if let Some(entries) = d.get("entries").and_then(Value::as_array) {
                        for e in entries {
                            if e.get("is_dir").and_then(Value::as_bool) == Some(true) || added >= 16
                            {
                                continue;
                            }
                            if let Some(rp) = e.get("rel_path").and_then(Value::as_str) {
                                add_menu_item(
                                    api,
                                    sub,
                                    rp,
                                    None,
                                    true,
                                    json!({ "type": "shared_download", "rel_path": rp }),
                                );
                                added += 1;
                            }
                        }
                    }
                }
                if added > 0 {
                    let sub_item = (api.menu_item_new_with_label)(c"下载共享目录文件".as_ptr());
                    (api.menu_item_set_submenu)(sub_item, sub);
                    (api.menu_shell_append)(menu, sub_item);
                }
            }
            add_sep(api, menu);
            for (m, lbl) in [(0u8, "HUD：紧凑"), (1, "HUD：详细"), (2, "HUD：隐藏")] {
                add_menu_item(
                    api,
                    menu,
                    lbl,
                    Some(ctx.prefs.hud_mode == m),
                    true,
                    json!({ "type": "hud_mode", "mode": m }),
                );
            }
            {
                let pos_item = (api.menu_item_new_with_label)(c"HUD 位置".as_ptr());
                let pos_menu = (api.menu_new)();
                for (c, lbl) in [(0u8, "左上角"), (1, "右上角"), (2, "左下角"), (3, "右下角")]
                {
                    add_menu_item(
                        api,
                        pos_menu,
                        lbl,
                        Some(ctx.prefs.hud_corner == c),
                        true,
                        json!({ "type": "hud_corner", "corner": c }),
                    );
                }
                (api.menu_item_set_submenu)(pos_item, pos_menu);
                (api.menu_shell_append)(menu, pos_item);
            }
            {
                let op_item = (api.menu_item_new_with_label)(c"HUD 透明度".as_ptr());
                let op_menu = (api.menu_new)();
                for op in [30u8, 50, 70, 85, 100] {
                    add_menu_item(
                        api,
                        op_menu,
                        &format!("{op}%"),
                        Some(ctx.prefs.hud_opacity == op),
                        true,
                        json!({ "type": "hud_opacity", "opacity": op }),
                    );
                }
                (api.menu_item_set_submenu)(op_item, op_menu);
                (api.menu_shell_append)(menu, op_item);
            }
        }
        _ => {
            // 系统
            add_menu_item(
                api,
                menu,
                "防窥：关闭显示",
                None,
                allow_ctrl,
                json!({ "type": "privacy", "mode": "blank" }),
            );
            add_menu_item(
                api,
                menu,
                "防窥：隐私屏保",
                None,
                allow_ctrl,
                json!({ "type": "privacy", "mode": "cover" }),
            );
            add_menu_item(
                api,
                menu,
                "关闭防窥隐私屏",
                None,
                allow_ctrl,
                json!({ "type": "privacy", "mode": "off" }),
            );
            add_sep(api, menu);
            add_menu_item(
                api,
                menu,
                "锁定远端屏幕",
                None,
                allow_ctrl,
                json!({ "type": "system_lock" }),
            );
            add_menu_item(
                api,
                menu,
                "重启远端设备…",
                None,
                allow_ctrl,
                json!({ "type": "system_power", "action": "restart" }),
            );
            add_menu_item(
                api,
                menu,
                "关闭远端设备…",
                None,
                allow_ctrl,
                json!({ "type": "system_power", "action": "shutdown" }),
            );
        }
    }

    (api.widget_show_all)(menu);
    // GDK_GRAVITY_SOUTH_WEST = 7, GDK_GRAVITY_NORTH_WEST = 1
    (api.menu_popup_at_widget)(menu, btn, 7, 1, ptr::null());
}

const DARK_CSS: &str = "\
window, #mrd-root { background-color: #0a101e; color: #e2e8f0; }\
#mrd-toolbar { background-color: #0d1526; background-image: none; border-bottom: 1px solid rgba(148,163,184,0.16); padding: 4px 10px; }\
#mrd-dot { background-color: #34d399; border-radius: 4px; min-width: 8px; min-height: 8px; }\
#mrd-title { color: #e2e8f0; font-weight: 600; font-size: 12px; margin-left: 6px; }\
#mrd-toolbar button { background-color: transparent; background-image: none; border: none; color: #e2e8f0; border-radius: 6px; padding: 3px 8px; font-size: 12px; box-shadow: none; text-shadow: none; }\
#mrd-toolbar button label { color: #e2e8f0; }\
#mrd-toolbar button:hover { background-color: rgba(148,163,184,0.18); background-image: none; }\
#mrd-toolbar button#mrd-fs { background-color: rgba(56,189,248,0.18); background-image: none; color: #7dd3fc; }\
#mrd-toolbar button#mrd-fs label { color: #7dd3fc; }\
#mrd-toolbar button#mrd-disc { background-color: rgba(244,63,94,0.18); background-image: none; color: #fb7185; }\
#mrd-toolbar button#mrd-disc label { color: #fb7185; }\
menu, .menu, .context-menu { background-color: #0f172a; background-image: none; color: #f1f5f9; border: 1px solid #334155; padding: 4px 0; }\
menuitem { background-color: transparent; background-image: none; color: #f1f5f9; padding: 6px 12px; }\
menuitem label { color: #f1f5f9; }\
menuitem:hover { background-color: #1e3a5f; background-image: none; color: #ffffff; }\
menuitem:hover label { color: #ffffff; }\
menuitem:disabled { color: #64748b; }\
menuitem:disabled label { color: #64748b; }\
menuitem check { color: #38bdf8; }\
menuitem arrow { color: #94a3b8; }\
menu separator { background-color: rgba(148,163,184,0.22); min-height: 1px; margin: 4px 8px; }\
";

/// Probe whether GTK3/GDK3/Cairo runtime libraries can be loaded via `dlopen`.
pub fn gtk_available() -> bool {
    gtk_api().is_ok()
}

/// 在主线程运行 GTK3 查看器窗口，直到窗口关闭或外部请求退出。
pub fn run_viewer_ui(
    title: &str,
    init_w: u32,
    init_h: u32,
    cbs: UiCallbacks,
) -> Result<(), String> {
    let api = gtk_api()?;
    let shared = Arc::new(Mutex::new(UiShared {
        frame: None,
        summary: "连接中…".into(),
        detail: String::new(),
        hint: String::new(),
        hint_until: None,
        state: json!({}),
        pending_state_title: None,
        pending_cursor: None,
        should_quit: false,
    }));
    let _ = GLOBAL_UI.set(shared.clone());

    unsafe {
        let window = (api.window_new)(GTK_WINDOW_TOPLEVEL);
        if window.is_null() {
            return Err("gtk_window_new returned null".into());
        }
        let ctitle = CString::new(title).unwrap_or_else(|_| CString::new("MobiHop").unwrap());
        (api.window_set_title)(window, ctitle.as_ptr());
        (api.window_set_default_size)(
            window,
            init_w.clamp(640, 1600) as c_int,
            (init_h.clamp(400, 960) as f64 + TOOLBAR_HEIGHT) as c_int,
        );

        let scr = (api.widget_get_screen)(window);
        if !scr.is_null() {
            let css = (api.css_provider_new)();
            let ccss = CString::new(DARK_CSS).unwrap();
            (api.css_provider_load_from_data)(css, ccss.as_ptr(), -1, ptr::null_mut());
            (api.style_context_add_provider_for_screen)(scr, css, GTK_STYLE_PROVIDER_PRIORITY_USER);
            (api.object_unref)(css);
        }

        let overlay = (api.overlay_new)();
        (api.widget_set_name)(overlay, c"mrd-root".as_ptr());
        (api.container_add)(window, overlay);

        let vbox = (api.box_new)(GTK_ORIENTATION_VERTICAL, 0);
        (api.container_add)(overlay, vbox);

        let toolbar = (api.box_new)(GTK_ORIENTATION_HORIZONTAL, 4);
        (api.widget_set_name)(toolbar, c"mrd-toolbar".as_ptr());
        (api.widget_set_size_request)(toolbar, -1, TOOLBAR_HEIGHT as c_int);
        (api.box_pack_start)(vbox, toolbar, 0, 0, 0);

        let dot = (api.drawing_area_new)();
        (api.widget_set_name)(dot, c"mrd-dot".as_ptr());
        (api.widget_set_size_request)(dot, 8, 8);
        (api.widget_set_valign)(dot, 3); // GTK_ALIGN_CENTER
        (api.box_pack_start)(toolbar, dot, 0, 0, 4);

        let title_label = (api.label_new)(ctitle.as_ptr());
        (api.widget_set_name)(title_label, c"mrd-title".as_ptr());
        (api.label_set_ellipsize)(title_label, 3); // PANGO_ELLIPSIZE_END
        (api.widget_set_halign)(title_label, 1); // GTK_ALIGN_START
        (api.box_pack_start)(toolbar, title_label, 1, 1, 4);

        let disc_btn = (api.button_new_with_label)(c"断开".as_ptr());
        (api.widget_set_name)(disc_btn, c"mrd-disc".as_ptr());
        (api.widget_set_can_focus)(disc_btn, 0);
        (api.signal_connect_data)(
            disc_btn,
            c"clicked".as_ptr(),
            std::mem::transmute::<unsafe extern "C" fn(*mut c_void, *mut c_void), GCallback>(
                cb_disconnect,
            ),
            ptr::null_mut(),
            None,
            0,
        );
        (api.box_pack_end)(toolbar, disc_btn, 0, 0, 2);

        let fs_btn = (api.button_new_with_label)(c"全屏".as_ptr());
        (api.widget_set_name)(fs_btn, c"mrd-fs".as_ptr());
        (api.widget_set_can_focus)(fs_btn, 0);
        (api.signal_connect_data)(
            fs_btn,
            c"clicked".as_ptr(),
            std::mem::transmute::<unsafe extern "C" fn(*mut c_void, *mut c_void), GCallback>(
                cb_toggle_fs,
            ),
            ptr::null_mut(),
            None,
            0,
        );
        (api.box_pack_end)(toolbar, fs_btn, 0, 0, 2);

        let menu_labels = ["系统", "工具", "音频", "输入", "画质", "显示"];
        for (rev_idx, lbl) in menu_labels.iter().enumerate() {
            let tag = 5 - rev_idx;
            let cl = CString::new(*lbl).unwrap();
            let b = (api.button_new_with_label)(cl.as_ptr());
            (api.widget_set_can_focus)(b, 0);
            (api.signal_connect_data)(
                b,
                c"clicked".as_ptr(),
                std::mem::transmute::<unsafe extern "C" fn(*mut c_void, *mut c_void), GCallback>(
                    cb_open_menu,
                ),
                tag as *mut c_void,
                None,
                0,
            );
            (api.box_pack_end)(toolbar, b, 0, 0, 1);
        }

        let drawing_area = (api.drawing_area_new)();
        (api.widget_set_can_focus)(drawing_area, 1);
        (api.widget_add_events)(
            drawing_area,
            GDK_POINTER_MOTION_MASK
                | GDK_BUTTON_PRESS_MASK
                | GDK_BUTTON_RELEASE_MASK
                | GDK_KEY_PRESS_MASK
                | GDK_KEY_RELEASE_MASK
                | GDK_FOCUS_CHANGE_MASK
                | GDK_SCROLL_MASK
                | GDK_SMOOTH_SCROLL_MASK,
        );
        (api.box_pack_start)(vbox, drawing_area, 1, 1, 0);

        let target_name = CString::new("text/uri-list").unwrap();
        let target = GtkTargetEntry {
            target: target_name.as_ptr() as *mut c_char,
            flags: 0,
            info: 0,
        };
        (api.drag_dest_set)(
            drawing_area,
            GTK_DEST_DEFAULT_ALL,
            &target,
            1,
            GDK_ACTION_COPY,
        );

        let disp = (api.widget_get_display)(window);
        let blank_cursor = if !disp.is_null() {
            (api.cursor_new_for_display)(disp, GDK_BLANK_CURSOR)
        } else {
            ptr::null_mut()
        };

        let ctx = Box::new(UiContext {
            api,
            cbs,
            shared: shared.clone(),
            window,
            toolbar,
            title_label,
            fs_btn,
            drawing_area,
            prefs: load_prefs(),
            viewport_mode: ViewportMode::Fit,
            zoom_pct: 100,
            pan_x: 0.5,
            pan_y: 0.5,
            relative_mouse: false,
            fullscreen: false,
            fs_bar_visible: true,
            fs_hide_armed: false,
            abr_enabled: true,
            audio_enabled: true,
            audio_muted: false,
            audio_volume: 100,
            host_muted: false,
            mic_enabled: false,
            cursor_cache: HashMap::new(),
            cursor_order: VecDeque::new(),
            blank_cursor,
            closed_sent: false,
        });
        CTX_PTR = Box::into_raw(ctx);

        (api.signal_connect_data)(
            window,
            c"destroy".as_ptr(),
            std::mem::transmute::<unsafe extern "C" fn(*mut c_void, *mut c_void), GCallback>(
                cb_destroy,
            ),
            ptr::null_mut(),
            None,
            0,
        );
        (api.signal_connect_data)(
            window,
            c"window-state-event".as_ptr(),
            std::mem::transmute::<
                unsafe extern "C" fn(*mut c_void, *mut GdkEventWindowState, *mut c_void) -> c_int,
                GCallback,
            >(cb_window_state),
            ptr::null_mut(),
            None,
            0,
        );
        (api.signal_connect_data)(
            drawing_area,
            c"draw".as_ptr(),
            std::mem::transmute::<
                unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> c_int,
                GCallback,
            >(cb_draw),
            ptr::null_mut(),
            None,
            0,
        );
        (api.signal_connect_data)(
            drawing_area,
            c"motion-notify-event".as_ptr(),
            std::mem::transmute::<
                unsafe extern "C" fn(*mut c_void, *mut GdkEventMotion, *mut c_void) -> c_int,
                GCallback,
            >(cb_motion),
            ptr::null_mut(),
            None,
            0,
        );
        (api.signal_connect_data)(
            drawing_area,
            c"button-press-event".as_ptr(),
            std::mem::transmute::<
                unsafe extern "C" fn(*mut c_void, *mut GdkEventButton, *mut c_void) -> c_int,
                GCallback,
            >(cb_button),
            ptr::null_mut(),
            None,
            0,
        );
        (api.signal_connect_data)(
            drawing_area,
            c"button-release-event".as_ptr(),
            std::mem::transmute::<
                unsafe extern "C" fn(*mut c_void, *mut GdkEventButton, *mut c_void) -> c_int,
                GCallback,
            >(cb_button),
            ptr::null_mut(),
            None,
            0,
        );
        (api.signal_connect_data)(
            drawing_area,
            c"scroll-event".as_ptr(),
            std::mem::transmute::<
                unsafe extern "C" fn(*mut c_void, *mut GdkEventScroll, *mut c_void) -> c_int,
                GCallback,
            >(cb_scroll),
            ptr::null_mut(),
            None,
            0,
        );
        (api.signal_connect_data)(
            drawing_area,
            c"key-press-event".as_ptr(),
            std::mem::transmute::<
                unsafe extern "C" fn(*mut c_void, *mut GdkEventKey, *mut c_void) -> c_int,
                GCallback,
            >(cb_key),
            ptr::null_mut(),
            None,
            0,
        );
        (api.signal_connect_data)(
            drawing_area,
            c"key-release-event".as_ptr(),
            std::mem::transmute::<
                unsafe extern "C" fn(*mut c_void, *mut GdkEventKey, *mut c_void) -> c_int,
                GCallback,
            >(cb_key),
            ptr::null_mut(),
            None,
            0,
        );
        (api.signal_connect_data)(
            drawing_area,
            c"focus-in-event".as_ptr(),
            std::mem::transmute::<
                unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> c_int,
                GCallback,
            >(cb_focus_in),
            ptr::null_mut(),
            None,
            0,
        );
        (api.signal_connect_data)(
            drawing_area,
            c"focus-out-event".as_ptr(),
            std::mem::transmute::<
                unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> c_int,
                GCallback,
            >(cb_focus_out),
            ptr::null_mut(),
            None,
            0,
        );
        (api.signal_connect_data)(
            drawing_area,
            c"drag-data-received".as_ptr(),
            std::mem::transmute::<
                unsafe extern "C" fn(
                    *mut c_void,
                    *mut c_void,
                    c_int,
                    c_int,
                    *mut c_void,
                    c_uint,
                    c_uint,
                    *mut c_void,
                ),
                GCallback,
            >(cb_drag_data),
            ptr::null_mut(),
            None,
            0,
        );

        (api.widget_show_all)(window);
        (api.widget_grab_focus)(drawing_area);
        let _ = GDK_SHIFT_MASK;
        ((&*CTX_PTR).cbs.on_ready)();
        (api.main)();

        let boxed = Box::from_raw(CTX_PTR);
        CTX_PTR = ptr::null_mut();
        for (_, entry) in boxed.cursor_cache {
            (api.object_unref)(entry.cursor_ptr as *mut c_void);
        }
        if !boxed.blank_cursor.is_null() {
            (api.object_unref)(boxed.blank_cursor);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefs_roundtrip_and_clamp() {
        let dir = std::env::temp_dir().join(format!(
            "mrd-linux-prefs-{}",
            crate::session::now_epoch_ms()
        ));
        let p = dir.join("native-viewer.json");
        std::fs::create_dir_all(&dir).unwrap();
        let prefs = LinuxViewerPrefs {
            hud_mode: 1,
            hud_corner: 3,
            hud_opacity: 70,
        };
        std::fs::write(&p, serde_json::to_string(&prefs).unwrap()).unwrap();
        let parsed: LinuxViewerPrefs =
            serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        assert_eq!(parsed, prefs);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
