//! `--cursor`: GNOME Shell 51's cursor rasterization (`st-cursor.c`) for the
//! compositor's scalable cursors (#1523). Each frame is drawn exactly as
//! `create_surface_for_frame` draws it: librsvg's intrinsic size times the
//! frame's factor (`size / nominal_size * scale`), a Cairo ARGB32 surface
//! of that size truncated to whole pixels, and `rsvg_handle_render_document`
//! into the unrounded viewport. The compositor uploads the surface as is:
//! premultiplied, native-endian ARGB, which is its `Argb8888` layout.
//!
//! Input:  `CSVG0001`, u32 count, then per frame f64 factor, u32 length and
//!         that many bytes of SVG (all little-endian).
//! Output: `CSVG0001`, u32 count, then per frame u32 width, u32 height and
//!         width * height * 4 bytes of pixels, rows packed.
use std::ffi::{c_char, c_double, c_int, c_void, CStr};
use std::io::{Read, Write};

pub const MAGIC: &[u8; 8] = b"CSVG0001";
const MAX_FRAMES: u32 = 1024;
const MAX_SIDE: f64 = 4096.0;
const MAX_PIXEL_BYTES: usize = 64 * 1024 * 1024;
const MAX_SVG_BYTES: usize = 1024 * 1024;

#[repr(C)]
struct RsvgRectangle {
    x: c_double,
    y: c_double,
    width: c_double,
    height: c_double,
}

#[repr(C)]
struct GError {
    domain: u32,
    code: c_int,
    message: *const c_char,
}

type NewFromData = unsafe extern "C" fn(*const u8, usize, *mut *mut GError) -> *mut c_void;
type IntrinsicSize = unsafe extern "C" fn(*mut c_void, *mut c_double, *mut c_double) -> c_int;
type RenderDocument =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *const RsvgRectangle, *mut *mut GError) -> c_int;
type SurfaceCreate = unsafe extern "C" fn(c_int, c_int, c_int) -> *mut c_void;
type Create = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
type Destroy = unsafe extern "C" fn(*mut c_void);
type Status = unsafe extern "C" fn(*mut c_void) -> c_int;
type Data = unsafe extern "C" fn(*mut c_void) -> *mut u8;
type Dimension = unsafe extern "C" fn(*mut c_void) -> c_int;

struct Native {
    new_from_data: NewFromData,
    intrinsic_size: IntrinsicSize,
    render_document: RenderDocument,
    surface_create: SurfaceCreate,
    create: Create,
    destroy: Destroy,
    status: Status,
    surface_status: Status,
    surface_flush: Destroy,
    surface_destroy: Destroy,
    data: Data,
    stride: Dimension,
}

/// The process's librsvg and Cairo, as GNOME Shell links them.
fn native() -> Result<Native, Box<dyn std::error::Error>> {
    // SAFETY: the libraries stay mapped until this single-use process
    // exits; each symbol is cast to its public C prototype.
    unsafe {
        let open = |name: &CStr| -> Result<*mut c_void, Box<dyn std::error::Error>> {
            let library = libc::dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
            if library.is_null() {
                return Err(format!("{} unavailable", name.to_string_lossy()).into());
            }
            Ok(library)
        };
        let rsvg = open(c"librsvg-2.so.2")?;
        let cairo = open(c"libcairo.so.2")?;
        macro_rules! symbol {
            ($library:expr, $name:literal, $ty:ty) => {{
                let pointer = libc::dlsym($library, concat!($name, "\0").as_ptr().cast());
                if pointer.is_null() {
                    return Err(concat!("native symbol missing: ", $name).into());
                }
                std::mem::transmute::<*mut c_void, $ty>(pointer)
            }};
        }
        Ok(Native {
            new_from_data: symbol!(rsvg, "rsvg_handle_new_from_data", NewFromData),
            intrinsic_size: symbol!(
                rsvg,
                "rsvg_handle_get_intrinsic_size_in_pixels",
                IntrinsicSize
            ),
            render_document: symbol!(rsvg, "rsvg_handle_render_document", RenderDocument),
            surface_create: symbol!(cairo, "cairo_image_surface_create", SurfaceCreate),
            create: symbol!(cairo, "cairo_create", Create),
            destroy: symbol!(cairo, "cairo_destroy", Destroy),
            status: symbol!(cairo, "cairo_status", Status),
            surface_status: symbol!(cairo, "cairo_surface_status", Status),
            surface_flush: symbol!(cairo, "cairo_surface_flush", Destroy),
            surface_destroy: symbol!(cairo, "cairo_surface_destroy", Destroy),
            data: symbol!(cairo, "cairo_image_surface_get_data", Data),
            stride: symbol!(cairo, "cairo_image_surface_get_stride", Dimension),
        })
    }
}

fn error_text(error: *mut GError) -> String {
    if error.is_null() {
        return "unknown error".into();
    }
    // SAFETY: a GError librsvg returned; freed once here.
    unsafe {
        let text = if (*error).message.is_null() {
            "unknown error".into()
        } else {
            CStr::from_ptr((*error).message)
                .to_string_lossy()
                .into_owned()
        };
        glib::ffi::g_error_free(error.cast());
        text
    }
}

/// One frame: `(width, height, packed premultiplied ARGB32 rows)`.
fn render(
    native: &Native,
    svg: &[u8],
    factor: f64,
) -> Result<(u32, u32, Vec<u8>), Box<dyn std::error::Error>> {
    // SAFETY: every native object below is created, checked and destroyed
    // in this function; the pixel copy stays within height * stride.
    unsafe {
        let mut error = std::ptr::null_mut();
        let handle = (native.new_from_data)(svg.as_ptr(), svg.len(), &mut error);
        if handle.is_null() {
            return Err(format!("SVG rejected: {}", error_text(error)).into());
        }
        let handle = Handle(handle);
        let (mut width, mut height) = (0.0, 0.0);
        // st-cursor.c reads the intrinsic size the same way and ignores
        // the return value; a missing size stays 0 and fails below.
        (native.intrinsic_size)(handle.0, &mut width, &mut height);
        let (w, h) = (width * factor, height * factor);
        if !(w >= 1.0 && h >= 1.0 && w <= MAX_SIDE && h <= MAX_SIDE) {
            return Err("frame size out of bounds".into());
        }
        // cairo_image_surface_create (CAIRO_FORMAT_ARGB32, w, h) with
        // doubles: C truncates them to whole pixels.
        let surface = (native.surface_create)(0, w as c_int, h as c_int);
        if surface.is_null() || (native.surface_status)(surface) != 0 {
            return Err("Cairo surface unavailable".into());
        }
        let surface = Surface(surface, native.surface_destroy);
        let cr = (native.create)(surface.0);
        if cr.is_null() || (native.status)(cr) != 0 {
            if !cr.is_null() {
                (native.destroy)(cr);
            }
            return Err("Cairo context unavailable".into());
        }
        let viewport = RsvgRectangle {
            x: 0.0,
            y: 0.0,
            width: w,
            height: h,
        };
        let mut error = std::ptr::null_mut();
        let drawn = (native.render_document)(handle.0, cr, &viewport, &mut error);
        (native.destroy)(cr);
        if drawn == 0 {
            return Err(format!("SVG not drawn: {}", error_text(error)).into());
        }
        (native.surface_flush)(surface.0);
        let (w, h) = (w as usize, h as usize);
        let stride = (native.stride)(surface.0) as usize;
        let data = (native.data)(surface.0);
        if data.is_null() || stride < w * 4 {
            return Err("Cairo pixels unavailable".into());
        }
        let mut pixels = Vec::with_capacity(w * h * 4);
        for row in 0..h {
            pixels.extend_from_slice(std::slice::from_raw_parts(data.add(row * stride), w * 4));
        }
        Ok((w as u32, h as u32, pixels))
    }
}

struct Handle(*mut c_void);
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the RsvgHandle GObject this process created.
        unsafe { glib::gobject_ffi::g_object_unref(self.0.cast()) }
    }
}

struct Surface(*mut c_void, Destroy);
impl Drop for Surface {
    fn drop(&mut self) {
        // SAFETY: the Cairo surface this process created.
        unsafe { (self.1)(self.0) }
    }
}

type Error = Box<dyn std::error::Error>;

/// Parse the request: `(factor, svg)` per frame.
pub fn parse(bytes: &[u8]) -> Result<Vec<(f64, &[u8])>, Error> {
    if bytes.get(..8) != Some(MAGIC) {
        return Err("not a cursor request".into());
    }
    let word = |at: usize| -> Option<u32> {
        Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
    };
    let count = word(8).ok_or("short request")?;
    if count == 0 || count > MAX_FRAMES {
        return Err("frame count out of bounds".into());
    }
    let mut at = 12;
    let mut frames = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let factor = f64::from_le_bytes(bytes.get(at..at + 8).ok_or("short request")?.try_into()?);
        let len = word(at + 8).ok_or("short request")? as usize;
        at += 12;
        if !(factor.is_finite() && factor > 0.0) || len == 0 || len > MAX_SVG_BYTES {
            return Err("frame out of bounds".into());
        }
        frames.push((factor, bytes.get(at..at + len).ok_or("short request")?));
        at += len;
    }
    if at != bytes.len() {
        return Err("trailing request bytes".into());
    }
    Ok(frames)
}

pub fn run(max_input: u64) -> Result<(), Box<dyn std::error::Error>> {
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(max_input + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_input {
        return Err("input bound".into());
    }
    let frames = parse(&bytes)?;
    let native = native()?;
    let mut output = Vec::new();
    output.extend_from_slice(MAGIC);
    output.extend_from_slice(&(frames.len() as u32).to_le_bytes());
    let mut total = 0usize;
    for (factor, svg) in frames {
        let (w, h, pixels) = render(&native, svg, factor)?;
        total = total.checked_add(pixels.len()).ok_or("pixel bound")?;
        if total > MAX_PIXEL_BYTES {
            return Err("pixel bound".into());
        }
        output.extend_from_slice(&w.to_le_bytes());
        output.extend_from_slice(&h.to_le_bytes());
        output.extend_from_slice(&pixels);
    }
    std::io::stdout().lock().write_all(&output)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(frames: &[(f64, &[u8])]) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&(frames.len() as u32).to_le_bytes());
        for (factor, svg) in frames {
            out.extend_from_slice(&factor.to_le_bytes());
            out.extend_from_slice(&(svg.len() as u32).to_le_bytes());
            out.extend_from_slice(svg);
        }
        out
    }

    #[test]
    fn requests_are_exact_and_bounded() {
        let ok = request(&[(1.0, b"<svg/>"), (2.5, b"<svg></svg>")]);
        let frames = parse(&ok).unwrap();
        assert_eq!(
            frames,
            vec![(1.0, &b"<svg/>"[..]), (2.5, &b"<svg></svg>"[..])]
        );
        assert!(parse(&ok[..ok.len() - 1]).is_err());
        let mut trailing = ok.clone();
        trailing.push(0);
        assert!(parse(&trailing).is_err());
        assert!(parse(&request(&[])).is_err());
        for factor in [0.0, -1.0, f64::NAN, f64::INFINITY] {
            assert!(parse(&request(&[(factor, b"<svg/>")])).is_err());
        }
        assert!(parse(&request(&[(1.0, b"")])).is_err());
        assert!(parse(b"RSVG0001\x01\0\0\0").is_err());
    }

    #[test]
    fn frames_render_like_st_cursor_when_librsvg_is_installed() {
        let Ok(native) = native() else {
            eprintln!("librsvg not installed; skipped");
            return;
        };
        let svg = br##"<svg xmlns="http://www.w3.org/2000/svg" width="32" height="16"><rect width="32" height="16" fill="#ff0000" opacity="0.5"/></svg>"##;
        // A fractional factor truncates the surface but not the viewport.
        let (w, h, pixels) = render(&native, svg, 1.1).unwrap();
        assert_eq!((w, h), (35, 17));
        assert_eq!(pixels.len(), 35 * 17 * 4);
        // Premultiplied native-endian ARGB: B, G, R, A in memory.
        let pixel = &pixels[..4];
        assert_eq!((pixel[0], pixel[1]), (0, 0));
        assert_eq!(pixel[2], pixel[3]);
        assert!((127..=128).contains(&pixel[3]), "{pixel:?}");
        assert!(render(&native, b"not svg", 1.0).is_err());
        assert!(render(&native, svg, 1000.0).is_err());
    }
}
