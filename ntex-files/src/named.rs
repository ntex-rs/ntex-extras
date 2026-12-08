use std::fs::{File, Metadata};
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use std::{error::Error, io, rc::Rc, sync::Arc};

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

use bitflags::bitflags;
use futures::stream::TryStreamExt;
use mime_guess::from_path;
use ntex::error::Failure;
use ntex::http::body::SizedStream;
use ntex::http::header::{ContentEncoding, HeaderValue};
use ntex::http::{self, Method, StatusCode, error::BlockingError};
use ntex::router::ResourceDef;
use ntex::util::Bytes;
use ntex::web::dev::{WebServiceConfig, WebServiceFactory};
use ntex::web::error::{WebError, WebResponseError};
use ntex::web::{self, BodyEncoding, HttpRequest, HttpResponse, Responder, State};
use ntex::web::{WebRequest, WebResponse};
use ntex::{Ctx, Service, ServiceFactory};

use crate::error::FilesError;
use crate::{ChunkedReadFile, header, header::StandardHeader, range::HttpRange};

bitflags! {
    #[derive(Clone)]
    pub(crate) struct Flags: u8 {
        const ETAG = 0b0000_0001;
        const LAST_MD = 0b0000_0010;
        const CONTENT_DISPOSITION = 0b0000_0100;
        const PREFER_UTF8 = 0b0000_1000;
        const POOL_OPEN = 0b0001_0000;
    }
}

impl Default for Flags {
    fn default() -> Self {
        Flags::all() - Flags::POOL_OPEN
    }
}

/// Default [`NamedFile::read_mode_threshold`].
pub(crate) const DEFAULT_READ_MODE_THRESHOLD: u64 = 512 * 1024;

/// An opened file with a path used to select response headers.
///
/// Return this type from a web handler or call [`Self::into_response`] to stream
/// the file. Metadata and modification time are captured at construction; they
/// are not refreshed if the file later changes. This type dereferences to
/// [`File`], but serving seeks to the selected offset rather than using its
/// current cursor.
#[derive(Debug)]
pub struct NamedFile {
    path: PathBuf,
    file: File,
    modified: Option<SystemTime>,
    etag: Option<header::EntityTag>,
    pub(crate) md: Metadata,
    pub(crate) flags: Flags,
    pub(crate) status_code: StatusCode,
    /// Shared with the metadata cache entry the file is opened from, copied on write.
    headers: Arc<FileHeaders>,
    pub(crate) encoding: Option<ContentEncoding>,
    /// Encoding of the file bytes, sent as `Content-Encoding` as is.
    pub(crate) precompressed: Option<ContentEncoding>,
    pub(crate) read_mode_threshold: u64,
    /// Validators of `md` shared through the metadata cache, see [`Self::use_validators`].
    validators: Option<Arc<Validators>>,
}

/// `Content-Type` and `Content-Disposition` of a [`NamedFile`], optionally with their
/// header values formatted in advance.
#[derive(Clone, Debug)]
pub(crate) struct FileHeaders {
    pub(crate) content_type: mime::Mime,
    pub(crate) content_disposition: header::ContentDisposition,
    /// Values of `content_type`, `None` if they are formatted for each response.
    content_type_values: Option<ContentTypeValues>,
    /// Formatted `content_disposition`, `None` if it is formatted for each response.
    content_disposition_value: Option<HeaderValue>,
}

/// `Content-Type` header values of a content type.
#[derive(Clone, Debug)]
struct ContentTypeValues {
    plain: HeaderValue,
    /// The UTF-8 charset variant sent with [`NamedFile::prefer_utf8`], see [`utf8_text`].
    utf8: Option<HeaderValue>,
}

impl FileHeaders {
    /// Returns headers that are formatted for each response.
    pub(crate) fn new(
        content_type: mime::Mime,
        content_disposition: header::ContentDisposition,
    ) -> Self {
        FileHeaders {
            content_type,
            content_disposition,
            content_type_values: None,
            content_disposition_value: None,
        }
    }

    /// Returns headers with their values formatted once, for headers shared by many responses.
    ///
    /// A value that is not a valid header value is formatted for each response.
    pub(crate) fn formatted(
        content_type: mime::Mime,
        content_disposition: header::ContentDisposition,
    ) -> Self {
        let content_type_values =
            HeaderValue::try_from(content_type.to_string())
                .ok()
                .map(|plain| ContentTypeValues {
                    plain,
                    utf8: utf8_text(&content_type).map(HeaderValue::from_static),
                });
        let content_disposition_value = HeaderValue::try_from(content_disposition.to_string()).ok();
        FileHeaders {
            content_type,
            content_disposition,
            content_type_values,
            content_disposition_value,
        }
    }
}

/// The computed `ETag` and `Last-Modified` validators of a file version with their header values.
#[derive(Debug)]
pub(crate) struct Validators {
    /// Inode, length, and modification time the validators are computed from.
    ino: u64,
    len: u64,
    modified: Option<SystemTime>,
    etag: Option<(header::EntityTag, HeaderValue)>,
    last_modified: Option<(header::HttpDate, HeaderValue)>,
}

impl Validators {
    /// Computes the selected validators of a file with metadata `md`.
    fn new(modified: Option<SystemTime>, md: &Metadata, etag: bool, last_modified: bool) -> Self {
        Validators {
            ino: file_ino(md),
            len: md.len(),
            modified,
            etag: default_etag(modified, md).filter(|_| etag).and_then(|tag| {
                let value = HeaderValue::try_from(header::ETag(tag.clone()).to_string()).ok()?;
                Some((tag, value))
            }),
            last_modified: http_date(modified)
                .filter(|_| last_modified)
                .and_then(|date| {
                    let value =
                        HeaderValue::try_from(header::LastModified(date).to_string()).ok()?;
                    Some((date, value))
                }),
        }
    }

    /// Returns true if the validators are computed from a file with these attributes.
    fn matches(&self, modified: Option<SystemTime>, md: &Metadata) -> bool {
        self.modified == modified && self.len == md.len() && self.ino == file_ino(md)
    }

    /// Returns the validators in `cache` if they are of the file version `md`, or
    /// computes all of them and stores them in `cache`.
    pub(crate) fn cached(cache: &mut Option<Arc<Validators>>, md: &Metadata) -> Arc<Validators> {
        let modified = md.modified().ok();
        match cache {
            Some(v) if v.matches(modified, md) => v.clone(),
            _ => cache
                .insert(Arc::new(Validators::new(modified, md, true, true)))
                .clone(),
        }
    }
}

/// Returns the inode number of a file, or 0 where it is not available.
fn file_ino(md: &Metadata) -> u64 {
    #[cfg(unix)]
    {
        md.ino()
    }
    #[cfg(not(unix))]
    {
        let _ = md;
        0
    }
}

/// Returns the default strong `ETag` of a file, similar to Apache's.
///
/// A modification time before the UNIX epoch gets no `ETag`.
fn default_etag(modified: Option<SystemTime>, md: &Metadata) -> Option<header::EntityTag> {
    let dur = modified?.duration_since(UNIX_EPOCH).ok()?;
    Some(header::EntityTag::strong(format!(
        "{:x}:{:x}:{:x}:{:x}",
        file_ino(md),
        md.len(),
        dur.as_secs(),
        dur.subsec_nanos()
    )))
}

/// Returns the `Last-Modified` date of a modification time.
fn http_date(modified: Option<SystemTime>) -> Option<header::HttpDate> {
    // `httpdate` can only represent times from 1970 up to the end of year
    // 9999, and converting any other time into an `HttpDate` panics.
    let mtime = modified?;
    let dur = mtime.duration_since(UNIX_EPOCH).ok()?;
    if dur.as_secs() >= 253_402_300_800 {
        return None;
    }
    Some(mtime.into())
}

impl std::fmt::Debug for Flags {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Flags")
            .field("etag", &self.contains(Flags::ETAG))
            .field("last_modified", &self.contains(Flags::LAST_MD))
            .field(
                "content_disposition",
                &self.contains(Flags::CONTENT_DISPOSITION),
            )
            .finish()
    }
}

impl NamedFile {
    /// Creates a response file from an already opened [`File`] and a display path.
    ///
    /// `path` need not exist: it supplies the filename and extension used for
    /// `Content-Disposition` and `Content-Type`, and is returned by [`Self::path`].
    /// An unknown extension uses `application/octet-stream`.
    ///
    /// The default disposition is `inline` for `image/*`, `text/*`, `audio/*`,
    /// `video/*`, and the application subtypes `javascript`, `json`, `wasm`, and
    /// `xhtml`; all others use `attachment`. The filename is converted with
    /// [`OsStr::to_string_lossy`](std::ffi::OsStr::to_string_lossy), and line feed,
    /// vertical tab, form feed, and carriage return become `%0A`, `%0B`, `%0C`,
    /// and `%0D` in the plain filename. Non-ASCII names also get a UTF-8
    /// `filename*` parameter containing the original filename bytes after the
    /// lossy conversion.
    ///
    /// The default status is `200 OK`; `Content-Disposition`, `ETag`, and
    /// `Last-Modified` are enabled. Metadata is read from `file`, not `path`.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if `path` has no filename, or an
    /// I/O error if metadata cannot be read. The file must support reading and
    /// seeking when the response is streamed; this is not checked here.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use std::{fs::File, io};
    /// use ntex_files::NamedFile;
    ///
    /// # fn main() -> io::Result<()> {
    /// let file = File::open("source.bin")?;
    /// let named_file = NamedFile::from_file(file, "download.txt")?;
    /// assert_eq!(named_file.path(), std::path::Path::new("download.txt"));
    /// # Ok(())
    /// # }
    /// ```
    pub fn from_file<P: AsRef<Path>>(file: File, path: P) -> io::Result<NamedFile> {
        let path = path.as_ref().to_path_buf();
        let (content_type, content_disposition) = content_type_and_disposition(&path)?;
        let md = file.metadata()?;
        let headers = FileHeaders::new(content_type, content_disposition);
        Ok(Self::from_parts(path, file, md, Arc::new(headers)))
    }

    /// Creates a response file from parts computed by [`Self::from_file`].
    pub(crate) fn from_parts(
        path: PathBuf,
        file: File,
        md: Metadata,
        headers: Arc<FileHeaders>,
    ) -> NamedFile {
        let modified = md.modified().ok();
        NamedFile {
            path,
            file,
            headers,
            md,
            modified,
            etag: None,
            encoding: None,
            precompressed: None,
            status_code: StatusCode::OK,
            flags: Flags::default(),
            read_mode_threshold: DEFAULT_READ_MODE_THRESHOLD,
            validators: None,
        }
    }

    /// Serves `validators`, which must be computed from this file version.
    pub(crate) fn use_validators(&mut self, validators: Arc<Validators>) {
        self.validators = Some(validators);
    }

    /// Opens `path` read-only and constructs a [`NamedFile`] with that path.
    ///
    /// This synchronous operation follows symlinks and does not perform the
    /// URL segment validation or base-directory containment checks of [`crate::Files`].
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the file cannot be opened, or any error described
    /// by [`Self::from_file`].
    ///
    /// ```no_run
    /// use ntex_files::NamedFile;
    ///
    /// # fn main() -> std::io::Result<()> {
    /// let file = NamedFile::open("report.txt")?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn open<P: AsRef<Path>>(path: P) -> io::Result<NamedFile> {
        Self::from_file(File::open(&path)?, path)
    }

    /// Returns a reference to the underlying [`File`].
    #[inline]
    pub fn file(&self) -> &File {
        &self.file
    }

    /// Returns the path supplied to [`Self::open`] or [`Self::from_file`].
    ///
    /// This is not necessarily the path of the underlying file or a canonical path.
    ///
    /// ```no_run
    /// use ntex_files::NamedFile;
    ///
    /// # fn main() -> std::io::Result<()> {
    /// let file = NamedFile::open("report.txt")?;
    /// assert_eq!(file.path(), std::path::Path::new("report.txt"));
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    pub fn path(&self) -> &Path {
        self.path.as_path()
    }

    /// Returns the file metadata captured at construction.
    #[inline]
    pub fn metadata(&self) -> &Metadata {
        &self.md
    }

    /// Returns the modification time captured at construction.
    ///
    /// Returns `None` if the platform or filesystem does not report it; see
    /// [`Metadata::modified`].
    #[inline]
    pub fn modified(&self) -> Option<SystemTime> {
        self.modified
    }

    /// Returns the `Content-Type` used when serving this file.
    ///
    /// When [`Self::prefer_utf8`] is enabled, a `charset=utf-8` parameter may
    /// still be added to the header for text types.
    #[inline]
    pub fn content_type(&self) -> &mime::Mime {
        &self.headers.content_type
    }

    /// Returns the `Content-Disposition` value used when serving this file.
    ///
    /// The header is only sent when it is enabled; see
    /// [`Self::disable_content_disposition`].
    #[inline]
    pub fn content_disposition(&self) -> &header::ContentDisposition {
        &self.headers.content_disposition
    }

    /// Returns the response encoding override set by [`Self::set_content_encoding`].
    ///
    /// `None` means no override is set, so the response may be compressed by
    /// ntex's encoding middleware.
    #[inline]
    pub fn content_encoding(&self) -> Option<ContentEncoding> {
        self.encoding
    }

    /// Sets the response status, which defaults to `200 OK`.
    ///
    /// A status other than `200 OK` streams the entire file without evaluating
    /// conditional or range requests, or adding `ETag`, `Last-Modified`, or
    /// `Accept-Ranges`.
    pub fn set_status_code(mut self, status: StatusCode) -> Self {
        self.status_code = status;
        self
    }

    /// Sets `Content-Type`, overriding the type inferred from the path extension.
    ///
    /// The type is sent as given: this disables [`Self::prefer_utf8`]. Does not
    /// recompute the disposition type; use [`Self::set_content_disposition`]
    /// to change it separately.
    #[inline]
    pub fn set_content_type(mut self, mime_type: mime::Mime) -> Self {
        let headers = Arc::make_mut(&mut self.headers);
        headers.content_type = mime_type;
        headers.content_type_values = None;
        self.flags.remove(Flags::PREFER_UTF8);
        self
    }

    /// Sets and enables `Content-Disposition`, including its filename parameters.
    ///
    /// See [`Self::from_file`] for the default MIME-based disposition and filename
    /// handling. This also re-enables a previously disabled header; it does not
    /// change `Content-Type`.
    #[inline]
    pub fn set_content_disposition(mut self, cd: header::ContentDisposition) -> Self {
        let headers = Arc::make_mut(&mut self.headers);
        headers.content_disposition = cd;
        headers.content_disposition_value = None;
        self.flags.insert(Flags::CONTENT_DISPOSITION);
        self
    }

    /// Disables the `Content-Disposition` header, which is enabled by default.
    #[inline]
    pub fn disable_content_disposition(mut self) -> Self {
        self.flags.remove(Flags::CONTENT_DISPOSITION);
        self
    }

    /// Sets the response encoding override used by ntex's encoding middleware.
    ///
    /// Does not transform the file bytes itself. No override is set by default;
    /// successful partial responses force [`ContentEncoding::Identity`].
    #[inline]
    pub fn set_content_encoding(mut self, enc: ContentEncoding) -> Self {
        self.encoding = Some(enc);
        self
    }

    #[inline]
    /// Enables or disables `ETag` emission and use as a conditional validator.
    ///
    /// Defaults to `true`. Without a custom tag, metadata supplies a strong tag
    /// only when modification time is available and at or after the Unix epoch.
    /// Disabling it removes the validator for explicit tag comparisons and
    /// `If-Range`; wildcard `If-Match` and `If-None-Match` still test file existence.
    pub fn use_etag(mut self, value: bool) -> Self {
        self.flags.set(Flags::ETAG, value);
        self
    }

    #[inline]
    /// Enables or disables `Last-Modified` emission and date-based validators.
    ///
    /// Defaults to `true`. The header is omitted if modification time is
    /// unavailable, before the Unix epoch, or after the end of year 9999.
    /// HTTP dates have whole-second precision.
    pub fn use_last_modified(mut self, value: bool) -> Self {
        self.flags.set(Flags::LAST_MD, value);
        self
    }

    #[inline]
    /// Enables or disables the UTF-8 charset for text content types.
    ///
    /// Defaults to `true`. Adds `charset=utf-8` to `text/plain`, `text/html`,
    /// `text/css`, `text/csv`, `text/tab-separated-values`, `text/javascript`
    /// and `application/javascript`; other types are sent unchanged.
    pub fn prefer_utf8(mut self, value: bool) -> Self {
        self.flags.set(Flags::PREFER_UTF8, value);
        self
    }

    #[inline]
    /// Sets the body size below which file chunks are read on the web worker.
    ///
    /// Defaults to 512 KiB. When the response body, or the selected range, is
    /// smaller than `size` bytes, each chunk is read on the current thread;
    /// larger bodies are read on the blocking thread pool. This avoids a thread
    /// pool round trip per chunk, but a slow or uncached read blocks the worker.
    /// Use `0` to run all reads on the blocking thread pool.
    pub fn read_mode_threshold(mut self, size: u64) -> Self {
        self.read_mode_threshold = size;
        self
    }

    #[inline]
    /// Reopens the file on the blocking thread pool when `value` is `true`.
    ///
    /// Applies only when the file is registered as a service. Defaults to
    /// `false`, so the service reopens [`Self::path`] on the web worker for each
    /// request. This avoids a thread pool round trip, but a slow filesystem,
    /// such as a network mount or an uncached disk, blocks the worker. File
    /// reads are controlled separately by [`Self::read_mode_threshold`].
    pub fn open_on_thread_pool(mut self, value: bool) -> Self {
        self.flags.set(Flags::POOL_OPEN, value);
        self
    }

    /// Set the `ETag` for serving this file.
    ///
    /// By default the `ETag` is derived from the file metadata: size, modification
    /// time and, on Unix, the inode. Use this method when the version of the content
    /// is known by other means, for example a hash of generated or cached content.
    /// The given tag is sent in the `ETag` header and used to evaluate the
    /// conditional request headers `If-Match` and `If-None-Match`.
    ///
    /// A strong tag must change whenever the bytes change. Use
    /// [`EntityTag::weak`](header::EntityTag::weak) when the version identifies
    /// semantic equivalence rather than byte-for-byte identity. `If-Match` uses
    /// strong comparison, so an explicit weak tag never satisfies it.
    ///
    /// This also enables the header; a later [`Self::use_etag`] call can disable it.
    /// If modification time does not reflect the content version, consider
    /// disabling `Last-Modified` with [`Self::use_last_modified`].
    ///
    /// ```rust,no_run
    /// use ntex_files::{NamedFile, header::EntityTag};
    ///
    /// # fn main() -> std::io::Result<()> {
    /// // for example a hex digest of the content, computed when the file was written
    /// let content_hash = String::from("4f9c2e1a");
    /// let file = NamedFile::open("index.html")?.set_etag(EntityTag::strong(content_hash));
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    pub fn set_etag(mut self, etag: header::EntityTag) -> Self {
        self.etag = Some(etag);
        self.flags.insert(Flags::ETAG);
        self
    }

    #[cfg(test)]
    pub(crate) fn etag(&self) -> Option<header::EntityTag> {
        self.etag
            .clone()
            .or_else(|| default_etag(self.modified, &self.md))
    }

    #[cfg(test)]
    pub(crate) fn last_modified(&self) -> Option<header::HttpDate> {
        http_date(self.modified)
    }

    /// Builds a streaming response, evaluating `req` against the captured metadata.
    ///
    /// For the default `200 OK` status, sends `Content-Type`, `Accept-Ranges:
    /// bytes`, and enabled `Content-Disposition`, `ETag`, and `Last-Modified`
    /// headers when their values are available. Reads run on the blocking thread
    /// pool. Read and seek failures are reported by the response body stream.
    ///
    /// Conditional requests take precedence over ranges. `If-Match` uses strong
    /// tag comparison and takes precedence over `If-Unmodified-Since`;
    /// `If-None-Match` uses weak comparison and takes precedence over
    /// `If-Modified-Since`. Preconditions are ignored for `CONNECT`, `OPTIONS`,
    /// and `TRACE`. An unchanged `GET`/`HEAD` response returns `304 Not Modified`;
    /// failed preconditions, including matching `If-None-Match` on other
    /// applicable methods, return `412 Precondition Failed`.
    ///
    /// Byte ranges are evaluated only for `GET`. Other range units are ignored.
    /// A nonmatching or invalid `If-Range` ignores the range; entity tags must
    /// match strongly and dates must equal the available `Last-Modified` value.
    /// Only the first selected range is served, with `206 Partial Content`,
    /// `Content-Range`, and identity encoding; no multipart response is generated.
    /// A zero-length suffix result for an empty file is ignored.
    ///
    /// # Errors
    ///
    /// An evaluated `Range` value that cannot be converted to text returns
    /// `400 Bad Request`. Malformed, empty, or wholly unsatisfiable byte range
    /// lists return `416 Range Not Satisfiable` with `Content-Range: bytes */size`.
    /// Failed preconditions return `412 Precondition Failed` as described above.
    /// These responses have no file body. A non-OK configured status bypasses
    /// these checks; see [`Self::set_status_code`].
    pub fn into_response(self, req: &HttpRequest) -> HttpResponse {
        self.into_response_with(req, None)
    }

    /// Builds the response of [`Self::into_response`], with the `Content-Disposition` type
    /// `disposition` instead of the file's own if it is set.
    pub(crate) fn into_response_with(
        self,
        req: &HttpRequest,
        disposition: Option<&header::DispositionType>,
    ) -> HttpResponse {
        let repr = Repr {
            version: match self.validators.as_deref() {
                Some(validators) => FileVersion::Cached(validators),
                None => FileVersion::Metadata(&self.md, self.modified),
            },
            etag: self.etag.as_ref(),
            flags: &self.flags,
            status_code: self.status_code,
            headers: &self.headers,
            disposition,
            encoding: self.encoding,
            precompressed: self.precompressed,
            read_mode_threshold: self.read_mode_threshold,
        };
        respond(&repr, Contents::File(self.file), req)
    }
}

/// Body of a file response, see [`respond`].
pub(crate) enum Contents {
    /// An open file, read in chunks.
    File(File),
    /// The contents of the whole file.
    Bytes(Bytes),
}

/// Source of the length and validators for the selected file version.
pub(crate) enum FileVersion<'a> {
    Metadata(&'a Metadata, Option<SystemTime>),
    Cached(&'a Validators),
}

/// Response attributes of a file version, see [`NamedFile`].
pub(crate) struct Repr<'a> {
    pub(crate) version: FileVersion<'a>,
    /// A tag set with [`NamedFile::set_etag`].
    pub(crate) etag: Option<&'a header::EntityTag>,
    pub(crate) flags: &'a Flags,
    pub(crate) status_code: StatusCode,
    pub(crate) headers: &'a FileHeaders,
    /// Replaces the type of `headers.content_disposition`; a different type is formatted for
    /// each response.
    pub(crate) disposition: Option<&'a header::DispositionType>,
    pub(crate) encoding: Option<ContentEncoding>,
    pub(crate) precompressed: Option<ContentEncoding>,
    pub(crate) read_mode_threshold: u64,
}

impl Repr<'_> {
    /// Adds `Content-Disposition` to `resp` if it is enabled.
    fn add_content_disposition(&self, resp: &mut web::HttpResponseBuilder) {
        if !self.flags.contains(Flags::CONTENT_DISPOSITION) {
            return;
        }
        let headers = self.headers;
        let cd = &headers.content_disposition;
        let disposition = self.disposition.filter(|d| **d != cd.disposition);
        match (disposition, &headers.content_disposition_value) {
            (Some(d), _) => {
                resp.header(http::header::CONTENT_DISPOSITION, cd.to_string_with_type(d))
            }
            (None, Some(value)) => resp.header(http::header::CONTENT_DISPOSITION, value.clone()),
            (None, None) => resp.header(http::header::CONTENT_DISPOSITION, cd.to_string()),
        };
    }

    /// Adds `Content-Type` to `resp`, with a UTF-8 charset if it is preferred.
    fn add_content_type(&self, resp: &mut web::HttpResponseBuilder) {
        let ct = &self.headers.content_type;
        let prefer_utf8 = self.flags.contains(Flags::PREFER_UTF8);
        if let Some(values) = &self.headers.content_type_values {
            let value = match values.utf8 {
                Some(ref utf8) if prefer_utf8 => utf8,
                _ => &values.plain,
            };
            resp.header(http::header::CONTENT_TYPE, value.clone());
        } else if let Some(utf8) = utf8_text(ct).filter(|_| prefer_utf8) {
            resp.header(http::header::CONTENT_TYPE, HeaderValue::from_static(utf8));
        } else {
            resp.header(http::header::CONTENT_TYPE, ct.to_string());
        }
    }
}

/// Builds the response of [`NamedFile::into_response`] for `repr` with body `contents`.
pub(crate) fn respond(repr: &Repr<'_>, contents: Contents, req: &HttpRequest) -> HttpResponse {
    let file_len = match repr.version {
        FileVersion::Metadata(md, _) => md.len(),
        FileVersion::Cached(validators) => validators.len,
    };
    if repr.status_code != StatusCode::OK {
        let mut resp = HttpResponse::builder(repr.status_code);
        repr.add_content_disposition(&mut resp);
        if let Some(current_encoding) = repr.encoding {
            resp.encoding(current_encoding);
        }
        if let Some(enc) = repr.precompressed {
            resp.header(http::header::CONTENT_ENCODING, enc.as_str());
        }
        repr.add_content_type(&mut resp);
        return match contents {
            Contents::File(file) => resp.streaming(ChunkedReadFile {
                size: file_len,
                offset: 0,
                file: Some(file),
                fut: None,
                counter: 0,
                sync: file_len < repr.read_mode_threshold,
            }),
            Contents::Bytes(bytes) => resp.body(bytes),
        };
    }

    let computed;
    let validators = match repr.version {
        FileVersion::Cached(validators) => validators,
        FileVersion::Metadata(md, modified) => {
            computed = Validators::new(
                modified,
                md,
                repr.flags.contains(Flags::ETAG) && repr.etag.is_none(),
                repr.flags.contains(Flags::LAST_MD),
            );
            &computed
        }
    };
    // a custom tag is formatted for the response, a computed one is preformatted
    let (etag, etag_value) = if !repr.flags.contains(Flags::ETAG) {
        (None, None)
    } else if let Some(tag) = repr.etag {
        (Some(tag), None)
    } else if let Some((ref tag, ref value)) = validators.etag {
        (Some(tag), Some(value))
    } else {
        (None, None)
    };
    let (last_modified, last_modified_value) = match validators.last_modified {
        Some((date, ref value)) if repr.flags.contains(Flags::LAST_MD) => (Some(date), Some(value)),
        _ => (None, None),
    };

    // conditional headers are ignored for methods that neither select nor
    // modify a representation (RFC 9110 section 13.2.1)
    let ignore_preconditions = matches!(
        *req.method(),
        Method::CONNECT | Method::OPTIONS | Method::TRACE
    );
    let is_get_or_head = matches!(*req.method(), Method::GET | Method::HEAD);

    // check preconditions, in the order of RFC 9110 section 13.2.2
    let precondition_failed = if ignore_preconditions {
        false
    } else if !any_match(etag, req) {
        true
    } else if req.headers().contains_key(&http::header::IF_MATCH) {
        false
    } else if let (Some(ref m), Some(header::IfUnmodifiedSince(ref since))) =
        (last_modified, parse_field(req))
    {
        let t1: SystemTime = (*m).into();
        let t2: SystemTime = (*since).into();
        match (t1.duration_since(UNIX_EPOCH), t2.duration_since(UNIX_EPOCH)) {
            (Ok(t1), Ok(t2)) => t1 > t2,
            _ => false,
        }
    } else {
        false
    };

    // check last modified
    let not_modified = if ignore_preconditions {
        false
    } else if !none_match(etag, req) {
        true
    } else if !is_get_or_head || req.headers().contains_key(&http::header::IF_NONE_MATCH) {
        false
    } else if let (Some(ref m), Some(header::IfModifiedSince(ref since))) =
        (last_modified, parse_field(req))
    {
        let t1: SystemTime = (*m).into();
        let t2: SystemTime = (*since).into();
        match (t1.duration_since(UNIX_EPOCH), t2.duration_since(UNIX_EPOCH)) {
            (Ok(t1), Ok(t2)) => t1 <= t2,
            _ => false,
        }
    } else {
        false
    };

    // check If-Range: a validator that does not match makes Range ignored
    let range_allowed = if_range_matches(etag, last_modified, req);

    let mut resp = HttpResponse::builder(repr.status_code);
    repr.add_content_disposition(&mut resp);
    // default compressing
    if let Some(current_encoding) = repr.encoding {
        resp.encoding(current_encoding);
    }
    // an existing `Content-Encoding` header also stops the encoding middleware
    if let Some(enc) = repr.precompressed {
        resp.header(http::header::CONTENT_ENCODING, enc.as_str());
    }
    if let Some(value) = last_modified_value {
        resp.header(http::header::LAST_MODIFIED, value.clone());
    }
    if let Some(value) = etag_value {
        resp.header(http::header::ETAG, value.clone());
    } else if let Some(etag) = etag {
        resp.header(http::header::ETAG, header::ETag(etag.clone()).to_string());
    }

    repr.add_content_type(&mut resp);
    resp.header(http::header::ACCEPT_RANGES, "bytes");

    // a 412 or 304 response takes precedence over the range request
    if precondition_failed || (not_modified && !is_get_or_head) {
        return resp.status(StatusCode::PRECONDITION_FAILED).build();
    } else if not_modified {
        return resp.status(StatusCode::NOT_MODIFIED).build();
    }

    let mut length = file_len;
    let mut offset = 0;

    // range requests are defined only for GET, and a range unit
    // other than "bytes" is ignored (RFC 9110 section 14.2)
    let ranges = req.headers().get(&http::header::RANGE).filter(|ranges| {
        *req.method() == Method::GET
            && ranges
                .to_str()
                .ok()
                .and_then(|value| value.split_once('='))
                .is_none_or(|(unit, _)| unit.eq_ignore_ascii_case("bytes"))
    });

    // check for range header
    if let Some(ranges) = ranges.filter(|_| range_allowed) {
        if let Ok(rangesheader) = ranges.to_str() {
            if let Some(range) = HttpRange::parse(rangesheader, length)
                .ok()
                .and_then(|ranges| ranges.first().copied())
            {
                // A suffix range of an empty file selects zero bytes, which
                // a Content-Range cannot express, so the range is ignored.
                if range.length > 0 {
                    length = range.length;
                    offset = range.start;
                    resp.status(StatusCode::PARTIAL_CONTENT);
                    resp.encoding(ContentEncoding::Identity);
                    resp.header(
                        http::header::CONTENT_RANGE,
                        format!("bytes {}-{}/{file_len}", offset, offset + length - 1),
                    );
                }
            } else {
                resp.header(http::header::CONTENT_RANGE, format!("bytes */{}", length));
                return resp.status(StatusCode::RANGE_NOT_SATISFIABLE).build();
            };
        } else {
            return resp.status(StatusCode::BAD_REQUEST).build();
        };
    };

    match contents {
        Contents::File(file) => {
            let reader = ChunkedReadFile {
                offset,
                size: length,
                file: Some(file),
                fut: None,
                counter: 0,
                sync: length < repr.read_mode_threshold,
            };
            resp.body(SizedStream::new(
                length,
                reader.map_err(|e| {
                    let e: Rc<dyn Error> = Rc::new(e);
                    e
                }),
            ))
        }
        // `length` and `offset` are within `file_len`, the length of `bytes`.
        Contents::Bytes(bytes) => {
            resp.body(bytes.slice(offset as usize..(offset + length) as usize))
        }
    }
}

/// Returns the default `Content-Type` and `Content-Disposition` for the file name of `path`.
///
/// See [`NamedFile::from_file`].
pub(crate) fn content_type_and_disposition(
    path: &Path,
) -> io::Result<(mime::Mime, header::ContentDisposition)> {
    let filename = match path.file_name() {
        Some(name) => name.to_string_lossy(),
        None => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Provided path has no filename",
            ));
        }
    };

    let ct = from_path(path).first_or_octet_stream();
    let disposition = match ct.type_() {
        mime::IMAGE | mime::TEXT | mime::AUDIO | mime::VIDEO => header::DispositionType::Inline,
        mime::APPLICATION => match ct.subtype() {
            mime::JAVASCRIPT | mime::JSON => header::DispositionType::Inline,
            name if name == "wasm" || name == "xhtml" => header::DispositionType::Inline,
            _ => header::DispositionType::Attachment,
        },
        _ => header::DispositionType::Attachment,
    };

    // replace special characters in filenames which could occur on some filesystems
    let filename_s = filename
        .replace('\n', "%0A") // \n line break
        .replace('\x0B', "%0B") // \v vertical tab
        .replace('\x0C', "%0C") // \f form feed
        .replace('\r', "%0D"); // \r carriage return
    let mut parameters = vec![header::DispositionParam::Filename(filename_s)];

    if !filename.is_ascii() {
        parameters.push(header::DispositionParam::FilenameExt(
            header::parsing::ExtendedValue {
                charset: header::Charset::Ext(String::from("UTF-8")),
                language_tag: None,
                value: filename.into_owned().into_bytes(),
            },
        ))
    }

    let cd = header::ContentDisposition {
        disposition,
        parameters,
    };
    Ok((ct, cd))
}

/// Returns the UTF-8 charset variant of a text content type.
fn utf8_text(ct: &mime::Mime) -> Option<&'static str> {
    [
        (mime::TEXT_PLAIN, "text/plain; charset=utf-8"),
        (mime::TEXT_HTML, "text/html; charset=utf-8"),
        (mime::TEXT_CSS, "text/css; charset=utf-8"),
        (mime::TEXT_CSV, "text/csv; charset=utf-8"),
        (
            mime::TEXT_TAB_SEPARATED_VALUES,
            "text/tab-separated-values; charset=utf-8",
        ),
        (mime::TEXT_JAVASCRIPT, "text/javascript; charset=utf-8"),
        (
            mime::APPLICATION_JAVASCRIPT,
            "application/javascript; charset=utf-8",
        ),
    ]
    .into_iter()
    .find(|(plain, _)| plain == ct)
    .map(|(_, utf8)| utf8)
}

impl Deref for NamedFile {
    type Target = File;

    fn deref(&self) -> &File {
        &self.file
    }
}

impl DerefMut for NamedFile {
    fn deref_mut(&mut self) -> &mut File {
        &mut self.file
    }
}

/// Parses a request header from all of its lines.
///
/// A list header sent on several lines is the union of its lines, and a
/// single-value header sent on several lines fails to parse and is ignored.
fn parse_field<H: StandardHeader>(req: &HttpRequest) -> Option<H> {
    let mut lines = req.headers().get_all(H::http_header_name());
    let mut raw = header::Raw::from(lines.next()?.as_bytes());
    for line in lines {
        raw.push(line.as_bytes());
    }
    H::parse_header(&raw).ok()
}

/// Returns true if `req` has no `If-Match` header or one which matches `etag`.
fn any_match(etag: Option<&header::EntityTag>, req: &HttpRequest) -> bool {
    if let Some(val) = parse_field(req) {
        match val {
            header::IfMatch::Any => return true,
            header::IfMatch::Items(ref items) => {
                if let Some(some_etag) = etag {
                    for item in items {
                        if item.strong_eq(some_etag) {
                            return true;
                        }
                    }
                }
            }
        };
        return false;
    }
    true
}

/// Returns true if `req` has no `If-Range` header or one whose validator matches the file.
///
/// An entity-tag must match `etag` by strong comparison, an HTTP-date must be
/// equal to `last_modified`.
fn if_range_matches(
    etag: Option<&header::EntityTag>,
    last_modified: Option<header::HttpDate>,
    req: &HttpRequest,
) -> bool {
    let Some(val) = req.headers().get(http::header::IF_RANGE) else {
        return true;
    };
    let Ok(val) = val.to_str() else {
        return false;
    };
    if let Ok(tag) = val.parse::<header::EntityTag>() {
        etag.is_some_and(|etag| etag.strong_eq(&tag))
    } else if let Ok(date) = val.parse::<header::HttpDate>() {
        last_modified == Some(date)
    } else {
        false
    }
}

/// Returns true if `req` doesn't have an `If-None-Match` header matching `req`.
fn none_match(etag: Option<&header::EntityTag>, req: &HttpRequest) -> bool {
    if let Some(val) = parse_field(req) {
        return match val {
            header::IfNoneMatch::Any => false,
            header::IfNoneMatch::Items(ref items) => {
                if let Some(some_etag) = etag {
                    for item in items {
                        if item.weak_eq(some_etag) {
                            return false;
                        }
                    }
                }
                true
            }
        };
    }
    true
}

impl<St: State> Responder<St> for NamedFile {
    async fn respond_to(self, _: &St, req: &HttpRequest) -> HttpResponse {
        self.into_response(req)
    }
}

/// Registers the file as a service at the URL equal to its path.
///
/// The URL is [`NamedFile::path`] converted with
/// [`Path::to_string_lossy`], with a leading `/` added when missing, and is
/// matched exactly; for example `NamedFile::open("Cargo.toml")` is served at
/// `/Cargo.toml`. The path is used as a route pattern, so `{` and `}` start
/// dynamic segments. To serve a file at another URL, return a [`NamedFile`]
/// from a handler instead. See the [`ServiceFactory`] implementation for
/// request handling.
///
/// ```rust,no_run
/// use ntex::web::App;
/// use ntex_files::NamedFile;
///
/// # fn main() -> std::io::Result<()> {
/// let app = App::default().service(NamedFile::open("robots.txt")?);
/// # Ok(())
/// # }
/// ```
impl<St: State, In: 'static> WebServiceFactory<St, In> for NamedFile
where
    FilesError: WebResponseError<St, St::Error>,
{
    fn register(self, config: &mut WebServiceConfig<St, In>) {
        let mut path = self.path.to_string_lossy().into_owned();
        if !path.starts_with('/') {
            path.insert(0, '/');
        }
        config.register_service(ResourceDef::new(path), None, None, self)
    }
}

/// Creates a service that serves this file for every request.
///
/// This can be used, for example, as [`Files::default_handler`](crate::Files::default_handler)
/// or an application default service. The service keeps the configured status,
/// content type, disposition, encoding override, custom `ETag`, flags, and read
/// mode threshold, but reopens [`NamedFile::path`] for each request, so metadata
/// and validators reflect the current file. A display path passed to
/// [`NamedFile::from_file`] must therefore name a readable file. The file is
/// reopened on the web worker unless [`NamedFile::open_on_thread_pool`] is set.
///
/// Only `GET` and `HEAD` requests are served; other methods return
/// `405 Method Not Allowed`, and a file that cannot be opened returns
/// `404 Not Found`, with the default web error handler.
impl<St: State, In: 'static> ServiceFactory<St, WebRequest<In>> for NamedFile
where
    FilesError: WebResponseError<St, St::Error>,
{
    type Res = WebResponse;
    type Error = WebError<St, St::Error>;
    type Service = NamedFileService;
    type InitError = Failure;

    async fn create(&self, _: &St) -> Result<Self::Service, Self::InitError> {
        Ok(NamedFileService {
            config: Rc::new(NamedFileConfig {
                path: self.path.clone(),
                etag: self.etag.clone(),
                flags: self.flags.clone(),
                status_code: self.status_code,
                headers: Arc::new(FileHeaders::formatted(
                    self.headers.content_type.clone(),
                    self.headers.content_disposition.clone(),
                )),
                encoding: self.encoding,
                precompressed: self.precompressed,
                read_mode_threshold: self.read_mode_threshold,
            }),
        })
    }
}

/// Response settings of a [`NamedFile`] applied to each reopened file.
#[derive(Debug)]
struct NamedFileConfig {
    path: PathBuf,
    etag: Option<header::EntityTag>,
    flags: Flags,
    status_code: StatusCode,
    /// Formatted once and shared by every reopened file.
    headers: Arc<FileHeaders>,
    encoding: Option<ContentEncoding>,
    precompressed: Option<ContentEncoding>,
    read_mode_threshold: u64,
}

/// Reopens the file of a [`NamedFile`] service and serves it with `headers`.
fn reopen(path: PathBuf, headers: Arc<FileHeaders>) -> io::Result<NamedFile> {
    let file = File::open(&path)?;
    let md = file.metadata()?;
    Ok(NamedFile::from_parts(path, file, md, headers))
}

/// The request-handling service created by the [`NamedFile`] service factory.
#[derive(Debug)]
pub struct NamedFileService {
    config: Rc<NamedFileConfig>,
}

impl<St: State, In> Service<St, WebRequest<In>> for NamedFileService
where
    FilesError: WebResponseError<St, St::Error>,
{
    type Res = WebResponse;
    type Error = WebError<St, St::Error>;

    async fn call(
        &self,
        req: WebRequest<In>,
        ctx: Ctx<'_, Self, St>,
    ) -> Result<Self::Res, Self::Error> {
        if !matches!(*req.method(), Method::GET | Method::HEAD) {
            return Ok(req.error_response(ctx.st(), &FilesError::MethodNotAllowed));
        }

        let cfg = &*self.config;
        let (path, headers) = (cfg.path.clone(), cfg.headers.clone());
        let opened = if cfg.flags.contains(Flags::POOL_OPEN) {
            match web::block(move || reopen(path, headers)).await {
                Ok(file) => Ok(file),
                Err(BlockingError::Error(e)) => Err(e),
                Err(BlockingError::Canceled) => Err(io::Error::other("Operation is canceled")),
            }
        } else {
            reopen(path, headers)
        };
        let mut file = match opened {
            Ok(file) => file,
            Err(e) => return Ok(req.error_response(ctx.st(), &FilesError::from(e))),
        };

        file.etag.clone_from(&cfg.etag);
        file.flags = cfg.flags.clone();
        file.status_code = cfg.status_code;
        file.encoding = cfg.encoding;
        file.precompressed = cfg.precompressed;
        file.read_mode_threshold = cfg.read_mode_threshold;

        let (req, _, _) = req.into_parts();
        let resp = file.into_response(&req);
        Ok(WebResponse::new(resp, req))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use ntex::web::test::{self, TestRequest};

    use super::*;

    /// Opens a file whose modification time is one day before the UNIX epoch.
    fn file_modified_before_epoch(dir: &tempfile::TempDir) -> NamedFile {
        let path = dir.path().join("old.txt");
        std::fs::write(&path, b"old").unwrap();
        File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(UNIX_EPOCH - Duration::from_secs(86_400))
            .unwrap();
        assert!(std::fs::metadata(&path).unwrap().modified().unwrap() < UNIX_EPOCH);

        NamedFile::open(&path).unwrap()
    }

    /// STATEMENT: The getters report the captured metadata and the response settings,
    /// including later overrides.
    ///
    /// HOW:
    /// - Open a temporary `data.json` and compare `metadata` and `modified` with
    ///   `std::fs::metadata`.
    /// - Check the inferred `application/json` type, the `inline` disposition with
    ///   the file name, and no encoding override.
    /// - Apply content type, disposition, and encoding overrides and check the
    ///   getters return them.
    #[test]
    fn test_getters() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data.json");
        std::fs::write(&path, b"{}").unwrap();
        let md = std::fs::metadata(&path).unwrap();

        let file = NamedFile::open(&path).unwrap();
        assert_eq!(file.metadata().len(), 2);
        assert_eq!(file.modified(), md.modified().ok());
        assert_eq!(file.content_type(), &mime::APPLICATION_JSON);
        assert_eq!(
            file.content_disposition().disposition,
            header::DispositionType::Inline
        );
        assert_eq!(file.content_disposition().get_filename(), Some("data.json"));
        assert_eq!(file.content_encoding(), None);

        let cd = header::ContentDisposition {
            disposition: header::DispositionType::Attachment,
            parameters: Vec::new(),
        };
        let file = file
            .set_content_type(mime::TEXT_PLAIN)
            .set_content_disposition(cd.clone())
            .set_content_encoding(ContentEncoding::Gzip);
        assert_eq!(file.content_type(), &mime::TEXT_PLAIN);
        assert_eq!(file.content_disposition(), &cd);
        assert_eq!(file.content_encoding(), Some(ContentEncoding::Gzip));
    }

    /// STATEMENT: `set_content_type` and `set_content_disposition` replace the formatted
    /// values of headers shared with a metadata cache entry, so the new headers are served.
    ///
    /// HOW:
    /// - Format the default headers of `a.txt` once and open the file with them.
    /// - Set `text/xml` and an `attachment` disposition named `b.txt` and check the
    ///   response has `text/xml` and `attachment; filename="b.txt"`.
    /// - Open the file again with the same headers and check the response still has
    ///   `text/plain; charset=utf-8` and `inline; filename="a.txt"` (copy on write).
    #[ntex::test]
    async fn setters_replace_formatted_values() {
        use ntex::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.txt");
        std::fs::write(&path, b"a").unwrap();
        let (ct, cd) = content_type_and_disposition(&path).unwrap();
        let headers = Arc::new(FileHeaders::formatted(ct, cd));
        let open = || reopen(path.clone(), headers.clone()).unwrap();
        let req = TestRequest::default().to_http_request();
        let get = |resp: &HttpResponse, name| {
            resp.headers()
                .get(name)
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned()
        };

        let cd = header::ContentDisposition {
            disposition: header::DispositionType::Attachment,
            parameters: vec![header::DispositionParam::Filename("b.txt".into())],
        };
        let resp = open()
            .set_content_type(mime::TEXT_XML)
            .set_content_disposition(cd)
            .into_response(&req);
        assert_eq!(get(&resp, CONTENT_TYPE), "text/xml");
        assert_eq!(
            get(&resp, CONTENT_DISPOSITION),
            "attachment; filename=\"b.txt\""
        );

        let resp = open().into_response(&req);
        assert_eq!(get(&resp, CONTENT_TYPE), "text/plain; charset=utf-8");
        assert_eq!(
            get(&resp, CONTENT_DISPOSITION),
            "inline; filename=\"a.txt\""
        );
    }

    #[ntex::test]
    async fn test_modified_before_epoch() {
        let dir = tempfile::tempdir().unwrap();
        let file = file_modified_before_epoch(&dir);

        let req = TestRequest::default().to_http_request();
        let resp = test::respond_to(file, &req).await;

        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get(http::header::ETAG).is_none());
        assert!(resp.headers().get(http::header::LAST_MODIFIED).is_none());
    }

    #[ntex::test]
    async fn test_modified_before_epoch_without_etag() {
        let dir = tempfile::tempdir().unwrap();
        let file = file_modified_before_epoch(&dir).use_etag(false);

        let req = TestRequest::default().to_http_request();
        let resp = test::respond_to(file, &req).await;

        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get(http::header::ETAG).is_none());
        assert!(resp.headers().get(http::header::LAST_MODIFIED).is_none());
    }

    #[ntex::test]
    async fn test_modified_after_year_9999() {
        let mut file = NamedFile::open("Cargo.toml").unwrap();
        // 10000-01-01T00:00:00Z, the first instant an HTTP-date cannot express
        file.modified = Some(UNIX_EPOCH + Duration::from_secs(253_402_300_800));

        let req = TestRequest::default().to_http_request();
        let resp = test::respond_to(file, &req).await;

        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get(http::header::ETAG).is_some());
        assert!(resp.headers().get(http::header::LAST_MODIFIED).is_none());
    }

    /// STATEMENT: `NamedFile::from_file` rejects paths that cannot supply a filename.
    ///
    /// HOW:
    /// - Associate an existing open file with empty, root, and parent-only paths.
    /// - Check each construction fails with `InvalidInput` rather than inventing a filename.
    #[test]
    fn from_file_requires_a_filename() {
        for path in ["", "/", ".", ".."] {
            let error =
                NamedFile::from_file(File::open("tests/test.binary").unwrap(), path).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{path:?}");
        }
    }

    /// STATEMENT: A supplied filename determines MIME and disposition independently of the opened file.
    ///
    /// HOW:
    /// - Associate the same binary file with script, JSON, Wasm, XHTML, media, message, and unknown extensions.
    /// - Check response MIME and parsed disposition, including the supplied filename.
    #[ntex::test]
    async fn supplied_filename_selects_mime_and_disposition() {
        use crate::header::{ContentDisposition, DispositionType, Header, Raw};

        for (filename, mime, disposition) in [
            (
                "script.js",
                "text/javascript; charset=utf-8",
                DispositionType::Inline,
            ),
            ("data.json", "application/json", DispositionType::Inline),
            ("module.wasm", "application/wasm", DispositionType::Inline),
            (
                "page.xhtml",
                "application/xhtml+xml",
                DispositionType::Inline,
            ),
            ("sound.mp3", "audio/mpeg", DispositionType::Inline),
            ("movie.mp4", "video/mp4", DispositionType::Inline),
            ("mail.eml", "message/rfc822", DispositionType::Attachment),
            (
                "archive.zip",
                "application/zip",
                DispositionType::Attachment,
            ),
            (
                "file.unregistered-extension",
                "application/octet-stream",
                DispositionType::Attachment,
            ),
        ] {
            let file =
                NamedFile::from_file(File::open("tests/test.binary").unwrap(), filename).unwrap();
            let req = TestRequest::default().to_http_request();
            let resp = file.into_response(&req);
            assert_eq!(resp.status(), StatusCode::OK, "{filename}");
            assert_eq!(
                resp.headers().get(http::header::CONTENT_TYPE).unwrap(),
                mime,
                "{filename}"
            );
            let raw = Raw::from(
                resp.headers()
                    .get(http::header::CONTENT_DISPOSITION)
                    .unwrap()
                    .as_bytes(),
            );
            let parsed = ContentDisposition::parse_header(&raw).unwrap();
            assert_eq!(parsed.disposition, disposition, "{filename}");
            assert_eq!(parsed.get_filename(), Some(filename));
        }
    }

    /// STATEMENT: Unicode filenames retain their original octets in `filename*` while line breaks are sanitized.
    ///
    /// HOW:
    /// - Respond from a file associated with a Unicode filename containing quotes and line-breaking controls.
    /// - Parse the response disposition and check sanitized fallback text, UTF-8 extended bytes, and no raw line breaks.
    #[ntex::test]
    async fn unicode_and_control_filenames_are_encoded_safely() {
        use crate::header::{Charset, ContentDisposition, Header, Raw};

        let filename = "résumé\n\u{b}\u{c}\r\".txt";
        let file =
            NamedFile::from_file(File::open("tests/test.binary").unwrap(), filename).unwrap();
        let req = TestRequest::default().to_http_request();
        let resp = file.into_response(&req);
        assert_eq!(resp.status(), StatusCode::OK);
        let value = resp
            .headers()
            .get(http::header::CONTENT_DISPOSITION)
            .unwrap();
        assert!(
            !value
                .as_bytes()
                .iter()
                .any(|b| matches!(b, b'\n' | b'\r' | 0x0b | 0x0c))
        );
        let parsed = ContentDisposition::parse_header(&Raw::from(value.as_bytes())).unwrap();
        assert_eq!(parsed.get_filename(), Some("résumé%0A%0B%0C%0D\".txt"));
        let extended = parsed.get_filename_ext().unwrap();
        assert_eq!(extended.charset, Charset::Ext("UTF-8".into()));
        assert_eq!(extended.language_tag, None);
        assert_eq!(extended.value, filename.as_bytes());
        let encoded = std::str::from_utf8(value.as_bytes()).unwrap();
        assert!(encoded.contains("filename*=UTF-8''r%C3%A9sum%C3%A9%0A%0B%0C%0D%22.txt"));
    }

    /// STATEMENT: A byte-range header with invalid text encoding returns `400` without a content range.
    ///
    /// HOW:
    /// - Send a `Range` field containing a non-ASCII byte to a named file.
    /// - Check the response is `BadRequest` and does not advertise a selected range.
    #[ntex::test]
    async fn invalid_range_encoding_returns_bad_request() {
        let value = http::header::HeaderValue::from_bytes(b"bytes=\xff").unwrap();
        let req = TestRequest::default()
            .header(http::header::RANGE, value)
            .to_http_request();
        let resp = NamedFile::open("tests/test.binary")
            .unwrap()
            .into_response(&req);
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert!(!resp.headers().contains_key(http::header::CONTENT_RANGE));
    }

    /// STATEMENT: An explicit non-OK file response preserves configured MIME, encoding, and bytes while bypassing conditional and range evaluation.
    ///
    /// HOW:
    /// - Respond with `202 Accepted`, a custom MIME type, identity encoding, disabled disposition, and failing request preconditions and range.
    /// - Check the selected status and encoding, omitted validator and range headers, and the complete file body.
    #[ntex::test]
    async fn custom_status_preserves_representation_and_ignores_preconditions() {
        let file = NamedFile::open("tests/test.binary")
            .unwrap()
            .set_status_code(StatusCode::ACCEPTED)
            .set_content_type(mime::TEXT_PLAIN)
            .set_content_encoding(ContentEncoding::Identity)
            .disable_content_disposition();
        let req = TestRequest::default()
            .header(http::header::IF_MATCH, "\"other\"")
            .header(http::header::IF_NONE_MATCH, "*")
            .header(http::header::RANGE, "bytes=999-")
            .to_http_request();
        let resp = file.into_response(&req);
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
        assert_eq!(resp.get_encoding(), Some(ContentEncoding::Identity));
        assert_eq!(
            resp.headers().get(http::header::CONTENT_TYPE).unwrap(),
            "text/plain"
        );
        for name in [
            http::header::ETAG,
            http::header::LAST_MODIFIED,
            http::header::CONTENT_DISPOSITION,
            http::header::CONTENT_RANGE,
        ] {
            assert!(!resp.headers().contains_key(name));
        }
        let body = test::read_body(resp).await;
        assert_eq!(body.as_ref(), std::fs::read("tests/test.binary").unwrap());
    }

    /// STATEMENT: Streaming a write-only file reports the underlying I/O error instead of returning an empty successful body.
    ///
    /// HOW:
    /// - Write bytes to a write-only file and associate its open handle with a named response.
    /// - Check response construction succeeds, then body collection fails with a downcastable I/O error.
    #[ntex::test]
    async fn unreadable_file_body_reports_io_error() {
        use std::io::Write;

        let root = tempfile::tempdir_in(".").unwrap();
        let path = root.path().join("write-only.txt");
        let mut file = File::create(&path).unwrap();
        file.write_all(b"not readable").unwrap();
        let file = NamedFile::from_file(file, path).unwrap();
        let mut resp = file.into_response(&TestRequest::default().to_http_request());
        assert_eq!(resp.status(), StatusCode::OK);
        let error = test::load_stream(resp.take_body()).await.unwrap_err();
        assert!(error.downcast_ref::<io::Error>().is_some(), "{error}");
    }

    /// STATEMENT: Disabled entity-tag validators cannot satisfy tag lists, but wildcard preconditions still reflect the existing representation.
    ///
    /// HOW:
    /// - Supply a custom `ETag`, disable its use, and send listed and wildcard `IfMatch` and `IfNoneMatch` conditions.
    /// - Check the expected `412`, `304`, or `200` status, omitted `ETag`, empty conditional bodies, and complete successful bodies.
    #[ntex::test]
    async fn disabled_etags_preserve_wildcard_preconditions() {
        for (name, value, status) in [
            (
                http::header::IF_MATCH,
                "\"revision\"",
                StatusCode::PRECONDITION_FAILED,
            ),
            (http::header::IF_MATCH, "*", StatusCode::OK),
            (http::header::IF_NONE_MATCH, "\"revision\"", StatusCode::OK),
            (http::header::IF_NONE_MATCH, "*", StatusCode::NOT_MODIFIED),
        ] {
            let file = NamedFile::open("tests/test.binary")
                .unwrap()
                .set_etag(header::EntityTag::strong("revision".into()))
                .use_etag(false);
            let req = TestRequest::default().header(name, value).to_http_request();
            let resp = file.into_response(&req);
            assert_eq!(resp.status(), status, "{value}");
            assert!(!resp.headers().contains_key(http::header::ETAG));
            let body = test::read_body(resp).await;
            if status == StatusCode::OK {
                assert_eq!(body.as_ref(), std::fs::read("tests/test.binary").unwrap());
            } else {
                assert!(body.is_empty());
            }
        }
    }

    /// STATEMENT: A `NamedFile` service reopens its file on the web worker by default,
    /// and on the blocking thread pool when `NamedFile::open_on_thread_pool` is enabled.
    ///
    /// HOW:
    /// - Create the service from `Cargo.toml`, poll a request future once with a no-op
    ///   waker, and require a ready `200 OK`.
    /// - Repeat with `open_on_thread_pool(true)`; require the first poll to be pending
    ///   and the awaited response to be `200 OK`.
    #[ntex::test]
    async fn named_file_service_open_on_thread_pool() {
        use std::task::{Context, Poll};

        let mut cx = Context::from_waker(futures::task::noop_waker_ref());

        let file = NamedFile::open("Cargo.toml").unwrap();
        let srv = ServiceFactory::<(), WebRequest<()>>::pipeline(&file, ())
            .await
            .unwrap();
        let mut fut = std::pin::pin!(srv.call(TestRequest::default().to_srv_request()));
        let Poll::Ready(Ok(resp)) = fut.as_mut().poll(&mut cx) else {
            panic!("expected a ready response");
        };
        assert_eq!(resp.status(), StatusCode::OK);

        let file = NamedFile::open("Cargo.toml")
            .unwrap()
            .open_on_thread_pool(true);
        let srv = ServiceFactory::<(), WebRequest<()>>::pipeline(&file, ())
            .await
            .unwrap();
        let mut fut = std::pin::pin!(srv.call(TestRequest::default().to_srv_request()));
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        assert_eq!(fut.await.unwrap().status(), StatusCode::OK);
    }
}
