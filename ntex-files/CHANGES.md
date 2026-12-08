# Changes

## [4.8.5] - 2026-12-08

* Serve files from the content cache with one fewer allocation per request.

* Borrow single-component request paths that need no decoding instead of allocating a `PathBuf`.

## [4.8.4] - 2026-12-08

* Add `Files::content_cache_revalidation_interval` to recheck cached contents on demand instead of on every request (still the default).

## [4.8.3] - 2026-12-06

* Negotiate precompressed file encodings without heap allocations

## [4.8.2] - 2026-12-03

* The `Files` metadata cache keeps the formatted `Content-Type` header values of each file and shares its headers with the files opened from it

* A `NamedFile` service formats its `Content-Type` and `Content-Disposition` header values once

* Format quoted `Content-Disposition` parameters without `regex`; the `regex` dependency is removed

* Escape the control bytes 0x0A-0x0F in quoted `Content-Disposition` parameters like the other control bytes except horizontal tab

* `Files` with a `mime_override` formats a changed `Content-Disposition` type without copying the file's headers

## [4.8.1] - 2026-12-03

* The `Files` metadata cache keeps the formatted `Content-Disposition` header value of each file

## [4.8.0] - 2026-11-26

* `Files` keeps the contents of small unchanged files in memory per worker, checked against the file's status on each request, enabled by default for files up to 128 KiB and 16 MiB in total; add `Files::content_cache` to configure or disable it

## [4.7.0] - 2026-11-23

* `Files` caches file metadata per worker for symlink-free regular files, enabled by default with 1024 entries for 1 second; add `Files::metadata_cache` to configure or disable it

* The `Files` metadata cache keeps the formatted `ETag` and `Last-Modified` header values of each file version

* `Files` resolves paths on unix without `canonicalize` when no path component is a symlink

* Read file chunks on 64-bit unix with `pread` directly into the response buffer

* Raise the default read mode threshold to 512 KiB

## [4.6.0] - 2026-11-17

* `Files` and registered `NamedFile` services resolve paths and open files on the web worker instead of the blocking thread pool; add `Files::open_on_thread_pool` and `NamedFile::open_on_thread_pool` to restore the previous behavior

## [4.5.0] - 2026-11-15

* `NamedFile` can be registered as a service, served at its path, or used as a default handler; the file is reopened for each request

* Add `NamedFile::metadata`, `modified`, `content_type`, `content_disposition`, and `content_encoding` getters

* Add `Files::path_filter` to reject request paths before filesystem access

* Add `Files::try_compressed` to serve precompressed `.br`, `.zst`, and `.gz` sibling files based on `Accept-Encoding`

* Add `Files::guard` to register resource guards; requests rejected by them are routed to other services

* Add `Files::with_permanent_redirect` to use `308 Permanent Redirect` for directory redirects

* `Files::redirect_to_slash_directory` also redirects when directory listings are enabled without an index file

* `HttpRange::parse` returns the new public `ParseRangeErr` error type instead of `()`

* Do not serve hidden files through Windows short-name aliases

* Add `Files::prefer_utf8` and `NamedFile::prefer_utf8`, enabled by default: text content types are sent with `charset=utf-8`

* Add `Files::read_mode_threshold` and `NamedFile::read_mode_threshold`: bodies smaller than the threshold are read on the web worker instead of the blocking thread pool

* Add `Files::use_hidden_files` to serve dot-prefixed path segments; `.` and `..` segments are still rejected and listings still omit dot entries

## [4.4.0] - 2026-11-06

* Remove unused crate-private header code

* Validate the end of byte ranges that start beyond the file size

* Percent-encode every byte outside RFC 5987 `attr-char` when formatting extended values

* Reject unterminated quoted values and trailing text in `Content-Disposition` parameters

* Quote and escape the `name` parameter when formatting `Content-Disposition`

* Reject extended values with an invalid charset or malformed percent escapes

* Reject extended values with unescaped characters outside RFC 5987 `attr-char`

* Reject `Content-Disposition` types, parameter names and unquoted values that are not tokens

* Reject byte ranges with extra `-` components, e.g. `bytes=0-1-2`

* Files: validate path segments after percent-decoding, reject encoded traversal

* Files: do not serve files resolved outside of the base directory, add `Files::follow_symlinks()`

* Files: escape file names and request path in directory listing

* Files: do not serve the current directory if the base directory cannot be resolved

* Files: resolve and open files on the blocking thread pool

* NamedFile: respond with 206 to a range that covers the whole file

* NamedFile: clamp range positions that do not fit into `u64` instead of returning 416

* NamedFile: end the body stream after a read error

* Headers: do not split entity tags and `Content-Disposition` parameters on separators inside of quoted strings

* Headers: use `BIG5` as the name of the `Big5` charset

* Headers: hide the internal `header!` macro from docs, fix its paths

## [4.3.0] - 2026-11-03

* Update the `ntex` to 4.5

## [4.2.0] - 2026-10-28

* NamedFile: let the caller set the ETag - #41

* NamedFile: send Content-Length on 206 Partial Content - #40

* NamedFile: support If-Range - #39

* NamedFile: evaluate preconditions before Range - #38

* NamedFile: no panic on pre-epoch modification times or on an empty or degenerate Range - #37

## [4.1.0] - 2026-10-05

* Update the `ntex` apis

## [4.0.0] - 2026-09-14

* Update the `ntex` to 4.0

## [3.2.0] - 2026-03-15

* Cleanup

## [3.1.0] - 2026-02-02

* Update the `ntex` to 3.0 release

## [3.0.0] - 2025-11-27

* Update the `ntex` to 3.0

## [2.1.0] - 2025-07-09

* Fix ntex 2.15 compat

## [1.0.0] - 2024-02-28

* Update the `ntex` dependency to 1.1

## [0.4.1] - 2024-01-17

* Fix compatibility #11

## [0.2.2] - 2023-04-09

* Remove hyperx dependencies

## [0.2.1] - 2019-12-22

* Use the same format for file URLs regardless of platforms

## [0.2.0] - 2019-12-20

* Fix BodyEncoding trait import #1220

## [0.2.0-alpha.1] - 2019-12-07

* Migrate to `std::future`

## [0.1.7] - 2019-11-06

* Add an additional `filename*` param in the `Content-Disposition` header of `actix_files::NamedFile` to be more compatible. (#1151)

## [0.1.6] - 2019-10-14

* Add option to redirect to a slash-ended path `Files` #1132

## [0.1.5] - 2019-10-08

* Bump up `mime_guess` crate version to 2.0.1

* Bump up `percent-encoding` crate version to 2.1

* Allow user defined request guards for `Files` #1113

## [0.1.4] - 2019-07-20

* Allow to disable `Content-Disposition` header #686

## [0.1.3] - 2019-06-28

* Do not set `Content-Length` header, let actix-http set it #930

## [0.1.2] - 2019-06-13

* Content-Length is 0 for NamedFile HEAD request #914

* Fix ring dependency from actix-web default features for #741

## [0.1.1] - 2019-06-01

* Static files are incorrectly served as both chunked and with length #812

## [0.1.0] - 2019-05-25

* NamedFile last-modified check always fails due to nano-seconds
  in file modified date #820

## [0.1.0-beta.4] - 2019-05-12

* Update actix-web to beta.4

## [0.1.0-beta.1] - 2019-04-20

* Update actix-web to beta.1

## [0.1.0-alpha.6] - 2019-04-14

* Update actix-web to alpha6

## [0.1.0-alpha.4] - 2019-04-08

* Update actix-web to alpha4

## [0.1.0-alpha.2] - 2019-04-02

* Add default handler support

## [0.1.0-alpha.1] - 2019-03-28

* Initial impl
