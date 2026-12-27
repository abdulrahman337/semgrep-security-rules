# Path traversal and file handling

File names and paths are strings, and strings can say more than the developer expects. A name such as `../../etc/passwd` climbs out of the intended folder, an absolute path replaces the base entirely, and a name inside an archive can write outside the extraction directory. Uploads add more questions: where the file is stored, what it is called, and whether the server will ever execute or serve it as something dangerous.

## What it is

- Path traversal: user input is used as all or part of a file path, and special segments (`..`, absolute paths, drive letters, encoded separators) lead outside the intended directory. The result is reading, overwriting, or deleting files that the service can reach.
- Archive extraction bugs (zip slip and tar slip): entry names, absolute paths, and links inside an archive write files outside the destination.
- Unsafe upload handling: the client-supplied name, extension, or type decides where the file goes and how it is served; uploaded files are stored under a web root that executes code; or file contents are trusted.
- Link and temporary file problems: symbolic links that point outside the base directory, predictable temporary file names, and check-then-use gaps between validating a path and opening it.
- Related misuse of file-serving helpers: static file handlers that expose more than intended, and download endpoints that accept paths.

## Root causes

- Joining a base directory to user input and assuming the result stays inside. Path joining functions do not enforce containment, and some discard the base when the second part is absolute.
- Validating the string before normalization (a check for `..` that misses encoded or mixed separators), or validating after joining but before resolving symbolic links.
- Using the client-supplied file name for storage.
- Trusting the extension or the content type sent by the client.
- Extracting archives with library functions that honor names and links in the archive.
- Platform differences: backslashes and drive letters on Windows, case folding, trailing dots and spaces, and alternate data streams.
- Storing uploads where the web server will run or serve them with active content types.
- Running the service with permissions to read much more than it needs.

## How to find it by reading code

### Language-agnostic approach

1. List every place that opens, reads, writes, deletes, copies, lists, or serves a file, including static file handlers and download endpoints.
2. For each, trace where the path or file name comes from. A constant or a server-generated name is safe. Request data, uploaded file names, archive entry names, and stored user data are candidates.
3. Look at what happens between the source and the file operation: base-name extraction, normalization, containment checks against the resolved path, or mapping an identifier to a stored path.
4. Check whether the containment check uses the resolved (canonical) path and compares with a trailing separator, so `/data/files-evil` does not pass a check for `/data/files`.
5. For archives, find the extraction loop and check every entry name and link target before writing.
6. For uploads, check where the file is stored, what name it gets, which types are allowed (checked by content, not only by the client's claim), who can fetch it afterwards, and with which content type it is served.
7. Look for symbolic link handling and temporary file creation (predictable names, shared directories, files created without exclusive flags).
8. Review the process permissions: which directories can the service read and write, and what sensitive files sit within reach.

### Per-language pointers

- Go: `os.Open`, `os.ReadFile`, `os.Create`, `os.Remove`, `http.ServeFile`, `filepath.Join`, and extraction loops over `zip.Reader.File` and `tar.Reader`.
- Python: `open`, `send_file`, `send_from_directory`, `shutil` functions, `os.path.join`, `tarfile.extractall`, and `zipfile` extraction.
- JavaScript and TypeScript: `fs` and `fs.promises` calls, `res.sendFile`, `res.download`, `path.join`, `express.static`, and upload middleware that keeps `originalname`.
- Java and Kotlin: `new File(dir, name)`, `Paths.get`, `Path.resolve`, `FileInputStream`, `MultipartFile.getOriginalFilename()`, and `ZipEntry` extraction.
- PHP: `fopen`, `readfile`, `file_put_contents`, `unlink`, `move_uploaded_file`, `include` with paths, `Storage::*`, and `$_FILES[...]['name']`.
- C#: `File.*`, `FileStream`, `Path.Combine`, `PhysicalFile`, `IFormFile.FileName`, and `ZipArchiveEntry.ExtractToFile`.
- GitHub Actions and Terraform: workflow steps that unpack artifacts and caches from untrusted runs, and `local-exec` provisioners that write to paths built from variables.

## Common false positives

- The path is built from a constant, a configuration value, or a server-generated name (a random identifier, a database key mapped to a stored path).
- The input is reduced to a bare file name before use (base-name extraction), or confined with a root-aware API that rejects escapes.
- The resolved path is checked against the base directory with a separator-aware comparison before the operation.
- The value is an integer or a UUID that is parsed and re-serialized.
- A method with a file-like name that does not touch the file system (a clipboard `copy`, an object `delete`).
- Developer tools and test helpers that only operate on checked-in files.

## Remediation patterns

- Do not accept paths from clients. Accept an identifier and map it to a stored path on the server.
- If a name is required, reduce it to its last component, reject empty names and names that still contain separators, and generate the stored name yourself.
- Confine access: resolve the final path (following links) and verify that it is inside the base directory, comparing with a trailing separator; or use a root-confined API where the platform offers one.
- For archives, check every entry before writing: reject absolute paths, `..` segments, and links that leave the destination, limit total size and entry count, and prefer library options that filter entries.
- For uploads, store outside the web root, use random names, check content (magic bytes) and size, set a safe content type and `Content-Disposition` when serving, and never execute or interpret uploaded files.
- Create temporary files with exclusive flags in a private directory, and avoid check-then-open sequences: open the file, then inspect the handle.
- Run the service with the least file system access it needs.

```go
// vulnerable
data, _ := os.ReadFile(filepath.Join(baseDir, r.URL.Query().Get("file")))
// fixed
data, _ := os.ReadFile(filepath.Join(baseDir, filepath.Base(r.URL.Query().Get("file"))))
```

## Related rules

| Rule | Language | What it finds |
|---|---|---|
| [go-path-traversal-user-path-file-api](../../rules/go/go-path-traversal-user-path-file-api.yaml) | Go | Request data reaching file-system APIs |
| [go-path-traversal-zip-slip-archive-entry](../../rules/go/go-path-traversal-zip-slip-archive-entry.yaml) | Go | Archive entry names joined without a containment check |
| [python-path-traversal-user-path-open](../../rules/python/python-path-traversal-user-path-open.yaml) | Python | Request data reaching file APIs |
| [python-path-traversal-tar-zip-extractall](../../rules/python/python-path-traversal-tar-zip-extractall.yaml) | Python | Archive extraction without member checks |
| [js-path-traversal-user-path-fs](../../rules/javascript/js-path-traversal-user-path-fs.yaml) | JavaScript and TypeScript | Request data reaching `fs` and file-sending helpers |
| [java-path-traversal-user-path-file](../../rules/java/java-path-traversal-user-path-file.yaml) | Java | Request data and upload names in file paths |
| [php-path-traversal-user-path-file](../../rules/php/php-path-traversal-user-path-file.yaml) | PHP | Request data and upload names in file functions |
| [csharp-path-traversal-user-path-file](../../rules/csharp/csharp-path-traversal-user-path-file.yaml) | C# | Request data in `File`, `FileStream`, and `Directory` calls |

## See also

- Checklists: [Go](../../checklists/go.md), [Python](../../checklists/python.md), [JavaScript and TypeScript](../../checklists/javascript.md), [Java and Kotlin](../../checklists/java.md), [PHP](../../checklists/php.md), [C#](../../checklists/csharp.md)
- [Server-side request forgery](ssrf.md), for URL and wrapper based file access
- [Concurrency and business logic](concurrency-and-business-logic.md), for check-then-use gaps on files
- [Injection](injection.md)
- [Triaging scanner output](../triage-false-positives.md)
- [Review methodology](../methodology.md)
