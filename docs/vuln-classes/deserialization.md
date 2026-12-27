# Deserialization, XML entities, and the integrity of loaded data

Applications constantly turn bytes and text back into objects: cookies, cache entries, queue messages, configuration files, uploaded documents, and plugins. When the format can describe arbitrary objects, or when the parser can be told to fetch more data, the sender gains control over what the server instantiates, reads, or runs. This document covers three closely related problems: unsafe deserialization, XML external entity processing, and trusting code or data whose integrity was never checked.

## What it is

- Unsafe deserialization: a native serialization format (Java serialization, Python pickle, PHP `unserialize`, .NET binary formatters) or a rich format with type tags (YAML object tags, JSON with type names) is parsed from untrusted input. The parser instantiates classes named by the data and runs their initialization or cleanup logic, so a payload assembled from classes already present in the application can execute commands, write files, or make requests.
- XML external entity processing (XXE): an XML parser resolves entities declared in a document type definition. An attacker-supplied document can define an entity that reads a local file, requests an internal URL, or expands into a huge string.
- Integrity failures: the application loads code or data from a place an attacker can influence and does not verify it. Examples are unsigned update packages, shared cache entries, and third-party actions that a workflow references by a mutable tag.

## Root causes

- Using a general object format for data that only needs a few fields, so the attacker can name any type.
- Passing request data, cookies, queue payloads, or database content to a loader without authenticating it first.
- Believing that a deserialized object is harmless unless the application uses it; many attacks run during parsing, before any application code looks at the result.
- Gadget availability: large dependency trees contain classes whose initialization has side effects, and those classes are the building blocks of payloads.
- Libraries whose defaults are unsafe, such as `yaml.load` without a safe loader, XML factories that process DTDs, and JSON type-name handling set to a permissive mode.
- Signing mistakes: a signature that covers only part of the data, a weak or leaked key, or a signature checked after the data has already been parsed.
- Treating a mutable reference (a tag, a branch, a "latest" image) as an immutable one.
- Second-order trust: data written by one component with a safe format and read by another with an unsafe one.

## How to find it by reading code

### Language-agnostic approach

1. List every place that turns bytes or text into structured data or objects: serialization libraries, YAML and XML parsers, template or configuration loaders, cache and session backends, queue consumers, and plugin loaders.
2. For each place, name the format and ask whether it can create arbitrary types. Data-only formats (plain JSON bound to a fixed type) are low risk; native object formats and type-tagged formats are high risk.
3. Trace the input to its origin: request body, cookie, header, uploaded file, queue message, shared cache, or database row. Anything an outsider can write counts, including stored values written by another user.
4. Look for controls before parsing: authentication of the bytes (an HMAC computed over the exact payload and checked first), an allow-list of types, a safe loader, or a fixed target type.
5. For XML, find every parser, transformer, schema validator, and document converter, and check whether DOCTYPE and external entities are disabled before the parser is used.
6. For integrity, find what the application downloads, loads, or runs at build and run time: plugins, update packages, container images, and workflow actions. Check how each is pinned and verified.
7. Check the deployment for classes that make exploitation easier: large dependency sets on the classpath, writable class or script directories, and services that run with broad privileges.

### Per-language pointers

- Go: this repository has no rule for it. Go has no general native object format that instantiates arbitrary types, so the risk is lower; look at `gob` and YAML decoding into `interface{}` for resource exhaustion, and at plugin loading. The standard `encoding/xml` package does not fetch external entities.
- Python: `pickle`, `marshal`, `shelve`, `dill`, and `jsonpickle` on request or cache data, `yaml.load` without `SafeLoader`, and pickle-based file formats used for models or caches.
- JavaScript and TypeScript: no rule in this repository. Review libraries that evaluate input while deserializing, older `js-yaml` versions where `load` was unsafe by default, and any `eval` of stored data.
- Java and Kotlin: `ObjectInputStream`, `XMLDecoder`, `XStream`, Jackson default typing, and XML factories (`DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`, transformers).
- PHP: `unserialize` on cookies and request fields, `phar://` paths reaching file functions in PHP 7 and earlier, and `simplexml_load_*` or `DOMDocument::loadXML` with entity-substituting flags.
- C#: `BinaryFormatter`, `NetDataContractSerializer`, `SoapFormatter`, `LosFormatter`, `ObjectStateFormatter`, Json.NET `TypeNameHandling`, and `XmlReaderSettings` with DTD processing enabled.
- GitHub Actions: `uses:` references to third-party actions and reusable workflows by tag or branch instead of a commit SHA.

## Common false positives

- The bytes come from a file or cache that only the application writes and an outsider cannot modify (check file permissions and who can write the cache).
- The loader is configured safely: `yaml.safe_load`, `TypeNameHandling.None`, `unserialize` with `allowed_classes` set to false, an XML parser with DTDs prohibited, or an input filter that allows a short list of types.
- The data was authenticated before parsing, with a key the attacker does not hold.
- A class or helper with a similar name that does not parse (a logger called `BinaryFormatterLogger`, a cache `loads` method).
- XML parsing of trusted internal configuration on a platform whose defaults already prohibit external entities.
- Test and fixture code that loads checked-in data.

## Remediation patterns

- Prefer data-only formats bound to fixed types: JSON with a schema, Protocol Buffers, or explicit field mapping. Do not let the payload choose the type.
- If a native format cannot be removed, authenticate the bytes first (HMAC over the exact payload, constant-time comparison), then restrict the types with an allow-list or an input filter, and keep the dependency set small.
- Use the safe loader variants and keep type-name handling off:

```python
# vulnerable
config = yaml.load(raw, Loader=yaml.Loader)
# fixed
config = yaml.safe_load(raw)
```

- Harden every XML parser before use, and keep the change next to the parser creation:

```java
DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
DocumentBuilder builder = factory.newDocumentBuilder();
```

- Apply the same hardening to XML processing inside image, document, and office-file converters.
- Do not deserialize data from shared caches and queues unless every writer is trusted and authenticated.
- Pin third-party code to immutable references (full commit SHAs for workflow actions, digests for container images), verify signatures and checksums on downloads, and review updates before accepting them.
- Run the component that must parse risky input with the least privileges and no network access to internal services.

## Related rules

| Rule | Language | What it finds |
|---|---|---|
| [python-deserialization-yaml-unsafe-load](../../rules/python/python-deserialization-yaml-unsafe-load.yaml) | Python | `yaml.load` with unsafe loaders |
| [python-deserialization-pickle-untrusted-data](../../rules/python/python-deserialization-pickle-untrusted-data.yaml) | Python | Request data reaching pickle-style loaders |
| [java-deserialization-objectinputstream-untrusted](../../rules/java/java-deserialization-objectinputstream-untrusted.yaml) | Java | Request data deserialized natively |
| [php-deserialization-unserialize-untrusted](../../rules/php/php-deserialization-unserialize-untrusted.yaml) | PHP | Request data reaching `unserialize` |
| [csharp-deserialization-binaryformatter-typenamehandling](../../rules/csharp/csharp-deserialization-binaryformatter-typenamehandling.yaml) | C# | Native formatters and Json.NET type names |
| [java-xxe-xml-parser-default-features](../../rules/java/java-xxe-xml-parser-default-features.yaml) | Java | XML parsers created without hardening |
| [php-xxe-simplexml-libxml-noent](../../rules/php/php-xxe-simplexml-libxml-noent.yaml) | PHP | Entity-substituting XML flags |
| [csharp-xxe-xml-parser-dtd-processing](../../rules/csharp/csharp-xxe-xml-parser-dtd-processing.yaml) | C# | XML parsers that process DTDs |
| [gha-unpinned-third-party-action](../../rules/github-actions/gha-unpinned-third-party-action.yaml) | GitHub Actions | Third-party actions not pinned to a SHA |

## See also

- Checklists: [Python](../../checklists/python.md), [Java and Kotlin](../../checklists/java.md), [PHP](../../checklists/php.md), [C#](../../checklists/csharp.md), [GitHub Actions](../../checklists/github-actions.md), [Go](../../checklists/go.md), [JavaScript and TypeScript](../../checklists/javascript.md)
- [Server-side request forgery](ssrf.md), because external entities are a way to make the server send requests
- [Injection](injection.md)
- [Triaging scanner output](../triage-false-positives.md)
- [Review methodology](../methodology.md)
