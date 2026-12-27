# Server-side request forgery (SSRF)

Many applications fetch a URL on behalf of a user: link previews, webhooks, image imports, feed readers, PDF renderers, and "test connection" buttons. When the user chooses the destination, the server becomes a proxy that can reach places the user cannot, such as internal services, cloud metadata endpoints, and loopback interfaces. The request comes from a trusted network position, so internal systems often answer without further checks.

## What it is

- The application builds an outgoing request (HTTP, and sometimes other schemes) from a value the user controls: a full URL, a host name, a port, or part of a path.
- The attacker points the request at a target on the internal network, at a link-local metadata address, at localhost, or at a service that accepts a plain request and has side effects.
- The response may be returned to the attacker (full SSRF), or only the effect is visible (blind SSRF): a status code, a timing difference, or a change in the internal service.
- Related paths that cause the same outgoing request: XML external entities, document and image converters that fetch remote resources, redirects followed by the client, and server-side rendering of user-supplied URLs.

## Root causes

- Accepting a full URL where an identifier would do.
- Validating the URL as text (a prefix or a substring check) and then letting the HTTP client resolve and follow it differently.
- Checking the host name once and connecting later: DNS answers can change between the check and the connection (DNS rebinding).
- Following redirects automatically, so an allowed host can send the client to a forbidden one.
- Block-lists of IP addresses that miss alternative forms (decimal, octal, IPv6, IPv4-mapped IPv6) and internal host names.
- Trusting internal services without authentication because "only the application can reach them".
- Running with broad network access, including the cloud metadata service with credentials that are easy to obtain.
- Libraries and features that fetch URLs implicitly (image proxies, importers, webhook testers).

## How to find it by reading code

### Language-agnostic approach

1. List every outgoing network call: HTTP clients, URL openers, socket connections, and libraries that fetch remote content (image processing, PDF generation, XML parsing, document conversion).
2. For each call, trace where the URL or host comes from. A constant is safe from SSRF. A value that includes request data, stored user data, or data from another system is a candidate.
3. Note which part the user controls: the whole URL, the host, the port, the scheme, or only a path or query suffix. A fixed scheme and host with a user-controlled path is much lower risk (check for path tricks).
4. Look for validation. Parsing the URL and comparing the host to an exact allow-list is good; prefix checks, `contains`, and regular expressions on the raw string are not.
5. Check how the client connects: does it follow redirects, does it resolve the name again at connection time, and does it limit schemes and ports?
6. Check what the response is used for: returned to the caller, parsed, stored, or discarded. Returned content makes the impact much higher.
7. Review the network position of the service: which internal hosts, metadata endpoints, and admin interfaces can it reach, and do they require authentication?

### Per-language pointers

- Go: `http.Get`, `http.NewRequest`, `client.Do`, `Transport` settings, `CheckRedirect`, and custom dialers.
- Python: `requests`, `httpx`, `urllib.request.urlopen`, `aiohttp`, and libraries that fetch images or documents by URL.
- JavaScript and TypeScript: `axios`, `got`, `node-fetch`, global `fetch`, `http.get`, and headless browser or screenshot libraries that open user URLs.
- Java and Kotlin: `URL.openConnection`, `RestTemplate`, `WebClient`, `java.net.http.HttpClient`, Apache `HttpClient`, and JAXP features that fetch external resources.
- PHP: `curl_init`, `file_get_contents` with URLs, `get_headers`, `SoapClient`, Guzzle, and the Laravel `Http` facade.
- C#: `HttpClient`, `WebRequest`, `WebClient`, `new Uri(userInput)`, and XML resolvers.
- Terraform: `data "http"` and `external` data sources that fetch URLs at plan time (a different trust problem, but still outbound requests from the pipeline).

## Common false positives

- The scheme and host are fixed by a literal and only a path segment or query value is user supplied, with proper encoding.
- The URL comes from server configuration or from a fixed table keyed by an identifier the user selects.
- The destination is checked against an exact allow-list after parsing, with redirects disabled.
- The call goes through an egress proxy that blocks internal ranges and metadata addresses.
- A method that happens to share a name with an HTTP call (a cache `get`, a dictionary lookup).
- Test code and developer tools that do not run against production networks.

## Remediation patterns

- Replace URLs with identifiers: let the user choose from known destinations on the server.
- When a URL is unavoidable, parse it with a real parser and allow only specific schemes (`https`), exact host names, and expected ports.
- Resolve the host name yourself, reject private, loopback, link-local, and metadata ranges (including IPv6 forms), and connect to the address you checked; or enforce the same rules in a custom dialer so the check and the connection use the same answer.
- Disable automatic redirects, or re-validate every hop.
- Send the request from a network segment with egress filtering, and require the cloud metadata service's token-based mode where it exists.
- Do not return raw response bodies to the user; extract only what the feature needs.
- Set short timeouts and size limits on outgoing requests.

```python
# vulnerable
return requests.get(request.args["url"], timeout=5).text
# fixed
parts = urlparse(request.args["url"])
if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS:
    abort(400)
return requests.get(parts.geturl(), timeout=5, allow_redirects=False).text
```

## Related rules

| Rule | Language | What it finds |
|---|---|---|
| [go-ssrf-http-client-user-url](../../rules/go/go-ssrf-http-client-user-url.yaml) | Go | Request-controlled URLs in HTTP client calls |
| [python-ssrf-requests-user-url](../../rules/python/python-ssrf-requests-user-url.yaml) | Python | Request-controlled URLs in `requests`, `httpx`, and `urllib` |
| [js-ssrf-http-client-user-url](../../rules/javascript/js-ssrf-http-client-user-url.yaml) | JavaScript and TypeScript | Request-controlled URLs in `axios`, `got`, `fetch`, and `http` |
| [java-ssrf-url-open-connection-user-url](../../rules/java/java-ssrf-url-open-connection-user-url.yaml) | Java | Request-controlled URLs in `URL`, `RestTemplate`, and `WebClient` |
| [php-ssrf-curl-file-get-contents-user-url](../../rules/php/php-ssrf-curl-file-get-contents-user-url.yaml) | PHP | Request-controlled URLs in cURL, `file_get_contents`, and Guzzle |
| [csharp-ssrf-httpclient-user-url](../../rules/csharp/csharp-ssrf-httpclient-user-url.yaml) | C# | Request-controlled URLs in `HttpClient` and `WebRequest` |

## See also

- Checklists: [Go](../../checklists/go.md), [Python](../../checklists/python.md), [JavaScript and TypeScript](../../checklists/javascript.md), [Java and Kotlin](../../checklists/java.md), [PHP](../../checklists/php.md), [C#](../../checklists/csharp.md), [Terraform](../../checklists/terraform.md)
- [Deserialization, XML entities, and integrity](deserialization.md), because external entities cause server-side requests too
- [Path traversal and file handling](path-traversal-file-handling.md), because `file://` and `php://` style wrappers blur the line between URLs and paths
- [Triaging scanner output](../triage-false-positives.md)
- [Review methodology](../methodology.md)
