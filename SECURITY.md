# Security Policy

This policy covers the `zipviz-mcp` MCP client in this repository.

The [ZipViz security policy](https://github.com/ZipViz/.github/blob/main/SECURITY.md)
explains how we handle a report, the agreed disclosure date, advisories and security
releases.

## Reporting a vulnerability

Please report suspected vulnerabilities **privately**. Do not open a public issue or pull
request.

- Report through the affected repository's **Security** tab, using
  [**Report a vulnerability**](https://github.com/ZipViz/zipviz-mcp/security/advisories/new)
  (GitHub private vulnerability reporting). The report stays private between you
  and the maintainers.
- We follow coordinated disclosure: we will acknowledge your report and keep you updated
  through remediation.

## Dependencies

Each npm release from the next one on includes `sbom.cdx.json`, a CycloneDX list of the runtime
dependencies it was built and tested with. Your own install can resolve newer versions, so check
your lockfile as well.

## Supported versions

Only the latest release of the MCP server receives security fixes.
