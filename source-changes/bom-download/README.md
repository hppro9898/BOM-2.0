# BOM Download button: source

`bomDownload.tsx` is the source of the Download button in this build. Add it to the app's source, or the next build will drop the button.

## Where the button goes

| Page | Code |
|---|---|
| Software components, toolbar (replaces the Download icon) | `<BomDownloadButton kind="software" />` |
| AI Components, toolbar (replaces the Download icon) | `<BomDownloadButton kind="ai" />` |
| Crypto Assets, toolbar (replaces the Download icon) | `<BomDownloadButton kind="crypto" onAdvanced={openBomReport} />` |
| Application page header, before Edit | `<BomDownloadButton kind="app" id={app.id} />` |
| Endpoint page, BOM tab, right of the search box | `<BomDownloadButton kind="endpoint" id={endpointId} />` |

`openBomReport` opens the existing "BOM report" dialog, where columns and grouping are chosen.

## `bomDeps`

The file imports these from `./bomDeps`. They already exist in the app: re-export them under these names.

| Name | What it is |
|---|---|
| `softwareComponents()` | rows of the Software components page |
| `placesOfSoftware(c)` | applications that contain a component, as `{ product }[]` |
| `softwarePriority(c)`, `aiPriority(c)` | `{ level, why }` or `null`, as in the Priority columns |
| `softwareFocus`, `aiFocus` | the KPI card filters: `vulnerable, critical, fixable, licence` and `eol, soon, hosted, findings` |
| `isLicenceRisk(c)` | the Licence risk filter |
| `aiComponents()` | rows of the AI Components page |
| `aiKindLabel(kind)`, `aiModelOrVersion(c)` | the Component Type and Model ID / Version cells |
| `aiRefsOf(appId)` | `ref` of each AI component found in an application |
| `cryptoAssets()` | rows of the Crypto Assets page |
| `cve(id)` | CVE details: severity, CVSS, KEV, title, published |
| `listApps()`, `appById(id)`, `appsOnEndpoint(endpointId)` | applications in BOM scope |
| `appSummary(app)` | the summary with `lastGenerated` |
| `endpointIdOf(agent)`, `officeOf(agent)` | `EP-n` and the remote office |
| `saveFile(name, text, mime)` | saves a file in the browser |
