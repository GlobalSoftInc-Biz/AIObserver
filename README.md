# AI Observer

Run your own website journey dashboard and read-only MCP service on Windows. See which pages opened, follow a session in order and compare usage by user, page, date and hostname. This edition contains the application, SQL schema, reporting procedure and Google Tag Manager template. You operate the server and database. There is no signup service or built-in customer account.

**Publication status** — Public source for review. No license has been granted yet.

## Install on a separate IIS site

1. Prepare Windows Server with IIS, ASP.NET 4.8, .NET Extensibility, ISAPI extensions and filters, Static Content, Default Document and the IIS URL Rewrite module. Use SQL Server 2019 or later, database compatibility 150 or later. Use Windows PowerShell 5.1 for the scripts. Node is only needed for checking JavaScript.
2. Create a dedicated database. On an empty instance or with an unused name, run from the repository root as a SQL administrator. Replace SQLHOST throughout with your server DNS name. Stop on any error. Never run install.sql over another installation.

~~~powershell
sqlcmd -S SQLHOST -E -b -Q "CREATE DATABASE AIObserver"
sqlcmd -S SQLHOST -E -b -d AIObserver -i install.sql
sqlcmd -S SQLHOST -E -b -d AIObserver -i report-indexes.sql
~~~

3. Create an isolated IIS application pool named AIObserver, CLR v4.0, Integrated, one worker. Use a dedicated Windows service identity for remote SQL or the pool identity for local SQL. In SQL create the Windows login and database user for that identity. For local SQL run the following in AIObserver. Replace the bracketed account throughout for remote SQL.

~~~sql
CREATE LOGIN [IIS APPPOOL\AIObserver] FROM WINDOWS;
CREATE USER [IIS APPPOOL\AIObserver] FOR LOGIN [IIS APPPOOL\AIObserver];
GRANT SELECT ON dbo.ObserverRegistration TO [IIS APPPOOL\AIObserver];
GRANT SELECT ON dbo.ObserverLogin TO [IIS APPPOOL\AIObserver];
GRANT SELECT, INSERT, UPDATE ON dbo.ObserverSession TO [IIS APPPOOL\AIObserver];
GRANT SELECT, INSERT, UPDATE ON dbo.ObserverPageVisit TO [IIS APPPOOL\AIObserver];
GRANT SELECT, INSERT ON dbo.ObserverEvent TO [IIS APPPOOL\AIObserver];
GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.ObserverMcpGrant TO [IIS APPPOOL\AIObserver];
GRANT EXECUTE ON dbo.ObserverUsage TO [IIS APPPOOL\AIObserver];
~~~

4. Deploy **only the contents of site/** including App_Code and .well-known into a fresh site root. Give the pool read and execute access. In the deployed web.config set Server to the SQL name on its trusted TLS certificate. Keep integrated authentication. Replace observer.example.com in mcp.ashx and both .well-known JSON files with your lowercase public DNS name. Bind that hostname on HTTPS port 443 with a trusted certificate. Require SSL, enable IIS anonymous access and disable Basic and Windows authentication. The portal handles sign-in. Host at the domain root. Use a single application pool worker because portal sessions are in memory.
5. Register a site and first dashboard login as a database administrator from Windows PowerShell. The password prompt is local. Each login and container pair is unique. The host list contains monitored websites, including any www variant that serves pages.

~~~powershell
.\register.ps1 -Server SQLHOST -Container GTM-EXAMPLE -Measurement G-EXAMPLE -Hostnames @('app.example.com','www.example.com') -Login analyst -Fields @('customerId')
~~~

Repeat for another login. Existing registrations retain their original settings. Manage HostnamesJSON and IdentityKeysJSON in dbo.ObserverRegistration as JSON arrays of strings. For additional containers use the same login and password to see them together. To revoke a login set its IsAuthorized to 0 for the intended container. To reset a password revoke that row, remove just that login/container row and register it again. Revoke existing OAuth grants separately before restoring access. Collection requires an authorized registration and at least one authorized login.

## Connect a monitored website

1. In Google Analytics choose Admin, create or select a GA4 property, then Data streams, Web. Enter the main site URL and stream name for a new stream. Copy its G- measurement ID. In Google Tag Manager create or select a Web container and copy the GTM- ID. Use these actual IDs in register.ps1. One container can serve multiple registered hostnames.
2. Click the GTM container ID. Install Google's first snippet high in the shared head and the second immediately after the opening body tag. Skip this if already installed. In GTM use Tags > New > Google tag with the G- ID and Initialization - All Pages if the site does not already send to this stream. Avoid duplicate page views.
3. The application supplies safe identifiers before the Observer tag runs. Example only, substitute real signed-in values using your framework's safe JSON encoding.

~~~html
<script>
var customerId = "123456";
var company = "Example Company";
</script>
~~~

4. Edit [tag.html](tag.html) outside the web root. Replace every GTM-EXAMPLE, G-EXAMPLE and observer.example.com. Find **var identifiers** in start(). The left side names the stored field. The right reads the site's variable. The sample records both fields and uses only customerId for identity. Add company to sessionIdentityFields and -Fields if IDs are unique only within a company. Missing values become empty. The tag uses a tab session key and creates a new session when the selected identity changes. GA metadata is supplemental.
5. In GTM choose Tags > New > Custom HTML. Paste the entire edited tag including script tags. Select All Pages if values are ready by DOM ready. Otherwise trigger on an application event after identity is available. Respect consent requirements. Allow the collector origin in connect-src. Preview on one approved site before submitting and publishing. Full document loads generate openings. Client-side route changes without a document load need additional instrumentation.
6. Inspect the browser Network panel for ObserverCustomerCollect.ashx. Expect a successful OPTIONS response when preflight occurs and POST 200 with d.Accepted and the matching PageVisitID. A 403 usually indicates a missing hostname, disabled login or incorrect container. Check exact hostnames and default ports. For 503 check SQL connectivity and permissions. For 500.19 check URL Rewrite and locked IIS sections.

## Use and verify

Sign in at the HTTPS root. Filter by hostname, identifier and Eastern dates. Journey explorer displays ordered visits and actions. Usage overview and Usage by user provide totals. Compare two page openings and a click with the source browser. Blur and return to a page. Checkpoints update the visit without adding action rows. Foreground and background durations are estimates. Multiple tabs can overlap. A session is not a unique person.

~~~sql
SELECT TOP (20) s.ContainerID,s.Hostname,s.SessionIdentityFields,p.PageVisitID,
 p.OpenedAtUtc,p.ActiveSeconds,p.AwaySeconds,e.EventType,e.OccurredAtUtc
FROM dbo.ObserverSession s JOIN dbo.ObserverPageVisit p ON p.SessionID=s.SessionID
LEFT JOIN dbo.ObserverEvent e ON e.PageVisitID=p.PageVisitID
ORDER BY e.OccurredAtUtc DESC;
~~~

## MCP

Connect a remote MCP client to https://observer.example.com/mcp.ashx using your host. Check /.well-known/oauth-authorization-server and /.well-known/oauth-protected-resource/mcp.ashx return JSON for your host. Use OAuth authorization code with PKCE S256 and observer.read. Sign in using the dashboard account. Redirects are restricted to the exact patterns in mcp.ashx for ChatGPT, Claude and local callbacks. Reconnect after changing domains.

Use tools/list for current schemas. Include the original user_question. Discover with list_hostnames and get_identity_definitions. Use list_users, search_sessions and get_journey for a timeline. Use list_page_visits or search_actions for individual records. get_usage, report_overview, report_users, report_hostnames and report_page summarize activity. Most interactive queries cover up to 31 inclusive Eastern dates. For longer reports send one get_usage_matrix request, for example:

~~~json
{"user_question":"How often was Orders opened?","from":"2026-01-01","through":"2026-03-31","hostnames":["app.example.com"],"users":[{"identifiers":{"customerId":"123456"}}],"pages":[{"label":"Orders","paths":["/orders","/orders/list"]}],"by_hostname":true}
~~~

uid and gid are zero-based positions in users and pages. All supplied identifiers must match together. A missing combination means zero recorded matches on a successful complete query. Use get_usage_detail with the same inputs excluding grouping flags only for timestamps and visit IDs. Follow next_offset for detail. Test with a second login restricted to a different container and confirm no cross-account journeys.

## Operation and limits

Run .\check.ps1 on Windows to check JavaScript and compile handlers. Test HTTPS, OAuth, host isolation and a real journey on staging before production. This release has no automated production deployment. Back up SQL and site settings together. Test restore on a separate host. To roll back a tag publish the previous GTM version. Keep the previous endpoint available for already open tabs. Monitor collector errors, disk growth and SQL latency. Establish data retention and access policies. Application restarts require portal sign-in again.

The browser sends telemetry, never proof of identity. Origin checks cannot authenticate a sender. Limit request rates at the edge and restrict dashboard access. The sample omits typed field values and URL queries. Paths, titles, click labels, control names, postback arguments and identifiers can still contain sensitive data. Exclude sensitive pages with GTM trigger restrictions. Use data-observer-ignore on sensitive controls and forms. Inspect outgoing requests before rollout. Do not put secrets in tags, repository files or identifiers. Keep evidence, SQL backups and live configuration private.

## Reporting upgrade

Run report-indexes.sql against your existing Observer database during low traffic. It installs four nonclustered indexes for date, hostname, opening and timeline lookups. Check database and tempdb space first. Index builds can block writes. Retry after a lock timeout. The opening index is filtered, so use standard ANSI settings for writers. Replace only ObserverPortal.ashx and mcp.ashx after applying your hostname to the latter. Preserve local settings and authentication. No data conversion or full-text service is required. Compare a fixed date range, including a user search, with the prior release. Restore the two previous handlers to revert. The four IX_AO_ indexes can be removed independently if they were created by this upgrade.
