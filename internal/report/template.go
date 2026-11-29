package report

const htmlReportTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>WinNyx Assessment Report - {{.Report.Metadata.ExecutionContext.Hostname}}</title>
<style>
  :root {
    --bg: #0f1117;
    --surface: #171a23;
    --surface-2: #1f2430;
    --border: #2c3242;
    --text: #e6e9ef;
    --muted: #9aa3b2;
    --purple: #5C2D91;
    --purple-light: #8f63cc;
    --blue: #0078D4;
    --critical: #d13438;
    --high: #ea580c;
    --medium: #d97706;
    --low: #0284c7;
    --info: #64748b;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 0;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    line-height: 1.5;
  }
  header {
    background: linear-gradient(135deg, #1b1530 0%, #111827 100%);
    border-bottom: 2px solid var(--purple);
    padding: 1.5rem 2rem;
  }
  .brand {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 1rem;
  }
  .brand h1 {
    margin: 0;
    font-size: 1.65rem;
    color: #fff;
    letter-spacing: 0.02em;
  }
  .brand h1 span.accent { color: var(--purple-light); }
  .brand h1 span.win { color: var(--blue); margin-left: 0.35rem; font-size: 1.1rem; }
  .meta-pill {
    background: rgba(0, 120, 212, 0.14);
    border: 1px solid rgba(0, 120, 212, 0.4);
    color: #93c5fd;
    padding: 0.25rem 0.7rem;
    border-radius: 999px;
    font-size: 0.85rem;
  }
  main {
    max-width: 1200px;
    margin: 0 auto;
    padding: 1.5rem 2rem 3rem;
  }
  h2 {
    font-size: 1.15rem;
    margin: 1.75rem 0 0.75rem;
    padding-bottom: 0.4rem;
    border-bottom: 1px solid var(--border);
    color: #f3f4f6;
  }
  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
    gap: 0.85rem;
  }
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 0.9rem 1rem;
  }
  .card .label {
    color: var(--muted);
    font-size: 0.78rem;
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }
  .card .value {
    margin-top: 0.25rem;
    font-size: 1.05rem;
    font-weight: 600;
    word-break: break-word;
  }
  .sev-bar {
    display: flex;
    flex-wrap: wrap;
    gap: 0.6rem;
    margin: 0.75rem 0 1rem;
  }
  .sev-chip {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.5rem 0.85rem;
    display: flex;
    align-items: center;
    gap: 0.5rem;
    cursor: pointer;
    color: var(--text);
    font-size: 0.9rem;
  }
  .sev-chip.active { border-color: var(--blue); background: var(--surface-2); }
  .badge {
    display: inline-block;
    padding: 0.15rem 0.55rem;
    border-radius: 4px;
    font-size: 0.75rem;
    font-weight: 700;
    text-transform: uppercase;
    color: #fff;
  }
  .sev-Critical { background: var(--critical); }
  .sev-High { background: var(--high); }
  .sev-Medium { background: var(--medium); }
  .sev-Low { background: var(--low); }
  .sev-Informational { background: var(--info); }
  .finding {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    margin-bottom: 0.9rem;
    overflow: hidden;
  }
  .finding-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 0.5rem;
    padding: 0.75rem 1rem;
    background: var(--surface-2);
    border-bottom: 1px solid var(--border);
  }
  .finding-title { font-weight: 600; font-size: 1rem; }
  .finding-meta { font-size: 0.82rem; color: var(--muted); display: flex; gap: 0.6rem; flex-wrap: wrap; }
  .finding-body { padding: 0.9rem 1rem; font-size: 0.92rem; }
  .finding-body dl { margin: 0; display: grid; grid-template-columns: 165px 1fr; gap: 0.45rem 0.9rem; }
  .finding-body dt { color: var(--muted); font-weight: 600; }
  .finding-body dd { margin: 0; word-break: break-word; }
  ul.evidence { margin: 0; padding-left: 1.15rem; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.84rem; }
  table { width: 100%; border-collapse: collapse; background: var(--surface); border: 1px solid var(--border); border-radius: 8px; overflow: hidden; }
  th, td { text-align: left; padding: 0.6rem 0.8rem; border-bottom: 1px solid var(--border); font-size: 0.88rem; vertical-align: top; }
  th { background: var(--surface-2); color: var(--muted); font-weight: 600; }
  .empty-state {
    background: var(--surface);
    border: 1px dashed var(--border);
    border-radius: 8px;
    padding: 1.25rem;
    color: var(--muted);
  }
  footer {
    margin-top: 2.5rem;
    padding-top: 1rem;
    border-top: 1px solid var(--border);
    color: var(--muted);
    font-size: 0.82rem;
    display: flex;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 0.5rem;
  }
  @media (max-width: 700px) {
    main { padding: 1rem; }
    .finding-body dl { grid-template-columns: 1fr; }
  }
</style>
</head>
<body>
<header>
  <div class="brand">
    <h1><span class="accent">WinNyx</span><span class="win">⊞</span> Security Assessment Report</h1>
    <span class="meta-pill">Phase {{.Report.Metadata.PhaseID}}: {{.Report.Metadata.PhaseName}}</span>
  </div>
</header>
<main>
  <h2>Assessment Metadata</h2>
  <div class="grid">
    <div class="card"><div class="label">Target Host</div><div class="value">{{.Report.Metadata.ExecutionContext.Hostname}}</div></div>
    <div class="card"><div class="label">Execution Context</div><div class="value">{{if .Report.Metadata.ExecutionContext.Domain}}{{.Report.Metadata.ExecutionContext.Domain}}\{{end}}{{.Report.Metadata.ExecutionContext.Username}} (Elevated: {{.Report.Metadata.ExecutionContext.Elevated}})</div></div>
    <div class="card"><div class="label">Platform / Integrity</div><div class="value">{{.Report.Metadata.ExecutionContext.OS}}/{{.Report.Metadata.ExecutionContext.Arch}}{{if .Report.Metadata.ExecutionContext.IntegrityLevel}} · {{.Report.Metadata.ExecutionContext.IntegrityLevel}}{{end}}</div></div>
    <div class="card"><div class="label">Timestamp &amp; Duration</div><div class="value">{{.GeneratedStr}} ({{.DurationStr}})</div></div>
  </div>

  {{if .Report.Host}}
  {{if .Report.Host.System}}
  <h2>Host Overview</h2>
  <div class="grid">
    <div class="card"><div class="label">Operating System</div><div class="value">{{.Report.Host.System.ProductName}}{{if .Report.Host.System.DisplayVersion}} ({{.Report.Host.System.DisplayVersion}}){{end}}</div></div>
    <div class="card"><div class="label">Version &amp; Build</div><div class="value">{{.Report.Host.System.Version}} (Build {{.Report.Host.System.BuildNumber}}{{if .Report.Host.System.UBR}}.{{.Report.Host.System.UBR}}{{end}})</div></div>
    <div class="card"><div class="label">Domain / Workgroup</div><div class="value">{{if .Report.Host.System.DomainJoined}}{{.Report.Host.System.Domain}} (Domain){{else if .Report.Host.System.Workgroup}}{{.Report.Host.System.Workgroup}} (Workgroup){{else}}Standalone{{end}}</div></div>
    <div class="card"><div class="label">Uptime</div><div class="value">{{.Report.Host.System.UptimeHuman}}</div></div>
  </div>
  {{end}}
  {{end}}

  {{if .Report.Directory}}
  <h2>Active Directory Overview</h2>
  <div class="grid">
    <div class="card"><div class="label">Domain</div><div class="value">{{if .Report.Directory.Domain}}{{.Report.Directory.Domain.DNSName}}{{else}}Unavailable{{end}}</div></div>
    <div class="card"><div class="label">Domain Controller</div><div class="value">{{.Report.Directory.Metadata.DomainController}}</div></div>
    <div class="card"><div class="label">Search Base</div><div class="value">{{.Report.Directory.Metadata.SearchBase}}</div></div>
    <div class="card"><div class="label">Users / Groups</div><div class="value">{{len .Report.Directory.Users}} / {{len .Report.Directory.Groups}}</div></div>
    <div class="card"><div class="label">Computers / OUs</div><div class="value">{{len .Report.Directory.Computers}} / {{len .Report.Directory.OUs}}</div></div>
    <div class="card"><div class="label">GPOs / Trusts / SPNs</div><div class="value">{{len .Report.Directory.GPOs}} / {{len .Report.Directory.Trusts}} / {{len .Report.Directory.SPNs}}</div></div>
  </div>
  {{if .Report.Directory.Domain}}
  <div style="margin-top:0.9rem;">
    <table>
      <tbody>
        <tr><th>Domain SID</th><td><code>{{.Report.Directory.Domain.DomainSID}}</code></td></tr>
        <tr><th>Domain Functional Level</th><td>{{.Report.Directory.Domain.DomainFunctionalLevel}}</td></tr>
        <tr><th>Forest Functional Level</th><td>{{.Report.Directory.Domain.ForestFunctionalLevel}}</td></tr>
        <tr><th>Minimum Password Length</th><td>{{.Report.Directory.Domain.MinPasswordLength}}</td></tr>
        <tr><th>Lockout Threshold</th><td>{{.Report.Directory.Domain.LockoutThreshold}}</td></tr>
      </tbody>
    </table>
  </div>
  {{end}}
  {{end}}

  <h2>Collection Summary</h2>
  <div class="grid">
    <div class="card"><div class="label">Collectors Run</div><div class="value">{{.Report.CollectionSummary.CollectorsRun}}</div></div>
    <div class="card"><div class="label">Succeeded</div><div class="value">{{.Report.CollectionSummary.CollectorsSucceeded}}</div></div>
    <div class="card"><div class="label">With Errors</div><div class="value">{{.Report.CollectionSummary.CollectorsFailed}}</div></div>
    <div class="card"><div class="label">Total Findings</div><div class="value">{{.Report.FindingsSummary.Total}}</div></div>
  </div>
  {{if .Report.CollectionSummary.ItemCounts}}
  <div style="margin-top:0.9rem;">
    <table>
      <thead><tr><th>Collected Category</th><th>Count</th></tr></thead>
      <tbody>
        {{range $k, $v := .Report.CollectionSummary.ItemCounts}}
        <tr><td>{{$k}}</td><td>{{$v}}</td></tr>
        {{end}}
      </tbody>
    </table>
  </div>
  {{end}}

  <h2>Findings Summary</h2>
  <div class="sev-bar">
    <button type="button" class="sev-chip active" onclick="filterSeverity('ALL', this)">All ({{.Report.FindingsSummary.Total}})</button>
    {{range .SeverityList}}
    <button type="button" class="sev-chip" onclick="filterSeverity('{{.}}', this)">
      <span class="badge sev-{{.}}">{{.}}</span>
      <span>{{index $.Report.FindingsSummary.BySeverity .}}</span>
    </button>
    {{end}}
  </div>

  {{if .Groups}}
    {{range .Groups}}
    <section class="sev-group" data-severity="{{.Severity}}">
      <h3>{{.Severity}} ({{len .Findings}})</h3>
      {{range .Findings}}
      <article class="finding">
        <div class="finding-head">
          <div>
            <span class="badge sev-{{.Severity}}">{{.Severity}}</span>
            <span class="finding-title" style="margin-left:0.5rem;">{{.ID}} — {{.Title}}</span>
          </div>
          <div class="finding-meta">
            <span>Category: {{.Category}}</span>
            <span>Confidence: {{.Confidence}}</span>
            <span>Status: {{.ValidationStatus}}</span>
          </div>
        </div>
        <div class="finding-body">
          <dl>
            <dt>Affected Object</dt><dd><code>{{.AffectedObject}}</code></dd>
            <dt>Description</dt><dd>{{.Description}}</dd>
            <dt>Evidence</dt>
            <dd>
              {{if .Evidence}}
              <ul class="evidence">{{range .Evidence}}<li>{{.}}</li>{{end}}</ul>
              {{else}}
              <span>No additional evidence recorded.</span>
              {{end}}
            </dd>
            <dt>Security Impact</dt><dd>{{.SecurityImpact}}</dd>
            <dt>Recommendation</dt><dd>{{.Recommendation}}</dd>
          </dl>
        </div>
      </article>
      {{end}}
    </section>
    {{end}}
  {{else}}
    <div class="empty-state">No security findings were generated for this run.</div>
  {{end}}

  <h2>Collection Limitations &amp; Errors</h2>
  {{if .Report.Errors}}
  <table>
    <thead><tr><th>Collector</th><th>Code</th><th>Target</th><th>Details</th></tr></thead>
    <tbody>
      {{range .Report.Errors}}
      <tr>
        <td>{{.Collector}}</td>
        <td><code>{{.Code}}</code></td>
        <td>{{if .Target}}<code>{{.Target}}</code>{{else}}-{{end}}</td>
        <td>{{.Message}}</td>
      </tr>
      {{end}}
    </tbody>
  </table>
  {{else}}
  <div class="empty-state">No collection errors or access limitations encountered.</div>
  {{end}}

  <footer>
    <span>{{.Report.Metadata.ToolName}} v{{.Report.Metadata.Version}} · {{.Report.Metadata.Author}}</span>
    <span>{{.Report.Metadata.Copyright}}</span>
  </footer>
</main>
<script>
function filterSeverity(sev, btn) {
  document.querySelectorAll('.sev-chip').forEach(function(el) { el.classList.remove('active'); });
  if (btn) { btn.classList.add('active'); }
  document.querySelectorAll('.sev-group').forEach(function(sec) {
    sec.style.display = (sev === 'ALL' || sec.getAttribute('data-severity') === sev) ? '' : 'none';
  });
}
</script>
</body>
</html>
`
